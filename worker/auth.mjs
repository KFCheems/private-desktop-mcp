const JWKS_TTL_MS = 10 * 60 * 1000;
const CLOCK_SKEW_SEC = 60;
const jwksCache = new Map(); // teamOrigin -> { keys, importedKeys: Map<kid, CryptoKey>, expiresAt }

function base64UrlToBytes(input) {
  const normalized = String(input || "").replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - (normalized.length % 4)) % 4));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

const decodeJsonSegment = (seg) => JSON.parse(new TextDecoder().decode(base64UrlToBytes(seg)));

export function normalizeTeamDomain(raw) {
  const value = String(raw || "").trim().replace(/\/+$/, "");
  if (!value) return "";
  return /^https?:\/\//i.test(value) ? new URL(value).origin : `https://${value}`;
}

export const parseAllowedAuds = (raw) => String(raw || "").split(",").map((s) => s.trim()).filter(Boolean);
export const clearJwksCache = () => { jwksCache.clear(); };

async function fetchJwksEntry(teamOrigin, { fetcher = fetch, now = Date.now(), forceRefresh = false } = {}) {
  const cached = jwksCache.get(teamOrigin);
  if (!forceRefresh && cached && cached.expiresAt > now) return cached;
  const res = await fetcher(`${teamOrigin}/cdn-cgi/access/certs`, { headers: { accept: "application/json" } });
  if (!res.ok) throw new Error(`Failed to fetch Access JWKS (HTTP ${res.status})`);
  const body = await res.json();
  const entry = { keys: Array.isArray(body?.keys) ? body.keys : [], importedKeys: new Map(), expiresAt: now + JWKS_TTL_MS };
  jwksCache.set(teamOrigin, entry);
  return entry;
}

async function getVerifyCryptoKey(entry, kid) {
  if (entry.importedKeys.has(kid)) return entry.importedKeys.get(kid);
  const jwk = entry.keys.find((k) => k?.kid === kid && k?.kty === "RSA");
  if (!jwk) return null;
  const cryptoKey = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  entry.importedKeys.set(kid, cryptoKey);
  return cryptoKey;
}

export async function verifyAccessJwt(token, { teamDomain, aud, fetcher = fetch, nowSec = Math.floor(Date.now() / 1000) } = {}) {
  const parts = String(token || "").trim().split(".");
  if (parts.length !== 3 || parts.some((p) => !p)) return { ok: false, status: 403, error: "Malformed Cloudflare Access JWT" };
  let header, payload;
  try { header = decodeJsonSegment(parts[0]); payload = decodeJsonSegment(parts[1]); }
  catch { return { ok: false, status: 403, error: "Unparseable Cloudflare Access JWT" }; }

  if (header?.alg !== "RS256" || typeof header?.kid !== "string" || !header.kid) {
    return { ok: false, status: 403, error: "Unsupported JWT algorithm or missing kid" };
  }
  const teamOrigin = normalizeTeamDomain(teamDomain);
  const allowedAuds = Array.isArray(aud) ? aud.filter(Boolean) : parseAllowedAuds(aud);
  if (!teamOrigin || allowedAuds.length === 0) {
    return { ok: false, status: 503, error: "Access JWT verifier not configured (set CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD)" };
  }
  const actualIss = typeof payload?.iss === "string" ? payload.iss.replace(/\/+$/, "") : "";
  if (actualIss !== teamOrigin) return { ok: false, status: 403, error: "JWT issuer mismatch" };
  const tokenAuds = Array.isArray(payload?.aud) ? payload.aud : typeof payload?.aud === "string" ? [payload.aud] : [];
  if (!tokenAuds.some((a) => allowedAuds.includes(a))) return { ok: false, status: 403, error: "JWT audience mismatch" };
  if (typeof payload?.exp !== "number" || nowSec > payload.exp + CLOCK_SKEW_SEC) return { ok: false, status: 403, error: "JWT expired" };
  if (typeof payload?.nbf === "number" && nowSec + CLOCK_SKEW_SEC < payload.nbf) return { ok: false, status: 403, error: "JWT not yet valid" };

  const nowMs = nowSec * 1000;
  let entry;
  try { entry = await fetchJwksEntry(teamOrigin, { fetcher, now: nowMs, forceRefresh: false }); }
  catch (e) { return { ok: false, status: 503, error: String(e?.message || e) }; }

  try {
    let cryptoKey = await getVerifyCryptoKey(entry, header.kid);
    if (!cryptoKey) {
      try { entry = await fetchJwksEntry(teamOrigin, { fetcher, now: nowMs, forceRefresh: true }); }
      catch (e) { return { ok: false, status: 503, error: String(e?.message || e) }; }
      cryptoKey = await getVerifyCryptoKey(entry, header.kid);
    }
    if (!cryptoKey) return { ok: false, status: 403, error: "Unknown JWT signing key (kid)" };
    const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", cryptoKey, base64UrlToBytes(parts[2]), new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
    if (!valid) return { ok: false, status: 403, error: "Invalid JWT signature" };
  } catch {
    return { ok: false, status: 403, error: "JWT cryptographic verification failed" };
  }
  return { ok: true, verified: true, actor: String(payload.email || payload.common_name || payload.sub || "access-user").slice(0, 120), claims: payload };
}

export async function authenticateOwnerRequest(req, env = {}, ctx = null, opts = {}) {
  const jwtHeader = req.headers.get("cf-access-jwt-assertion") || "";
  if (normalizeTeamDomain(env.CF_ACCESS_TEAM_DOMAIN) && parseAllowedAuds(env.CF_ACCESS_AUD).length > 0) {
    if (!jwtHeader) return { ok: false, status: 403, error: "Cloudflare Access JWT required" };
    return verifyAccessJwt(jwtHeader, { teamDomain: env.CF_ACCESS_TEAM_DOMAIN, aud: env.CF_ACCESS_AUD, fetcher: opts.fetcher || fetch, nowSec: opts.nowSec });
  }
  if (ctx?.access && (ctx.access.email || ctx.access.sub || ctx.access.serviceTokenId)) {
    return { ok: true, verified: true, actor: String(ctx.access.email || ctx.access.serviceTokenId || ctx.access.sub).slice(0, 120), claims: ctx.access };
  }
  if (String(env.ALLOW_UNVERIFIED_ACCESS_HEADER || "").toLowerCase() === "true") {
    if (!jwtHeader) return { ok: false, status: 403, error: "Cloudflare Access required" };
    const parts = jwtHeader.trim().split(".");
    if (parts.length !== 3 || parts.some((p) => !p)) return { ok: false, status: 403, error: "Malformed Cloudflare Access JWT" };
    try {
      const payload = decodeJsonSegment(parts[1]);
      return { ok: true, verified: false, actor: String(payload.email || payload.common_name || payload.sub || "unverified-access-header").slice(0, 120), warning: "Unverified Access header mode enabled" };
    } catch {
      return { ok: false, status: 403, error: "Malformed Cloudflare Access JWT" };
    }
  }
  return { ok: false, status: 503, error: "Access JWT verification not configured. Set CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD (or ALLOW_UNVERIFIED_ACCESS_HEADER=true during migration)." };
}
