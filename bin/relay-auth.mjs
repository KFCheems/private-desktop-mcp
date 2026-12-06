import { isTailscaleTarget, normalizeIpHost } from "./proxy.mjs";

/**
 * Decides whether a relay URL may receive the Tailscale bearer token
 * (`--token` / `PCC_TAILSCALE_TOKEN`) on pairing and status requests.
 *
 * That token is a Tailscale-side defense-in-depth credential: the Tailnet Mesh
 * Hub verifies it on its `/relay/*` endpoints, while the public Cloudflare
 * Worker relay does not (devices authenticate with the credentials they were
 * paired with, and pairing bootstrap is deliberately unauthenticated). Sending
 * it unconditionally therefore hands a tailnet secret to a third-party service
 * that never asked for it.
 *
 * Only relays reached over loopback or inside the tailnet can plausibly require
 * it. Any other relay needs an explicit `--relay-token` to opt in.
 */
export function relayAcceptsSharedToken(relayUrl) {
  const raw = String(relayUrl || "").trim();
  if (!raw) return false;
  let host = "";
  try {
    host = new URL(raw).hostname;
  } catch {
    return false;
  }
  const normalized = normalizeIpHost(host).replace(/\.$/, "");
  if (!normalized) return false;
  if (normalized === "localhost" || normalized === "::1") return true;
  // 127.0.0.0/8 is loopback; anything there never leaves the machine.
  if (/^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(normalized)) return true;
  return isTailscaleTarget(raw);
}
