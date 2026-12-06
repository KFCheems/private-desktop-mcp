/**
 * Zero-dependency WebCrypto End-to-End Encryption (E2EE) envelope core.
 * Pure Web-API ESM (works identically in Node 20+, Cloudflare Workers, and browsers).
 *
 * Construction:
 * - Ephemeral X25519 ECDH per envelope (forward secrecy per message)
 * - HKDF-SHA256 with fresh 16-byte random salt & domain-separated info ("pcc-e2ee-v1")
 * - AES-256-GCM with fresh 12-byte random IV & AAD binding envelope headers
 *
 * The Cloudflare Worker / Mesh Hub never sees plaintext MCP tool names, arguments,
 * file contents, or command output — it blind-relays the opaque ciphertext envelope.
 */

export const E2EE_VERSION = "v1";
export const E2EE_HEADER = "x-pcc-e2ee";
const PUB_PREFIX = "pcc_pub_";
const te = new TextEncoder();
const td = new TextDecoder();

function toB64Url(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromB64Url(str) {
  const norm = String(str || "").replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(norm + "=".repeat((4 - (norm.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function isValidPublicKey(value) {
  if (typeof value !== "string" || !value.startsWith(PUB_PREFIX)) return false;
  try {
    return fromB64Url(value.slice(PUB_PREFIX.length)).byteLength === 32;
  } catch {
    return false;
  }
}

export function isEncryptedEnvelope(obj) {
  return Boolean(
    obj &&
    typeof obj === "object" &&
    obj.pcc_e2ee === E2EE_VERSION &&
    typeof obj.epk === "string" &&
    typeof obj.salt === "string" &&
    typeof obj.iv === "string" &&
    typeof obj.ct === "string"
  );
}

export async function generateE2eeKeyPair() {
  const kp = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
  const [rawPub, pkcs8Priv] = await Promise.all([
    crypto.subtle.exportKey("raw", kp.publicKey),
    crypto.subtle.exportKey("pkcs8", kp.privateKey)
  ]);
  return {
    version: E2EE_VERSION,
    publicKey: PUB_PREFIX + toB64Url(rawPub),
    privateKeyPkcs8: toB64Url(pkcs8Priv),
    createdAt: new Date().toISOString()
  };
}

async function importPublicKey(pubStr) {
  const rawStr = String(pubStr || "").startsWith(PUB_PREFIX) ? String(pubStr).slice(PUB_PREFIX.length) : String(pubStr || "");
  const rawBytes = fromB64Url(rawStr);
  if (rawBytes.byteLength !== 32) throw new Error("Invalid X25519 public key length");
  return crypto.subtle.importKey("raw", rawBytes, { name: "X25519" }, false, []);
}

async function importPrivateKey(pkcs8Str) {
  return crypto.subtle.importKey("pkcs8", fromB64Url(pkcs8Str), { name: "X25519" }, false, ["deriveBits"]);
}

async function deriveAesKey(privateKey, peerPublicKey, saltBytes) {
  const sharedBits = await crypto.subtle.deriveBits({ name: "X25519", public: peerPublicKey }, privateKey, 256);
  const hkdfBase = await crypto.subtle.importKey("raw", sharedBits, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: saltBytes, info: te.encode("pcc-e2ee-v1") },
    hkdfBase,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

function buildAad(epk, salt, replyPub, aad) {
  return te.encode(`${E2EE_VERSION}|${epk}|${salt}|${replyPub || ""}|${aad || ""}`);
}

/**
 * Encrypts a UTF-8 plaintext payload to a recipient's X25519 public key.
 */
export async function encryptEnvelope(plaintext, recipientPublicKey, { aad = "", replyPub = "" } = {}) {
  const [ephemeral, recipientKey] = await Promise.all([
    crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]),
    importPublicKey(recipientPublicKey)
  ]);
  const epk = toB64Url(await crypto.subtle.exportKey("raw", ephemeral.publicKey));
  const saltBytes = crypto.getRandomValues(new Uint8Array(16));
  const ivBytes = crypto.getRandomValues(new Uint8Array(12));
  const salt = toB64Url(saltBytes);
  const iv = toB64Url(ivBytes);
  const aesKey = await deriveAesKey(ephemeral.privateKey, recipientKey, saltBytes);
  const ctBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: ivBytes, additionalData: buildAad(epk, salt, replyPub, aad) },
    aesKey,
    te.encode(String(plaintext ?? ""))
  );
  return {
    pcc_e2ee: E2EE_VERSION,
    epk,
    salt,
    iv,
    ct: toB64Url(ctBuf),
    ...(replyPub ? { replyPub } : {})
  };
}

/**
 * Decrypts a `pcc-e2ee-v1` envelope using the recipient's X25519 PKCS#8 private key.
 */
export async function decryptEnvelope(envelope, recipientPrivateKeyPkcs8, { aad = "" } = {}) {
  if (!isEncryptedEnvelope(envelope)) throw new Error("Invalid E2EE envelope");
  const [privKey, epkKey] = await Promise.all([
    importPrivateKey(recipientPrivateKeyPkcs8),
    importPublicKey(envelope.epk)
  ]);
  const saltBytes = fromB64Url(envelope.salt);
  const ivBytes = fromB64Url(envelope.iv);
  const ctBytes = fromB64Url(envelope.ct);
  const aesKey = await deriveAesKey(privKey, epkKey, saltBytes);
  const ptBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: ivBytes, additionalData: buildAad(envelope.epk, envelope.salt, envelope.replyPub || "", aad) },
    aesKey,
    ctBytes
  );
  return {
    plaintext: td.decode(ptBuf),
    replyPub: typeof envelope.replyPub === "string" ? envelope.replyPub : ""
  };
}
