use aes_gcm::{
    aead::{Aead, Payload},
    Aes256Gcm, KeyInit, Nonce,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::path::Path;
use x25519_dalek::{PublicKey, StaticSecret};

pub const E2EE_VERSION: &str = "v1";
pub const PUB_PREFIX: &str = "pcc_pub_";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eeKeyPair {
    pub version: String,
    #[serde(rename = "publicKey")]
    pub public_key: String,
    #[serde(rename = "privateKeyRaw")]
    pub private_key_raw: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eeEnvelope {
    pub pcc_e2ee: String,
    pub epk: String,
    pub salt: String,
    pub iv: String,
    pub ct: String,
    #[serde(default, rename = "replyPub", skip_serializing_if = "Option::is_none")]
    pub reply_pub: Option<String>,
}

pub fn load_or_create_keypair(path: &Path) -> Result<E2eeKeyPair, String> {
    if let Ok(raw) = fs::read_to_string(path) {
        if let Ok(kp) = serde_json::from_str::<E2eeKeyPair>(&raw) {
            if kp.public_key.starts_with(PUB_PREFIX) && !kp.private_key_raw.is_empty() {
                return Ok(kp);
            }
        }
    }
    let kp = generate_keypair();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let body = serde_json::to_string_pretty(&kp).map_err(|e| e.to_string())?;
    fs::write(path, body).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(kp)
}

pub fn generate_keypair() -> E2eeKeyPair {
    let mut secret_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut secret_bytes);
    let secret = StaticSecret::from(secret_bytes);
    let public = PublicKey::from(&secret);
    E2eeKeyPair {
        version: E2EE_VERSION.to_string(),
        public_key: format!("{}{}", PUB_PREFIX, B64URL.encode(public.as_bytes())),
        private_key_raw: B64URL.encode(secret.to_bytes()),
    }
}

fn decode_pubkey(pub_str: &str) -> Result<PublicKey, String> {
    let stripped = pub_str.strip_prefix(PUB_PREFIX).unwrap_or(pub_str);
    let bytes = B64URL.decode(stripped).map_err(|e| format!("Invalid public key base64: {}", e))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "Invalid X25519 public key length (expected 32 bytes)".to_string())?;
    Ok(PublicKey::from(arr))
}

fn decode_privkey(priv_b64: &str) -> Result<StaticSecret, String> {
    let bytes = B64URL.decode(priv_b64).map_err(|e| format!("Invalid private key base64: {}", e))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "Invalid X25519 private key length (expected 32 bytes)".to_string())?;
    Ok(StaticSecret::from(arr))
}

fn derive_aes_key(shared: &[u8; 32], salt: &[u8]) -> Result<[u8; 32], String> {
    let hk = Hkdf::<Sha256>::new(Some(salt), shared);
    let mut okm = [0u8; 32];
    hk.expand(b"pcc-e2ee-v1", &mut okm)
        .map_err(|_| "HKDF-SHA256 expand failed".to_string())?;
    Ok(okm)
}

fn build_aad(epk: &str, salt: &str, reply_pub: &str, aad: &str) -> Vec<u8> {
    format!("{}|{}|{}|{}|{}", E2EE_VERSION, epk, salt, reply_pub, aad).into_bytes()
}

pub fn encrypt_envelope(
    plaintext: &str,
    recipient_pub: &str,
    aad: &str,
    reply_pub: Option<&str>,
) -> Result<E2eeEnvelope, String> {
    let recipient = decode_pubkey(recipient_pub)?;
    let mut eph_bytes = [0u8; 32];
    let mut salt_bytes = [0u8; 16];
    let mut iv_bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut eph_bytes);
    rand::rngs::OsRng.fill_bytes(&mut salt_bytes);
    rand::rngs::OsRng.fill_bytes(&mut iv_bytes);

    let eph_secret = StaticSecret::from(eph_bytes);
    let eph_pub = PublicKey::from(&eph_secret);
    let shared = eph_secret.diffie_hellman(&recipient);
    let aes_key = derive_aes_key(shared.as_bytes(), &salt_bytes)?;

    let epk = B64URL.encode(eph_pub.as_bytes());
    let salt = B64URL.encode(&salt_bytes);
    let iv = B64URL.encode(&iv_bytes);
    let rp = reply_pub.unwrap_or("");
    let aad_bytes = build_aad(&epk, &salt, rp, aad);

    let cipher = Aes256Gcm::new_from_slice(&aes_key).map_err(|e| e.to_string())?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&iv_bytes),
            Payload {
                msg: plaintext.as_bytes(),
                aad: &aad_bytes,
            },
        )
        .map_err(|_| "AES-256-GCM encrypt failed".to_string())?;

    Ok(E2eeEnvelope {
        pcc_e2ee: E2EE_VERSION.to_string(),
        epk,
        salt,
        iv,
        ct: B64URL.encode(&ct),
        reply_pub: reply_pub.filter(|s| !s.is_empty()).map(|s| s.to_string()),
    })
}

pub fn decrypt_envelope(env: &E2eeEnvelope, priv_key_raw: &str, aad: &str) -> Result<String, String> {
    if env.pcc_e2ee != E2EE_VERSION {
        return Err(format!("Unsupported E2EE version: {}", env.pcc_e2ee));
    }
    let secret = decode_privkey(priv_key_raw)?;
    let eph_pub = decode_pubkey(&env.epk)?;
    let salt_bytes = B64URL.decode(&env.salt).map_err(|e| e.to_string())?;
    let iv_bytes = B64URL.decode(&env.iv).map_err(|e| e.to_string())?;
    if iv_bytes.len() != 12 {
        return Err("Invalid AES-GCM IV length".into());
    }
    let ct_bytes = B64URL.decode(&env.ct).map_err(|e| e.to_string())?;

    let shared = secret.diffie_hellman(&eph_pub);
    let aes_key = derive_aes_key(shared.as_bytes(), &salt_bytes)?;
    let rp = env.reply_pub.as_deref().unwrap_or("");
    let aad_bytes = build_aad(&env.epk, &env.salt, rp, aad);

    let cipher = Aes256Gcm::new_from_slice(&aes_key).map_err(|e| e.to_string())?;
    let pt = cipher
        .decrypt(
            Nonce::from_slice(&iv_bytes),
            Payload {
                msg: &ct_bytes,
                aad: &aad_bytes,
            },
        )
        .map_err(|_| "AES-256-GCM decrypt/authentication failed".to_string())?;

    String::from_utf8(pt).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn e2ee_roundtrip_x25519_hkdf_aesgcm() {
        let server = generate_keypair();
        let client = generate_keypair();
        let env = encrypt_envelope(
            "{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\"}",
            &server.public_key,
            "req-1",
            Some(&client.public_key),
        )
        .expect("encrypt ok");
        let pt = decrypt_envelope(&env, &server.private_key_raw, "req-1").expect("decrypt ok");
        assert!(pt.contains("tools/list"));
        assert!(decrypt_envelope(&env, &server.private_key_raw, "wrong-aad").is_err());
    }
}
