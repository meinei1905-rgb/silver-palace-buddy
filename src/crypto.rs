// src/crypto.rs
// Rust 2021 | Python-compatible Fernet (AES-128-CBC + HMAC-SHA256), UUID v4, and HMAC | SP Buddy

use aes::Aes128;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use chrono::Utc;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use subtle::ConstantTimeEq;

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type HmacSha256 = Hmac<Sha256>;

const FERNET_VERSION: u8 = 0x80;

/// Generate a fresh 32-byte URL-safe Base64 Fernet key compatible with Python cryptography.fernet.
pub fn generate_encryption_key() -> String {
    let mut key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut key);
    URL_SAFE.encode(key)
}

/// Generate a cryptographically random URL-safe session token.
pub fn generate_session_token() -> String {
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Generate an RFC 4122 random UUID v4 string without an extra uuid crate.
pub fn generate_uuid_v4() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let h = hex::encode(bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}

/// Compute lowercase hex HMAC-SHA256 digest of payload under secret.
pub fn hmac_sha256_hex(payload: &[u8], secret: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .expect("HMAC-SHA256 accepts keys of any length");
    mac.update(payload);
    hex::encode(mac.finalize().into_bytes())
}

/// Compute `sha256=<hex>` HMAC signature header for generic outgoing webhooks.
pub fn compute_hmac_signature(payload: &[u8], secret: &str) -> String {
    format!("sha256={}", hmac_sha256_hex(payload, secret))
}

/// Constant-time string comparison for API keys and signatures.
pub fn constant_time_eq_str(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

#[derive(Clone)]
pub struct TokenCipher {
    signing_key: [u8; 16],
    encryption_key: [u8; 16],
}

impl std::fmt::Debug for TokenCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TokenCipher(<redacted>)")
    }
}

impl TokenCipher {
    pub fn new(b64_key: &str) -> Result<Self, String> {
        let trimmed = b64_key.trim();
        let decoded = URL_SAFE
            .decode(trimmed)
            .map_err(|_| "Invalid Fernet ENCRYPTION_KEY (expected URL-safe base64).".to_string())?;
        if decoded.len() != 32 {
            return Err("Invalid Fernet ENCRYPTION_KEY (expected 32 decoded bytes).".to_string());
        }
        let mut signing_key = [0u8; 16];
        let mut encryption_key = [0u8; 16];
        signing_key.copy_from_slice(&decoded[0..16]);
        encryption_key.copy_from_slice(&decoded[16..32]);
        Ok(Self {
            signing_key,
            encryption_key,
        })
    }

    /// Encrypt UTF-8 plaintext into a Python-compatible Fernet token string.
    pub fn encrypt(&self, plaintext: &str) -> Result<String, String> {
        let ts = Utc::now().timestamp().max(0) as u64;
        let mut iv = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut iv);

        let pt_bytes = plaintext.as_bytes();
        let mut buf = vec![0u8; pt_bytes.len() + 16];
        buf[..pt_bytes.len()].copy_from_slice(pt_bytes);

        let ct = Aes128CbcEnc::new(&self.encryption_key.into(), &iv.into())
            .encrypt_padded_mut::<Pkcs7>(&mut buf, pt_bytes.len())
            .map_err(|_| "AES-128-CBC encryption failed.".to_string())?;

        let mut raw = Vec::with_capacity(1 + 8 + 16 + ct.len() + 32);
        raw.push(FERNET_VERSION);
        raw.extend_from_slice(&ts.to_be_bytes());
        raw.extend_from_slice(&iv);
        raw.extend_from_slice(ct);

        let mut mac = HmacSha256::new_from_slice(&self.signing_key)
            .map_err(|_| "HMAC initialization failed.".to_string())?;
        mac.update(&raw);
        let tag = mac.finalize().into_bytes();
        raw.extend_from_slice(&tag);

        Ok(URL_SAFE.encode(raw))
    }

    /// Decrypt a Python- or Rust-produced Fernet token string back into UTF-8 plaintext.
    pub fn decrypt(&self, token: &str) -> Result<String, String> {
        let raw = URL_SAFE
            .decode(token.trim())
            .map_err(|_| "Invalid base64 in Fernet token.".to_string())?;

        // Minimum: version(1) + ts(8) + iv(16) + 1 AES block(16) + hmac(32) = 73 bytes
        if raw.len() < 73 || raw[0] != FERNET_VERSION {
            return Err("Invalid Fernet token structure or version.".to_string());
        }

        let payload_end = raw.len() - 32;
        let payload = &raw[..payload_end];
        let provided_tag = &raw[payload_end..];

        let mut mac = HmacSha256::new_from_slice(&self.signing_key)
            .map_err(|_| "HMAC initialization failed.".to_string())?;
        mac.update(payload);
        let expected_tag = mac.finalize().into_bytes();

        if !bool::from(provided_tag.ct_eq(expected_tag.as_slice())) {
            return Err("Fernet HMAC verification failed (wrong key or tampered data).".to_string());
        }

        let iv: [u8; 16] = raw[9..25]
            .try_into()
            .map_err(|_| "Invalid Fernet IV.".to_string())?;
        let mut ct = raw[25..payload_end].to_vec();
        if ct.is_empty() || !ct.len().is_multiple_of(16) {
            return Err("Invalid Fernet ciphertext block alignment.".to_string());
        }

        let pt = Aes128CbcDec::new(&self.encryption_key.into(), &iv.into())
            .decrypt_padded_mut::<Pkcs7>(&mut ct)
            .map_err(|_| "Fernet AES-128-CBC padding/decryption failed.".to_string())?;

        String::from_utf8(pt.to_vec())
            .map_err(|_| "Decrypted Fernet payload is not UTF-8.".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fernet_roundtrip_tamper_and_wrong_key() {
        let key = generate_encryption_key();
        let cipher = TokenCipher::new(&key).unwrap();
        assert_eq!(format!("{cipher:?}"), "TokenCipher(<redacted>)");

        let secret = r#"{"channelToken":"abc","heiToken":"xyz","roleId":"100000001"}"#;
        let enc = cipher.encrypt(secret).unwrap();
        assert!(!enc.contains("abc"));
        let decoded = URL_SAFE.decode(&enc).unwrap();
        assert_eq!(decoded[0], FERNET_VERSION);
        assert!(decoded.len() >= 73);

        let dec = cipher.decrypt(&enc).unwrap();
        assert_eq!(dec, secret);

        // Tampering with the MAC or ciphertext must fail verification.
        let mut tampered = decoded;
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        let tampered_b64 = URL_SAFE.encode(tampered);
        assert!(cipher.decrypt(&tampered_b64).is_err());

        let other = TokenCipher::new(&generate_encryption_key()).unwrap();
        assert!(other.decrypt(&enc).is_err());
        assert!(TokenCipher::new("not-valid-key").is_err());
    }

    #[test]
    fn uuid_v4_format_and_uniqueness() {
        let a = generate_uuid_v4();
        let b = generate_uuid_v4();
        assert_ne!(a, b);
        assert_eq!(a.len(), 36);
        let bytes = a.as_bytes();
        assert_eq!(bytes[8], b'-');
        assert_eq!(bytes[13], b'-');
        assert_eq!(bytes[18], b'-');
        assert_eq!(bytes[23], b'-');
        assert_eq!(bytes[14], b'4');
        assert!(matches!(bytes[19], b'8' | b'9' | b'a' | b'b'));
    }

    #[test]
    fn hmac_and_constant_time_compare() {
        let hex_digest = hmac_sha256_hex(b"{\"code\":\"SP777\"}", "top-secret");
        assert_eq!(hex_digest.len(), 64);
        assert!(hex_digest.bytes().all(|b| b.is_ascii_hexdigit()));

        let sig = compute_hmac_signature(b"{\"code\":\"SP777\"}", "top-secret");
        assert_eq!(sig, format!("sha256={hex_digest}"));
        assert!(constant_time_eq_str(&sig, &sig));
        assert!(!constant_time_eq_str("secret-a", "secret-b"));
        assert!(!constant_time_eq_str("short", "longer"));
    }
}
