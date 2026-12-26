// src/passport.rs
// Rust 2021 | Pure-Rust Elementa Passport v3 ECDH P-256 + AES-256-GCM login & role query client

use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use p256::ecdh::EphemeralSecret;
use p256::pkcs8::{DecodePublicKey, EncodePublicKey};
use p256::PublicKey;
use rand::rngs::OsRng;
use rand::RngCore;
use reqwest::header::{
    HeaderMap, HeaderValue, ACCEPT, CONTENT_TYPE, COOKIE, ORIGIN, REFERER, SET_COOKIE, USER_AGENT,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::crypto::generate_uuid_v4;
use crate::elementa::DEFAULT_UA;
use crate::models::{normalize_server, Locale};

/// Official Global prod Elementa Passport v3 base URL (Grade B — dist-WqIB8L4E.js).
pub const PASSPORT_GLOBAL_BASE_URL: &str = "https://login.elementagames.com/v3";
pub const PASSPORT_MAIL_CODE_PATH: &str = "/api/v3/mailCode2";
pub const PASSPORT_WEB_LOGIN_PATH: &str = "/api/v3/webLogin";
pub const PASSPORT_ROLE_QUERY_PATH: &str = "/api/v3/passport/role/query";

/// Global Silver Palace SDK identifiers (Grade B — index-ei96ffJD.js / dist-WqIB8L4E.js).
pub const PASSPORT_PLATFORM_GLOBAL: &str = "jssdk_passport_silverwebglobal";
pub const PASSPORT_APP_ID: &str = "silver";
pub const PASSPORT_SERVER_NODE_GLOBAL: &str = "SG";
pub const PASSPORT_DC_APP_ID_GLOBAL: &str = "sdk_jssdken_prod";
pub const PASSPORT_JSHOST_TYPE: &str = "silver_obtshare";
pub const PASSPORT_ORIGIN: &str = "https://usercenter.elementagames.com";
pub const PASSPORT_REFERER: &str = "https://usercenter.elementagames.com/login-platform/index.html";

/// Hardcoded Elementa Passport v3 P-256 SPKI DER public key (91 bytes, Grade B — Xo / vi).
pub const ELEMENTA_SERVER_PUBKEY_B64: &str =
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEXuQV2Y7pkxj3n/YklieUeUcXjDXMYTyRinUnn30TkS5n9Y3k6KYhBMlUSEeJCIPqgl4VHYLYjy+FTCA+xtThJw==";

/// Official human-solved CAPTCHA widget constants (Grade B — weixinFontSize-legacy-CTOCz9CW.js).
pub const TENCENT_CAPTCHA_GLOBAL_APP_ID: &str = "189907502";
pub const TENCENT_CAPTCHA_GLOBAL_SCRIPT_URL: &str =
    "https://ca.turing.captcha.qcloud.com/TJNCaptcha-global.js";
pub const TENCENT_CAPTCHA_CN_APP_ID: &str = "192591142";
pub const TENCENT_CAPTCHA_CN_SCRIPT_URL: &str =
    "https://turing.captcha.qcloud.com/TJCaptcha.js";
pub const GOOGLE_RECAPTCHA_SITE_KEY: &str = "6Ld7uvQsAAAAAMxy-km8n9AM96gYmOTBjA65T31V";
pub const GOOGLE_RECAPTCHA_SCRIPT_URL: &str =
    "https://www.google.com/recaptcha/api.js?render=explicit";

const PASSPORT_TIMEOUT: Duration = Duration::from_secs(18);
const DEVICE_COOKIE_NAME: &str = "he_passport_device_id";
const CODE_NEED_CAPTCHA: i64 = 1030;

/// Stable flow identifiers (`sdk-udid` & `Lys-SessionId`) carried across send-OTP -> login -> role query.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassportFlowContext {
    pub udid: String,
    pub session_id: String,
}

impl Default for PassportFlowContext {
    fn default() -> Self {
        Self::new()
    }
}

impl PassportFlowContext {
    pub fn new() -> Self {
        Self {
            udid: generate_uuid_v4(),
            session_id: generate_uuid_v4(),
        }
    }

    pub fn from_optional(udid: Option<&str>, session_id: Option<&str>) -> Self {
        let clean_udid = udid
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 64)
            .map(str::to_string)
            .unwrap_or_else(generate_uuid_v4);
        let clean_session = session_id
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 64)
            .map(str::to_string)
            .unwrap_or_else(generate_uuid_v4);
        Self {
            udid: clean_udid,
            session_id: clean_session,
        }
    }
}

/// Official Elementa CAPTCHA challenge returned on `code == 1030` for human solving in browser UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptchaChallenge {
    pub verifier_type: String,
    pub app_id: Option<String>,
    pub site_key: Option<String>,
    pub script_url: String,
    pub message: String,
}

impl CaptchaChallenge {
    pub fn from_verifier_type(raw_type: Option<&str>, message: String) -> Self {
        let normalized = match raw_type.map(str::trim) {
            Some("tianyu") => "tianyu",
            Some("google") => "google",
            // Official Global UI defaults missing or "geetest" verifierType to "tianyuIntl".
            _ => "tianyuIntl",
        };
        match normalized {
            "tianyu" => Self {
                verifier_type: "tianyu".to_string(),
                app_id: Some(TENCENT_CAPTCHA_CN_APP_ID.to_string()),
                site_key: None,
                script_url: TENCENT_CAPTCHA_CN_SCRIPT_URL.to_string(),
                message,
            },
            "google" => Self {
                verifier_type: "google".to_string(),
                app_id: None,
                site_key: Some(GOOGLE_RECAPTCHA_SITE_KEY.to_string()),
                script_url: GOOGLE_RECAPTCHA_SCRIPT_URL.to_string(),
                message,
            },
            _ => Self {
                verifier_type: "tianyuIntl".to_string(),
                app_id: Some(TENCENT_CAPTCHA_GLOBAL_APP_ID.to_string()),
                site_key: None,
                script_url: TENCENT_CAPTCHA_GLOBAL_SCRIPT_URL.to_string(),
                message,
            },
        }
    }
}

/// Human-solved CAPTCHA ticket/token forwarded verbatim on retry of `mailCode2` or `webLogin`.
#[derive(Clone, Default, Deserialize)]
pub struct CaptchaSolution {
    #[serde(default, alias = "verifierType")]
    pub verifier_type: Option<String>,
    #[serde(default)]
    pub ticket: Option<String>,
    #[serde(default, alias = "randstr", alias = "randStr")]
    pub rand_str: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
}

impl std::fmt::Debug for CaptchaSolution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptchaSolution")
            .field("verifier_type", &self.verifier_type)
            .field("has_ticket", &self.ticket.is_some())
            .field("has_rand_str", &self.rand_str.is_some())
            .field("has_token", &self.token.is_some())
            .finish()
    }
}

/// Authenticated Elementa Passport v3 session returned by `POST /api/v3/webLogin`.
#[derive(Clone)]
pub struct PassportSession {
    pub channel_token: String,
    pub channel_name: String,
    pub hei_token: String,
    pub passport_id: String,
    #[allow(dead_code)]
    pub sdk_uid: Option<String>,
    #[allow(dead_code)]
    pub unionid: Option<String>,
    #[allow(dead_code)]
    pub channel_uid: Option<String>,
    #[allow(dead_code)]
    pub expire_time: Option<i64>,
    pub udid: String,
    pub session_id: String,
    /// `Set-Cookie` name=value pairs harvested from `webLogin` (required by `/passport/role/query`).
    pub session_cookies: Vec<(String, String)>,
}

impl std::fmt::Debug for PassportSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PassportSession")
            .field("channel_name", &self.channel_name)
            .field("passport_id", &self.passport_id)
            .field("expire_time", &self.expire_time)
            .field("cookie_count", &self.session_cookies.len())
            .finish()
    }
}

impl PassportSession {
    /// Assemble the `Cookie` header combining `he_passport_device_id` and `webLogin` `Set-Cookie`s.
    pub fn build_cookie_header(&self) -> String {
        let mut pairs: Vec<String> = Vec::with_capacity(self.session_cookies.len() + 1);
        let mut has_device_cookie = false;
        for (k, v) in &self.session_cookies {
            if k.eq_ignore_ascii_case(DEVICE_COOKIE_NAME) {
                has_device_cookie = true;
            }
            pairs.push(format!("{k}={v}"));
        }
        if !has_device_cookie && !self.udid.trim().is_empty() {
            pairs.insert(0, format!("{DEVICE_COOKIE_NAME}={}", self.udid.trim()));
        }
        pairs.join("; ")
    }

    /// Build the canonical JSON credentials expected by `elementa.rs` `/server/index.php/gift/*`.
    pub fn to_gift_credentials_json(
        &self,
        role_id: &str,
        world_id: &str,
        lang: Option<&str>,
    ) -> String {
        let mut obj = serde_json::Map::with_capacity(7);
        obj.insert(
            "channelToken".to_string(),
            Value::String(self.channel_token.clone()),
        );
        obj.insert(
            "channelName".to_string(),
            Value::String(self.channel_name.clone()),
        );
        obj.insert("heiToken".to_string(), Value::String(self.hei_token.clone()));
        obj.insert(
            "passportId".to_string(),
            Value::String(self.passport_id.clone()),
        );
        if !role_id.trim().is_empty() {
            obj.insert("roleId".to_string(), Value::String(role_id.trim().to_string()));
        }
        if !world_id.trim().is_empty() {
            obj.insert(
                "worldId".to_string(),
                Value::String(world_id.trim().to_string()),
            );
        }
        if let Some(l) = lang.map(str::trim).filter(|s| !s.is_empty()) {
            obj.insert("lang".to_string(), Value::String(l.to_string()));
        }
        Value::Object(obj).to_string()
    }
}

/// Game character entry returned by `POST /api/v3/passport/role/query` (`ret.list[]`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassportRole {
    pub app_id: String,
    pub app_name: String,
    pub server_id: String,
    pub server_name: String,
    pub role_uid: String,
    pub role_name: String,
    pub server_type: String,
    pub channel_name: String,
}

impl PassportRole {
    #[allow(dead_code)]
    pub fn normalized_server(&self) -> String {
        normalize_server(&self.server_name)
    }
}

/// Outcome of a Passport v3 authentication call (`mailCode2` or `webLogin`).
#[derive(Debug, Clone)]
pub enum PassportOutcome<T> {
    Ok(T),
    CaptchaRequired(CaptchaChallenge),
    Error { code: Option<i64>, message: String },
}

/// Pure-Rust Elementa Passport v3 client using ephemeral ECDH P-256 + SHA-256 + AES-256-GCM.
#[derive(Clone)]
pub struct PassportClient {
    http: reqwest::Client,
    base_url: String,
    server_pubkey: PublicKey,
}

impl PassportClient {
    pub fn new(http: reqwest::Client) -> Self {
        Self::with_base_url(http, PASSPORT_GLOBAL_BASE_URL)
    }

    pub fn with_base_url(http: reqwest::Client, base_url: impl Into<String>) -> Self {
        let server_pubkey = decode_spki_public_key_b64(ELEMENTA_SERVER_PUBKEY_B64)
            .expect("valid hardcoded Elementa Passport P-256 SPKI public key");
        Self {
            http,
            base_url: base_url.into().trim_end_matches('/').to_string(),
            server_pubkey,
        }
    }

    #[allow(dead_code)]
    pub fn map_locale_to_lang_id(locale: Locale) -> &'static str {
        match locale {
            // Official `Uy` map in weixinFontSize-legacy-CTOCz9CW.js has no vi_VN; fallback is "en".
            Locale::En | Locale::Vi => "en",
        }
    }

    /// Send a 6-digit login verification code to an Elementa email (`POST /api/v3/mailCode2`).
    pub async fn send_email_otp(
        &self,
        email: &str,
        ctx: &PassportFlowContext,
        lang_id: Option<&str>,
        captcha: Option<&CaptchaSolution>,
    ) -> PassportOutcome<()> {
        let clean_email = match normalize_email(email) {
            Ok(e) => e,
            Err(msg) => {
                return PassportOutcome::Error {
                    code: Some(41),
                    message: msg,
                };
            }
        };

        let mut payload = json!({
            "source": "login",
            "channelName": "email",
            "appId": PASSPORT_APP_ID,
            "serverNode": PASSPORT_SERVER_NODE_GLOBAL,
            "langId": lang_id.unwrap_or("en"),
            "platform": PASSPORT_PLATFORM_GLOBAL,
            "mail": clean_email,
            "clientType": "js_sdk",
        });
        apply_captcha_solution(&mut payload, captcha);

        let cookie = format!("{DEVICE_COOKIE_NAME}={}", ctx.udid);
        match self
            .post_encrypted(PASSPORT_MAIL_CODE_PATH, &payload, ctx, None, Some(&cookie))
            .await
        {
            Ok(resp) => {
                if resp.code == 0 {
                    PassportOutcome::Ok(())
                } else if resp.code == CODE_NEED_CAPTCHA {
                    PassportOutcome::CaptchaRequired(extract_captcha_challenge(&resp))
                } else {
                    PassportOutcome::Error {
                        code: Some(resp.code),
                        message: map_passport_error(resp.code, &resp.message),
                    }
                }
            }
            Err(msg) => PassportOutcome::Error {
                code: None,
                message: msg,
            },
        }
    }

    /// Authenticate with email + 6-digit OTP (`POST /api/v3/webLogin`, `Lys-PageSource: login_email_code`).
    pub async fn login_with_email_otp(
        &self,
        email: &str,
        code: &str,
        ctx: &PassportFlowContext,
        captcha: Option<&CaptchaSolution>,
    ) -> PassportOutcome<PassportSession> {
        let clean_email = match normalize_email(email) {
            Ok(e) => e,
            Err(msg) => {
                return PassportOutcome::Error {
                    code: Some(41),
                    message: msg,
                };
            }
        };
        let clean_code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        if clean_code.is_empty() || clean_code.len() > 12 {
            return PassportOutcome::Error {
                code: Some(32),
                message: "Verification code must be a 6-digit numeric code.".to_string(),
            };
        }

        let extra_params = json!({
            "account": clean_email,
            "code": clean_code,
            "sub_channel": "web2",
            "jssdkPlatform": PASSPORT_PLATFORM_GLOBAL,
        })
        .to_string();

        self.web_login(extra_params, "login_email_code", ctx, captcha)
            .await
    }

    /// Authenticate with email + raw password inside ECDH+AES-GCM (`POST /api/v3/webLogin`, `Lys-PageSource: login_email_password`).
    pub async fn login_with_password(
        &self,
        email: &str,
        password: &str,
        ctx: &PassportFlowContext,
        captcha: Option<&CaptchaSolution>,
    ) -> PassportOutcome<PassportSession> {
        let clean_email = match normalize_email(email) {
            Ok(e) => e,
            Err(msg) => {
                return PassportOutcome::Error {
                    code: Some(41),
                    message: msg,
                };
            }
        };
        if password.is_empty() {
            return PassportOutcome::Error {
                code: Some(46),
                message: "Password cannot be empty.".to_string(),
            };
        }

        let extra_params = json!({
            "account": clean_email,
            "password": password,
            "sub_channel": "web2",
            "jssdkPlatform": PASSPORT_PLATFORM_GLOBAL,
        })
        .to_string();

        self.web_login(extra_params, "login_email_password", ctx, captcha)
            .await
    }

    /// Query Silver Palace characters bound to the authenticated session (`POST /api/v3/passport/role/query`).
    /// Authenticates via the `Set-Cookie` pairs harvested from `webLogin` plus `he_passport_device_id`.
    pub async fn query_roles(&self, session: &PassportSession) -> Result<Vec<PassportRole>, String> {
        let payload = json!({
            "roleQueryScope": "ALL",
            "serverType": "FORMAL",
        });
        let ctx = PassportFlowContext {
            udid: session.udid.clone(),
            session_id: session.session_id.clone(),
        };
        let cookie_header = session.build_cookie_header();

        let resp = self
            .post_encrypted(
                PASSPORT_ROLE_QUERY_PATH,
                &payload,
                &ctx,
                None,
                Some(&cookie_header),
            )
            .await?;

        if resp.code != 0 {
            return Err(map_passport_error(resp.code, &resp.message));
        }
        Ok(parse_roles_payload(resp.ret.as_ref()))
    }

    async fn web_login(
        &self,
        extra_params: String,
        page_source: &str,
        ctx: &PassportFlowContext,
        captcha: Option<&CaptchaSolution>,
    ) -> PassportOutcome<PassportSession> {
        let mut payload = json!({
            "platform": PASSPORT_PLATFORM_GLOBAL,
            "appId": PASSPORT_APP_ID,
            "serverNode": PASSPORT_SERVER_NODE_GLOBAL,
            "channelAppId": "",
            "channelUid": "",
            "channelToken": "",
            "channelName": "email",
            "subChannelName": "onekey",
            "deviceModel": "Chrome",
            "deviceBrand": "Windows",
            "udid": ctx.udid,
            "extraParams": extra_params,
        });
        apply_captcha_solution(&mut payload, captcha);

        let cookie = format!("{DEVICE_COOKIE_NAME}={}", ctx.udid);
        match self
            .post_encrypted(
                PASSPORT_WEB_LOGIN_PATH,
                &payload,
                ctx,
                Some(page_source),
                Some(&cookie),
            )
            .await
        {
            Ok(resp) => {
                if resp.code == CODE_NEED_CAPTCHA {
                    return PassportOutcome::CaptchaRequired(extract_captcha_challenge(&resp));
                }
                if resp.code != 0 {
                    return PassportOutcome::Error {
                        code: Some(resp.code),
                        message: map_passport_error(resp.code, &resp.message),
                    };
                }
                match parse_web_login_session(
                    resp.ret.as_ref(),
                    ctx,
                    resp.set_cookies,
                ) {
                    Ok(session) => PassportOutcome::Ok(session),
                    Err(msg) => PassportOutcome::Error {
                        code: Some(resp.code),
                        message: msg,
                    },
                }
            }
            Err(msg) => PassportOutcome::Error {
                code: None,
                message: msg,
            },
        }
    }

    async fn post_encrypted(
        &self,
        path: &str,
        payload: &Value,
        ctx: &PassportFlowContext,
        page_source: Option<&str>,
        cookie_header: Option<&str>,
    ) -> Result<DecryptedPassportResponse, String> {
        let plaintext = serde_json::to_vec(payload)
            .map_err(|e| format!("Failed serializing Passport payload: {e}"))?;
        let envelope = encrypt_passport_request(&self.server_pubkey, &plaintext)?;

        let headers = build_passport_headers(
            &envelope.client_pub_b64,
            ctx,
            page_source,
            cookie_header,
        )?;
        let url = format!("{}{}", self.base_url, path);

        let response = self
            .http
            .post(&url)
            .headers(headers)
            .body(envelope.wire_body_b64)
            .timeout(PASSPORT_TIMEOUT)
            .send()
            .await
            .map_err(|e| format!("Network error contacting Elementa Passport: {e}"))?;

        let status = response.status().as_u16();
        let set_cookies = harvest_set_cookies(response.headers());
        let body_text = response
            .text()
            .await
            .map_err(|e| format!("Failed reading Elementa Passport response: {e}"))?;

        if status >= 500 {
            return Err(format!("Elementa Passport server error (HTTP {status})."));
        }
        if status == 429 {
            return Err("Rate limited by Elementa Passport (HTTP 429). Please retry shortly.".to_string());
        }

        parse_outer_passport_response(&body_text, &envelope.shared_key, set_cookies)
    }
}

struct EncryptedEnvelope {
    client_pub_b64: String,
    shared_key: [u8; 32],
    wire_body_b64: String,
}

struct DecryptedPassportResponse {
    code: i64,
    message: String,
    ret: Option<Value>,
    set_cookies: Vec<(String, String)>,
}

/// Decode a Base64 X.509 SPKI DER P-256 public key (91 bytes).
pub fn decode_spki_public_key_b64(b64_der: &str) -> Result<PublicKey, String> {
    let der = B64
        .decode(b64_der.trim())
        .map_err(|_| "Invalid Base64 in SPKI public key.".to_string())?;
    PublicKey::from_public_key_der(&der)
        .map_err(|_| "Invalid P-256 SPKI DER public key.".to_string())
}

/// Derive the 32-byte AES-256-GCM key as `SHA-256(ECDH_raw_x_32B)` per Elementa SDK (`Wo`/`bo`).
fn derive_shared_aes_key(raw_x_secret: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(raw_x_secret);
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

/// Encrypt UTF-8 plaintext using an ephemeral P-256 ECDH keypair + SHA-256 + AES-256-GCM.
fn encrypt_passport_request(
    server_pubkey: &PublicKey,
    plaintext: &[u8],
) -> Result<EncryptedEnvelope, String> {
    let ephemeral = EphemeralSecret::random(&mut OsRng);
    let client_pk = ephemeral.public_key();
    let client_der = client_pk
        .to_public_key_der()
        .map_err(|_| "Failed encoding ephemeral P-256 public key as SPKI DER.".to_string())?;
    let client_pub_b64 = B64.encode(client_der.as_bytes());

    let shared_secret = ephemeral.diffie_hellman(server_pubkey);
    let shared_key = derive_shared_aes_key(shared_secret.raw_secret_bytes().as_slice());

    let wire_body_b64 = aes_gcm_encrypt_b64(&shared_key, plaintext)?;
    Ok(EncryptedEnvelope {
        client_pub_b64,
        shared_key,
        wire_body_b64,
    })
}

/// Encrypt bytes into `BASE64(nonce(12B) || ciphertext || tag(16B))` with AES-256-GCM.
pub fn aes_gcm_encrypt_b64(shared_key: &[u8; 32], plaintext: &[u8]) -> Result<String, String> {
    let cipher = Aes256Gcm::new_from_slice(shared_key)
        .map_err(|_| "Failed initializing AES-256-GCM cipher.".to_string())?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| "AES-256-GCM encryption failed.".to_string())?;

    let mut wire = Vec::with_capacity(12 + ciphertext.len());
    wire.extend_from_slice(&nonce_bytes);
    wire.extend_from_slice(&ciphertext);
    Ok(B64.encode(&wire))
}

/// Decrypt Elementa Passport `BASE64(nonce(12B) || ciphertext || tag(16B))` payload (normalizing URL-safe `-`/`_`).
pub fn aes_gcm_decrypt_b64(shared_key: &[u8; 32], b64_wire: &str) -> Result<String, String> {
    let mut normalized: String = b64_wire
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    while !normalized.len().is_multiple_of(4) {
        normalized.push('=');
    }

    let raw = B64
        .decode(normalized.as_bytes())
        .map_err(|_| "Invalid Base64 in encrypted Passport response.".to_string())?;
    if raw.len() < 28 {
        return Err("Encrypted Passport response is shorter than 28-byte minimum.".to_string());
    }

    let cipher = Aes256Gcm::new_from_slice(shared_key)
        .map_err(|_| "Failed initializing AES-256-GCM cipher.".to_string())?;
    let nonce = Nonce::from_slice(&raw[..12]);
    let plaintext = cipher
        .decrypt(nonce, &raw[12..])
        .map_err(|_| "Failed decrypting Elementa Passport response envelope.".to_string())?;
    String::from_utf8(plaintext)
        .map_err(|_| "Decrypted Elementa Passport payload is not valid UTF-8.".to_string())
}

fn build_passport_headers(
    client_pub_b64: &str,
    ctx: &PassportFlowContext,
    page_source: Option<&str>,
    cookie_header: Option<&str>,
) -> Result<HeaderMap, String> {
    let mut h = HeaderMap::with_capacity(14);
    h.insert(ACCEPT, HeaderValue::from_static("*/*"));
    h.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=UTF-8"),
    );
    h.insert(USER_AGENT, HeaderValue::from_static(DEFAULT_UA));
    h.insert(ORIGIN, HeaderValue::from_static(PASSPORT_ORIGIN));
    h.insert(REFERER, HeaderValue::from_static(PASSPORT_REFERER));
    h.insert("Lys-Service", HeaderValue::from_static("web"));
    h.insert("lys-request-base64encoded", HeaderValue::from_static("true"));
    h.insert(
        "Lys-DcAppId",
        HeaderValue::from_static(PASSPORT_DC_APP_ID_GLOBAL),
    );
    h.insert(
        "Lys-JshostType",
        HeaderValue::from_static(PASSPORT_JSHOST_TYPE),
    );

    let pub_val = HeaderValue::from_str(client_pub_b64)
        .map_err(|_| "Invalid Lys-Client-Pub header value.".to_string())?;
    h.insert("Lys-Client-Pub", pub_val);

    let trace_id = generate_uuid_v4();
    let trace_val = HeaderValue::from_str(&trace_id)
        .map_err(|_| "Invalid Lys-TraceId header value.".to_string())?;
    h.insert("Lys-TraceId", trace_val);

    let sess_val = HeaderValue::from_str(&ctx.session_id)
        .map_err(|_| "Invalid Lys-SessionId header value.".to_string())?;
    h.insert("Lys-SessionId", sess_val);

    let udid_val = HeaderValue::from_str(&ctx.udid)
        .map_err(|_| "Invalid sdk-udid header value.".to_string())?;
    h.insert("sdk-udid", udid_val);

    if let Some(v) = page_source.and_then(|src| HeaderValue::from_str(src).ok()) {
        h.insert("Lys-PageSource", v);
    }
    if let Some(v) = cookie_header
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|c| HeaderValue::from_str(c).ok())
    {
        h.insert(COOKIE, v);
    }

    Ok(h)
}

/// Harvest `name=value` cookie pairs from all `Set-Cookie` headers returned by `webLogin`.
fn harvest_set_cookies(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut cookies: Vec<(String, String)> = Vec::new();
    for raw_val in headers.get_all(SET_COOKIE) {
        let Ok(s) = raw_val.to_str() else {
            continue;
        };
        let first_segment = s.split(';').next().unwrap_or("").trim();
        let Some((name, value)) = first_segment.split_once('=') else {
            continue;
        };
        let clean_name = name.trim();
        let clean_val = value.trim();
        if clean_name.is_empty() || clean_val.is_empty() {
            continue;
        }
        if let Some(existing) = cookies
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case(clean_name))
        {
            existing.1 = clean_val.to_string();
        } else {
            cookies.push((clean_name.to_string(), clean_val.to_string()));
        }
    }
    cookies
}

fn parse_decrypted_json_value(plain: &str) -> Value {
    match serde_json::from_str::<Value>(plain) {
        Ok(Value::String(inner)) => {
            serde_json::from_str::<Value>(&inner).unwrap_or(Value::String(inner))
        }
        Ok(v) => v,
        Err(_) => Value::String(plain.to_string()),
    }
}

fn parse_outer_passport_response(
    body_text: &str,
    shared_key: &[u8; 32],
    set_cookies: Vec<(String, String)>,
) -> Result<DecryptedPassportResponse, String> {
    let outer: Value = serde_json::from_str(body_text)
        .map_err(|_| "Elementa Passport returned a non-JSON response.".to_string())?;
    let code = outer
        .get("code")
        .and_then(Value::as_i64)
        .ok_or_else(|| "Elementa Passport response missing numeric 'code'.".to_string())?;
    let message = outer
        .get("message")
        .or_else(|| outer.get("msg"))
        .or_else(|| outer.get("desc"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();

    // Official `$p()` prefers `ret` if present & non-null, otherwise falls back to `data`.
    let raw_payload = outer
        .get("ret")
        .filter(|v| !v.is_null())
        .or_else(|| outer.get("data").filter(|v| !v.is_null()));

    let decrypted_ret = match raw_payload {
        None => None,
        Some(Value::String(s)) if !s.trim().is_empty() => {
            if let Ok(plain) = aes_gcm_decrypt_b64(shared_key, s) {
                Some(parse_decrypted_json_value(&plain))
            } else {
                Some(parse_decrypted_json_value(s))
            }
        }
        Some(other) => Some(other.clone()),
    };

    Ok(DecryptedPassportResponse {
        code,
        message,
        ret: decrypted_ret,
        set_cookies,
    })
}

fn extract_captcha_challenge(resp: &DecryptedPassportResponse) -> CaptchaChallenge {
    let verifier_type = resp
        .ret
        .as_ref()
        .and_then(|v| v.get("verifierType").or_else(|| v.get("verifier_type")))
        .and_then(Value::as_str);
    let msg = if resp.message.is_empty() {
        "Security verification (CAPTCHA) required.".to_string()
    } else {
        resp.message.clone()
    };
    CaptchaChallenge::from_verifier_type(verifier_type, msg)
}

fn apply_captcha_solution(payload: &mut Value, captcha: Option<&CaptchaSolution>) {
    let Some(sol) = captcha else {
        return;
    };
    let Some(obj) = payload.as_object_mut() else {
        return;
    };

    let ticket = sol.ticket.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let rand_str = sol
        .rand_str
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let token = sol.token.as_deref().map(str::trim).filter(|s| !s.is_empty());

    if let (Some(t), Some(r)) = (ticket, rand_str) {
        let vtype = match sol.verifier_type.as_deref().map(str::trim) {
            Some("tianyu") => "tianyu",
            _ => "tianyuIntl",
        };
        obj.insert("verifierType".to_string(), Value::String(vtype.to_string()));
        // Exact Elementa schema requires capital 'S' in `randStr` inside `captchaToken`.
        obj.insert(
            "captchaToken".to_string(),
            json!({
                "ticket": t,
                "randStr": r,
            }),
        );
    } else if let Some(tok) = token {
        let vtype = match sol.verifier_type.as_deref().map(str::trim) {
            Some(v) if !v.is_empty() => v,
            _ => "google",
        };
        obj.insert("verifierType".to_string(), Value::String(vtype.to_string()));
        obj.insert("captchaToken".to_string(), json!({ "token": tok }));
    }
}

fn value_as_string(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

fn parse_web_login_session(
    ret: Option<&Value>,
    ctx: &PassportFlowContext,
    set_cookies: Vec<(String, String)>,
) -> Result<PassportSession, String> {
    let Some(obj) = ret.and_then(Value::as_object) else {
        return Err("Elementa login succeeded but returned empty session payload.".to_string());
    };

    if obj.get("status").and_then(Value::as_i64) == Some(2) {
        return Err(
            "This Elementa account is pending deletion cooldown. Cancel deletion on usercenter.elementagames.com first."
                .to_string(),
        );
    }

    let channel_token = value_as_string(obj.get("channelToken"))
        .ok_or_else(|| "Passport login response missing channelToken.".to_string())?;
    let hei_token = value_as_string(obj.get("heiToken"))
        .ok_or_else(|| "Passport login response missing heiToken.".to_string())?;
    let passport_id = value_as_string(obj.get("passportId").or_else(|| obj.get("passport")))
        .ok_or_else(|| "Passport login response missing passportId.".to_string())?;

    Ok(PassportSession {
        channel_token,
        channel_name: "email".to_string(),
        hei_token,
        passport_id,
        sdk_uid: value_as_string(obj.get("sdkUid")),
        unionid: value_as_string(obj.get("unionid")),
        channel_uid: value_as_string(obj.get("channelUid")),
        expire_time: obj.get("expireTime").and_then(Value::as_i64),
        udid: ctx.udid.clone(),
        session_id: ctx.session_id.clone(),
        session_cookies: set_cookies,
    })
}

fn parse_roles_payload(ret: Option<&Value>) -> Vec<PassportRole> {
    let Some(list) = ret
        .and_then(|v| v.get("list"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };

    let mut roles = Vec::with_capacity(list.len());
    for item in list {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let Some(role_uid) = value_as_string(obj.get("roleUid").or_else(|| obj.get("roleId")))
        else {
            continue;
        };
        let server_id =
            value_as_string(obj.get("serverId").or_else(|| obj.get("worldId"))).unwrap_or_default();
        let server_name = value_as_string(obj.get("serverName")).unwrap_or_else(|| "Global".to_string());
        let role_name = value_as_string(obj.get("roleName")).unwrap_or_else(|| role_uid.clone());
        let app_id = value_as_string(obj.get("appId")).unwrap_or_else(|| PASSPORT_APP_ID.to_string());
        let app_name =
            value_as_string(obj.get("appName")).unwrap_or_else(|| "Silver Palace".to_string());
        let server_type =
            value_as_string(obj.get("serverType")).unwrap_or_else(|| "FORMAL".to_string());
        let channel_name =
            value_as_string(obj.get("channelName")).unwrap_or_else(|| "official".to_string());

        roles.push(PassportRole {
            app_id,
            app_name,
            server_id,
            server_name,
            role_uid,
            role_name,
            server_type,
            channel_name,
        });
    }
    roles
}

fn normalize_email(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    let Some((local, domain)) = trimmed.split_once('@') else {
        return Err("Please enter a valid email address.".to_string());
    };
    if local.is_empty()
        || domain.is_empty()
        || !domain.contains('.')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err("Please enter a valid email address.".to_string());
    }
    Ok(trimmed)
}

/// Map Elementa Passport v3 numeric error codes (`Yy`) to clear user-facing diagnostics.
pub fn map_passport_error(code: i64, server_message: &str) -> String {
    let fallback = match code {
        1 => "Elementa Passport system error; please try again.",
        2 => "Request encryption/signature verification failed.",
        10 | 42 | 2001 | 2008 => "Too many requests — please wait a minute before retrying.",
        29 | 48 => "Verification code expired or not found — request a new OTP.",
        31 | 49 => "Verification code is invalid or already used — request a new OTP.",
        32 => "Incorrect 6-digit verification code.",
        38 => "Verification code purpose mismatch — request a fresh login OTP.",
        40 => "No Elementa account found for this email address.",
        41 | 50 => "Invalid email address format.",
        44 => "Failed to send verification email — please try again shortly.",
        45 => "Incorrect email or password.",
        46 => "Password must be 8-16 alphanumeric characters.",
        1015 | 1062 | 1063 => "Account security restriction — sign in via the official gift portal.",
        1016 | 2003 | 2009 => "Too many failed attempts — temporarily locked for ~10 minutes.",
        1030 => "Security verification (CAPTCHA) required.",
        1033 => "Elementa Passport session expired — please log in again.",
        1045 => "Account status changed — sign in to the game/portal again.",
        _ => "",
    };
    if !fallback.is_empty() {
        fallback.to_string()
    } else if !server_message.trim().is_empty() {
        format!("Elementa Passport error ({code}): {}", server_message.trim())
    } else {
        format!("Elementa Passport error (code {code}).")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P256_SPKI_PREFIX: [u8; 26] = [
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08,
        0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
    ];

    #[test]
    fn hardcoded_server_pubkey_and_ephemeral_spki_der_encoding() {
        let server_der = B64
            .decode(ELEMENTA_SERVER_PUBKEY_B64)
            .expect("valid base64 server pubkey");
        assert_eq!(server_der.len(), 91);
        assert_eq!(&server_der[..26], &P256_SPKI_PREFIX);
        assert_eq!(server_der[26], 0x04);

        let server_pk =
            decode_spki_public_key_b64(ELEMENTA_SERVER_PUBKEY_B64).expect("valid p256 SPKI");
        let envelope = encrypt_passport_request(&server_pk, b"{\"ping\":true}")
            .expect("encrypt request envelope");

        let client_der = B64
            .decode(&envelope.client_pub_b64)
            .expect("valid base64 client pubkey");
        assert_eq!(client_der.len(), 91);
        assert_eq!(&client_der[..26], &P256_SPKI_PREFIX);
        assert_eq!(client_der[26], 0x04);
        assert!(PublicKey::from_public_key_der(&client_der).is_ok());
    }

    #[test]
    fn ecdh_sha256_aes256gcm_full_client_server_roundtrip() {
        // Simulate Elementa server keypair and verify both request decryption and response decryption.
        let server_secret = EphemeralSecret::random(&mut OsRng);
        let server_pubkey = server_secret.public_key();

        let req_plain = br#"{"platform":"jssdk_passport_silverwebglobal","appId":"silver"}"#;
        let env = encrypt_passport_request(&server_pubkey, req_plain).expect("client encrypt");

        // Server parses Lys-Client-Pub header, derives identical SHA-256(ECDH_X), and decrypts body.
        let client_pubkey =
            decode_spki_public_key_b64(&env.client_pub_b64).expect("server parses client pubkey");
        let server_shared = server_secret.diffie_hellman(&client_pubkey);
        let server_key = derive_shared_aes_key(server_shared.raw_secret_bytes().as_slice());
        assert_eq!(server_key, env.shared_key);

        let server_decrypted =
            aes_gcm_decrypt_b64(&server_key, &env.wire_body_b64).expect("server decrypts request");
        assert_eq!(server_decrypted.as_bytes(), req_plain);

        // Server encrypts `ret` with the same shared key and sends plaintext outer JSON envelope.
        let inner_ret = r#"{"channelToken":"ct_ok","heiToken":"ht_ok","passportId":12345678,"expireTime":1798800000}"#;
        let encrypted_ret =
            aes_gcm_encrypt_b64(&server_key, inner_ret.as_bytes()).expect("server encrypts ret");
        let outer_json = json!({
            "code": 0,
            "message": "ok",
            "ret": encrypted_ret,
        })
        .to_string();

        let mut hdrs = HeaderMap::new();
        hdrs.append(
            SET_COOKIE,
            HeaderValue::from_static("he_sess=cookie_secret_1; Path=/; HttpOnly; Secure"),
        );
        hdrs.append(
            SET_COOKIE,
            HeaderValue::from_static("he_sig=sig_secret_2; Path=/; HttpOnly"),
        );
        let cookies = harvest_set_cookies(&hdrs);
        let parsed_resp =
            parse_outer_passport_response(&outer_json, &env.shared_key, cookies).expect("outer");
        assert_eq!(parsed_resp.code, 0);

        let ctx = PassportFlowContext::new();
        let session = parse_web_login_session(
            parsed_resp.ret.as_ref(),
            &ctx,
            parsed_resp.set_cookies,
        )
        .expect("parse session");
        assert_eq!(session.channel_token, "ct_ok");
        assert_eq!(session.hei_token, "ht_ok");
        assert_eq!(session.passport_id, "12345678");
        assert_eq!(session.channel_name, "email");

        // Debug output must never leak tokens or cookies.
        let dbg = format!("{session:?}");
        assert!(!dbg.contains("ct_ok"));
        assert!(!dbg.contains("ht_ok"));
        assert!(!dbg.contains("cookie_secret_1"));

        let cookie_hdr = session.build_cookie_header();
        assert!(cookie_hdr.contains(&format!("{DEVICE_COOKIE_NAME}={}", ctx.udid)));
        assert!(cookie_hdr.contains("he_sess=cookie_secret_1"));
        assert!(cookie_hdr.contains("he_sig=sig_secret_2"));

        let gift_json = session.to_gift_credentials_json("100000001", "7001", Some("en-us"));
        let gift_val: Value = serde_json::from_str(&gift_json).expect("valid gift json");
        assert_eq!(gift_val["channelToken"], "ct_ok");
        assert_eq!(gift_val["channelName"], "email");
        assert_eq!(gift_val["heiToken"], "ht_ok");
        assert_eq!(gift_val["passportId"], "12345678");
        assert_eq!(gift_val["roleId"], "100000001");
        assert_eq!(gift_val["worldId"], "7001");
    }

    #[test]
    fn parses_captcha_1030_retry_payload_and_roles() {
        let dummy_key = [7u8; 32];
        let cap_outer = r#"{"code":1030,"message":"NEED_CAPTCHA","ret":{"verifierType":"tianyuIntl"}}"#;
        let resp =
            parse_outer_passport_response(cap_outer, &dummy_key, Vec::new()).expect("parse 1030");
        assert_eq!(resp.code, 1030);
        let challenge = extract_captcha_challenge(&resp);
        assert_eq!(challenge.verifier_type, "tianyuIntl");
        assert_eq!(
            challenge.app_id.as_deref(),
            Some(TENCENT_CAPTCHA_GLOBAL_APP_ID)
        );
        assert_eq!(challenge.script_url, TENCENT_CAPTCHA_GLOBAL_SCRIPT_URL);

        let sol: CaptchaSolution = serde_json::from_str(
            r#"{"verifierType":"tianyuIntl","ticket":"t03_secret","randstr":"@abc"}"#,
        )
        .expect("deserialize captcha solution");
        assert!(!format!("{sol:?}").contains("t03_secret"));

        let mut payload = json!({"mail": "a@b.com"});
        apply_captcha_solution(&mut payload, Some(&sol));
        assert_eq!(payload["verifierType"], "tianyuIntl");
        assert_eq!(payload["captchaToken"]["ticket"], "t03_secret");
        assert_eq!(payload["captchaToken"]["randStr"], "@abc");

        let roles_val = json!({
            "list": [
                {
                    "appId": "silver",
                    "appName": "Silver Palace",
                    "serverId": "7001",
                    "serverName": "Asia",
                    "roleUid": "100000001",
                    "roleName": "Detective",
                    "serverType": "FORMAL",
                    "channelName": "official"
                }
            ]
        });
        let roles = parse_roles_payload(Some(&roles_val));
        assert_eq!(roles.len(), 1);
        assert_eq!(roles[0].role_uid, "100000001");
        assert_eq!(roles[0].server_id, "7001");
        assert_eq!(roles[0].role_name, "Detective");
        assert_eq!(roles[0].normalized_server(), "ASIA");
    }

    #[test]
    fn unwraps_double_encoded_aes_gcm_json_payload() {
        let server_secret = EphemeralSecret::random(&mut OsRng);
        let server_pubkey = server_secret.public_key();
        let env = encrypt_passport_request(&server_pubkey, b"{}").expect("encrypt request");

        let client_pubkey =
            decode_spki_public_key_b64(&env.client_pub_b64).expect("decode client pubkey");
        let server_shared = server_secret.diffie_hellman(&client_pubkey);
        let server_key = derive_shared_aes_key(server_shared.raw_secret_bytes().as_slice());

        // Match live Elementa /v3 wire format where AES-GCM plaintext is itself a JSON-quoted string.
        let inner_obj = json!({
            "channelToken": "ct_double",
            "heiToken": "ht_double",
            "passportId": "99887766",
            "expireTime": 1798800000
        });
        let double_encoded = serde_json::to_string(&inner_obj.to_string()).expect("double encode");
        let encrypted_ret =
            aes_gcm_encrypt_b64(&server_key, double_encoded.as_bytes()).expect("encrypt ret");
        let outer_json = json!({
            "code": 0,
            "message": "",
            "data": encrypted_ret,
        })
        .to_string();

        let parsed = parse_outer_passport_response(&outer_json, &env.shared_key, Vec::new())
            .expect("parse outer");
        assert!(parsed.ret.as_ref().is_some_and(Value::is_object));

        let ctx = PassportFlowContext::new();
        let session = parse_web_login_session(parsed.ret.as_ref(), &ctx, Vec::new())
            .expect("parse double-encoded session");
        assert_eq!(session.channel_token, "ct_double");
        assert_eq!(session.hei_token, "ht_double");
        assert_eq!(session.passport_id, "99887766");
    }
}
