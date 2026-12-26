// src/elementa.rs
// Rust 2021 | Elementa Games Silver Palace async redemption client & smart capture parser

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use regex::Regex;
use reqwest::header::{
    HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE, COOKIE, ORIGIN, REFERER,
    USER_AGENT,
};
use serde_json::{json, Value};
use tokio::sync::Mutex;

use crate::models::{normalize_gift_code, GameAccount, RedeemResult, RedeemStatus};

pub const GIFT_PORTAL_URL: &str = "https://silverpalace.elementagames.com/special/gift/";
pub const GIFT_EXCHANGE_URL: &str =
    "https://silverpalace.elementagames.com/server/index.php/gift/exchange";
pub const GIFT_HISTORY_URL: &str =
    "https://silverpalace.elementagames.com/server/index.php/gift/history";
pub const DEFAULT_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const RETRY_BASE_DELAYS_MS: [u64; 2] = [400, 900];
const RETRY_JITTER_MOD_MS: u64 = 75;

const CAPTCHA_MARKERS: &[&str] = &[
    "need_captcha",
    "tencentcaptcha",
    "tianyuintl",
    "recaptcha",
    "cf-challenge",
    "challenge-platform",
    "turnstile",
    "hcaptcha",
    "verify you are human",
    "captcha",
    "eo-waf",
];

#[inline]
fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

pub fn contains_captcha_signal(text: &str) -> bool {
    CAPTCHA_MARKERS
        .iter()
        .any(|marker| contains_ascii_ignore_case(text, marker))
}

pub fn map_portal_code_to_status(code: i64, desc: &str) -> RedeemStatus {
    match code {
        0 => return RedeemStatus::Success,
        -2 | -3 | 1033 | 1045 => return RedeemStatus::AuthExpired,
        -13 => return RedeemStatus::InvalidCode,
        -14 | -16 => return RedeemStatus::Expired,
        -15 => return RedeemStatus::ConditionUnmet,
        -17 => return RedeemStatus::ServerError,
        -19 => return RedeemStatus::AlreadyRedeemed,
        -20 => return RedeemStatus::RateLimited,
        1030 => return RedeemStatus::CaptchaRequired,
        _ => {}
    }

    if contains_captcha_signal(desc) || desc.contains("验证") {
        return RedeemStatus::CaptchaRequired;
    }
    if ["already", "owned", "claimed", "used", "duplicate"]
        .iter()
        .any(|k| contains_ascii_ignore_case(desc, k))
        || ["已拥有", "已兑换"].iter().any(|k| desc.contains(k))
    {
        return RedeemStatus::AlreadyRedeemed;
    }
    if ["expired", "unavailable", "ended"]
        .iter()
        .any(|k| contains_ascii_ignore_case(desc, k))
        || ["过期", "不可用", "失效"].iter().any(|k| desc.contains(k))
    {
        return RedeemStatus::Expired;
    }
    if ["requirement", "condition", "not meet", "eligible"]
        .iter()
        .any(|k| contains_ascii_ignore_case(desc, k))
        || ["暂不满足", "条件"].iter().any(|k| desc.contains(k))
    {
        return RedeemStatus::ConditionUnmet;
    }
    if ["invalid", "not exist", "incorrect"]
        .iter()
        .any(|k| contains_ascii_ignore_case(desc, k))
        || ["不正确", "不存在"].iter().any(|k| desc.contains(k))
    {
        return RedeemStatus::InvalidCode;
    }
    if ["rate", "too many", "frequent", "later"]
        .iter()
        .any(|k| contains_ascii_ignore_case(desc, k))
        || desc.contains("稍后再试")
    {
        return RedeemStatus::RateLimited;
    }
    if ["unauthorized", "token", "session", "login", "passport", "auth"]
        .iter()
        .any(|k| contains_ascii_ignore_case(desc, k))
        || ["登录", "通行证"].iter().any(|k| desc.contains(k))
    {
        return RedeemStatus::AuthExpired;
    }
    if ["internal", "server error", "timeout"]
        .iter()
        .any(|k| contains_ascii_ignore_case(desc, k))
        || desc.contains("内部错误")
    {
        return RedeemStatus::ServerError;
    }
    RedeemStatus::UnknownError
}

#[derive(Clone, Default)]
pub struct ParsedAuthSecret {
    pub channel_token: Option<String>,
    pub channel_name: Option<String>,
    pub hei_token: Option<String>,
    pub passport_id: Option<String>,
    pub role_id: Option<String>,
    pub world_id: Option<String>,
    pub sp_auth: Option<String>,
    pub cookie_header: Option<String>,
    pub bearer_token: Option<String>,
    pub lang: Option<String>,
}

impl std::fmt::Debug for ParsedAuthSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedAuthSecret")
            .field("channel_name", &self.channel_name)
            .field("passport_id", &self.passport_id)
            .field("role_id", &self.role_id)
            .field("world_id", &self.world_id)
            .field("has_tokens", &self.has_any_credential())
            .finish()
    }
}

impl ParsedAuthSecret {
    pub fn has_any_credential(&self) -> bool {
        self.channel_token.is_some()
            || self.hei_token.is_some()
            || self.sp_auth.is_some()
            || self.cookie_header.is_some()
            || self.bearer_token.is_some()
    }

    pub fn has_portal_tokens(&self) -> bool {
        self.channel_token.is_some() && self.hei_token.is_some() && self.passport_id.is_some()
    }

    pub fn to_canonical_json(&self) -> String {
        let mut map = serde_json::Map::with_capacity(10);
        let fields: [(&str, Option<&str>); 10] = [
            ("channelToken", self.channel_token.as_deref()),
            ("channelName", self.channel_name.as_deref()),
            ("heiToken", self.hei_token.as_deref()),
            ("passportId", self.passport_id.as_deref()),
            ("roleId", self.role_id.as_deref()),
            ("worldId", self.world_id.as_deref()),
            ("spAuth", self.sp_auth.as_deref()),
            ("cookie", self.cookie_header.as_deref()),
            ("bearerToken", self.bearer_token.as_deref()),
            ("lang", self.lang.as_deref()),
        ];
        for (k, v) in fields {
            if let Some(val) = v.map(str::trim).filter(|s| !s.is_empty()) {
                map.insert(k.to_string(), Value::String(val.to_string()));
            }
        }
        Value::Object(map).to_string()
    }
}

fn fetch_body_double_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?s)["']?body["']?[ \t\r\n]*:[ \t\r\n]*"((?:\\.|[^"\\])*)""#)
            .expect("valid fetch_body_double_re")
    })
}

fn fetch_body_single_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?s)["']?body["']?[ \t\r\n]*:[ \t\r\n]*'((?:\\.|[^'\\])*)'"#)
            .expect("valid fetch_body_single_re")
    })
}

fn fetch_sp_auth_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)["']?sp-auth["']?[ \t\r\n]*:[ \t\r\n]*["']([^"']+)["']"#)
            .expect("valid fetch_sp_auth_re")
    })
}

fn fetch_cookie_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)["']?cookie["']?[ \t\r\n]*:[ \t\r\n]*["']([^"']+)["']"#)
            .expect("valid fetch_cookie_re")
    })
}

fn fetch_authorization_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)["']?authorization["']?[ \t\r\n]*:[ \t\r\n]*["']([^"']+)["']"#)
            .expect("valid fetch_authorization_re")
    })
}

fn fetch_stringify_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?s)JSON\.stringify\([ \t\r\n]*(\{[^{}]*\})[ \t\r\n]*\)"#)
            .expect("valid fetch_stringify_re")
    })
}

fn curl_json_blob_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?s)\{[^{}]*(?:channelToken|heiToken|passportId)[^{}]*\}"#)
            .expect("valid curl_json_blob_re")
    })
}

fn curl_sp_auth_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:-H|--header)[ \t]+["']sp-auth[ \t]*:[ \t]*([^"']+)["']"#)
            .expect("valid curl_sp_auth_re")
    })
}

fn curl_cookie_header_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:-H|--header)[ \t]+["']cookie[ \t]*:[ \t]*([^"']+)["']"#)
            .expect("valid curl_cookie_header_re")
    })
}

fn curl_cookie_flag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:-b|--cookie)[ \t]+["']([^"']+)["']"#)
            .expect("valid curl_cookie_flag_re")
    })
}

fn curl_authorization_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:-H|--header)[ \t]+["']authorization[ \t]*:[ \t]*([^"']+)["']"#)
            .expect("valid curl_authorization_re")
    })
}

fn strip_bearer_prefix(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"bearer "))
    {
        let tok = trimmed[7..].trim();
        if tok.is_empty() {
            None
        } else {
            Some(tok.to_string())
        }
    } else if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn json_str_field(obj: &serde_json::Map<String, Value>, keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            match v {
                Value::String(s) if !s.trim().is_empty() => return Some(s.trim().to_string()),
                Value::Number(n) => return Some(n.to_string()),
                _ => {}
            }
        }
    }
    None
}

fn parse_json_object(obj: &serde_json::Map<String, Value>) -> ParsedAuthSecret {
    let bearer_raw = json_str_field(obj, &["bearerToken", "bearer_token", "authorization"]);
    ParsedAuthSecret {
        channel_token: json_str_field(obj, &["channelToken", "channel_token"]),
        channel_name: json_str_field(obj, &["channelName", "channel_name"]),
        hei_token: json_str_field(obj, &["heiToken", "hei_token"]),
        passport_id: json_str_field(obj, &["passportId", "passport_id"]),
        role_id: json_str_field(obj, &["roleId", "role_id", "roleUid", "uid"]),
        world_id: json_str_field(obj, &["worldId", "world_id", "serverId", "server_id"]),
        sp_auth: json_str_field(obj, &["spAuth", "sp_auth", "SP-AUTH"]),
        cookie_header: json_str_field(obj, &["cookie", "Cookie"]),
        bearer_token: bearer_raw.as_deref().and_then(strip_bearer_prefix),
        lang: json_str_field(obj, &["lang"]),
    }
}

fn strip_code_fences(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(after_open) = trimmed.strip_prefix("```") {
        let body = match after_open.find('\n') {
            Some(pos) => &after_open[pos + 1..],
            None => after_open,
        };
        let body = body.trim_end();
        let body = body.strip_suffix("```").unwrap_or(body);
        return body.trim();
    }
    trimmed
}

fn merge_fetch_headers(parsed: &mut ParsedAuthSecret, source: &str) {
    if parsed.sp_auth.is_none() {
        parsed.sp_auth = fetch_sp_auth_re()
            .captures(source)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
    }
    if parsed.cookie_header.is_none() {
        parsed.cookie_header = fetch_cookie_re()
            .captures(source)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
    }
    if parsed.bearer_token.is_none() {
        parsed.bearer_token = fetch_authorization_re()
            .captures(source)
            .and_then(|c| strip_bearer_prefix(&c[1]));
    }
}

fn merge_curl_headers(parsed: &mut ParsedAuthSecret, source: &str) {
    if parsed.sp_auth.is_none() {
        parsed.sp_auth = curl_sp_auth_re()
            .captures(source)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
    }
    if parsed.cookie_header.is_none() {
        parsed.cookie_header = curl_cookie_header_re()
            .captures(source)
            .or_else(|| curl_cookie_flag_re().captures(source))
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
    }
    if parsed.bearer_token.is_none() {
        parsed.bearer_token = curl_authorization_re()
            .captures(source)
            .and_then(|c| strip_bearer_prefix(&c[1]));
    }
}

/// Unescape Windows `Copy as cURL (cmd)` caret sequences and line continuations in one pass.
fn normalize_curl_text(cleaned: &str) -> String {
    let bytes = cleaned.as_bytes();
    let is_cmd = cleaned.contains("^\"")
        || cleaned.contains("^{")
        || cleaned.contains("^\\\"")
        || cleaned.contains("^\r\n")
        || cleaned.contains("^\n");

    let mut out = String::with_capacity(cleaned.len());
    let mut i = 0;

    while i < bytes.len() {
        if is_cmd && bytes[i] == b'^' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                out.push(' ');
                i += 3;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                out.push(' ');
                i += 2;
                continue;
            }
            if i + 3 < bytes.len()
                && bytes[i + 1] == b'\\'
                && bytes[i + 2] == b'^'
                && bytes[i + 3] == b'"'
            {
                out.push('"');
                i += 4;
                continue;
            }
            if i + 2 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 2] == b'"' {
                out.push('"');
                i += 3;
                continue;
            }
            if i + 1 < bytes.len() {
                let next_char = cleaned[i + 1..].chars().next().unwrap_or('^');
                out.push(next_char);
                i += 1 + next_char.len_utf8();
                continue;
            }
        } else if !is_cmd && bytes[i] == b'\\' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                out.push(' ');
                i += 3;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                out.push(' ');
                i += 2;
                continue;
            }
        }

        let ch = cleaned[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

/// Smart credential extractor supporting raw JSON, Chrome/Edge "Copy as fetch",
/// "Copy as cURL (bash/cmd)", Bearer tokens, and Cookie strings.
pub fn extract_credentials_from_capture(raw: &str) -> Result<ParsedAuthSecret, String> {
    let cleaned = strip_code_fences(raw);
    if cleaned.is_empty() {
        return Err("Empty credential input.".to_string());
    }

    // 1. Direct JSON object
    if cleaned.starts_with('{') {
        if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(cleaned) {
            let parsed = parse_json_object(&obj);
            if parsed.has_any_credential() {
                return Ok(parsed);
            }
        }
    }

    // 2. Chrome/Edge/Firefox "Copy as fetch(...)"
    if contains_ascii_ignore_case(cleaned, "fetch(") {
        if let Some(caps) = fetch_body_double_re().captures(cleaned) {
            let quoted = format!("\"{}\"", &caps[1]);
            if let Ok(unescaped) = serde_json::from_str::<String>(&quoted) {
                if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&unescaped) {
                    let mut parsed = parse_json_object(&obj);
                    merge_fetch_headers(&mut parsed, cleaned);
                    if parsed.has_any_credential() {
                        return Ok(parsed);
                    }
                }
            }
        }
        if let Some(caps) = fetch_body_single_re().captures(cleaned) {
            let unescaped = caps[1].replace("\\'", "'").replace("\\\"", "\"");
            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&unescaped) {
                let mut parsed = parse_json_object(&obj);
                merge_fetch_headers(&mut parsed, cleaned);
                if parsed.has_any_credential() {
                    return Ok(parsed);
                }
            }
        }
        if let Some(caps) = fetch_stringify_re().captures(cleaned) {
            if let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&caps[1]) {
                let mut parsed = parse_json_object(&obj);
                merge_fetch_headers(&mut parsed, cleaned);
                if parsed.has_any_credential() {
                    return Ok(parsed);
                }
            }
        }
        let mut header_only = ParsedAuthSecret::default();
        merge_fetch_headers(&mut header_only, cleaned);
        if header_only.has_any_credential() {
            return Ok(header_only);
        }
    }

    // 3. Chrome/Edge "Copy as cURL" (bash or Windows cmd)
    let looks_like_curl = cleaned
        .as_bytes()
        .get(..5)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"curl "))
        || cleaned.contains("--data-raw")
        || cleaned.contains("channelToken");
    if looks_like_curl {
        let normalized_cmd = normalize_curl_text(cleaned);
        for mat in curl_json_blob_re().find_iter(&normalized_cmd) {
            let slice = mat.as_str();
            let parsed_val = if slice.contains("\\\"") {
                serde_json::from_str::<Value>(&slice.replace("\\\"", "\""))
            } else {
                serde_json::from_str::<Value>(slice)
            };
            if let Ok(Value::Object(obj)) = parsed_val {
                let mut parsed = parse_json_object(&obj);
                merge_curl_headers(&mut parsed, &normalized_cmd);
                if parsed.has_any_credential() {
                    return Ok(parsed);
                }
            }
        }
        let mut header_only = ParsedAuthSecret::default();
        merge_curl_headers(&mut header_only, &normalized_cmd);
        if header_only.has_any_credential() {
            return Ok(header_only);
        }
    }

    // 4. Bearer token
    if cleaned
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"bearer "))
    {
        let tok = cleaned[7..].trim();
        if !tok.is_empty() {
            return Ok(ParsedAuthSecret {
                bearer_token: Some(tok.to_string()),
                ..Default::default()
            });
        }
    }

    // 5. Semicolon cookie / key=value string
    if cleaned.contains('=') {
        let mut parsed = ParsedAuthSecret::default();
        let mut cookie_parts = Vec::new();
        for part in cleaned.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                if val.is_empty() {
                    continue;
                }
                match key {
                    "channelToken" | "channel_token" => parsed.channel_token = Some(val.to_string()),
                    "channelName" | "channel_name" => parsed.channel_name = Some(val.to_string()),
                    "heiToken" | "hei_token" => parsed.hei_token = Some(val.to_string()),
                    "passportId" | "passport_id" => parsed.passport_id = Some(val.to_string()),
                    "roleId" | "role_id" => parsed.role_id = Some(val.to_string()),
                    "worldId" | "world_id" => parsed.world_id = Some(val.to_string()),
                    "spAuth" | "SP-AUTH" => parsed.sp_auth = Some(val.to_string()),
                    _ => cookie_parts.push(format!("{key}={val}")),
                }
            }
        }
        if !cookie_parts.is_empty() {
            parsed.cookie_header = Some(cookie_parts.join("; "));
        }
        if parsed.has_any_credential() {
            return Ok(parsed);
        }
    }

    Err(
        "Could not parse credentials from input (provide JSON, Copy as fetch, Copy as cURL, or Cookie)."
            .to_string(),
    )
}

#[inline]
fn retry_backoff(attempt: usize) -> Duration {
    let base_ms = RETRY_BASE_DELAYS_MS
        .get(attempt)
        .copied()
        .unwrap_or_else(|| RETRY_BASE_DELAYS_MS.last().copied().unwrap_or(900));
    let jitter_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::from(d.subsec_millis()) % RETRY_JITTER_MOD_MS);
    Duration::from_millis(base_ms + jitter_ms)
}

#[derive(Clone)]
pub enum ElementaClient {
    Live {
        http: reqwest::Client,
    },
    Mock {
        redeemed: Arc<Mutex<HashMap<String, HashSet<String>>>>,
    },
}

impl ElementaClient {
    pub fn from_mode(mode: &str, http: reqwest::Client) -> Self {
        if mode.eq_ignore_ascii_case("live") {
            Self::Live { http }
        } else {
            Self::Mock {
                redeemed: Arc::new(Mutex::new(HashMap::new())),
            }
        }
    }

    fn build_headers(parsed: &ParsedAuthSecret) -> HeaderMap {
        let mut h = HeaderMap::with_capacity(8);
        h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        h.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/plain, */*"),
        );
        h.insert(
            ORIGIN,
            HeaderValue::from_static("https://silverpalace.elementagames.com"),
        );
        h.insert(REFERER, HeaderValue::from_static(GIFT_PORTAL_URL));
        h.insert(USER_AGENT, HeaderValue::from_static(DEFAULT_UA));
        if let Some(v) = parsed
            .sp_auth
            .as_deref()
            .and_then(|sp| HeaderValue::from_str(sp).ok())
        {
            h.insert("SP-AUTH", v);
        }
        if let Some(v) = parsed
            .cookie_header
            .as_deref()
            .and_then(|c| HeaderValue::from_str(c).ok())
        {
            h.insert(COOKIE, v);
        }
        if let Some(v) = parsed
            .bearer_token
            .as_deref()
            .and_then(|b| HeaderValue::from_str(&format!("Bearer {b}")).ok())
        {
            h.insert(AUTHORIZATION, v);
        }
        h
    }

    async fn post_json_with_retry(
        http: &reqwest::Client,
        url: &str,
        headers: &HeaderMap,
        body: &Value,
    ) -> Result<(u16, String), String> {
        let mut last_err = String::new();
        for attempt in 0..=RETRY_BASE_DELAYS_MS.len() {
            match http
                .post(url)
                .headers(headers.clone())
                .json(body)
                .timeout(REQUEST_TIMEOUT)
                .send()
                .await
            {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let text = resp.text().await.unwrap_or_default();
                    if status >= 500 && attempt < RETRY_BASE_DELAYS_MS.len() {
                        last_err = format!("HTTP {status}");
                        tokio::time::sleep(retry_backoff(attempt)).await;
                        continue;
                    }
                    return Ok((status, text));
                }
                Err(e) => {
                    last_err = e.to_string();
                    if attempt < RETRY_BASE_DELAYS_MS.len() {
                        tokio::time::sleep(retry_backoff(attempt)).await;
                    }
                }
            }
        }
        Err(format!("Network error calling portal: {last_err}"))
    }

    pub async fn redeem_code(
        &self,
        account: &GameAccount,
        auth_secret: &str,
        raw_code: &str,
    ) -> RedeemResult {
        let code =
            normalize_gift_code(raw_code).unwrap_or_else(|| raw_code.trim().to_ascii_uppercase());
        match self {
            Self::Mock { redeemed } => {
                if auth_secret.trim().is_empty() || auth_secret.contains("EXPIRED_TOKEN") {
                    return RedeemResult {
                        code,
                        status: RedeemStatus::AuthExpired,
                        message: "Mock session expired".to_string(),
                        rewards: String::new(),
                    };
                }
                if auth_secret.contains("CAPTCHA_TOKEN") || code.starts_with("CAPTCHA") {
                    return RedeemResult {
                        code,
                        status: RedeemStatus::CaptchaRequired,
                        message: "Mock CAPTCHA required".to_string(),
                        rewards: String::new(),
                    };
                }
                if code.starts_with("EXPIRED") || code == "SILVERPALACE1214" {
                    return RedeemResult {
                        code,
                        status: RedeemStatus::Expired,
                        message: "Code has expired".to_string(),
                        rewards: String::new(),
                    };
                }
                if code.starts_with("INVALID") {
                    return RedeemResult {
                        code,
                        status: RedeemStatus::InvalidCode,
                        message: "Invalid code".to_string(),
                        rewards: String::new(),
                    };
                }
                let mut map = redeemed.lock().await;
                let already = if let Some(entry) = map.get_mut(&account.uid) {
                    !entry.insert(code.clone())
                } else {
                    let mut set = HashSet::with_capacity(4);
                    set.insert(code.clone());
                    map.insert(account.uid.clone(), set);
                    false
                };
                if already {
                    RedeemResult {
                        code,
                        status: RedeemStatus::AlreadyRedeemed,
                        message: "Already redeemed".to_string(),
                        rewards: String::new(),
                    }
                } else {
                    RedeemResult {
                        code,
                        status: RedeemStatus::Success,
                        message: "Successfully redeemed".to_string(),
                        rewards: String::new(),
                    }
                }
            }
            Self::Live { http } => {
                let parsed = match extract_credentials_from_capture(auth_secret) {
                    Ok(p) if p.has_portal_tokens() => p,
                    _ => {
                        return RedeemResult {
                            code,
                            status: RedeemStatus::AuthExpired,
                            message: "Stored credentials missing required Elementa portal tokens."
                                .to_string(),
                            rewards: String::new(),
                        };
                    }
                };
                let role_id = parsed.role_id.as_deref().unwrap_or(account.uid.as_str());
                let Some(world_id) = parsed.world_id.as_deref() else {
                    return RedeemResult {
                        code,
                        status: RedeemStatus::UnknownError,
                        message:
                            "Missing worldId in captured credentials; re-link via /account connect."
                                .to_string(),
                        rewards: String::new(),
                    };
                };

                let payload = json!({
                    "channelToken": parsed.channel_token.as_deref().unwrap_or(""),
                    "channelName": parsed.channel_name.as_deref().unwrap_or("official"),
                    "heiToken": parsed.hei_token.as_deref().unwrap_or(""),
                    "passportId": parsed.passport_id.as_deref().unwrap_or(""),
                    "roleId": role_id,
                    "worldId": world_id,
                    "code": &code,
                    "lang": parsed.lang.as_deref().unwrap_or("en-us"),
                    "utm_source": "unknown",
                    "utm_medium": "unknown",
                    "utm_campaign": "unknown",
                });

                let headers = Self::build_headers(&parsed);
                let (status_code, text) = match Self::post_json_with_retry(
                    http,
                    GIFT_EXCHANGE_URL,
                    &headers,
                    &payload,
                )
                .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        return RedeemResult {
                            code,
                            status: RedeemStatus::ServerError,
                            message: e,
                            rewards: String::new(),
                        };
                    }
                };

                if status_code >= 500 {
                    return RedeemResult {
                        code,
                        status: RedeemStatus::ServerError,
                        message: format!("Portal returned HTTP {status_code} after retries."),
                        rewards: String::new(),
                    };
                }
                if status_code == 429 {
                    return RedeemResult {
                        code,
                        status: RedeemStatus::RateLimited,
                        message: "HTTP 429 Rate Limited".to_string(),
                        rewards: String::new(),
                    };
                }
                if status_code == 401 {
                    return RedeemResult {
                        code,
                        status: RedeemStatus::AuthExpired,
                        message: "HTTP 401 Unauthorized".to_string(),
                        rewards: String::new(),
                    };
                }
                if status_code == 403 || contains_captcha_signal(&text) {
                    return RedeemResult {
                        code,
                        status: RedeemStatus::CaptchaRequired,
                        message: format!(
                            "Portal returned CAPTCHA/WAF challenge (HTTP {status_code})."
                        ),
                        rewards: String::new(),
                    };
                }

                let Ok(val) = serde_json::from_str::<Value>(&text) else {
                    return RedeemResult {
                        code,
                        status: RedeemStatus::ServerError,
                        message: format!("Non-JSON portal response (HTTP {status_code})."),
                        rewards: String::new(),
                    };
                };

                let api_code = val.get("code").and_then(Value::as_i64).unwrap_or(-1);
                let desc = val
                    .get("desc")
                    .or_else(|| val.get("message"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let mapped = map_portal_code_to_status(api_code, desc);
                let message = if desc.is_empty() {
                    format!("code={api_code}")
                } else {
                    desc.to_string()
                };
                RedeemResult {
                    code,
                    status: mapped,
                    message,
                    rewards: String::new(),
                }
            }
        }
    }

    pub async fn redeem_many(
        &self,
        account: &GameAccount,
        auth_secret: &str,
        codes: &[String],
        delay_seconds: f64,
    ) -> Vec<RedeemResult> {
        let mut results = Vec::with_capacity(codes.len());
        let delay = if delay_seconds > 0.0 {
            Some(Duration::from_secs_f64(delay_seconds))
        } else {
            None
        };
        for (idx, code) in codes.iter().enumerate() {
            if let Some(d) = delay.filter(|_| idx > 0) {
                tokio::time::sleep(d).await;
            }
            let res = self.redeem_code(account, auth_secret, code).await;
            let abort = res.status.should_abort_batch();
            results.push(res);
            if abort {
                break;
            }
        }
        results
    }

    pub async fn verify_session(
        &self,
        account: &GameAccount,
        auth_secret: &str,
    ) -> (bool, String) {
        match self {
            Self::Mock { .. } => {
                if auth_secret.trim().is_empty() || auth_secret.contains("EXPIRED_TOKEN") {
                    (false, "Mock session expired (AUTH_EXPIRED)".to_string())
                } else {
                    (true, "Mock session valid".to_string())
                }
            }
            Self::Live { http } => {
                let parsed = match extract_credentials_from_capture(auth_secret) {
                    Ok(p) if p.has_portal_tokens() => p,
                    _ => return (false, "Missing required Elementa portal tokens".to_string()),
                };
                let role_id = parsed.role_id.as_deref().unwrap_or(account.uid.as_str());
                let mut payload = json!({
                    "channelToken": parsed.channel_token.as_deref().unwrap_or(""),
                    "channelName": parsed.channel_name.as_deref().unwrap_or("official"),
                    "heiToken": parsed.hei_token.as_deref().unwrap_or(""),
                    "passportId": parsed.passport_id.as_deref().unwrap_or(""),
                    "roleId": role_id,
                    "page": 1,
                    "lang": parsed.lang.as_deref().unwrap_or("en-us"),
                });
                if let Some(wid) = parsed.world_id.as_deref() {
                    payload["worldId"] = Value::String(wid.to_string());
                }

                let headers = Self::build_headers(&parsed);
                let (status_code, text) = match Self::post_json_with_retry(
                    http,
                    GIFT_HISTORY_URL,
                    &headers,
                    &payload,
                )
                .await
                {
                    Ok(r) => r,
                    Err(e) => return (false, e),
                };

                if status_code >= 500 {
                    return (
                        false,
                        format!("Portal HTTP {status_code} during session check"),
                    );
                }
                if status_code == 429 {
                    return (false, "HTTP 429 Rate Limited".to_string());
                }
                if status_code == 401 {
                    return (false, "HTTP 401 Unauthorized (auth expired)".to_string());
                }
                if status_code == 403 || contains_captcha_signal(&text) {
                    return (false, "CAPTCHA/WAF challenge returned".to_string());
                }
                let Ok(val) = serde_json::from_str::<Value>(&text) else {
                    return (false, format!("Non-JSON response (HTTP {status_code})"));
                };
                let api_code = val.get("code").and_then(Value::as_i64).unwrap_or(-1);
                let desc = val.get("desc").and_then(Value::as_str).unwrap_or("");
                if api_code == 0 {
                    (true, "Session active via /gift/history".to_string())
                } else {
                    let st = map_portal_code_to_status(api_code, desc);
                    let detail = if desc.is_empty() {
                        format!("code={api_code}")
                    } else {
                        desc.to_string()
                    };
                    (false, format!("{st:?}: {detail}"))
                }
            }
        }
    }

    pub async fn fetch_redemption_history(
        &self,
        account: &GameAccount,
        auth_secret: &str,
        max_pages: usize,
    ) -> Result<Vec<String>, String> {
        match self {
            Self::Mock { redeemed } => {
                let map = redeemed.lock().await;
                let mut list: Vec<String> = map
                    .get(&account.uid)
                    .map(|s| s.iter().cloned().collect())
                    .unwrap_or_default();
                list.sort();
                Ok(list)
            }
            Self::Live { http } => {
                let parsed = extract_credentials_from_capture(auth_secret)?;
                if !parsed.has_portal_tokens() {
                    return Err("Missing required Elementa portal tokens.".to_string());
                }
                let role_id = parsed.role_id.as_deref().unwrap_or(account.uid.as_str());
                let headers = Self::build_headers(&parsed);

                let mut seen = HashSet::new();
                let mut codes = Vec::new();
                for page in 1..=max_pages.max(1) {
                    let mut payload = json!({
                        "channelToken": parsed.channel_token.as_deref().unwrap_or(""),
                        "channelName": parsed.channel_name.as_deref().unwrap_or("official"),
                        "heiToken": parsed.hei_token.as_deref().unwrap_or(""),
                        "passportId": parsed.passport_id.as_deref().unwrap_or(""),
                        "roleId": role_id,
                        "page": page,
                        "lang": parsed.lang.as_deref().unwrap_or("en-us"),
                    });
                    if let Some(wid) = parsed.world_id.as_deref() {
                        payload["worldId"] = Value::String(wid.to_string());
                    }

                    let (status_code, text) = Self::post_json_with_retry(
                        http,
                        GIFT_HISTORY_URL,
                        &headers,
                        &payload,
                    )
                    .await?;
                    if status_code == 401 {
                        return Err("History HTTP 401 Unauthorized (auth expired)".to_string());
                    }
                    if status_code == 403 || contains_captcha_signal(&text) {
                        return Err(format!(
                            "History CAPTCHA/WAF challenge (HTTP {status_code})"
                        ));
                    }
                    if status_code != 200 {
                        return Err(format!("History HTTP {status_code}"));
                    }
                    let val: Value = serde_json::from_str(&text)
                        .map_err(|_| "Invalid history JSON".to_string())?;
                    if val.get("code").and_then(Value::as_i64) != Some(0) {
                        return Err(format!(
                            "History API error: {}",
                            val.get("desc").and_then(Value::as_str).unwrap_or("unknown")
                        ));
                    }
                    let Some(list) = val
                        .get("data")
                        .and_then(|d| d.get("list"))
                        .and_then(Value::as_array)
                    else {
                        break;
                    };
                    if list.is_empty() {
                        break;
                    }
                    for item in list {
                        if let Some(norm) = item
                            .get("code")
                            .and_then(Value::as_str)
                            .and_then(normalize_gift_code)
                        {
                            if seen.insert(norm.clone()) {
                                codes.push(norm);
                            }
                        }
                    }
                    let total = val
                        .get("data")
                        .and_then(|d| d.get("total"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0) as usize;
                    let limit = val
                        .get("data")
                        .and_then(|d| d.get("limit"))
                        .and_then(Value::as_u64)
                        .unwrap_or(10) as usize;
                    if total > 0 && page * limit >= total {
                        break;
                    }
                }
                Ok(codes)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_copy_as_fetch_escaped_json_and_headers() {
        let fetch_str = r#"```js
fetch("https://silverpalace.elementagames.com/server/index.php/gift/history", {
  "headers": {
    "content-type": "application/json",
    "SP-AUTH": "hdr-secret-1",
    "cookie": "he_passport_device_id=dev-1; sid=cookie-secret-1",
    "authorization": "Bearer jwt-secret-1"
  },
  "body": "{\"channelToken\":\"ch-secret-1\",\"channelName\":\"official\",\"heiToken\":\"ht-secret-1\",\"passportId\":\"100\",\"roleId\":\"100000001\",\"worldId\":\"7001\",\"lang\":\"en-us\"}",
  "method": "POST"
});
```"#;
        let parsed = extract_credentials_from_capture(fetch_str).expect("fetch capture parses");
        assert_eq!(parsed.channel_token.as_deref(), Some("ch-secret-1"));
        assert_eq!(parsed.channel_name.as_deref(), Some("official"));
        assert_eq!(parsed.hei_token.as_deref(), Some("ht-secret-1"));
        assert_eq!(parsed.passport_id.as_deref(), Some("100"));
        assert_eq!(parsed.role_id.as_deref(), Some("100000001"));
        assert_eq!(parsed.world_id.as_deref(), Some("7001"));
        assert_eq!(parsed.sp_auth.as_deref(), Some("hdr-secret-1"));
        assert_eq!(
            parsed.cookie_header.as_deref(),
            Some("he_passport_device_id=dev-1; sid=cookie-secret-1")
        );
        assert_eq!(parsed.bearer_token.as_deref(), Some("jwt-secret-1"));
        assert_eq!(parsed.lang.as_deref(), Some("en-us"));
        assert!(parsed.has_portal_tokens());

        let dbg = format!("{parsed:?}");
        assert!(!dbg.contains("ch-secret-1"));
        assert!(!dbg.contains("ht-secret-1"));
        assert!(!dbg.contains("hdr-secret-1"));
        assert!(!dbg.contains("cookie-secret-1"));
        assert!(!dbg.contains("jwt-secret-1"));
        assert!(dbg.contains("has_tokens: true"));

        let canonical = parsed.to_canonical_json();
        let reparsed =
            extract_credentials_from_capture(&canonical).expect("canonical json roundtrip");
        assert_eq!(reparsed.channel_token, parsed.channel_token);
        assert_eq!(reparsed.channel_name, parsed.channel_name);
        assert_eq!(reparsed.hei_token, parsed.hei_token);
        assert_eq!(reparsed.passport_id, parsed.passport_id);
        assert_eq!(reparsed.role_id, parsed.role_id);
        assert_eq!(reparsed.world_id, parsed.world_id);
        assert_eq!(reparsed.sp_auth, parsed.sp_auth);
        assert_eq!(reparsed.cookie_header, parsed.cookie_header);
        assert_eq!(reparsed.bearer_token, parsed.bearer_token);
        assert_eq!(reparsed.lang, parsed.lang);
    }

    #[test]
    fn parses_copy_as_fetch_json_stringify() {
        let fetch_str = r#"await fetch("https://silverpalace.elementagames.com/server/index.php/gift/history", {
  headers: { 'sp-auth': 'sp-stringify' },
  body: JSON.stringify({"channelToken":"ct2","channelName":"email","heiToken":"ht2","passportId":"202","roleId":"100000002","worldId":"7002"}),
});"#;
        let parsed = extract_credentials_from_capture(fetch_str).expect("stringify fetch parses");
        assert_eq!(parsed.channel_token.as_deref(), Some("ct2"));
        assert_eq!(parsed.hei_token.as_deref(), Some("ht2"));
        assert_eq!(parsed.passport_id.as_deref(), Some("202"));
        assert_eq!(parsed.role_id.as_deref(), Some("100000002"));
        assert_eq!(parsed.world_id.as_deref(), Some("7002"));
        assert_eq!(parsed.sp_auth.as_deref(), Some("sp-stringify"));
    }

    #[test]
    fn parses_copy_as_curl_bash_and_windows_cmd() {
        let curl_bash = r#"curl 'https://silverpalace.elementagames.com/server/index.php/gift/history' \
  -H 'content-type: application/json' \
  -H 'SP-AUTH: sp-bash-1' \
  -b 'he_passport_device_id=dev-2; sid=s-2' \
  --data-raw '{"channelToken":"ct_bash","channelName":"google","heiToken":"ht_bash","passportId":"303","roleId":"90001","worldId":"7003"}'"#;
        let bash_parsed = extract_credentials_from_capture(curl_bash).expect("bash curl parses");
        assert_eq!(bash_parsed.channel_token.as_deref(), Some("ct_bash"));
        assert_eq!(bash_parsed.channel_name.as_deref(), Some("google"));
        assert_eq!(bash_parsed.hei_token.as_deref(), Some("ht_bash"));
        assert_eq!(bash_parsed.passport_id.as_deref(), Some("303"));
        assert_eq!(bash_parsed.role_id.as_deref(), Some("90001"));
        assert_eq!(bash_parsed.world_id.as_deref(), Some("7003"));
        assert_eq!(bash_parsed.sp_auth.as_deref(), Some("sp-bash-1"));
        assert_eq!(
            bash_parsed.cookie_header.as_deref(),
            Some("he_passport_device_id=dev-2; sid=s-2")
        );

        let curl_cmd = r#"curl ^"https://silverpalace.elementagames.com/server/index.php/gift/history^" ^
  -H ^"content-type: application/json^" ^
  -H ^"SP-AUTH: sp-cmd-1^" ^
  -H ^"Cookie: he_passport_device_id=dev-3; sid=s-3^" ^
  --data-raw ^"^{^\^"channelToken^\^":^\^"ct^^cmd^\^",^\^"channelName^\^":^\^"apple^\^",^\^"heiToken^\^":^\^"ht_cmd^\^",^\^"passportId^\^":^\^"404^\^",^\^"roleId^\^":^\^"90002^\^",^\^"worldId^\^":^\^"7004^\^"^}^""#;
        let cmd_parsed = extract_credentials_from_capture(curl_cmd).expect("cmd curl parses");
        assert_eq!(cmd_parsed.channel_token.as_deref(), Some("ct^cmd"));
        assert_eq!(cmd_parsed.channel_name.as_deref(), Some("apple"));
        assert_eq!(cmd_parsed.hei_token.as_deref(), Some("ht_cmd"));
        assert_eq!(cmd_parsed.passport_id.as_deref(), Some("404"));
        assert_eq!(cmd_parsed.role_id.as_deref(), Some("90002"));
        assert_eq!(cmd_parsed.world_id.as_deref(), Some("7004"));
        assert_eq!(cmd_parsed.sp_auth.as_deref(), Some("sp-cmd-1"));
        assert_eq!(
            cmd_parsed.cookie_header.as_deref(),
            Some("he_passport_device_id=dev-3; sid=s-3")
        );
    }

    #[test]
    fn parses_raw_json_bearer_and_cookie_inputs() {
        let raw_json = r#"{"channelToken":"ct_raw","channelName":"email","heiToken":"ht_raw","passportId":505,"roleId":100000002,"worldId":7001}"#;
        let p_json = extract_credentials_from_capture(raw_json).expect("raw json parses");
        assert_eq!(p_json.channel_token.as_deref(), Some("ct_raw"));
        assert_eq!(p_json.passport_id.as_deref(), Some("505"));
        assert_eq!(p_json.role_id.as_deref(), Some("100000002"));
        assert_eq!(p_json.world_id.as_deref(), Some("7001"));

        let p_bearer = extract_credentials_from_capture("Bearer tok-live-999").expect("bearer");
        assert_eq!(p_bearer.bearer_token.as_deref(), Some("tok-live-999"));
        assert!(!format!("{p_bearer:?}").contains("tok-live-999"));

        let p_cookie = extract_credentials_from_capture(
            "he_passport_device_id=uuid-9; sid=raw-cookie-9; worldId=7005; SP-AUTH=sp-9",
        )
        .expect("cookie string");
        assert_eq!(
            p_cookie.cookie_header.as_deref(),
            Some("he_passport_device_id=uuid-9; sid=raw-cookie-9")
        );
        assert_eq!(p_cookie.world_id.as_deref(), Some("7005"));
        assert_eq!(p_cookie.sp_auth.as_deref(), Some("sp-9"));
        assert!(!format!("{p_cookie:?}").contains("raw-cookie-9"));

        assert!(extract_credentials_from_capture("   ").is_err());
        assert!(extract_credentials_from_capture("not-a-credential").is_err());
        assert!(extract_credentials_from_capture("Nhập mã code bạc nhanh").is_err());
    }

    #[test]
    fn maps_all_documented_portal_codes_and_keyword_fallbacks() {
        assert_eq!(map_portal_code_to_status(0, "ok"), RedeemStatus::Success);
        assert_eq!(map_portal_code_to_status(-2, ""), RedeemStatus::AuthExpired);
        assert_eq!(map_portal_code_to_status(-3, ""), RedeemStatus::AuthExpired);
        assert_eq!(
            map_portal_code_to_status(-13, ""),
            RedeemStatus::InvalidCode
        );
        assert_eq!(map_portal_code_to_status(-14, ""), RedeemStatus::Expired);
        assert_eq!(
            map_portal_code_to_status(-15, ""),
            RedeemStatus::ConditionUnmet
        );
        assert_eq!(map_portal_code_to_status(-16, ""), RedeemStatus::Expired);
        assert_eq!(
            map_portal_code_to_status(-17, ""),
            RedeemStatus::ServerError
        );
        assert_eq!(
            map_portal_code_to_status(-19, ""),
            RedeemStatus::AlreadyRedeemed
        );
        assert_eq!(
            map_portal_code_to_status(-20, ""),
            RedeemStatus::RateLimited
        );
        assert_eq!(
            map_portal_code_to_status(1030, ""),
            RedeemStatus::CaptchaRequired
        );
        assert_eq!(
            map_portal_code_to_status(1033, ""),
            RedeemStatus::AuthExpired
        );
        assert_eq!(
            map_portal_code_to_status(1045, ""),
            RedeemStatus::AuthExpired
        );

        assert_eq!(
            map_portal_code_to_status(-99, "TencentCaptcha required"),
            RedeemStatus::CaptchaRequired
        );
        assert_eq!(
            map_portal_code_to_status(-99, "您已拥有该奖励"),
            RedeemStatus::AlreadyRedeemed
        );
        assert_eq!(
            map_portal_code_to_status(-99, "Gift code has expired"),
            RedeemStatus::Expired
        );
        assert_eq!(
            map_portal_code_to_status(-99, "暂不满足该兑换码条件"),
            RedeemStatus::ConditionUnmet
        );
        assert_eq!(
            map_portal_code_to_status(-99, "Invalid code format"),
            RedeemStatus::InvalidCode
        );
        assert_eq!(
            map_portal_code_to_status(-99, "Too many requests, try later"),
            RedeemStatus::RateLimited
        );
        assert_eq!(
            map_portal_code_to_status(-99, "通行证校验失败"),
            RedeemStatus::AuthExpired
        );
        assert_eq!(
            map_portal_code_to_status(-99, "Internal server error"),
            RedeemStatus::ServerError
        );
        assert_eq!(
            map_portal_code_to_status(-999, "unrecognized"),
            RedeemStatus::UnknownError
        );

        assert!(contains_captcha_signal("<html>CF-Challenge</html>"));
        assert!(!contains_captcha_signal(r#"{"code":0,"desc":"ok"}"#));
    }

    #[test]
    fn mock_client_redeem_early_abort_and_history() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("tokio current_thread runtime");
        let client = ElementaClient::Mock {
            redeemed: Arc::new(Mutex::new(HashMap::new())),
        };
        let account = GameAccount {
            id: 1,
            discord_user_id: 42,
            uid: "100000002".to_string(),
            nickname: "Shim".to_string(),
            server: "ASIA".to_string(),
            avatar_url: None,
            auth_token_encrypted: "enc".to_string(),
            is_default: true,
            auto_redeem_enabled: true,
            is_valid: true,
            last_auto_redeem_at: None,
            last_verified_at: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };

        rt.block_on(async {
            let r1 = client.redeem_code(&account, "valid", "sp1214").await;
            let r2 = client.redeem_code(&account, "valid", "SP1214").await;
            let r3 = client.redeem_code(&account, "valid", "EXPIRED99").await;
            let r4 = client.redeem_code(&account, "valid", "INVALID1").await;
            assert_eq!(r1.status, RedeemStatus::Success);
            assert_eq!(r2.status, RedeemStatus::AlreadyRedeemed);
            assert_eq!(r3.status, RedeemStatus::Expired);
            assert_eq!(r4.status, RedeemStatus::InvalidCode);

            let codes = vec!["SP777".to_string(), "SP888".to_string()];
            let aborted_auth = client.redeem_many(&account, "EXPIRED_TOKEN", &codes, 0.0).await;
            assert_eq!(aborted_auth.len(), 1);
            assert_eq!(aborted_auth[0].status, RedeemStatus::AuthExpired);

            let aborted_cap = client.redeem_many(&account, "CAPTCHA_TOKEN", &codes, 0.0).await;
            assert_eq!(aborted_cap.len(), 1);
            assert_eq!(aborted_cap[0].status, RedeemStatus::CaptchaRequired);

            let (ok, _) = client.verify_session(&account, "valid").await;
            let (bad, _) = client.verify_session(&account, "EXPIRED_TOKEN").await;
            assert!(ok);
            assert!(!bad);

            let hist = client
                .fetch_redemption_history(&account, "valid", 3)
                .await
                .expect("mock history");
            assert_eq!(hist, vec!["SP1214".to_string()]);
        });
    }
}
