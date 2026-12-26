// src/config.rs
// Rust 2021 | Runtime configuration from .env and environment | Silver Palace Buddy v0.3.0

use std::env;
use std::fmt;
use std::path::PathBuf;

use crate::crypto::{generate_encryption_key, TokenCipher};
use crate::models::Locale;

#[derive(Clone)]
pub struct XWatchConfig {
    pub handles: Vec<String>,
    pub rss_mirrors: Vec<String>,
    pub bearer_token: Option<String>,
}

impl fmt::Debug for XWatchConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XWatchConfig")
            .field("handles", &self.handles)
            .field("rss_mirrors", &self.rss_mirrors)
            .field(
                "bearer_token",
                if self.bearer_token.is_some() {
                    &"<redacted>"
                } else {
                    &"<unset>"
                },
            )
            .finish()
    }
}

#[derive(Clone)]
pub struct Settings {
    pub discord_bot_token: String,
    pub discord_bot_name: Option<String>,
    pub discord_guild_id: Option<u64>,
    pub discord_admin_ids: Vec<u64>,
    pub encryption_key: String,
    pub store_path: PathBuf,
    pub codes_api_host: String,
    pub codes_api_port: u16,
    pub codes_api_key: String,
    pub codes_feed_urls: Vec<String>,
    pub x_watch: XWatchConfig,
    pub code_poll_interval_seconds: u64,
    pub code_expiry_check_interval_seconds: u64,
    pub code_min_source_confirmations: usize,
    pub discord_alert_webhook_url: Option<String>,
    pub public_base_url: String,
    pub connect_token_ttl_seconds: i64,
    pub session_check_interval_seconds: u64,
    pub redeem_mode: String, // "live" | "mock"
    pub redeem_delay_seconds: f64,
    pub auto_redeem_poll_seconds: u64,
    pub default_locale: Locale,
    pub keepalive_reminder_url: Option<String>,
    pub keepalive_reminder_days: u64,
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field(
                "discord_bot_token",
                if self.discord_bot_token.is_empty() {
                    &"<unset>"
                } else {
                    &"<redacted>"
                },
            )
            .field("discord_bot_name", &self.discord_bot_name)
            .field("discord_guild_id", &self.discord_guild_id)
            .field("discord_admin_ids", &self.discord_admin_ids)
            .field(
                "encryption_key",
                if self.encryption_key.is_empty() {
                    &"<unset>"
                } else {
                    &"<redacted>"
                },
            )
            .field("store_path", &self.store_path)
            .field("codes_api_host", &self.codes_api_host)
            .field("codes_api_port", &self.codes_api_port)
            .field(
                "codes_api_key",
                if self.codes_api_key.is_empty() {
                    &"<unset>"
                } else {
                    &"<redacted>"
                },
            )
            .field("codes_feed_urls", &self.codes_feed_urls)
            .field("x_watch", &self.x_watch)
            .field(
                "code_poll_interval_seconds",
                &self.code_poll_interval_seconds,
            )
            .field(
                "code_expiry_check_interval_seconds",
                &self.code_expiry_check_interval_seconds,
            )
            .field(
                "code_min_source_confirmations",
                &self.code_min_source_confirmations,
            )
            .field(
                "discord_alert_webhook_url",
                if self.discord_alert_webhook_url.is_some() {
                    &"<redacted>"
                } else {
                    &"<unset>"
                },
            )
            .field("public_base_url", &self.public_base_url)
            .field("connect_token_ttl_seconds", &self.connect_token_ttl_seconds)
            .field(
                "session_check_interval_seconds",
                &self.session_check_interval_seconds,
            )
            .field("redeem_mode", &self.redeem_mode)
            .field("redeem_delay_seconds", &self.redeem_delay_seconds)
            .field("auto_redeem_poll_seconds", &self.auto_redeem_poll_seconds)
            .field("default_locale", &self.default_locale)
            .field("keepalive_reminder_url", &self.keepalive_reminder_url)
            .field("keepalive_reminder_days", &self.keepalive_reminder_days)
            .finish()
    }
}

fn env_str(key: &str) -> Option<String> {
    env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn env_u64(key: &str, default: u64) -> u64 {
    env_str(key)
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(default)
}

fn env_f64(key: &str, default: f64) -> f64 {
    env_str(key)
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(default)
}

fn parse_u64_list(raw: Option<String>) -> Vec<u64> {
    raw.unwrap_or_default()
        .split([',', ';', ' '])
        .filter_map(|s| s.trim().parse::<u64>().ok())
        .collect()
}

fn parse_str_list(raw: Option<String>) -> Vec<String> {
    raw.unwrap_or_default()
        .split([',', '\n'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn default_x_handles() -> Vec<String> {
    vec![
        "Scyrptor".to_string(),
        "silverpalaceEN".to_string(),
        "SilverPalace_EN".to_string(),
    ]
}

fn parse_x_handles(raw: Option<String>) -> Vec<String> {
    let Some(val) = raw else {
        return default_x_handles();
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return default_x_handles();
    }
    if trimmed.eq_ignore_ascii_case("none") || trimmed == "-" {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut seen_lower = std::collections::HashSet::new();
    for part in trimmed.split([',', ';', ' ', '\n', '\t']) {
        let handle = part.trim().trim_start_matches('@').trim();
        if handle.is_empty() {
            continue;
        }
        let lower = handle.to_ascii_lowercase();
        if seen_lower.insert(lower) {
            out.push(handle.to_string());
        }
    }
    out
}

impl Settings {
    pub fn load() -> Self {
        let _ = dotenvy::dotenv();

        let injected_port = env_str("SERVER_PORT").or_else(|| env_str("PORT"));
        let explicit_port = env_str("CODES_API_PORT");
        let codes_api_port = explicit_port
            .as_deref()
            .or(injected_port.as_deref())
            .and_then(|v| v.parse::<u16>().ok())
            .unwrap_or(8088);

        let default_host = if injected_port.is_some() {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        };
        let codes_api_host = env_str("CODES_API_HOST").unwrap_or_else(|| default_host.to_string());

        let public_base_url = env_str("PUBLIC_BASE_URL")
            .unwrap_or_else(|| format!("http://127.0.0.1:{codes_api_port}"))
            .trim_end_matches('/')
            .to_string();

        let redeem_mode = match env_str("REDEEM_MODE").as_deref() {
            Some(m) if m.eq_ignore_ascii_case("live") => "live".to_string(),
            _ => "mock".to_string(),
        };

        let default_locale = match env_str("DEFAULT_LOCALE").as_deref() {
            Some(l) if l.eq_ignore_ascii_case("en") => Locale::En,
            _ => Locale::Vi,
        };

        let store_path = env_str("STORE_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("data/store.json"));

        let discord_bot_name = match env_str("DISCORD_BOT_NAME") {
            None => Some("Ashley the Assistant".to_string()),
            Some(v) if v.eq_ignore_ascii_case("none") || v == "-" => None,
            Some(v) => Some(v),
        };

        Self {
            discord_bot_token: env_str("DISCORD_BOT_TOKEN").unwrap_or_default(),
            discord_bot_name,
            discord_guild_id: env_str("DISCORD_GUILD_ID").and_then(|v| v.parse::<u64>().ok()),
            discord_admin_ids: parse_u64_list(env_str("DISCORD_ADMIN_IDS")),
            encryption_key: env_str("ENCRYPTION_KEY").unwrap_or_default(),
            store_path,
            codes_api_host,
            codes_api_port,
            codes_api_key: env_str("CODES_API_KEY").unwrap_or_default(),
            codes_feed_urls: parse_str_list(env_str("CODES_FEED_URLS")),
            x_watch: XWatchConfig {
                handles: parse_x_handles(env_str("X_WATCH_HANDLES")),
                rss_mirrors: parse_str_list(env_str("X_RSS_MIRRORS")),
                bearer_token: env_str("X_BEARER_TOKEN"),
            },
            code_poll_interval_seconds: env_u64("CODE_POLL_INTERVAL_SECONDS", 300).max(15),
            code_expiry_check_interval_seconds: env_u64("CODE_EXPIRY_CHECK_INTERVAL_SECONDS", 3600),
            code_min_source_confirmations: (env_u64("CODE_MIN_SOURCE_CONFIRMATIONS", 2) as usize)
                .max(1),
            discord_alert_webhook_url: env_str("DISCORD_ALERT_WEBHOOK_URL"),
            public_base_url,
            connect_token_ttl_seconds: env_u64("CONNECT_TOKEN_TTL_SECONDS", 900).max(60) as i64,
            session_check_interval_seconds: env_u64("SESSION_CHECK_INTERVAL_SECONDS", 21600),
            redeem_mode,
            redeem_delay_seconds: env_f64("REDEEM_DELAY_SECONDS", 5.0).max(0.0),
            auto_redeem_poll_seconds: env_u64("AUTO_REDEEM_POLL_SECONDS", 300).max(15),
            default_locale,
            keepalive_reminder_url: env_str("KEEPALIVE_REMINDER_URL"),
            keepalive_reminder_days: env_u64("KEEPALIVE_REMINDER_DAYS", 12),
        }
    }

    pub fn is_admin(&self, discord_user_id: u64) -> bool {
        self.discord_admin_ids.contains(&discord_user_id)
    }

    pub fn build_cipher(&self) -> Result<TokenCipher, String> {
        if self.encryption_key.is_empty() {
            tracing::warn!(
                "ENCRYPTION_KEY is unset; generating ephemeral in-memory key (tokens will not survive restart)."
            );
            return TokenCipher::new(&generate_encryption_key());
        }
        TokenCipher::new(&self.encryption_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_x_handles_defaults_strips_at_and_disables() {
        assert_eq!(
            parse_x_handles(None),
            vec![
                "Scyrptor".to_string(),
                "silverpalaceEN".to_string(),
                "SilverPalace_EN".to_string(),
            ]
        );
        assert_eq!(
            parse_x_handles(Some("  @Scyrptor, @SilverPalace_EN  @SCYRPTOR ".to_string())),
            vec!["Scyrptor".to_string(), "SilverPalace_EN".to_string()]
        );
        assert!(parse_x_handles(Some("none".to_string())).is_empty());
        assert!(parse_x_handles(Some("-".to_string())).is_empty());
    }

    #[test]
    fn x_watch_debug_redacts_bearer_token() {
        let cfg = XWatchConfig {
            handles: vec!["Scyrptor".to_string()],
            rss_mirrors: Vec::new(),
            bearer_token: Some("AAAAAAAAAAAAAAAA_super_secret".to_string()),
        };
        let rendered = format!("{cfg:?}");
        assert!(!rendered.contains("super_secret"));
        assert!(rendered.contains("<redacted>"));
    }
}
