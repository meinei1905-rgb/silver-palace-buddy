// src/models.rs
// Rust 2021 | Shared domain models for Silver Palace Buddy v0.3.0 (v0.2.0 store-compatible)

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Locale {
    #[default]
    Vi,
    En,
}

impl Locale {
    pub fn as_str(self) -> &'static str {
        match self {
            Locale::Vi => "vi",
            Locale::En => "en",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        if raw.trim().to_ascii_lowercase().starts_with("en") {
            Locale::En
        } else {
            Locale::Vi
        }
    }
}

pub fn normalize_server(raw: &str) -> String {
    let key = raw
        .trim()
        .to_ascii_uppercase()
        .replace(['-', ' '], "_");
    match key.as_str() {
        "" | "GLOBAL" => "GLOBAL".to_string(),
        "ASIA" | "SEA" | "APAC" => "ASIA".to_string(),
        "AMERICA" | "AMERICAS" | "NA" | "US" | "USA" => "AMERICA".to_string(),
        "EUROPE" | "EU" => "EUROPE".to_string(),
        "HK_MO_TW" | "TW_HK_MO" | "TW" | "HK" | "MO" | "SAR" => "HK_MO_TW".to_string(),
        "JP" | "JAPAN" => "JP".to_string(),
        other => other.to_string(),
    }
}

pub fn normalize_server_scope(raw: Option<&str>) -> String {
    match raw {
        None => "all".to_string(),
        Some(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") {
                "all".to_string()
            } else {
                normalize_server(trimmed)
            }
        }
    }
}

pub fn normalize_gift_code(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if (4..=32).contains(&cleaned.len()) && cleaned.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Some(cleaned)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RedeemStatus {
    Success,
    AlreadyRedeemed,
    Expired,
    InvalidCode,
    ConditionUnmet,
    AuthExpired,
    CaptchaRequired,
    RateLimited,
    ServerError,
    UnknownError,
}

impl RedeemStatus {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Success
                | Self::AlreadyRedeemed
                | Self::Expired
                | Self::InvalidCode
                | Self::ConditionUnmet
        )
    }

    pub fn should_abort_batch(self) -> bool {
        matches!(self, Self::AuthExpired | Self::CaptchaRequired)
    }

    pub fn icon(self) -> &'static str {
        match self {
            Self::Success => "✅",
            Self::AlreadyRedeemed | Self::ConditionUnmet | Self::RateLimited => "⚠️",
            Self::Expired => "⌛",
            Self::AuthExpired | Self::CaptchaRequired => "🔒",
            Self::InvalidCode | Self::ServerError | Self::UnknownError => "❌",
        }
    }

    pub fn label(self, locale: Locale) -> &'static str {
        match (locale, self) {
            (Locale::En, Self::Success) => "Successfully redeemed",
            (Locale::En, Self::AlreadyRedeemed) => "Already redeemed",
            (Locale::En, Self::Expired) => "Code has expired",
            (Locale::En, Self::InvalidCode) => "Invalid code",
            (Locale::En, Self::ConditionUnmet) => {
                "Account does not meet requirements for this code"
            }
            (Locale::En, Self::AuthExpired) => "Session expired — re-link via /account connect",
            (Locale::En, Self::CaptchaRequired) => {
                "CAPTCHA required — redeem manually on the official portal"
            }
            (Locale::En, Self::RateLimited) => "Rate limited — will retry later",
            (Locale::En, Self::ServerError) => "Portal server error — will retry later",
            (Locale::En, Self::UnknownError) => "Redemption failed",
            (Locale::Vi, Self::Success) => "Nhập code thành công",
            (Locale::Vi, Self::AlreadyRedeemed) => "Code đã được nhập trước đó",
            (Locale::Vi, Self::Expired) => "Code đã hết hạn",
            (Locale::Vi, Self::InvalidCode) => "Code không hợp lệ",
            (Locale::Vi, Self::ConditionUnmet) => "Tài khoản chưa đủ điều kiện nhận code này",
            (Locale::Vi, Self::AuthExpired) => {
                "Phiên đăng nhập hết hạn — kết nối lại bằng /account connect"
            }
            (Locale::Vi, Self::CaptchaRequired) => {
                "Yêu cầu xác minh CAPTCHA — vui lòng nhập thủ công trên trang chính thức"
            }
            (Locale::Vi, Self::RateLimited) => "Bị giới hạn tốc độ — sẽ thử lại sau",
            (Locale::Vi, Self::ServerError) => "Lỗi máy chủ cổng đổi thưởng — sẽ thử lại sau",
            (Locale::Vi, Self::UnknownError) => "Nhập code thất bại",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GiftCode {
    pub code: String,
    #[serde(default)]
    pub rewards: String,
    #[serde(default = "default_manual_source")]
    pub source: String,
    #[serde(default = "default_all_scope")]
    pub server_scope: String,
    #[serde(default = "default_true")]
    pub is_active: bool,
    #[serde(default = "Utc::now")]
    pub discovered_at: DateTime<Utc>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub last_checked_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub expired_reason: Option<String>,
}

impl Default for GiftCode {
    fn default() -> Self {
        Self {
            code: String::new(),
            rewards: String::new(),
            source: default_manual_source(),
            server_scope: default_all_scope(),
            is_active: true,
            discovered_at: Utc::now(),
            expires_at: None,
            verified: false,
            last_checked_at: None,
            expired_reason: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeCheckAction {
    KeptActive,
    RemovedExpired,
    RemovedInvalid,
    Skipped,
}

impl CodeCheckAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::KeptActive => "kept_active",
            Self::RemovedExpired => "removed_expired",
            Self::RemovedInvalid => "removed_invalid",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeCheckEntry {
    pub code: String,
    pub action: CodeCheckAction,
    pub reason: String,
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeCheckReport {
    pub checked: usize,
    pub removed: usize,
    pub kept_active: usize,
    pub skipped: usize,
    pub checked_at: DateTime<Utc>,
    pub entries: Vec<CodeCheckEntry>,
}

fn default_manual_source() -> String {
    "manual".to_string()
}
fn default_all_scope() -> String {
    "all".to_string()
}
fn default_true() -> bool {
    true
}
fn default_theme() -> String {
    "dark".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GameAccount {
    pub id: u64,
    pub discord_user_id: u64,
    pub uid: String,
    pub nickname: String,
    pub server: String,
    #[serde(default)]
    pub avatar_url: Option<String>,
    pub auth_token_encrypted: String,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default = "default_true")]
    pub auto_redeem_enabled: bool,
    #[serde(default = "default_true")]
    pub is_valid: bool,
    #[serde(default)]
    pub last_auto_redeem_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_verified_at: Option<DateTime<Utc>>,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSettings {
    pub discord_user_id: u64,
    #[serde(default = "default_true")]
    pub auto_redeem: bool,
    #[serde(default = "default_true")]
    pub dm_notifications: bool,
    #[serde(default)]
    pub notify_on_already_redeemed: bool,
    #[serde(default)]
    pub locale: Locale,
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

impl UserSettings {
    pub fn default_for(discord_user_id: u64, locale: Locale) -> Self {
        Self {
            discord_user_id,
            auto_redeem: true,
            dm_notifications: true,
            notify_on_already_redeemed: false,
            locale,
            theme: default_theme(),
            updated_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedemptionRecord {
    pub account_id: u64,
    pub code: String,
    pub status: RedeemStatus,
    #[serde(default)]
    pub message: String,
    #[serde(default = "Utc::now")]
    pub redeemed_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct RedeemResult {
    pub code: String,
    pub status: RedeemStatus,
    pub message: String,
    pub rewards: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectSession {
    pub token: String,
    pub discord_user_id: u64,
    #[serde(default)]
    pub discord_username: String,
    #[serde(default)]
    pub locale: Locale,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub consumed_at: Option<DateTime<Utc>>,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
}

impl ConnectSession {
    pub fn is_expired(&self) -> bool {
        Utc::now() >= self.expires_at
    }

    pub fn is_consumed(&self) -> bool {
        self.consumed_at.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuildConfig {
    pub guild_id: u64,
    pub channel_id: u64,
    #[serde(default)]
    pub role_id: Option<u64>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub locale: Locale,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceWatchState {
    pub url: String,
    #[serde(default)]
    pub etag: Option<String>,
    #[serde(default)]
    pub last_modified: Option<String>,
    #[serde(default)]
    pub content_hash: Option<String>,
    #[serde(default)]
    pub last_status: Option<u16>,
    #[serde(default)]
    pub last_checked_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_changed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomSource {
    pub id: u64,
    pub url: String,
    #[serde(default = "default_webpage_kind")]
    pub kind: String, // "webpage" | "json"
    #[serde(default)]
    pub label: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
}

fn default_webpage_kind() -> String {
    "webpage".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookSubscription {
    pub id: u64,
    pub url: String,
    #[serde(default)]
    pub secret: Option<String>,
    #[serde(default = "default_discord_kind")]
    pub kind: String, // "discord" | "generic"
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
}

fn default_discord_kind() -> String {
    "discord".to_string()
}

pub const VITALITY_CAP: u32 = 240;
pub const VITALITY_REGEN_SECS: i64 = 360;
pub const VITALITY_MAX_STORED: u32 = 999;

fn default_vitality_threshold() -> u32 {
    220
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaminaTracker {
    pub discord_user_id: u64,
    pub base_value: u32,
    pub synced_at: DateTime<Utc>,
    #[serde(default = "default_vitality_threshold")]
    pub alert_threshold: u32,
    #[serde(default = "default_true")]
    pub alert_enabled: bool,
    #[serde(default)]
    pub last_alerted_for_sync_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub live_channel_id: Option<String>,
    #[serde(default)]
    pub live_message_id: Option<String>,
    #[serde(default)]
    pub last_live_value: Option<u32>,
    #[serde(default = "Utc::now")]
    pub updated_at: DateTime<Utc>,
}

impl StaminaTracker {
    pub fn has_live_card(&self) -> bool {
        self.live_channel_id.as_deref().is_some_and(|s| !s.is_empty())
            && self.live_message_id.as_deref().is_some_and(|s| !s.is_empty())
    }
    /// Compute live Vitality at `now`. No natural regeneration occurs at or above `VITALITY_CAP`.
    pub fn current_value(&self, now: DateTime<Utc>) -> u32 {
        if self.base_value >= VITALITY_CAP {
            return self.base_value;
        }
        let elapsed = now
            .signed_duration_since(self.synced_at)
            .num_seconds()
            .max(0);
        let gained = (elapsed / VITALITY_REGEN_SECS) as u32;
        self.base_value.saturating_add(gained).min(VITALITY_CAP)
    }

    /// Timestamp when the next +1 natural Vitality point regenerates, or `None` if at/above cap.
    #[allow(dead_code)]
    pub fn next_point_at(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        if self.current_value(now) >= VITALITY_CAP {
            return None;
        }
        let elapsed = now
            .signed_duration_since(self.synced_at)
            .num_seconds()
            .max(0);
        let ticks_done = elapsed / VITALITY_REGEN_SECS;
        Some(self.synced_at + chrono::Duration::seconds((ticks_done + 1) * VITALITY_REGEN_SECS))
    }

    /// Timestamp when natural regeneration will reach `target` (<= `VITALITY_CAP`), or `None`
    /// if already reached or unreachable via natural regen (`target > VITALITY_CAP`).
    #[allow(dead_code)]
    pub fn target_at(&self, target: u32, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        if target > VITALITY_CAP || self.current_value(now) >= target {
            return None;
        }
        let needed_from_base = i64::from(target.saturating_sub(self.base_value));
        Some(self.synced_at + chrono::Duration::seconds(needed_from_base * VITALITY_REGEN_SECS))
    }

    /// Timestamp when Vitality reaches the natural `VITALITY_CAP` (`240`), or `None` if already full.
    #[allow(dead_code)]
    pub fn full_at(&self, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
        self.target_at(VITALITY_CAP, now)
    }

    /// True once per sync when Vitality crosses from below `alert_threshold` to at/above it.
    pub fn should_alert(&self, now: DateTime<Utc>) -> bool {
        let threshold = self.alert_threshold.min(VITALITY_CAP);
        self.alert_enabled
            && self.last_alerted_for_sync_at != Some(self.synced_at)
            && self.base_value < threshold
            && self.current_value(now) >= threshold
    }
}
