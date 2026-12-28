// src/bot.rs
// Rust 2021 | HoyoBuddy /accounts panel, slash commands, bounded-parallel auto-redeem & health checks

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use futures_util::future::join_all;
use serde_json::{json, Value};
use tokio::sync::{Mutex, Semaphore};

use crate::collector::CodeCollector;
use crate::config::Settings;
use crate::crypto::TokenCipher;
use crate::discord_api::{DiscordRest, EditMessageOutcome};
use crate::elementa::{extract_credentials_from_capture, ElementaClient};
use crate::embeds::{
    build_account_connected_embed, build_accounts_embed, build_accounts_panel,
    build_active_codes_embed, build_add_account_chooser, build_admin_users_embed_and_components,
    build_auth_error_embed, build_code_check_report_embed, build_connect_portal_embed,
    build_history_embed, build_keepalive_reminder_embed, build_link_buttons,
    build_new_codes_alert_embed, build_redemption_results_embed,
    build_settings_embed_and_components, build_sources_embed, build_stamina_alert_embed,
    build_stamina_panel, build_status_embed,
};
use crate::models::{
    normalize_gift_code, normalize_server, normalize_server_scope, CodeCheckAction,
    CodeCheckEntry, CodeCheckReport, GameAccount, GiftCode, GuildConfig, Locale, RedeemResult,
    RedeemStatus, VITALITY_CAP, VITALITY_MAX_STORED,
};
use crate::store::Store;

const MAX_CONCURRENT_AUTO_REDEEM_ACCOUNTS: usize = 4;

pub fn slash_commands_definition() -> Value {
    json!([
        {
            "name": "accounts",
            "description": "Manage your linked Silver Palace accounts with the interactive HoyoBuddy-style panel"
        },
        {
            "name": "account",
            "description": "Manage your linked Silver Palace accounts",
            "options": [
                {
                    "type": 1,
                    "name": "connect",
                    "description": "Get a 15-minute Connect Portal link to link your Silver Palace account"
                },
                {
                    "type": 1,
                    "name": "add",
                    "description": "Link or update a Silver Palace account via ephemeral form"
                },
                {
                    "type": 1,
                    "name": "list",
                    "description": "View your linked Silver Palace accounts"
                },
                {
                    "type": 1,
                    "name": "remove",
                    "description": "Unlink a Silver Palace account by UID",
                    "options": [{
                        "type": 3, "name": "uid", "description": "In-game UID", "required": true
                    }]
                },
                {
                    "type": 1,
                    "name": "toggle-auto",
                    "description": "Enable or disable auto-redemption for one account",
                    "options": [
                        { "type": 3, "name": "uid", "description": "In-game UID", "required": true },
                        { "type": 5, "name": "enabled", "description": "Explicit ON/OFF (optional)", "required": false }
                    ]
                },
                {
                    "type": 1,
                    "name": "verify",
                    "description": "Verify whether your stored Silver Palace session is still active",
                    "options": [{
                        "type": 3, "name": "uid", "description": "Optional UID", "required": false
                    }]
                }
            ]
        },
        {
            "name": "redeem",
            "description": "Redeem specific gift codes or all active unredeemed Silver Palace codes",
            "options": [
                { "type": 3, "name": "codes", "description": "Codes separated by spaces/commas", "required": false },
                { "type": 3, "name": "account_uid", "description": "Optional UID", "required": false }
            ]
        },
        {
            "name": "history",
            "description": "View recent code redemption history for your account",
            "options": [
                { "type": 3, "name": "account_uid", "description": "Optional UID", "required": false },
                { "type": 4, "name": "limit", "description": "Number of entries (1-25)", "required": false, "min_value": 1, "max_value": 25 }
            ]
        },
        {
            "name": "codes",
            "description": "View or manage active Silver Palace gift codes",
            "options": [
                {
                    "type": 1,
                    "name": "list",
                    "description": "List active Silver Palace gift codes",
                    "options": [{ "type": 3, "name": "server", "description": "Optional server filter", "required": false }]
                },
                {
                    "type": 1,
                    "name": "add",
                    "description": "(Admin) Add and announce a new gift code",
                    "options": [
                        { "type": 3, "name": "code", "description": "Gift code", "required": true },
                        { "type": 3, "name": "rewards", "description": "Optional rewards", "required": false },
                        { "type": 3, "name": "server_scope", "description": "all / ASIA / AMERICA / EUROPE", "required": false }
                    ]
                },
                {
                    "type": 1,
                    "name": "sync",
                    "description": "(Admin) Force immediate sync from all watched code sources"
                },
                {
                    "type": 1,
                    "name": "check",
                    "description": "(Admin) Check active codes for expiry and remove expired ones",
                    "options": [{
                        "type": 3, "name": "code", "description": "Optional single gift code to check", "required": false
                    }]
                },
                {
                    "type": 1,
                    "name": "expire",
                    "description": "(Admin) Immediately mark a gift code as expired and remove from active list",
                    "options": [
                        { "type": 3, "name": "code", "description": "Gift code to expire", "required": true },
                        { "type": 3, "name": "reason", "description": "Optional expiry reason", "required": false }
                    ]
                }
            ]
        },
        {
            "name": "settings",
            "description": "Configure auto code redemption, DM alerts, theme, and language (VI/EN)"
        },
        {
            "name": "notify-channel",
            "description": "(Server Admin) Configure new Silver Palace code alerts for this server",
            "dm_permission": false,
            "options": [
                {
                    "type": 1,
                    "name": "set",
                    "description": "Set channel for new Silver Palace code alerts",
                    "options": [
                        { "type": 7, "name": "channel", "description": "Target text channel", "required": true },
                        { "type": 8, "name": "role", "description": "Optional role to ping", "required": false },
                        { "type": 3, "name": "locale", "description": "vi or en", "required": false }
                    ]
                },
                {
                    "type": 1,
                    "name": "disable",
                    "description": "Disable new code alerts in this server"
                }
            ]
        },
        {
            "name": "status",
            "description": "Show 24/7 passive watcher status, watched websites, and live dashboard link"
        },
        {
            "name": "sources",
            "description": "(Admin) Inspect or add watched Silver Palace code websites",
            "dm_permission": false,
            "options": [
                { "type": 1, "name": "list", "description": "List watched websites and custom sources" },
                {
                    "type": 1,
                    "name": "add",
                    "description": "Add a custom code webpage or JSON feed",
                    "options": [
                        { "type": 3, "name": "url", "description": "Website, JSON feed, or X profile URL / @handle", "required": true },
                        { "type": 3, "name": "kind", "description": "webpage, json, or x", "required": false },
                        { "type": 3, "name": "label", "description": "Friendly label", "required": false }
                    ]
                },
                {
                    "type": 1,
                    "name": "remove",
                    "description": "Remove a custom source by ID",
                    "options": [{ "type": 4, "name": "source_id", "description": "Source ID", "required": true }]
                }
            ]
        },
        {
            "name": "admin",
            "description": "(Admin) Inspect linked users and add, remove, or block bot users",
            "default_member_permissions": "8",
            "dm_permission": false,
            "options": [
                {
                    "type": 1,
                    "name": "users",
                    "description": "List all Discord users and linked Silver Palace accounts",
                    "options": [
                        { "type": 4, "name": "page", "description": "Page number (starts at 1)", "required": false, "min_value": 1 }
                    ]
                },
                {
                    "type": 1,
                    "name": "add",
                    "description": "Link an account directly for a user or generate a 15-min Connect link",
                    "options": [
                        { "type": 6, "name": "user", "description": "Target Discord user", "required": true },
                        { "type": 3, "name": "token", "description": "Optional Auth JSON / Copy as fetch / Copy as cURL to link directly", "required": false },
                        { "type": 3, "name": "uid", "description": "Optional in-game UID (auto-detected if roleId is in token)", "required": false },
                        { "type": 3, "name": "nickname", "description": "Optional character nickname", "required": false },
                        { "type": 3, "name": "server", "description": "ASIA / AMERICA / EUROPE (default ASIA)", "required": false },
                        { "type": 5, "name": "send_dm", "description": "When token is omitted, also DM the 15-min Connect Portal link to the user", "required": false }
                    ]
                },
                {
                    "type": 1,
                    "name": "remove",
                    "description": "Remove one or all linked accounts for a user (optionally block them)",
                    "options": [
                        { "type": 6, "name": "user", "description": "Target Discord user", "required": true },
                        { "type": 3, "name": "uid", "description": "Optional UID (leave empty to remove ALL accounts for this user)", "required": false },
                        { "type": 5, "name": "block", "description": "Also block this user from re-linking until unblocked", "required": false }
                    ]
                },
                {
                    "type": 1,
                    "name": "unblock",
                    "description": "Remove a user from the bot block list",
                    "options": [
                        { "type": 6, "name": "user", "description": "Target Discord user", "required": true }
                    ]
                }
            ]
        },
        {
            "name": "stamina",
            "description": "Track Silver Palace Vitality (Tinh Lực, 240 cap, 1 per 6m) and LIVE DM alerts",
            "options": [
                {
                    "type": 4,
                    "name": "current",
                    "description": "Current Vitality / Tinh Lực in-game (e.g. 120)",
                    "required": false,
                    "min_value": 0,
                    "max_value": 999
                },
                {
                    "type": 4,
                    "name": "alert_at",
                    "description": "DM alert threshold (default 220)",
                    "required": false,
                    "min_value": 30,
                    "max_value": 240
                },
                {
                    "type": 5,
                    "name": "alert",
                    "description": "Enable or disable DM alerts when Vitality reaches threshold",
                    "required": false
                },
                {
                    "type": 5,
                    "name": "live",
                    "description": "Pin/refresh a LIVE auto-updating Vitality card in your DM",
                    "required": false
                }
            ]
        }
    ])
}

fn parse_codes_input(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(|c: char| c.is_whitespace() || c == ',' || c == ';') {
        if let Some(code) = normalize_gift_code(part) {
            if !out.contains(&code) {
                out.push(code);
            }
        }
    }
    out
}

fn extract_x_handle(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if let Some(rest) = trimmed.strip_prefix('@') {
        rest
    } else {
        let lower = trimmed.to_ascii_lowercase();
        let after_scheme = lower
            .strip_prefix("https://")
            .or_else(|| lower.strip_prefix("http://"))
            .unwrap_or(&lower);
        let offset = trimmed.len() - after_scheme.len();
        let original_after_scheme = &trimmed[offset..];
        let lower_after_host = after_scheme
            .strip_prefix("www.x.com/")
            .or_else(|| after_scheme.strip_prefix("x.com/"))
            .or_else(|| after_scheme.strip_prefix("www.twitter.com/"))
            .or_else(|| after_scheme.strip_prefix("twitter.com/"))?;
        let host_len = after_scheme.len() - lower_after_host.len();
        &original_after_scheme[host_len..]
    };

    let handle = candidate
        .trim_start_matches('@')
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if (1..=32).contains(&handle.len())
        && handle
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        Some(handle.to_string())
    } else {
        None
    }
}

fn normalize_custom_source_input(raw_url: &str, raw_kind: &str) -> Result<(String, String), String> {
    let trimmed = raw_url.trim();
    let kind_norm = raw_kind.trim().to_ascii_lowercase();
    let is_x_kind = matches!(kind_norm.as_str(), "x" | "twitter");

    if is_x_kind || trimmed.starts_with('@') {
        let handle = extract_x_handle(trimmed)
            .or_else(|| {
                let plain = trimmed.trim_start_matches('@');
                ((1..=32).contains(&plain.len())
                    && plain
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_'))
                .then(|| plain.to_string())
            })
            .ok_or_else(|| {
                "Invalid X handle or URL (expected @handle or https://x.com/<handle>).".to_string()
            })?;
        return Ok((format!("https://x.com/{handle}"), "x".to_string()));
    }

    if let Some(handle) = extract_x_handle(trimmed) {
        return Ok((format!("https://x.com/{handle}"), "x".to_string()));
    }

    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return Err("URL must start with http(s):// (or use @handle with kind=x).".to_string());
    }

    let resolved_kind = if kind_norm == "json" {
        "json".to_string()
    } else {
        "webpage".to_string()
    };
    Ok((trimmed.to_string(), resolved_kind))
}

fn interaction_user_id_and_name(payload: &Value) -> (u64, String) {
    let user = payload
        .get("member")
        .and_then(|m| m.get("user"))
        .or_else(|| payload.get("user"));
    let uid = user
        .and_then(|u| u.get("id"))
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let uname = user
        .and_then(|u| u.get("username"))
        .and_then(Value::as_str)
        .unwrap_or("User")
        .to_string();
    (uid, uname)
}

fn get_resolved_username(payload: &Value, target_user_id: u64) -> String {
    let key = target_user_id.to_string();
    if let Some(u) = payload
        .get("data")
        .and_then(|d| d.get("resolved"))
        .and_then(|r| r.get("users"))
        .and_then(|users| users.get(&key))
    {
        if let Some(gn) = u
            .get("global_name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return gn.to_string();
        }
        if let Some(un) = u
            .get("username")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return un.to_string();
        }
    }
    format!("user-{target_user_id}")
}

fn extract_non_ephemeral_dm_msg(payload: &Value) -> Option<(String, String)> {
    if payload.get("guild_id").is_some() {
        return None;
    }
    let msg = payload.get("message")?;
    let flags = msg.get("flags").and_then(Value::as_u64).unwrap_or(0);
    if (flags & 64) != 0 {
        return None;
    }
    let msg_id = msg.get("id").and_then(Value::as_str)?.trim();
    let ch_id = payload
        .get("channel_id")
        .and_then(Value::as_str)
        .or_else(|| msg.get("channel_id").and_then(Value::as_str))?
        .trim();
    if ch_id.is_empty() || msg_id.is_empty() {
        return None;
    }
    Some((ch_id.to_string(), msg_id.to_string()))
}

fn is_guild_admin(payload: &Value) -> bool {
    let perms = payload
        .get("member")
        .and_then(|m| m.get("permissions"))
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    // ADMINISTRATOR (0x8) or MANAGE_GUILD (0x20)
    (perms & 0x8) != 0 || (perms & 0x20) != 0
}

fn get_opt_str<'a>(opts: &'a [Value], name: &str) -> Option<&'a str> {
    opts.iter()
        .find(|o| o.get("name").and_then(Value::as_str) == Some(name))
        .and_then(|o| o.get("value"))
        .and_then(Value::as_str)
}

fn get_opt_u64(opts: &[Value], name: &str) -> Option<u64> {
    opts.iter()
        .find(|o| o.get("name").and_then(Value::as_str) == Some(name))
        .and_then(|o| o.get("value"))
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        })
}

fn get_opt_bool(opts: &[Value], name: &str) -> Option<bool> {
    opts.iter()
        .find(|o| o.get("name").and_then(Value::as_str) == Some(name))
        .and_then(|o| o.get("value"))
        .and_then(Value::as_bool)
}

fn extract_modal_fields(payload: &Value) -> HashMap<String, String> {
    let mut fields = HashMap::new();
    if let Some(rows) = payload
        .get("data")
        .and_then(|d| d.get("components"))
        .and_then(Value::as_array)
    {
        for row in rows {
            if let Some(comps) = row.get("components").and_then(Value::as_array) {
                for comp in comps {
                    if let (Some(k), Some(v)) = (
                        comp.get("custom_id").and_then(Value::as_str),
                        comp.get("value").and_then(Value::as_str),
                    ) {
                        fields.insert(k.to_string(), v.trim().to_string());
                    }
                }
            }
        }
    }
    fields
}

fn build_add_account_modal_payload(locale: Locale) -> Value {
    let title = match locale {
        Locale::En => "Link Silver Palace Account",
        Locale::Vi => "Liên kết tài khoản Silver Palace",
    };
    json!({
        "custom_id": "sp_modal:add_account",
        "title": title,
        "components": [
            { "type": 1, "components": [{ "type": 4, "custom_id": "nickname", "label": "Nickname", "style": 1, "required": true, "max_length": 64 }] },
            { "type": 1, "components": [{ "type": 4, "custom_id": "uid", "label": "UID (hoặc để trống nếu có roleId)", "style": 1, "required": false, "max_length": 64 }] },
            { "type": 1, "components": [{ "type": 4, "custom_id": "server", "label": "Server (ASIA / AMERICA / EUROPE)", "style": 1, "required": false, "value": "ASIA", "max_length": 32 }] },
            { "type": 1, "components": [{ "type": 4, "custom_id": "token", "label": "Auth JSON / Copy as fetch / Copy as cURL", "style": 2, "required": true, "max_length": 4000 }] }
        ]
    })
}

fn build_rename_account_modal_payload(locale: Locale, current_nickname: &str) -> Value {
    let (title, label) = match locale {
        Locale::En => ("Edit Account Nickname", "New Nickname"),
        Locale::Vi => ("Đổi tên hiển thị tài khoản", "Tên nhân vật mới"),
    };
    json!({
        "custom_id": "sp_modal:rename_account",
        "title": title,
        "components": [{
            "type": 1,
            "components": [{
                "type": 4,
                "custom_id": "nickname",
                "label": label,
                "style": 1,
                "required": true,
                "max_length": 64,
                "value": current_nickname
            }]
        }]
    })
}

fn build_stamina_set_modal_payload(
    locale: Locale,
    current: Option<u32>,
    threshold: Option<u32>,
) -> Value {
    let (title, lbl_curr, ph_curr, lbl_thresh, ph_thresh) = match locale {
        Locale::En => (
            "Sync Silver Palace Vitality",
            "Current Vitality (0 - 999)",
            "e.g. 171",
            "DM Alert Threshold (30 - 240, optional)",
            "220",
        ),
        Locale::Vi => (
            "Cập nhật Tinh Lực Silver Palace",
            "Tinh Lực hiện tại trong game (0 - 999)",
            "VD: 171",
            "Mốc nhắc DM (30 - 240, tùy chọn)",
            "220",
        ),
    };
    let mut curr_field = json!({
        "type": 4,
        "custom_id": "current",
        "label": lbl_curr,
        "placeholder": ph_curr,
        "style": 1,
        "required": true,
        "max_length": 4
    });
    if let Some(v) = current {
        curr_field["value"] = Value::String(v.to_string());
    }
    let mut thresh_field = json!({
        "type": 4,
        "custom_id": "alert_at",
        "label": lbl_thresh,
        "placeholder": ph_thresh,
        "style": 1,
        "required": false,
        "max_length": 4
    });
    if let Some(t) = threshold {
        thresh_field["value"] = Value::String(t.to_string());
    }
    json!({
        "custom_id": "sp_modal:stamina_set",
        "title": title,
        "components": [
            { "type": 1, "components": [curr_field] },
            { "type": 1, "components": [thresh_field] }
        ]
    })
}

fn next_stamina_threshold(current: u32) -> u32 {
    match current {
        180 => 200,
        200 => 220,
        220 => 240,
        240 => 180,
        _ => 220,
    }
}

#[derive(Clone)]
pub struct BotEngine {
    pub settings: Arc<Settings>,
    pub store: Store,
    pub cipher: TokenCipher,
    pub client: ElementaClient,
    pub collector: CodeCollector,
    pub discord: DiscordRest,
    cycle_lock: Arc<Mutex<()>>,
    cycle_pending: Arc<AtomicBool>,
}

impl BotEngine {
    pub fn new(
        settings: Arc<Settings>,
        store: Store,
        cipher: TokenCipher,
        client: ElementaClient,
        collector: CodeCollector,
        discord: DiscordRest,
    ) -> Self {
        Self {
            settings,
            store,
            cipher,
            client,
            collector,
            discord,
            cycle_lock: Arc::new(Mutex::new(())),
            cycle_pending: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Spawn a deduplicated background auto-redeem cycle without overlapping active runs.
    pub fn trigger_cycle_now(&self) {
        if self.cycle_pending.swap(true, Ordering::AcqRel) {
            return;
        }
        let eng = self.clone();
        tokio::spawn(async move {
            eng.run_auto_redeem_cycle().await;
        });
    }

    async fn build_reconnect_view(&self, user_id: u64, locale: Locale) -> Value {
        if let Ok(sess) = self
            .store
            .create_connect_session(
                user_id,
                String::new(),
                locale,
                self.settings.connect_token_ttl_seconds,
            )
            .await
        {
            let url = format!(
                "{}/connect?token={}",
                self.settings.public_base_url, sess.token
            );
            build_link_buttons(&url, locale, true)
        } else {
            build_link_buttons(&self.settings.public_base_url, locale, true)
        }
    }

    async fn sync_official_history(&self, account: &GameAccount) -> usize {
        let Ok(secret) = self.cipher.decrypt(&account.auth_token_encrypted) else {
            return 0;
        };
        let Ok(claimed) = self.client.fetch_redemption_history(account, &secret, 3).await else {
            return 0;
        };
        let mut count = 0usize;
        for code in claimed {
            if self
                .store
                .record_redemption(
                    account.id,
                    &code,
                    RedeemStatus::AlreadyRedeemed,
                    "Synced from official redemption history",
                )
                .await
                .is_ok()
            {
                count += 1;
            }
        }
        count
    }

    async fn is_blocked_non_admin(&self, user_id: u64) -> bool {
        !self.settings.is_admin(user_id) && self.store.is_user_blocked(user_id).await
    }

    async fn reject_if_blocked(
        &self,
        id: &str,
        token: &str,
        user_id: u64,
        locale: Locale,
    ) -> bool {
        if !self.is_blocked_non_admin(user_id).await {
            return false;
        }
        let msg = match locale {
            Locale::En => {
                "⛔ Your Discord account has been restricted from using this bot by an admin."
            }
            Locale::Vi => "⛔ Tài khoản Discord của bạn đã bị admin giới hạn quyền dùng bot.",
        };
        let _ = self.discord.respond_ephemeral_text(id, token, msg).await;
        true
    }

    pub async fn handle_account_connected(&self, user_id: u64, account: GameAccount) {
        if self.is_blocked_non_admin(user_id).await {
            return;
        }
        let user_settings = self.store.get_user_settings(user_id).await;
        let synced = self.sync_official_history(&account).await;
        let _ = self
            .store
            .touch_account_verified(account.id, true, Utc::now())
            .await;

        if user_settings.dm_notifications {
            let embed = build_account_connected_embed(&account, synced, user_settings.locale);
            if let Err(e) = self.discord.send_dm(user_id, embed, None).await {
                tracing::debug!("Could not send AccountConnected DM to {user_id}: {e}");
            }
        }

        if account.auto_redeem_enabled && account.is_valid && user_settings.auto_redeem {
            let _guard = self.cycle_lock.lock().await;
            self.redeem_single_account_auto(&account).await;
        }
    }

    async fn redeem_single_account_auto(&self, account: &GameAccount) {
        let unredeemed = self.store.get_unredeemed_codes_for_account(account.id).await;
        if unredeemed.is_empty() {
            return;
        }
        let user_settings = self.store.get_user_settings(account.discord_user_id).await;
        if !user_settings.auto_redeem {
            return;
        }

        let rewards_map: HashMap<String, String> = unredeemed
            .iter()
            .filter(|c| !c.rewards.is_empty())
            .map(|c| (c.code.clone(), c.rewards.clone()))
            .collect();
        let target_codes: Vec<String> = unredeemed.into_iter().map(|c| c.code).collect();

        let secret = match self.cipher.decrypt(&account.auth_token_encrypted) {
            Ok(s) => s,
            Err(_) => {
                let _ = self
                    .store
                    .touch_account_verified(account.id, false, Utc::now())
                    .await;
                if user_settings.dm_notifications {
                    let embed = build_auth_error_embed(account, user_settings.locale);
                    let comps = self
                        .build_reconnect_view(account.discord_user_id, user_settings.locale)
                        .await;
                    let _ = self
                        .discord
                        .send_dm(account.discord_user_id, embed, Some(comps))
                        .await;
                }
                return;
            }
        };

        let mut results = self
            .client
            .redeem_many(
                account,
                &secret,
                &target_codes,
                self.settings.redeem_delay_seconds,
            )
            .await;

        let now = Utc::now();
        let mut auth_expired = false;
        for r in &mut results {
            if r.status == RedeemStatus::Success && r.rewards.is_empty() {
                if let Some(rew) = rewards_map.get(&r.code) {
                    r.rewards = rew.clone();
                }
            }
            let _ = self
                .store
                .record_redemption(account.id, &r.code, r.status, &r.message)
                .await;
            match r.status {
                RedeemStatus::Expired => {
                    let _ = self
                        .store
                        .mark_code_expired_with_reason(&r.code, "Elementa portal: code expired")
                        .await;
                }
                RedeemStatus::InvalidCode => {
                    let _ = self
                        .store
                        .mark_code_expired_with_reason(&r.code, "Elementa portal: invalid code")
                        .await;
                }
                RedeemStatus::AuthExpired => {
                    auth_expired = true;
                }
                _ => {}
            }
        }

        if !results.is_empty() {
            let _ = self.store.touch_account_auto_redeem(account.id, now).await;
        }
        if auth_expired {
            let _ = self
                .store
                .touch_account_verified(account.id, false, now)
                .await;
        }

        if !user_settings.dm_notifications || results.is_empty() {
            return;
        }

        // HoyoBuddy-style anti-spam DM filter: only DM actionable outcomes.
        let dm_results: Vec<RedeemResult> = results
            .into_iter()
            .filter(|r| match r.status {
                RedeemStatus::Success
                | RedeemStatus::AuthExpired
                | RedeemStatus::CaptchaRequired => true,
                RedeemStatus::AlreadyRedeemed => user_settings.notify_on_already_redeemed,
                _ => false,
            })
            .collect();

        if dm_results.is_empty() {
            return;
        }

        let embed =
            build_redemption_results_embed(account, &dm_results, user_settings.locale, true);
        let comps = if auth_expired {
            Some(
                self.build_reconnect_view(account.discord_user_id, user_settings.locale)
                    .await,
            )
        } else {
            None
        };
        if let Err(e) = self
            .discord
            .send_dm(account.discord_user_id, embed, comps)
            .await
        {
            tracing::debug!(
                "Could not DM redemption results to user {}: {e}",
                account.discord_user_id
            );
        }
    }

    pub async fn dispatch_guild_alerts(&self) {
        let configs = self.store.list_enabled_guild_configs().await;
        for cfg in configs {
            let unannounced = self.store.get_unannounced_codes_for_guild(cfg.guild_id).await;
            if unannounced.is_empty() {
                continue;
            }
            let (embed, comps) = build_new_codes_alert_embed(&unannounced, cfg.locale);
            let content = cfg.role_id.map(|r| format!("<@&{r}>"));
            if self
                .discord
                .send_channel_message(
                    &cfg.channel_id.to_string(),
                    content,
                    vec![embed],
                    Some(comps),
                )
                .await
                .is_ok()
            {
                for c in &unannounced {
                    let _ = self.store.mark_code_announced(cfg.guild_id, &c.code).await;
                }
            }
        }
    }

    /// Run one locked cycle with bounded concurrency (up to 4 accounts in parallel;
    /// each individual account keeps strict REDEEM_DELAY_SECONDS spacing).
    pub async fn run_auto_redeem_cycle(&self) {
        let _guard = self.cycle_lock.lock().await;
        self.cycle_pending.store(false, Ordering::Release);
        self.dispatch_guild_alerts().await;

        let accounts = self.store.list_auto_redeem_accounts().await;
        if accounts.is_empty() {
            return;
        }

        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_AUTO_REDEEM_ACCOUNTS));
        let tasks = accounts.into_iter().map(|acc| {
            let sem = Arc::clone(&sem);
            async move {
                let Ok(_permit) = sem.acquire_owned().await else {
                    return;
                };
                self.redeem_single_account_auto(&acc).await;
            }
        });
        join_all(tasks).await;
    }

    pub async fn run_session_health_check(&self) {
        let accounts = self.store.list_auto_redeem_accounts().await;
        for acc in accounts {
            let user_settings = self.store.get_user_settings(acc.discord_user_id).await;
            let secret = match self.cipher.decrypt(&acc.auth_token_encrypted) {
                Ok(s) => s,
                Err(_) => {
                    let _ = self
                        .store
                        .touch_account_verified(acc.id, false, Utc::now())
                        .await;
                    continue;
                }
            };
            let (ok, detail) = self.client.verify_session(&acc, &secret).await;
            if ok {
                let _ = self
                    .store
                    .touch_account_verified(acc.id, true, Utc::now())
                    .await;
                continue;
            }
            let lower = detail.to_ascii_lowercase();
            let is_auth = lower.contains("authexpired")
                || lower.contains("auth")
                || lower.contains("401")
                || lower.contains("expired")
                || lower.contains("passport");
            if !is_auth {
                continue;
            }
            let _ = self
                .store
                .touch_account_verified(acc.id, false, Utc::now())
                .await;
            if user_settings.dm_notifications {
                let embed = build_auth_error_embed(&acc, user_settings.locale);
                let comps = self
                    .build_reconnect_view(acc.discord_user_id, user_settings.locale)
                    .await;
                let _ = self
                    .discord
                    .send_dm(acc.discord_user_id, embed, Some(comps))
                    .await;
            }
        }
    }

    /// Check active gift codes for expiry (deadline pruning, optional source sync,
    /// and live Elementa portal probing via a linked probe account) and remove dead codes.
    pub async fn run_code_expiry_check(
        &self,
        target_code: Option<&str>,
        sync_sources: bool,
    ) -> CodeCheckReport {
        let start_ts = Utc::now();
        let mut entries: Vec<CodeCheckEntry> = Vec::new();
        let mut removed_set: HashSet<String> = HashSet::new();

        // Step A: Prune codes past their expires_at deadline first.
        let target_norm = target_code.and_then(normalize_gift_code);
        if let Some(raw) = target_code {
            if target_norm.is_none() {
                entries.push(CodeCheckEntry {
                    code: raw.trim().to_ascii_uppercase(),
                    action: CodeCheckAction::Skipped,
                    reason: "Invalid gift code format".to_string(),
                    checked_at: start_ts,
                });
                return CodeCheckReport {
                    checked: 1,
                    removed: 0,
                    kept_active: 0,
                    skipped: 1,
                    checked_at: Utc::now(),
                    entries,
                };
            }
        }

        let time_pruned = self
            .store
            .prune_time_expired_codes()
            .await
            .unwrap_or_default();
        for code in time_pruned {
            let include = target_norm.as_deref().is_none_or(|t| t == code);
            if include {
                removed_set.insert(code.clone());
                entries.push(CodeCheckEntry {
                    code,
                    action: CodeCheckAction::RemovedExpired,
                    reason: "Past expires_at deadline".to_string(),
                    checked_at: start_ts,
                });
            }
        }

        // Step B: Optionally run collector so source expired markers and fresh codes update.
        if sync_sources {
            let _ = self.collector.collect().await;
        }

        // Step C: Build candidate list to probe on Elementa portal.
        let mut codes_to_probe: Vec<String> = Vec::new();
        if let Some(norm) = target_norm {
            if !removed_set.contains(&norm) {
                codes_to_probe.push(norm);
            }
        } else {
            let active_codes = self.store.list_codes(true, None).await;
            for c in active_codes {
                if !removed_set.contains(&c.code) {
                    codes_to_probe.push(c.code);
                }
            }
        }

        // Step D: Probe remaining codes sequentially on a valid linked account.
        if !codes_to_probe.is_empty() {
            let probe_opt = self
                .store
                .pick_probe_account(&self.settings.discord_admin_ids)
                .await;
            match probe_opt {
                None => {
                    let check_ts = Utc::now();
                    for code in codes_to_probe {
                        let stored_inactive = self
                            .store
                            .get_code(&code)
                            .await
                            .filter(|c| !c.is_active);
                        let reason = if let Some(inactive) = stored_inactive {
                            format!(
                                "Already inactive ({}) — no linked probe account",
                                inactive.expired_reason.as_deref().unwrap_or("expired")
                            )
                        } else {
                            "No linked valid auto-redeem account to probe Elementa portal"
                                .to_string()
                        };
                        entries.push(CodeCheckEntry {
                            code,
                            action: CodeCheckAction::Skipped,
                            reason,
                            checked_at: check_ts,
                        });
                    }
                }
                Some(acc) => match self.cipher.decrypt(&acc.auth_token_encrypted) {
                    Err(_) => {
                        let check_ts = Utc::now();
                        let _ = self
                            .store
                            .touch_account_verified(acc.id, false, check_ts)
                            .await;
                        for code in codes_to_probe {
                            entries.push(CodeCheckEntry {
                                code,
                                action: CodeCheckAction::Skipped,
                                reason: "Could not decrypt probe account credentials".to_string(),
                                checked_at: check_ts,
                            });
                        }
                    }
                    Ok(secret) => {
                        for (idx, code) in codes_to_probe.iter().enumerate() {
                            if idx > 0 && self.settings.redeem_delay_seconds > 0.0 {
                                tokio::time::sleep(Duration::from_secs_f64(
                                    self.settings.redeem_delay_seconds,
                                ))
                                .await;
                            }
                            let res = self.client.redeem_code(&acc, &secret, code).await;
                            let check_ts = Utc::now();
                            match res.status {
                                RedeemStatus::Expired => {
                                    let reason = "Elementa portal: code expired";
                                    let _ = self
                                        .store
                                        .mark_code_expired_with_reason(code, reason)
                                        .await;
                                    entries.push(CodeCheckEntry {
                                        code: code.clone(),
                                        action: CodeCheckAction::RemovedExpired,
                                        reason: reason.to_string(),
                                        checked_at: check_ts,
                                    });
                                }
                                RedeemStatus::InvalidCode => {
                                    let reason = "Elementa portal: invalid code";
                                    let _ = self
                                        .store
                                        .mark_code_expired_with_reason(code, reason)
                                        .await;
                                    entries.push(CodeCheckEntry {
                                        code: code.clone(),
                                        action: CodeCheckAction::RemovedInvalid,
                                        reason: reason.to_string(),
                                        checked_at: check_ts,
                                    });
                                }
                                RedeemStatus::Success => {
                                    let _ = self
                                        .store
                                        .record_redemption(
                                            acc.id,
                                            code,
                                            RedeemStatus::Success,
                                            &res.message,
                                        )
                                        .await;
                                    let _ = self.store.touch_code_checked(code, check_ts).await;
                                    let probe_settings =
                                        self.store.get_user_settings(acc.discord_user_id).await;
                                    if probe_settings.dm_notifications {
                                        let mut dm_res = res;
                                        if dm_res.rewards.is_empty() {
                                            if let Some(stored) = self.store.get_code(code).await {
                                                dm_res.rewards = stored.rewards;
                                            }
                                        }
                                        let dm_embed = build_redemption_results_embed(
                                            &acc,
                                            &[dm_res],
                                            probe_settings.locale,
                                            true,
                                        );
                                        let _ = self
                                            .discord
                                            .send_dm(acc.discord_user_id, dm_embed, None)
                                            .await;
                                    }
                                    entries.push(CodeCheckEntry {
                                        code: code.clone(),
                                        action: CodeCheckAction::KeptActive,
                                        reason: "Verified active (redeemed on probe account)"
                                            .to_string(),
                                        checked_at: check_ts,
                                    });
                                }
                                RedeemStatus::AlreadyRedeemed => {
                                    let _ = self.store.touch_code_checked(code, check_ts).await;
                                    entries.push(CodeCheckEntry {
                                        code: code.clone(),
                                        action: CodeCheckAction::KeptActive,
                                        reason:
                                            "Accepted by portal (already redeemed on probe account)"
                                                .to_string(),
                                        checked_at: check_ts,
                                    });
                                }
                                RedeemStatus::ConditionUnmet => {
                                    let _ = self.store.touch_code_checked(code, check_ts).await;
                                    entries.push(CodeCheckEntry {
                                        code: code.clone(),
                                        action: CodeCheckAction::KeptActive,
                                        reason:
                                            "Condition unmet on probe account — kept active"
                                                .to_string(),
                                        checked_at: check_ts,
                                    });
                                }
                                RedeemStatus::AuthExpired
                                | RedeemStatus::CaptchaRequired
                                | RedeemStatus::RateLimited
                                | RedeemStatus::ServerError
                                | RedeemStatus::UnknownError => {
                                    if res.status == RedeemStatus::AuthExpired {
                                        let _ = self
                                            .store
                                            .touch_account_verified(acc.id, false, check_ts)
                                            .await;
                                    }
                                    let detail = if res.message.trim().is_empty() {
                                        res.status.label(Locale::En).to_string()
                                    } else {
                                        res.message.clone()
                                    };
                                    let abort_reason =
                                        format!("Probe aborted ({:?}): {detail}", res.status);
                                    for remaining in &codes_to_probe[idx..] {
                                        entries.push(CodeCheckEntry {
                                            code: remaining.clone(),
                                            action: CodeCheckAction::Skipped,
                                            reason: abort_reason.clone(),
                                            checked_at: check_ts,
                                        });
                                    }
                                    break;
                                }
                            }
                        }
                    }
                },
            }
        }

        let checked = entries.len();
        let removed = entries
            .iter()
            .filter(|e| {
                matches!(
                    e.action,
                    CodeCheckAction::RemovedExpired | CodeCheckAction::RemovedInvalid
                )
            })
            .count();
        let kept_active = entries
            .iter()
            .filter(|e| e.action == CodeCheckAction::KeptActive)
            .count();
        let skipped = entries
            .iter()
            .filter(|e| e.action == CodeCheckAction::Skipped)
            .count();

        CodeCheckReport {
            checked,
            removed,
            kept_active,
            skipped,
            checked_at: Utc::now(),
            entries,
        }
    }

    /// Actively probe suspect-expired codes flagged by a single non-official source.
    /// Only removes a code if Elementa returns Expired (-14/-16) or InvalidCode (-13);
    /// keeps AlreadyRedeemed (-19) and ConditionUnmet (-15) active.
    pub async fn verify_suspect_expired_codes(&self, codes: Vec<String>) {
        let mut seen = HashSet::with_capacity(codes.len());
        let mut candidates = Vec::new();
        for raw in codes {
            if let Some(norm) = normalize_gift_code(&raw) {
                if seen.insert(norm.clone())
                    && self.store.get_code(&norm).await.is_some_and(|c| c.is_active)
                {
                    candidates.push(norm);
                }
            }
        }
        if candidates.is_empty() {
            return;
        }
        for code in candidates {
            let report = self.run_code_expiry_check(Some(&code), false).await;
            if report.removed > 0 {
                tracing::info!("Verified suspect code `{code}` as expired/invalid via Elementa.");
            } else if report.kept_active > 0 {
                tracing::info!(
                    "Suspect code `{code}` verified still active by Elementa; kept active."
                );
            }
        }
    }

    /// Pin or replace the single persistent LIVE auto-updating Vitality card in the user's DM.
    /// Deletes any previous LIVE card first so a user never ends up with duplicate LIVE cards.
    async fn pin_or_refresh_live_stamina_dm(
        &self,
        user_id: u64,
        locale: Locale,
    ) -> Result<(String, String), String> {
        let Some(mut tracker) = self.store.get_stamina(user_id).await else {
            return Err(match locale {
                Locale::En => "Set your current Vitality first via `/stamina current:120`.".to_string(),
                Locale::Vi => "Hãy nhập số Tinh Lực hiện tại trước bằng `/stamina current:120`.".to_string(),
            });
        };
        let old_live = match (
            tracker.live_channel_id.clone(),
            tracker.live_message_id.clone(),
        ) {
            (Some(c), Some(m)) if !c.is_empty() && !m.is_empty() => Some((c, m)),
            _ => None,
        };
        let now = Utc::now();
        let current = tracker.current_value(now);
        // Mark preview tracker as LIVE so the freshly posted DM card displays the LIVE badge immediately.
        tracker.live_channel_id = Some("_".to_string());
        tracker.live_message_id = Some("_".to_string());
        let default_acc = self.store.list_accounts(user_id).await.into_iter().next();
        let (embed, comps) =
            build_stamina_panel(Some(&tracker), default_acc.as_ref(), now, locale);
        let (ch_id, msg_id) = self
            .discord
            .send_dm_returning_ids(user_id, embed, Some(comps))
            .await?;
        let _ = self
            .store
            .set_stamina_live_message(
                user_id,
                Some(ch_id.clone()),
                Some(msg_id.clone()),
                Some(current),
            )
            .await;
        if let Some((old_ch, old_msg)) = old_live {
            if old_msg != msg_id {
                let disc = self.discord.clone();
                tokio::spawn(async move {
                    let _ = disc.delete_channel_message(&old_ch, &old_msg).await;
                });
            }
        }
        Ok((ch_id, msg_id))
    }

    /// Ensure at most ONE LIVE DM card exists when the user interacts with a stamina button/modal.
    /// - If clicked on a non-ephemeral DM message (e.g. a Threshold Alert DM), promotes that message
    ///   to be the sole LIVE DM card and returns any previous LIVE `(channel_id, message_id)` to delete.
    /// - Returns `(old_live_to_delete, is_live_dm_msg)`.
    async fn promote_dm_stamina_card_if_needed(
        &self,
        user_id: u64,
        dm_msg: Option<&(String, String)>,
    ) -> Option<(String, String)> {
        let (ch_id, msg_id) = dm_msg?;
        let tracker = self.store.get_stamina(user_id).await?;
        let now = Utc::now();
        let current = tracker.current_value(now);
        let old_live = match (
            tracker.live_channel_id.clone(),
            tracker.live_message_id.clone(),
        ) {
            (Some(c), Some(m)) if !c.is_empty() && !m.is_empty() && m != *msg_id => Some((c, m)),
            _ => None,
        };
        if tracker.live_message_id.as_deref() != Some(msg_id.as_str())
            || tracker.live_channel_id.as_deref() != Some(ch_id.as_str())
        {
            let _ = self
                .store
                .set_stamina_live_message(
                    user_id,
                    Some(ch_id.clone()),
                    Some(msg_id.clone()),
                    Some(current),
                )
                .await;
        } else {
            self.store
                .set_stamina_last_live_value_in_memory(user_id, current)
                .await;
        }
        old_live
    }

    /// Finish updating a stamina panel interaction: respond immediately, delete any superseded LIVE DM card,
    /// or sync the existing LIVE DM card in background when edited from an ephemeral panel.
    async fn finish_stamina_panel_update(
        &self,
        id: &str,
        token: &str,
        user_id: u64,
        payload: &Value,
        fallback_ephemeral_on_err: bool,
    ) {
        let dm_msg = extract_non_ephemeral_dm_msg(payload);
        let old_live_to_delete = self
            .promote_dm_stamina_card_if_needed(user_id, dm_msg.as_ref())
            .await;
        let (embed, comps) = self.render_stamina_panel_for_user(user_id).await;
        if self
            .discord
            .update_message_embed(id, token, embed.clone(), comps.clone())
            .await
            .is_err()
            && fallback_ephemeral_on_err
        {
            let _ = self
                .discord
                .respond_ephemeral_embed(id, token, embed, Some(comps))
                .await;
        }
        if let Some((old_ch, old_msg)) = old_live_to_delete {
            let disc = self.discord.clone();
            tokio::spawn(async move {
                let _ = disc.delete_channel_message(&old_ch, &old_msg).await;
            });
        } else if dm_msg.is_none() {
            let eng = self.clone();
            tokio::spawn(async move {
                eng.sync_live_stamina_card(user_id, None).await;
            });
        }
    }

    /// Synchronize a user's pinned LIVE DM card immediately after an interaction changes their Vitality.
    async fn sync_live_stamina_card(&self, user_id: u64, skip_message_id: Option<&str>) {
        let Some(tracker) = self.store.get_stamina(user_id).await else {
            return;
        };
        let (Some(ch_id), Some(msg_id)) = (
            tracker.live_channel_id.as_deref(),
            tracker.live_message_id.as_deref(),
        ) else {
            return;
        };
        let now = Utc::now();
        let current = tracker.current_value(now);
        if skip_message_id == Some(msg_id) {
            self.store
                .set_stamina_last_live_value_in_memory(user_id, current)
                .await;
            return;
        }
        let us = self.store.get_user_settings(user_id).await;
        let default_acc = self.store.list_accounts(user_id).await.into_iter().next();
        let (embed, comps) =
            build_stamina_panel(Some(&tracker), default_acc.as_ref(), now, us.locale);
        match self
            .discord
            .edit_channel_message(ch_id, msg_id, embed, Some(comps))
            .await
        {
            Ok(EditMessageOutcome::Updated) => {
                self.store
                    .set_stamina_last_live_value_in_memory(user_id, current)
                    .await;
            }
            Ok(EditMessageOutcome::NotFoundOrForbidden) => {
                let _ = self
                    .store
                    .set_stamina_live_message(user_id, None, None, None)
                    .await;
            }
            Err(e) => {
                tracing::debug!("Could not sync LIVE Vitality card for user {user_id}: {e}");
            }
        }
    }

    /// Periodic 60-second Vitality LIVE card updater + threshold DM alert dispatcher.
    /// - Edits pinned LIVE DM cards in-place whenever `current_value(now)` ticks (+1 every 6 min).
    /// - Sends a threshold DM ping once per sync when crossing `alert_threshold`.
    pub async fn run_stamina_alert_check(&self) {
        let now = Utc::now();

        // 1. Live DM card refresh pass (only edits when Vitality integer actually changed).
        let live_trackers = self.store.list_live_stamina_trackers().await;
        for tracker in live_trackers {
            let current = tracker.current_value(now);
            if tracker.last_live_value == Some(current) {
                continue;
            }
            let (Some(ch_id), Some(msg_id)) = (
                tracker.live_channel_id.as_deref(),
                tracker.live_message_id.as_deref(),
            ) else {
                continue;
            };
            let us = self.store.get_user_settings(tracker.discord_user_id).await;
            let default_acc = self
                .store
                .list_accounts(tracker.discord_user_id)
                .await
                .into_iter()
                .next();
            let (embed, comps) =
                build_stamina_panel(Some(&tracker), default_acc.as_ref(), now, us.locale);
            match self
                .discord
                .edit_channel_message(ch_id, msg_id, embed, Some(comps))
                .await
            {
                Ok(EditMessageOutcome::Updated) => {
                    self.store
                        .set_stamina_last_live_value_in_memory(tracker.discord_user_id, current)
                        .await;
                }
                Ok(EditMessageOutcome::NotFoundOrForbidden) => {
                    let _ = self
                        .store
                        .set_stamina_live_message(tracker.discord_user_id, None, None, None)
                        .await;
                }
                Err(e) => {
                    tracing::debug!(
                        "Could not refresh LIVE Vitality card for user {}: {e}",
                        tracker.discord_user_id
                    );
                }
            }
        }

        // 2. Threshold DM alert ping pass (fires once per sync cycle).
        let due = self.store.list_due_stamina_alerts(now).await;
        for tracker in due {
            let us = self.store.get_user_settings(tracker.discord_user_id).await;
            let default_acc = self
                .store
                .list_accounts(tracker.discord_user_id)
                .await
                .into_iter()
                .next();
            let (embed, comps) =
                build_stamina_alert_embed(&tracker, default_acc.as_ref(), now, us.locale);
            if let Err(e) = self
                .discord
                .send_dm(tracker.discord_user_id, embed, Some(comps))
                .await
            {
                tracing::debug!(
                    "Could not deliver Vitality alert DM to user {}: {e}",
                    tracker.discord_user_id
                );
            }
            let _ = self
                .store
                .mark_stamina_alerted(tracker.discord_user_id, tracker.synced_at)
                .await;
        }
    }

    /// Legit 12-day keep-alive DM reminder for Wispbyte Free Tier check-ins (admins only).
    pub async fn run_keepalive_reminder_check(&self) {
        let Some(ref url) = self.settings.keepalive_reminder_url else {
            return;
        };
        if self.settings.keepalive_reminder_days == 0 || self.settings.discord_admin_ids.is_empty()
        {
            return;
        }
        let now = Utc::now();
        let Some(last) = self.store.get_last_keepalive_sent_at().await else {
            let _ = self.store.set_last_keepalive_sent_at(now).await;
            return;
        };
        let threshold = ChronoDuration::days(self.settings.keepalive_reminder_days as i64);
        if now - last < threshold {
            return;
        }
        let mut sent_any = false;
        for &admin_id in &self.settings.discord_admin_ids {
            let us = self.store.get_user_settings(admin_id).await;
            let (embed, comps) = build_keepalive_reminder_embed(
                url,
                self.settings.keepalive_reminder_days,
                us.locale,
            );
            if self.discord.send_dm(admin_id, embed, Some(comps)).await.is_ok() {
                sent_any = true;
            }
        }
        if sent_any {
            let _ = self.store.set_last_keepalive_sent_at(now).await;
        }
    }

    async fn redeem_manual_for_user(
        &self,
        user_id: u64,
        explicit_codes: Option<Vec<String>>,
        account_uid: Option<&str>,
    ) -> Result<Vec<Value>, String> {
        let us = self.store.get_user_settings(user_id).await;
        if self.is_blocked_non_admin(user_id).await {
            return Err(match us.locale {
                Locale::En => {
                    "⛔ Your Discord account has been restricted from using this bot by an admin."
                        .to_string()
                }
                Locale::Vi => {
                    "⛔ Tài khoản Discord của bạn đã bị admin giới hạn quyền dùng bot.".to_string()
                }
            });
        }
        let accounts = if let Some(uid) = account_uid {
            match self.store.get_account_by_uid(user_id, uid).await {
                Some(a) => vec![a],
                None => {
                    return Err(match us.locale {
                        Locale::En => format!("No linked account found with UID `{uid}`."),
                        Locale::Vi => format!("Không tìm thấy tài khoản có UID `{uid}`."),
                    });
                }
            }
        } else {
            self.store.list_accounts(user_id).await
        };

        if accounts.is_empty() {
            return Err(match us.locale {
                Locale::En => {
                    "You have no linked accounts. Run `/accounts` or `/account connect` first."
                        .to_string()
                }
                Locale::Vi => {
                    "Bạn chưa liên kết tài khoản nào. Dùng `/accounts` hoặc `/account connect` trước nhé."
                        .to_string()
                }
            });
        }

        let valid: Vec<GameAccount> = accounts.into_iter().filter(|a| a.is_valid).collect();
        if valid.is_empty() {
            return Err(match us.locale {
                Locale::En => {
                    "All your linked accounts have expired sessions. Run `/accounts` to reconnect."
                        .to_string()
                }
                Locale::Vi => {
                    "Phiên đăng nhập các tài khoản đã hết hạn. Hãy chạy `/accounts` để kết nối lại."
                        .to_string()
                }
            });
        }

        let mut embeds = Vec::with_capacity(valid.len());
        for acc in valid {
            let codes: Vec<String> = match &explicit_codes {
                Some(c) => c.clone(),
                None => self
                    .store
                    .get_unredeemed_codes_for_account(acc.id)
                    .await
                    .into_iter()
                    .map(|g| g.code)
                    .collect(),
            };
            if codes.is_empty() {
                continue;
            }
            let Ok(secret) = self.cipher.decrypt(&acc.auth_token_encrypted) else {
                continue;
            };
            let results = self
                .client
                .redeem_many(&acc, &secret, &codes, self.settings.redeem_delay_seconds)
                .await;
            let now = Utc::now();
            for r in &results {
                let _ = self
                    .store
                    .record_redemption(acc.id, &r.code, r.status, &r.message)
                    .await;
                match r.status {
                    RedeemStatus::Expired => {
                        let _ = self
                            .store
                            .mark_code_expired_with_reason(&r.code, "Elementa portal: code expired")
                            .await;
                    }
                    RedeemStatus::InvalidCode => {
                        let _ = self
                            .store
                            .mark_code_expired_with_reason(&r.code, "Elementa portal: invalid code")
                            .await;
                    }
                    RedeemStatus::AuthExpired => {
                        let _ = self.store.touch_account_verified(acc.id, false, now).await;
                    }
                    _ => {}
                }
            }
            if !results.is_empty() {
                let _ = self.store.touch_account_auto_redeem(acc.id, now).await;
            }
            embeds.push(build_redemption_results_embed(
                &acc, &results, us.locale, false,
            ));
        }

        if embeds.is_empty() {
            return Err(match us.locale {
                Locale::En => {
                    "All active codes have already been redeemed for your account(s).".to_string()
                }
                Locale::Vi => {
                    "Toàn bộ code đang hoạt động đều đã được nhập cho tài khoản của bạn."
                        .to_string()
                }
            });
        }
        Ok(embeds)
    }

    async fn render_accounts_panel_for_user(&self, user_id: u64) -> (String, Value, Value) {
        let us = self.store.get_user_settings(user_id).await;
        let accounts = self.store.list_accounts(user_id).await;
        let last_poll = self.collector.last_poll_at().await;
        build_accounts_panel(&accounts, &us, last_poll)
    }

    async fn render_stamina_panel_for_user(&self, user_id: u64) -> (Value, Value) {
        let us = self.store.get_user_settings(user_id).await;
        let tracker = self.store.get_stamina(user_id).await;
        let default_acc = self.store.list_accounts(user_id).await.into_iter().next();
        build_stamina_panel(tracker.as_ref(), default_acc.as_ref(), Utc::now(), us.locale)
    }

    pub async fn handle_interaction(&self, payload: Value) {
        let itype = payload.get("type").and_then(Value::as_u64).unwrap_or(0);
        let id = payload.get("id").and_then(Value::as_str).unwrap_or("");
        let token = payload.get("token").and_then(Value::as_str).unwrap_or("");
        if id.is_empty() || token.is_empty() {
            return;
        }
        let (user_id, username) = interaction_user_id_and_name(&payload);
        let us = self.store.get_user_settings(user_id).await;

        match itype {
            // Slash Command
            2 => {
                let data = payload.get("data").cloned().unwrap_or(Value::Null);
                let cmd = data.get("name").and_then(Value::as_str).unwrap_or("");
                let opts = data
                    .get("options")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();

                match cmd {
                    "accounts" => {
                        if self.reject_if_blocked(id, token, user_id, us.locale).await {
                            return;
                        }
                        let (tip, embed, comps) = self.render_accounts_panel_for_user(user_id).await;
                        let _ = self
                            .discord
                            .respond_ephemeral_with_content_and_embed(
                                id,
                                token,
                                &tip,
                                embed,
                                Some(comps),
                            )
                            .await;
                    }
                    "account" => {
                        if self.reject_if_blocked(id, token, user_id, us.locale).await {
                            return;
                        }
                        let sub = opts
                            .first()
                            .and_then(|o| o.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let sub_opts = opts
                            .first()
                            .and_then(|o| o.get("options"))
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();

                        match sub {
                            "connect" => {
                                if let Ok(sess) = self
                                    .store
                                    .create_connect_session(
                                        user_id,
                                        username,
                                        us.locale,
                                        self.settings.connect_token_ttl_seconds,
                                    )
                                    .await
                                {
                                    let url = format!(
                                        "{}/connect?token={}",
                                        self.settings.public_base_url, sess.token
                                    );
                                    let embed = build_connect_portal_embed(
                                        &sess,
                                        self.settings.connect_token_ttl_seconds,
                                    );
                                    let comps = build_link_buttons(&url, us.locale, false);
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_embed(id, token, embed, Some(comps))
                                        .await;
                                }
                            }
                            "add" => {
                                let modal = build_add_account_modal_payload(us.locale);
                                let _ = self.discord.show_modal(id, token, modal).await;
                            }
                            "list" => {
                                let accs = self.store.list_accounts(user_id).await;
                                let embed = build_accounts_embed(&accs, us.locale);
                                let _ = self
                                    .discord
                                    .respond_ephemeral_embed(id, token, embed, None)
                                    .await;
                            }
                            "remove" => {
                                let uid = get_opt_str(&sub_opts, "uid").unwrap_or("");
                                if let Some(acc) =
                                    self.store.get_account_by_uid(user_id, uid).await
                                {
                                    let _ = self.store.delete_account(acc.id, user_id).await;
                                    let msg = match us.locale {
                                        Locale::En => {
                                            format!("Removed **{} ({})**.", acc.nickname, acc.uid)
                                        }
                                        Locale::Vi => format!(
                                            "Đã xóa tài khoản **{} ({})**.",
                                            acc.nickname, acc.uid
                                        ),
                                    };
                                    let _ =
                                        self.discord.respond_ephemeral_text(id, token, &msg).await;
                                } else {
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_text(
                                            id,
                                            token,
                                            &format!("UID `{uid}` not found."),
                                        )
                                        .await;
                                }
                            }
                            "toggle-auto" => {
                                let uid = get_opt_str(&sub_opts, "uid").unwrap_or("");
                                if let Some(acc) =
                                    self.store.get_account_by_uid(user_id, uid).await
                                {
                                    let next = get_opt_bool(&sub_opts, "enabled")
                                        .unwrap_or(!acc.auto_redeem_enabled);
                                    let _ = self
                                        .store
                                        .set_account_auto_redeem(acc.id, user_id, next)
                                        .await;
                                    let st = if next { "ON ✅" } else { "OFF ⏸️" };
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_text(
                                            id,
                                            token,
                                            &format!(
                                                "Auto-redeem for **{} ({})**: **{st}**",
                                                acc.nickname, acc.uid
                                            ),
                                        )
                                        .await;
                                } else {
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_text(
                                            id,
                                            token,
                                            &format!("UID `{uid}` not found."),
                                        )
                                        .await;
                                }
                            }
                            "verify" => {
                                let _ = self.discord.defer_ephemeral(id, token).await;
                                let uid_opt = get_opt_str(&sub_opts, "uid");
                                let target = match uid_opt {
                                    Some(u) => self.store.get_account_by_uid(user_id, u).await,
                                    None => {
                                        self.store.list_accounts(user_id).await.into_iter().next()
                                    }
                                };
                                let msg = match target {
                                    None => "No linked account found.".to_string(),
                                    Some(acc) => match self.cipher.decrypt(&acc.auth_token_encrypted)
                                    {
                                        Ok(sec) => {
                                            let (ok, detail) =
                                                self.client.verify_session(&acc, &sec).await;
                                            let _ = self
                                                .store
                                                .touch_account_verified(acc.id, ok, Utc::now())
                                                .await;
                                            if ok {
                                                format!(
                                                    "✅ **{} ({})**: {detail}",
                                                    acc.nickname, acc.uid
                                                )
                                            } else {
                                                format!(
                                                    "❌ **{} ({})**: {detail}",
                                                    acc.nickname, acc.uid
                                                )
                                            }
                                        }
                                        Err(_) => {
                                            "Could not decrypt stored credentials.".to_string()
                                        }
                                    },
                                };
                                let _ = self
                                    .discord
                                    .edit_original_embeds(token, Some(&msg), vec![])
                                    .await;
                            }
                            _ => {}
                        }
                    }
                    "redeem" => {
                        if self.reject_if_blocked(id, token, user_id, us.locale).await {
                            return;
                        }
                        let _ = self.discord.defer_ephemeral(id, token).await;
                        let explicit = get_opt_str(&opts, "codes").map(parse_codes_input);
                        let uid_opt = get_opt_str(&opts, "account_uid");
                        match self.redeem_manual_for_user(user_id, explicit, uid_opt).await {
                            Ok(embeds) => {
                                let _ = self
                                    .discord
                                    .edit_original_embeds(
                                        token,
                                        None,
                                        embeds.into_iter().take(10).collect(),
                                    )
                                    .await;
                            }
                            Err(msg) => {
                                let _ = self
                                    .discord
                                    .edit_original_embeds(token, Some(&msg), vec![])
                                    .await;
                            }
                        }
                    }
                    "history" => {
                        if self.reject_if_blocked(id, token, user_id, us.locale).await {
                            return;
                        }
                        let uid_opt = get_opt_str(&opts, "account_uid");
                        let limit = get_opt_u64(&opts, "limit").unwrap_or(15) as usize;
                        let target = match uid_opt {
                            Some(u) => self.store.get_account_by_uid(user_id, u).await,
                            None => self.store.list_accounts(user_id).await.into_iter().next(),
                        };
                        match target {
                            Some(acc) => {
                                let recs = self.store.get_redemption_history(acc.id, limit).await;
                                let embed = build_history_embed(&acc, &recs, us.locale);
                                let _ = self
                                    .discord
                                    .respond_ephemeral_embed(id, token, embed, None)
                                    .await;
                            }
                            None => {
                                let _ = self
                                    .discord
                                    .respond_ephemeral_text(id, token, "No linked account found.")
                                    .await;
                            }
                        }
                    }
                    "codes" => {
                        let sub = opts
                            .first()
                            .and_then(|o| o.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let sub_opts = opts
                            .first()
                            .and_then(|o| o.get("options"))
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        match sub {
                            "list" => {
                                let srv = get_opt_str(&sub_opts, "server");
                                let codes = self.store.list_codes(true, srv).await;
                                let embed = build_active_codes_embed(&codes, us.locale);
                                let _ = self
                                    .discord
                                    .respond_ephemeral_embed(id, token, embed, None)
                                    .await;
                            }
                            "add" => {
                                if !self.settings.is_admin(user_id) {
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_text(id, token, "Admin only.")
                                        .await;
                                    return;
                                }
                                let raw_code = get_opt_str(&sub_opts, "code").unwrap_or("");
                                let Some(norm) = normalize_gift_code(raw_code) else {
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_text(id, token, "Invalid code format.")
                                        .await;
                                    return;
                                };
                                let rewards =
                                    get_opt_str(&sub_opts, "rewards").unwrap_or("").to_string();
                                let scope =
                                    normalize_server_scope(get_opt_str(&sub_opts, "server_scope"));
                                let item = GiftCode {
                                    code: norm.clone(),
                                    rewards,
                                    source: "discord-admin".to_string(),
                                    server_scope: scope,
                                    is_active: true,
                                    discovered_at: Utc::now(),
                                    expires_at: None,
                                    verified: true,
                                    ..GiftCode::default()
                                };
                                let _ = self.store.upsert_code(item.clone(), true).await;
                                let _ = self
                                    .discord
                                    .respond_ephemeral_text(
                                        id,
                                        token,
                                        &format!(
                                            "✅ Added code **`{norm}`** — triggering auto-redeem!"
                                        ),
                                    )
                                    .await;
                                let collector = self.collector.clone();
                                tokio::spawn(async move {
                                    collector.dispatch_webhooks(&[item]).await;
                                });
                                self.trigger_cycle_now();
                            }
                            "sync" => {
                                if !self.settings.is_admin(user_id) {
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_text(id, token, "Admin only.")
                                        .await;
                                    return;
                                }
                                let _ = self.discord.defer_ephemeral(id, token).await;
                                let new_codes = self.collector.collect().await;
                                if !new_codes.is_empty() {
                                    self.trigger_cycle_now();
                                }
                                let msg = format!(
                                    "✅ Synced. Newly confirmed codes: **{}**.",
                                    new_codes.len()
                                );
                                let _ = self
                                    .discord
                                    .edit_original_embeds(token, Some(&msg), vec![])
                                    .await;
                            }
                            "check" => {
                                if !self.settings.is_admin(user_id) {
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_text(id, token, "Admin only.")
                                        .await;
                                    return;
                                }
                                let _ = self.discord.defer_ephemeral(id, token).await;
                                let code_opt = get_opt_str(&sub_opts, "code");
                                let report = self.run_code_expiry_check(code_opt, true).await;
                                let embed = build_code_check_report_embed(&report, us.locale);
                                let _ = self
                                    .discord
                                    .edit_original_embeds(token, None, vec![embed])
                                    .await;
                            }
                            "expire" => {
                                if !self.settings.is_admin(user_id) {
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_text(id, token, "Admin only.")
                                        .await;
                                    return;
                                }
                                let raw_code = get_opt_str(&sub_opts, "code").unwrap_or("");
                                let Some(norm) = normalize_gift_code(raw_code) else {
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_text(id, token, "Invalid code format.")
                                        .await;
                                    return;
                                };
                                let reason = get_opt_str(&sub_opts, "reason")
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .unwrap_or("Marked expired by Discord admin");
                                match self
                                    .store
                                    .mark_code_expired_with_reason(&norm, reason)
                                    .await
                                {
                                    Ok(true) => {
                                        let msg = match us.locale {
                                            Locale::En => format!(
                                                "⌛ Marked **`{norm}`** as expired and removed it from the active list ({reason})."
                                            ),
                                            Locale::Vi => format!(
                                                "⌛ Đã đánh dấu **`{norm}`** hết hạn và xóa khỏi danh sách hoạt động ({reason})."
                                            ),
                                        };
                                        let _ = self
                                            .discord
                                            .respond_ephemeral_text(id, token, &msg)
                                            .await;
                                    }
                                    Ok(false) => {
                                        let msg = match us.locale {
                                            Locale::En => format!(
                                                "Code **`{norm}`** was not found or is already inactive."
                                            ),
                                            Locale::Vi => format!(
                                                "Không tìm thấy code **`{norm}`** hoặc code đã hết hạn trước đó."
                                            ),
                                        };
                                        let _ = self
                                            .discord
                                            .respond_ephemeral_text(id, token, &msg)
                                            .await;
                                    }
                                    Err(e) => {
                                        let _ = self
                                            .discord
                                            .respond_ephemeral_text(id, token, &format!("❌ {e}"))
                                            .await;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    "settings" => {
                        if self.reject_if_blocked(id, token, user_id, us.locale).await {
                            return;
                        }
                        let (embed, comps) = build_settings_embed_and_components(&us);
                        let _ = self
                            .discord
                            .respond_ephemeral_embed(id, token, embed, Some(comps))
                            .await;
                    }
                    "stamina" => {
                        if self.reject_if_blocked(id, token, user_id, us.locale).await {
                            return;
                        }
                        let current_opt = get_opt_u64(&opts, "current").map(|v| v as u32);
                        let alert_at_opt = get_opt_u64(&opts, "alert_at").map(|v| v as u32);
                        let alert_opt = get_opt_bool(&opts, "alert");
                        let live_opt = get_opt_bool(&opts, "live");
                        let in_dm = payload.get("guild_id").is_none();
                        let mut changed = false;

                        if let Some(curr) = current_opt {
                            if let Err(e) = self
                                .store
                                .set_stamina(user_id, curr, alert_at_opt, alert_opt)
                                .await
                            {
                                let _ = self
                                    .discord
                                    .respond_ephemeral_text(id, token, &format!("❌ {e}"))
                                    .await;
                                return;
                            }
                            changed = true;
                        } else if alert_at_opt.is_some() || alert_opt.is_some() {
                            if let Err(e) = self
                                .store
                                .update_stamina_prefs(user_id, alert_at_opt, alert_opt)
                                .await
                            {
                                let _ = self
                                    .discord
                                    .respond_ephemeral_text(id, token, &format!("❌ {e}"))
                                    .await;
                                return;
                            }
                            changed = true;
                        }

                        let has_live_now = self
                            .store
                            .get_stamina(user_id)
                            .await
                            .is_some_and(|t| t.has_live_card());
                        let should_pin_live = live_opt == Some(true)
                            || (in_dm && current_opt.is_some() && !has_live_now && live_opt != Some(false));

                        if live_opt == Some(false) && has_live_now {
                            let _ = self
                                .store
                                .set_stamina_live_message(user_id, None, None, None)
                                .await;
                        } else if should_pin_live {
                            match self.pin_or_refresh_live_stamina_dm(user_id, us.locale).await {
                                Ok((ch_id, msg_id)) => {
                                    let link = format!("https://discord.com/channels/@me/{ch_id}/{msg_id}");
                                    let msg = match us.locale {
                                        Locale::En => format!(
                                            "📡 Pinned a **LIVE Vitality card** in your DM (auto-updates every +1 / 6 min): {link}"
                                        ),
                                        Locale::Vi => format!(
                                            "📡 Đã ghim **bảng Tinh Lực LIVE** trong DM (tự nhảy số mỗi +1 / 6 phút): {link}"
                                        ),
                                    };
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_text(id, token, &msg)
                                        .await;
                                    return;
                                }
                                Err(err) if live_opt == Some(true) => {
                                    let msg = match us.locale {
                                        Locale::En => format!(
                                            "❌ Could not send LIVE DM card ({err}). Make sure DMs from server members are enabled."
                                        ),
                                        Locale::Vi => format!(
                                            "❌ Không gửi được bảng LIVE qua DM ({err}). Hãy bật Tin nhắn trực tiếp trong Quyền riêng tư server chung với bot."
                                        ),
                                    };
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_text(id, token, &msg)
                                        .await;
                                    return;
                                }
                                Err(_) => {}
                            }
                        }

                        let (embed, comps) = self.render_stamina_panel_for_user(user_id).await;
                        let _ = self
                            .discord
                            .respond_ephemeral_embed(id, token, embed, Some(comps))
                            .await;
                        if changed {
                            let eng = self.clone();
                            tokio::spawn(async move {
                                eng.sync_live_stamina_card(user_id, None).await;
                            });
                        }
                    }
                    "notify-channel" => {
                        let Some(guild_id) = payload
                            .get("guild_id")
                            .and_then(Value::as_str)
                            .and_then(|s| s.parse::<u64>().ok())
                        else {
                            let _ = self
                                .discord
                                .respond_ephemeral_text(id, token, "Use this inside a server.")
                                .await;
                            return;
                        };
                        if !is_guild_admin(&payload) && !self.settings.is_admin(user_id) {
                            let _ = self
                                .discord
                                .respond_ephemeral_text(id, token, "Manage Server / Admin required.")
                                .await;
                            return;
                        }
                        let sub = opts
                            .first()
                            .and_then(|o| o.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let sub_opts = opts
                            .first()
                            .and_then(|o| o.get("options"))
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        if sub == "set" {
                            if let Some(ch_id) = get_opt_u64(&sub_opts, "channel") {
                                let role_id = get_opt_u64(&sub_opts, "role");
                                let loc = get_opt_str(&sub_opts, "locale")
                                    .map(Locale::from_str_lossy)
                                    .unwrap_or(us.locale);
                                let _ = self
                                    .store
                                    .upsert_guild_config(GuildConfig {
                                        guild_id,
                                        channel_id: ch_id,
                                        role_id,
                                        enabled: true,
                                        locale: loc,
                                        updated_at: Utc::now(),
                                    })
                                    .await;
                                let _ = self
                                    .discord
                                    .respond_ephemeral_text(
                                        id,
                                        token,
                                        &format!(
                                            "✅ Code alerts enabled in <#{ch_id}> (`{}`).",
                                            loc.as_str()
                                        ),
                                    )
                                    .await;
                            }
                        } else if sub == "disable" {
                            let _ = self.store.delete_guild_config(guild_id).await;
                            let _ = self
                                .discord
                                .respond_ephemeral_text(id, token, "Disabled server code alerts.")
                                .await;
                        }
                    }
                    "status" => {
                        let active = self.store.list_codes(true, None).await;
                        let states = self.store.list_source_watch_states().await;
                        let dash = format!("{}/dashboard", self.settings.public_base_url);
                        let embed = build_status_embed(
                            &self.settings.redeem_mode,
                            active.len(),
                            &dash,
                            &states,
                            us.locale,
                        );
                        let _ = self
                            .discord
                            .respond_ephemeral_embed(id, token, embed, None)
                            .await;
                    }
                    "sources" => {
                        if !self.settings.is_admin(user_id) {
                            let _ = self
                                .discord
                                .respond_ephemeral_text(id, token, "Admin only.")
                                .await;
                            return;
                        }
                        let sub = opts
                            .first()
                            .and_then(|o| o.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let sub_opts = opts
                            .first()
                            .and_then(|o| o.get("options"))
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        match sub {
                            "list" => {
                                let states = self.store.list_source_watch_states().await;
                                let custom = self.store.list_custom_sources(false).await;
                                let embed = build_sources_embed(
                                    &states,
                                    &custom,
                                    &self.settings.x_watch.handles,
                                    us.locale,
                                );
                                let _ = self
                                    .discord
                                    .respond_ephemeral_embed(id, token, embed, None)
                                    .await;
                            }
                            "add" => {
                                let raw_url = get_opt_str(&sub_opts, "url").unwrap_or("");
                                let raw_kind = get_opt_str(&sub_opts, "kind").unwrap_or("webpage");
                                let (norm_url, norm_kind) =
                                    match normalize_custom_source_input(raw_url, raw_kind) {
                                        Ok(pair) => pair,
                                        Err(err_msg) => {
                                            let _ = self
                                                .discord
                                                .respond_ephemeral_text(id, token, &err_msg)
                                                .await;
                                            return;
                                        }
                                    };
                                let default_label = if norm_kind == "x" {
                                    norm_url
                                        .rsplit('/')
                                        .next()
                                        .map_or_else(|| "x".to_string(), |h| format!("@{h}"))
                                } else {
                                    "custom".to_string()
                                };
                                let label = get_opt_str(&sub_opts, "label")
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map_or(default_label, str::to_string);
                                if let Ok(src) = self
                                    .store
                                    .add_custom_source(norm_url, norm_kind, label)
                                    .await
                                {
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_text(
                                            id,
                                            token,
                                            &format!(
                                                "✅ Added source `#{} [{}]`: {}",
                                                src.id, src.kind, src.url
                                            ),
                                        )
                                        .await;
                                }
                            }
                            "remove" => {
                                let sid = get_opt_u64(&sub_opts, "source_id").unwrap_or(0);
                                let ok = self.store.delete_custom_source(sid).await.unwrap_or(false);
                                let msg = if ok {
                                    format!("Removed source `#{sid}`.")
                                } else {
                                    format!("Source `#{sid}` not found.")
                                };
                                let _ = self.discord.respond_ephemeral_text(id, token, &msg).await;
                            }
                            _ => {}
                        }
                    }
                    "admin" => {
                        if !self.settings.is_admin(user_id) {
                            let _ = self
                                .discord
                                .respond_ephemeral_text(id, token, "Admin only.")
                                .await;
                            return;
                        }
                        let sub = opts
                            .first()
                            .and_then(|o| o.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let sub_opts = opts
                            .first()
                            .and_then(|o| o.get("options"))
                            .and_then(Value::as_array)
                            .cloned()
                            .unwrap_or_default();
                        match sub {
                            "users" => {
                                let page = get_opt_u64(&sub_opts, "page").unwrap_or(1) as usize;
                                let accounts = self.store.list_all_accounts().await;
                                let blocked = self.store.list_blocked_users().await;
                                let (embed, comps) = build_admin_users_embed_and_components(
                                    &accounts, &blocked, page, us.locale,
                                );
                                let _ = self
                                    .discord
                                    .respond_ephemeral_embed(id, token, embed, Some(comps))
                                    .await;
                            }
                            "add" => {
                                let Some(target_user_id) =
                                    get_opt_u64(&sub_opts, "user").filter(|&u| u > 0)
                                else {
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_text(id, token, "❌ Invalid target user.")
                                        .await;
                                    return;
                                };
                                let was_blocked =
                                    self.store.unblock_user(target_user_id).await.unwrap_or(false);
                                let target_name = get_resolved_username(&payload, target_user_id);
                                let raw_tok_opt = get_opt_str(&sub_opts, "token")
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty());

                                if let Some(raw_tok) = raw_tok_opt {
                                    let parsed = match extract_credentials_from_capture(raw_tok) {
                                        Ok(p) => p,
                                        Err(e) => {
                                            let _ = self
                                                .discord
                                                .respond_ephemeral_text(id, token, &format!("❌ {e}"))
                                                .await;
                                            return;
                                        }
                                    };
                                    let uid = get_opt_str(&sub_opts, "uid")
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                        .map(str::to_string)
                                        .or_else(|| parsed.role_id.clone())
                                        .unwrap_or_default();
                                    if uid.is_empty() {
                                        let msg = match us.locale {
                                            Locale::En => "❌ Missing UID (provide `uid` or JSON containing `roleId`).",
                                            Locale::Vi => "❌ Thiếu UID (hãy điền `uid` hoặc dùng JSON có chứa `roleId`).",
                                        };
                                        let _ = self
                                            .discord
                                            .respond_ephemeral_text(id, token, msg)
                                            .await;
                                        return;
                                    }
                                    let nick = get_opt_str(&sub_opts, "nickname")
                                        .map(str::trim)
                                        .filter(|s| !s.is_empty())
                                        .map(str::to_string)
                                        .unwrap_or(target_name);
                                    let server = normalize_server(
                                        get_opt_str(&sub_opts, "server").unwrap_or("ASIA"),
                                    );
                                    let enc = match self.cipher.encrypt(&parsed.to_canonical_json()) {
                                        Ok(e) => e,
                                        Err(e) => {
                                            let _ = self
                                                .discord
                                                .respond_ephemeral_text(id, token, &format!("❌ {e}"))
                                                .await;
                                            return;
                                        }
                                    };
                                    match self
                                        .store
                                        .add_account(
                                            target_user_id,
                                            uid,
                                            nick,
                                            server,
                                            None,
                                            enc,
                                            true,
                                            true,
                                        )
                                        .await
                                    {
                                        Ok(saved) => {
                                            let unblock_note = match (was_blocked, us.locale) {
                                                (true, Locale::En) => " (unblocked)",
                                                (true, Locale::Vi) => " (đã gỡ chặn)",
                                                (false, _) => "",
                                            };
                                            let msg = match us.locale {
                                                Locale::En => format!(
                                                    "✅ Linked **{} ({})** on `{}` for <@{target_user_id}>{unblock_note}.",
                                                    saved.nickname, saved.uid, saved.server
                                                ),
                                                Locale::Vi => format!(
                                                    "✅ Đã liên kết **{} ({})** (`{}`) cho <@{target_user_id}>{unblock_note}.",
                                                    saved.nickname, saved.uid, saved.server
                                                ),
                                            };
                                            let _ = self
                                                .discord
                                                .respond_ephemeral_text(id, token, &msg)
                                                .await;
                                            let eng = self.clone();
                                            tokio::spawn(async move {
                                                eng.handle_account_connected(target_user_id, saved)
                                                    .await;
                                            });
                                        }
                                        Err(e) => {
                                            let _ = self
                                                .discord
                                                .respond_ephemeral_text(id, token, &format!("❌ {e}"))
                                                .await;
                                        }
                                    }
                                } else {
                                    let target_locale =
                                        self.store.get_user_settings(target_user_id).await.locale;
                                    let send_dm = get_opt_bool(&sub_opts, "send_dm").unwrap_or(false);
                                    match self
                                        .store
                                        .create_connect_session(
                                            target_user_id,
                                            target_name,
                                            target_locale,
                                            self.settings.connect_token_ttl_seconds,
                                        )
                                        .await
                                    {
                                        Ok(sess) => {
                                            let url = format!(
                                                "{}/connect?token={}",
                                                self.settings.public_base_url, sess.token
                                            );
                                            let ttl_min =
                                                self.settings.connect_token_ttl_seconds / 60;
                                            let dm_note = if send_dm {
                                                let dm_embed = build_connect_portal_embed(
                                                    &sess,
                                                    self.settings.connect_token_ttl_seconds,
                                                );
                                                let dm_comps =
                                                    build_link_buttons(&url, target_locale, false);
                                                match self
                                                    .discord
                                                    .send_dm(
                                                        target_user_id,
                                                        dm_embed,
                                                        Some(dm_comps),
                                                    )
                                                    .await
                                                {
                                                    Ok(()) => match us.locale {
                                                        Locale::En => "\n📩 DM sent to user.",
                                                        Locale::Vi => {
                                                            "\n📩 Đã gửi link qua DM cho người dùng."
                                                        }
                                                    },
                                                    Err(_) => match us.locale {
                                                        Locale::En => {
                                                            "\n⚠️ Could not send DM (user may have DMs closed)."
                                                        }
                                                        Locale::Vi => {
                                                            "\n⚠️ Không thể gửi DM (người dùng có thể đang khóa DM)."
                                                        }
                                                    },
                                                }
                                            } else {
                                                ""
                                            };
                                            let unblock_note = match (was_blocked, us.locale) {
                                                (true, Locale::En) => {
                                                    "\n🔓 User was removed from the block list."
                                                }
                                                (true, Locale::Vi) => {
                                                    "\n🔓 Đã gỡ chặn người dùng này."
                                                }
                                                (false, _) => "",
                                            };
                                            let (title, desc) = match us.locale {
                                                Locale::En => (
                                                    "🔗 Connect Link Created",
                                                    format!(
                                                        "One-time Connect Portal link for <@{target_user_id}> (expires in **{ttl_min} min**):{unblock_note}{dm_note}\n\n{url}"
                                                    ),
                                                ),
                                                Locale::Vi => (
                                                    "🔗 Đã tạo link kết nối",
                                                    format!(
                                                        "Link Connect Portal dùng 1 lần cho <@{target_user_id}> (hết hạn sau **{ttl_min} phút**):{unblock_note}{dm_note}\n\n{url}"
                                                    ),
                                                ),
                                            };
                                            let embed = json!({
                                                "title": title,
                                                "description": desc,
                                                "color": 0x5865F2,
                                                "timestamp": Utc::now().to_rfc3339(),
                                            });
                                            let comps = build_link_buttons(&url, us.locale, false);
                                            let _ = self
                                                .discord
                                                .respond_ephemeral_embed(
                                                    id,
                                                    token,
                                                    embed,
                                                    Some(comps),
                                                )
                                                .await;
                                        }
                                        Err(e) => {
                                            let _ = self
                                                .discord
                                                .respond_ephemeral_text(id, token, &format!("❌ {e}"))
                                                .await;
                                        }
                                    }
                                }
                            }
                            "remove" => {
                                let Some(target_user_id) =
                                    get_opt_u64(&sub_opts, "user").filter(|&u| u > 0)
                                else {
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_text(id, token, "❌ Invalid target user.")
                                        .await;
                                    return;
                                };
                                let uid_opt = get_opt_str(&sub_opts, "uid")
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty());
                                let should_block = get_opt_bool(&sub_opts, "block").unwrap_or(false);
                                if should_block && self.settings.is_admin(target_user_id) {
                                    let msg = match us.locale {
                                        Locale::En => "❌ Cannot block an admin user.",
                                        Locale::Vi => "❌ Không thể chặn tài khoản admin.",
                                    };
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_text(id, token, msg)
                                        .await;
                                    return;
                                }

                                let removal_line = if let Some(uid) = uid_opt {
                                    match self.store.get_account_by_uid(target_user_id, uid).await {
                                        Some(acc) => {
                                            match self
                                                .store
                                                .delete_account(acc.id, target_user_id)
                                                .await
                                            {
                                                Ok(true) => match us.locale {
                                                    Locale::En => format!(
                                                        "🗑️ Removed **{} ({})** for <@{target_user_id}>.",
                                                        acc.nickname, acc.uid
                                                    ),
                                                    Locale::Vi => format!(
                                                        "🗑️ Đã xóa tài khoản **{} ({})** của <@{target_user_id}>.",
                                                        acc.nickname, acc.uid
                                                    ),
                                                },
                                                Ok(false) => match us.locale {
                                                    Locale::En => format!(
                                                        "UID `{uid}` not found for <@{target_user_id}>."
                                                    ),
                                                    Locale::Vi => format!(
                                                        "Không tìm thấy UID `{uid}` của <@{target_user_id}>."
                                                    ),
                                                },
                                                Err(e) => format!("❌ {e}"),
                                            }
                                        }
                                        None => match us.locale {
                                            Locale::En => format!(
                                                "UID `{uid}` not found for <@{target_user_id}>."
                                            ),
                                            Locale::Vi => format!(
                                                "Không tìm thấy UID `{uid}` của <@{target_user_id}>."
                                            ),
                                        },
                                    }
                                } else {
                                    match self
                                        .store
                                        .delete_all_accounts_for_user(target_user_id)
                                        .await
                                    {
                                        Ok(count) => match us.locale {
                                            Locale::En => format!(
                                                "🗑️ Removed **{count}** account(s) (and history/open links) for <@{target_user_id}>."
                                            ),
                                            Locale::Vi => format!(
                                                "🗑️ Đã xóa **{count}** tài khoản (kèm lịch sử & link đang mở) của <@{target_user_id}>."
                                            ),
                                        },
                                        Err(e) => format!("❌ {e}"),
                                    }
                                };

                                let block_line = if should_block {
                                    match self.store.block_user(target_user_id).await {
                                        Ok(true) => match us.locale {
                                            Locale::En => "\n⛔ User added to block list.",
                                            Locale::Vi => "\n⛔ Đã thêm người dùng vào danh sách chặn.",
                                        },
                                        Ok(false) => match us.locale {
                                            Locale::En => "\n⛔ User was already blocked.",
                                            Locale::Vi => "\n⛔ Người dùng đã nằm trong danh sách chặn từ trước.",
                                        },
                                        Err(e) => {
                                            let _ = self
                                                .discord
                                                .respond_ephemeral_text(
                                                    id,
                                                    token,
                                                    &format!("{removal_line}\n❌ {e}"),
                                                )
                                                .await;
                                            return;
                                        }
                                    }
                                } else {
                                    ""
                                };

                                let _ = self
                                    .discord
                                    .respond_ephemeral_text(
                                        id,
                                        token,
                                        &format!("{removal_line}{block_line}"),
                                    )
                                    .await;
                            }
                            "unblock" => {
                                let Some(target_user_id) =
                                    get_opt_u64(&sub_opts, "user").filter(|&u| u > 0)
                                else {
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_text(id, token, "❌ Invalid target user.")
                                        .await;
                                    return;
                                };
                                match self.store.unblock_user(target_user_id).await {
                                    Ok(true) => {
                                        let msg = match us.locale {
                                            Locale::En => {
                                                format!("🔓 Unblocked <@{target_user_id}>.")
                                            }
                                            Locale::Vi => {
                                                format!("🔓 Đã gỡ chặn <@{target_user_id}>.")
                                            }
                                        };
                                        let _ = self
                                            .discord
                                            .respond_ephemeral_text(id, token, &msg)
                                            .await;
                                    }
                                    Ok(false) => {
                                        let msg = match us.locale {
                                            Locale::En => {
                                                format!("<@{target_user_id}> is not blocked.")
                                            }
                                            Locale::Vi => {
                                                format!("<@{target_user_id}> không nằm trong danh sách chặn.")
                                            }
                                        };
                                        let _ = self
                                            .discord
                                            .respond_ephemeral_text(id, token, &msg)
                                            .await;
                                    }
                                    Err(e) => {
                                        let _ = self
                                            .discord
                                            .respond_ephemeral_text(id, token, &format!("❌ {e}"))
                                            .await;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            // Message Components (Buttons + String Select Menu)
            3 => {
                let cid = payload
                    .get("data")
                    .and_then(|d| d.get("custom_id"))
                    .and_then(Value::as_str)
                    .unwrap_or("");

                if (cid.starts_with("sp_acc:")
                    || cid.starts_with("sp_stam:")
                    || cid == "sp_buddy:new_code_redeem_now"
                    || cid.starts_with("sp_settings:"))
                    && self.reject_if_blocked(id, token, user_id, us.locale).await
                {
                    return;
                }

                match cid {
                    "sp_acc:select" => {
                        let selected_id = payload
                            .get("data")
                            .and_then(|d| d.get("values"))
                            .and_then(Value::as_array)
                            .and_then(|arr| arr.first())
                            .and_then(Value::as_str)
                            .and_then(|s| s.parse::<u64>().ok());
                        if let Some(acc_id) = selected_id {
                            let _ = self.store.set_default_account(user_id, acc_id).await;
                        }
                        let (tip, embed, comps) =
                            self.render_accounts_panel_for_user(user_id).await;
                        let _ = self
                            .discord
                            .update_message_with_content_and_embed(id, token, &tip, embed, comps)
                            .await;
                    }
                    "sp_acc:add" => {
                        if let Ok(sess) = self
                            .store
                            .create_connect_session(
                                user_id,
                                username,
                                us.locale,
                                self.settings.connect_token_ttl_seconds,
                            )
                            .await
                        {
                            let url = format!(
                                "{}/connect?token={}",
                                self.settings.public_base_url, sess.token
                            );
                            let (embed, comps) = build_add_account_chooser(
                                &url,
                                &sess,
                                self.settings.connect_token_ttl_seconds,
                            );
                            let _ = self
                                .discord
                                .respond_ephemeral_embed(id, token, embed, Some(comps))
                                .await;
                        }
                    }
                    "sp_acc:manual_modal" => {
                        let modal = build_add_account_modal_payload(us.locale);
                        let _ = self.discord.show_modal(id, token, modal).await;
                    }
                    "sp_acc:rename" => {
                        let accounts = self.store.list_accounts(user_id).await;
                        if let Some(selected) = accounts.first() {
                            let modal =
                                build_rename_account_modal_payload(us.locale, &selected.nickname);
                            let _ = self.discord.show_modal(id, token, modal).await;
                        } else {
                            let msg = match us.locale {
                                Locale::En => "No linked account to rename.",
                                Locale::Vi => "Không có tài khoản nào để đổi tên.",
                            };
                            let _ = self.discord.respond_ephemeral_text(id, token, msg).await;
                        }
                    }
                    "sp_acc:delete" => {
                        let accounts = self.store.list_accounts(user_id).await;
                        if let Some(selected) = accounts.first() {
                            let _ = self.store.delete_account(selected.id, user_id).await;
                        }
                        let (tip, embed, comps) =
                            self.render_accounts_panel_for_user(user_id).await;
                        let _ = self
                            .discord
                            .update_message_with_content_and_embed(id, token, &tip, embed, comps)
                            .await;
                    }
                    "sp_acc:settings" => {
                        let (embed, comps) = build_settings_embed_and_components(&us);
                        let _ = self
                            .discord
                            .respond_ephemeral_embed(id, token, embed, Some(comps))
                            .await;
                    }
                    "sp_acc:stamina" => {
                        let (embed, comps) = self.render_stamina_panel_for_user(user_id).await;
                        let _ = self
                            .discord
                            .respond_ephemeral_embed(id, token, embed, Some(comps))
                            .await;
                    }
                    "sp_acc:redeem" => {
                        let _ = self.discord.defer_ephemeral(id, token).await;
                        let selected_uid = self
                            .store
                            .list_accounts(user_id)
                            .await
                            .into_iter()
                            .next()
                            .map(|a| a.uid);
                        match self
                            .redeem_manual_for_user(user_id, None, selected_uid.as_deref())
                            .await
                        {
                            Ok(embeds) => {
                                let _ = self
                                    .discord
                                    .edit_original_embeds(
                                        token,
                                        None,
                                        embeds.into_iter().take(10).collect(),
                                    )
                                    .await;
                            }
                            Err(msg) => {
                                let _ = self
                                    .discord
                                    .edit_original_embeds(token, Some(&msg), vec![])
                                    .await;
                            }
                        }
                    }
                    "sp_acc:verify" => {
                        let _ = self.discord.defer_ephemeral(id, token).await;
                        let target = self.store.list_accounts(user_id).await.into_iter().next();
                        let msg = match target {
                            None => match us.locale {
                                Locale::En => "No linked account found.".to_string(),
                                Locale::Vi => "Không tìm thấy tài khoản nào.".to_string(),
                            },
                            Some(acc) => match self.cipher.decrypt(&acc.auth_token_encrypted) {
                                Ok(sec) => {
                                    let (ok, detail) =
                                        self.client.verify_session(&acc, &sec).await;
                                    let _ = self
                                        .store
                                        .touch_account_verified(acc.id, ok, Utc::now())
                                        .await;
                                    if ok {
                                        format!("✅ **{} ({})**: {detail}", acc.nickname, acc.uid)
                                    } else {
                                        format!("❌ **{} ({})**: {detail}", acc.nickname, acc.uid)
                                    }
                                }
                                Err(_) => "Could not decrypt stored credentials.".to_string(),
                            },
                        };
                        let _ = self
                            .discord
                            .edit_original_embeds(token, Some(&msg), vec![])
                            .await;
                    }
                    "sp_buddy:new_code_redeem_now" => {
                        let _ = self.discord.defer_ephemeral(id, token).await;
                        match self.redeem_manual_for_user(user_id, None, None).await {
                            Ok(embeds) => {
                                let _ = self
                                    .discord
                                    .edit_original_embeds(
                                        token,
                                        None,
                                        embeds.into_iter().take(10).collect(),
                                    )
                                    .await;
                            }
                            Err(msg) => {
                                let _ = self
                                    .discord
                                    .edit_original_embeds(token, Some(&msg), vec![])
                                    .await;
                            }
                        }
                    }
                    "sp_stam:modal" => {
                        let existing = self.store.get_stamina(user_id).await;
                        let now = Utc::now();
                        let curr_prefill = existing.as_ref().map(|t| t.current_value(now));
                        let thresh_prefill = existing.as_ref().map(|t| t.alert_threshold);
                        let modal = build_stamina_set_modal_payload(
                            us.locale,
                            curr_prefill,
                            thresh_prefill,
                        );
                        let _ = self.discord.show_modal(id, token, modal).await;
                    }
                    "sp_stam:set0" => {
                        let _ = self.store.set_stamina(user_id, 0, None, None).await;
                        self.finish_stamina_panel_update(id, token, user_id, &payload, false)
                            .await;
                    }
                    "sp_stam:refresh" => {
                        self.finish_stamina_panel_update(id, token, user_id, &payload, false)
                            .await;
                    }
                    "sp_stam:toggle" => {
                        if let Some(tr) = self.store.get_stamina(user_id).await {
                            let _ = self
                                .store
                                .update_stamina_prefs(user_id, None, Some(!tr.alert_enabled))
                                .await;
                        }
                        self.finish_stamina_panel_update(id, token, user_id, &payload, false)
                            .await;
                    }
                    "sp_stam:cycle_thresh" => {
                        if let Some(tr) = self.store.get_stamina(user_id).await {
                            let next = next_stamina_threshold(tr.alert_threshold);
                            let _ = self
                                .store
                                .update_stamina_prefs(user_id, Some(next), None)
                                .await;
                        }
                        self.finish_stamina_panel_update(id, token, user_id, &payload, false)
                            .await;
                    }
                    "sp_stam:pin_live" => {
                        match self.pin_or_refresh_live_stamina_dm(user_id, us.locale).await {
                            Ok((ch_id, msg_id)) => {
                                let link =
                                    format!("https://discord.com/channels/@me/{ch_id}/{msg_id}");
                                let msg = match us.locale {
                                    Locale::En => format!(
                                        "📡 Sent a **LIVE Vitality card** to your DM (auto-updates every +1 / 6 min): {link}"
                                    ),
                                    Locale::Vi => format!(
                                        "📡 Đã gửi **bảng Tinh Lực LIVE** vào DM của bạn (tự nhảy số mỗi +1 / 6 phút): {link}"
                                    ),
                                };
                                let _ = self
                                    .discord
                                    .respond_ephemeral_text(id, token, &msg)
                                    .await;
                            }
                            Err(err) => {
                                let msg = match us.locale {
                                    Locale::En => format!(
                                        "❌ Could not send LIVE DM card ({err}). Enable Direct Messages from server members in Privacy Settings."
                                    ),
                                    Locale::Vi => format!(
                                        "❌ Không gửi được bảng LIVE qua DM ({err}). Hãy bật Tin nhắn trực tiếp trong Quyền riêng tư server chung với bot."
                                    ),
                                };
                                let _ = self
                                    .discord
                                    .respond_ephemeral_text(id, token, &msg)
                                    .await;
                            }
                        }
                    }
                    _ => {
                        if let Some(delta_str) = cid.strip_prefix("sp_stam:adj:") {
                            if let Ok(delta) = delta_str.parse::<i32>() {
                                let _ = self.store.adjust_stamina(user_id, delta).await;
                            }
                            self.finish_stamina_panel_update(id, token, user_id, &payload, false)
                                .await;
                        } else if let Some(rest) = cid.strip_prefix("sp_admin:users:") {
                            if !self.settings.is_admin(user_id) {
                                let _ = self
                                    .discord
                                    .respond_ephemeral_text(id, token, "Admin only.")
                                    .await;
                                return;
                            }
                            let page = rest
                                .split_once(':')
                                .and_then(|(_, p)| p.parse::<usize>().ok())
                                .unwrap_or(1);
                            let accounts = self.store.list_all_accounts().await;
                            let blocked = self.store.list_blocked_users().await;
                            let (embed, comps) = build_admin_users_embed_and_components(
                                &accounts, &blocked, page, us.locale,
                            );
                            let _ = self
                                .discord
                                .update_message_embed(id, token, embed, comps)
                                .await;
                        } else if let Some(rest_id) = cid.strip_prefix("sp_settings:") {
                            if let Some((owner_s, field)) = rest_id.split_once(':') {
                                let owner = owner_s.parse::<u64>().unwrap_or(0);
                                if owner != user_id {
                                    let _ = self
                                        .discord
                                        .respond_ephemeral_text(
                                            id,
                                            token,
                                            "Only the owner of this settings menu can toggle it.",
                                        )
                                        .await;
                                    return;
                                }
                                let updated = match field {
                                    "auto" => {
                                        self.store
                                            .update_user_settings(
                                                user_id,
                                                Some(!us.auto_redeem),
                                                None,
                                                None,
                                                None,
                                            )
                                            .await
                                    }
                                    "dm" => {
                                        self.store
                                            .update_user_settings(
                                                user_id,
                                                None,
                                                Some(!us.dm_notifications),
                                                None,
                                                None,
                                            )
                                            .await
                                    }
                                    "already" => {
                                        self.store
                                            .update_user_settings(
                                                user_id,
                                                None,
                                                None,
                                                Some(!us.notify_on_already_redeemed),
                                                None,
                                            )
                                            .await
                                    }
                                    "theme" => {
                                        let next_theme = if us.theme.eq_ignore_ascii_case("light") {
                                            "dark"
                                        } else {
                                            "light"
                                        };
                                        self.store
                                            .update_user_theme(user_id, next_theme.to_string())
                                            .await
                                    }
                                    "lang" => {
                                        let next = if us.locale == Locale::Vi {
                                            Locale::En
                                        } else {
                                            Locale::Vi
                                        };
                                        self.store
                                            .update_user_settings(
                                                user_id,
                                                None,
                                                None,
                                                None,
                                                Some(next),
                                            )
                                            .await
                                    }
                                    _ => Ok(us),
                                };
                                if let Ok(new_s) = updated {
                                    let (embed, comps) =
                                        build_settings_embed_and_components(&new_s);
                                    let _ = self
                                        .discord
                                        .update_message_embed(id, token, embed, comps)
                                        .await;
                                }
                            }
                        }
                    }
                }
            }
            // Modal submit (/account add & /accounts Edit nickname)
            5 => {
                let cid = payload
                    .get("data")
                    .and_then(|d| d.get("custom_id"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if (cid == "sp_modal:add_account"
                    || cid == "sp_modal:rename_account"
                    || cid == "sp_modal:stamina_set")
                    && self.reject_if_blocked(id, token, user_id, us.locale).await
                {
                    return;
                }
                if cid == "sp_modal:add_account" {
                    let fields = extract_modal_fields(&payload);
                    let raw_tok = fields.get("token").cloned().unwrap_or_default();
                    let parsed = match extract_credentials_from_capture(&raw_tok) {
                        Ok(p) => p,
                        Err(e) => {
                            let _ = self
                                .discord
                                .respond_ephemeral_text(id, token, &format!("❌ {e}"))
                                .await;
                            return;
                        }
                    };
                    let uid = fields
                        .get("uid")
                        .filter(|s| !s.is_empty())
                        .cloned()
                        .or_else(|| parsed.role_id.clone())
                        .unwrap_or_default();
                    if uid.is_empty() {
                        let _ = self
                            .discord
                            .respond_ephemeral_text(
                                id,
                                token,
                                "❌ Missing UID (provide UID or JSON containing roleId).",
                            )
                            .await;
                        return;
                    }
                    let nick = fields
                        .get("nickname")
                        .filter(|s| !s.is_empty())
                        .cloned()
                        .unwrap_or(username);
                    let server = normalize_server(
                        fields.get("server").map_or("ASIA", String::as_str),
                    );
                    let enc = match self.cipher.encrypt(&parsed.to_canonical_json()) {
                        Ok(e) => e,
                        Err(e) => {
                            let _ = self
                                .discord
                                .respond_ephemeral_text(id, token, &format!("❌ {e}"))
                                .await;
                            return;
                        }
                    };
                    if let Ok(saved) = self
                        .store
                        .add_account(user_id, uid, nick, server, None, enc, true, true)
                        .await
                    {
                        let msg = match us.locale {
                            Locale::En => format!(
                                "✅ Linked **{} ({})** on `{}` (Fernet encrypted).",
                                saved.nickname, saved.uid, saved.server
                            ),
                            Locale::Vi => format!(
                                "✅ Đã liên kết **{} ({})** (Server `{}` — đã mã hóa Fernet).",
                                saved.nickname, saved.uid, saved.server
                            ),
                        };
                        let _ = self.discord.respond_ephemeral_text(id, token, &msg).await;
                        let eng = self.clone();
                        tokio::spawn(async move {
                            eng.handle_account_connected(user_id, saved).await;
                        });
                    }
                } else if cid == "sp_modal:rename_account" {
                    let fields = extract_modal_fields(&payload);
                    let new_nick = fields.get("nickname").cloned().unwrap_or_default();
                    if new_nick.is_empty() {
                        let msg = match us.locale {
                            Locale::En => "❌ Nickname cannot be empty.",
                            Locale::Vi => "❌ Tên nhân vật không được để trống.",
                        };
                        let _ = self.discord.respond_ephemeral_text(id, token, msg).await;
                        return;
                    }
                    let accounts = self.store.list_accounts(user_id).await;
                    if let Some(selected) = accounts.first() {
                        match self
                            .store
                            .rename_account(selected.id, user_id, new_nick)
                            .await
                        {
                            Ok(Some(_)) => {
                                let (tip, embed, comps) =
                                    self.render_accounts_panel_for_user(user_id).await;
                                let _ = self
                                    .discord
                                    .update_message_with_content_and_embed(
                                        id, token, &tip, embed, comps,
                                    )
                                    .await;
                            }
                            Ok(None) => {
                                let _ = self
                                    .discord
                                    .respond_ephemeral_text(id, token, "Account not found.")
                                    .await;
                            }
                            Err(e) => {
                                let _ = self
                                    .discord
                                    .respond_ephemeral_text(id, token, &format!("❌ {e}"))
                                    .await;
                            }
                        }
                    } else {
                        let _ = self
                            .discord
                            .respond_ephemeral_text(id, token, "No linked account found.")
                            .await;
                    }
                } else if cid == "sp_modal:stamina_set" {
                    let fields = extract_modal_fields(&payload);
                    let raw_curr = fields.get("current").map_or("", String::as_str);
                    let Ok(curr_val) = raw_curr.parse::<u32>() else {
                        let msg = match us.locale {
                            Locale::En => {
                                format!("❌ Enter a valid Vitality number between 0 and {VITALITY_MAX_STORED}.")
                            }
                            Locale::Vi => {
                                format!("❌ Vui lòng nhập số Tinh Lực hợp lệ từ 0 đến {VITALITY_MAX_STORED}.")
                            }
                        };
                        let _ = self.discord.respond_ephemeral_text(id, token, &msg).await;
                        return;
                    };
                    if curr_val > VITALITY_MAX_STORED {
                        let msg = match us.locale {
                            Locale::En => {
                                format!("❌ Vitality must be between 0 and {VITALITY_MAX_STORED}.")
                            }
                            Locale::Vi => {
                                format!("❌ Tinh Lực phải nằm trong khoảng 0 đến {VITALITY_MAX_STORED}.")
                            }
                        };
                        let _ = self.discord.respond_ephemeral_text(id, token, &msg).await;
                        return;
                    }
                    let thresh_opt = match fields
                        .get("alert_at")
                        .map(String::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        None => None,
                        Some(raw_t) => match raw_t.parse::<u32>() {
                            Ok(t) if (30..=VITALITY_CAP).contains(&t) => Some(t),
                            _ => {
                                let msg = match us.locale {
                                    Locale::En => format!(
                                        "❌ Alert threshold must be a number between 30 and {VITALITY_CAP}."
                                    ),
                                    Locale::Vi => format!(
                                        "❌ Mốc nhắc DM phải là số từ 30 đến {VITALITY_CAP}."
                                    ),
                                };
                                let _ = self.discord.respond_ephemeral_text(id, token, &msg).await;
                                return;
                            }
                        },
                    };
                    if let Err(e) = self
                        .store
                        .set_stamina(user_id, curr_val, thresh_opt, None)
                        .await
                    {
                        let _ = self
                            .discord
                            .respond_ephemeral_text(id, token, &format!("❌ {e}"))
                            .await;
                        return;
                    }
                    self.finish_stamina_panel_update(id, token, user_id, &payload, true)
                        .await;
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        get_resolved_username, normalize_custom_source_input, slash_commands_definition,
    };
    use serde_json::{json, Value};

    #[test]
    fn custom_source_normalizes_x_handles_and_urls() {
        assert_eq!(
            normalize_custom_source_input("@Scyrptor", "webpage").unwrap(),
            ("https://x.com/Scyrptor".to_string(), "x".to_string())
        );
        assert_eq!(
            normalize_custom_source_input("silverpalaceEN", "x").unwrap(),
            ("https://x.com/silverpalaceEN".to_string(), "x".to_string())
        );
        assert_eq!(
            normalize_custom_source_input("https://twitter.com/Scyrptor?s=20", "webpage").unwrap(),
            ("https://x.com/Scyrptor".to_string(), "x".to_string())
        );
        assert_eq!(
            normalize_custom_source_input("https://x.com/silverpalaceEN/status/123", "x").unwrap(),
            ("https://x.com/silverpalaceEN".to_string(), "x".to_string())
        );
        assert_eq!(
            normalize_custom_source_input("https://example.com/feed.json", "json").unwrap(),
            ("https://example.com/feed.json".to_string(), "json".to_string())
        );
        assert!(normalize_custom_source_input("not-a-url", "webpage").is_err());
        assert!(normalize_custom_source_input("@bad handle!", "x").is_err());
    }

    #[test]
    fn slash_commands_include_admin_suite() {
        let defs = slash_commands_definition();
        let arr = defs.as_array().unwrap();
        assert_eq!(arr.len(), 11);
        let admin = arr
            .iter()
            .find(|c| c.get("name").and_then(Value::as_str) == Some("admin"))
            .expect("missing /admin command");
        assert_eq!(admin["default_member_permissions"], "8");
        assert_eq!(admin["dm_permission"], false);
        let subs: Vec<&str> = admin["options"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(subs, vec!["users", "add", "remove", "unblock"]);

        let stamina = arr
            .iter()
            .find(|c| c.get("name").and_then(Value::as_str) == Some("stamina"))
            .expect("missing /stamina command");
        assert!(stamina.get("dm_permission").is_none());
        let stam_opts: Vec<&str> = stamina["options"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(stam_opts, vec!["current", "alert_at", "alert", "live"]);
    }

    #[test]
    fn resolved_username_prefers_global_name_then_username_then_fallback() {
        let p_global = json!({
            "data": { "resolved": { "users": { "123": { "global_name": "Ashley Fan", "username": "ashley_u" } } } }
        });
        assert_eq!(get_resolved_username(&p_global, 123), "Ashley Fan");

        let p_user = json!({
            "data": { "resolved": { "users": { "123": { "global_name": "", "username": "ashley_u" } } } }
        });
        assert_eq!(get_resolved_username(&p_user, 123), "ashley_u");

        let p_missing = json!({});
        assert_eq!(get_resolved_username(&p_missing, 123), "user-123");
    }
}
