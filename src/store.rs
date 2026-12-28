// src/store.rs
// Rust 2021 | Crash-safe atomic compact JSON-on-disk store (zero C deps) | Silver Palace Buddy v0.3.0

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::crypto::generate_session_token;
use crate::models::{
    normalize_gift_code, normalize_server, normalize_server_scope, ConnectSession, CustomSource,
    GameAccount, GiftCode, GuildConfig, Locale, RedeemStatus, RedemptionRecord, SourceWatchState,
    StaminaTracker, UserSettings, WebhookSubscription, VITALITY_CAP, VITALITY_MAX_STORED,
    VITALITY_REGEN_SECS,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoreData {
    #[serde(default = "default_next_id")]
    pub next_account_id: u64,
    #[serde(default = "default_next_id")]
    pub next_source_id: u64,
    #[serde(default = "default_next_id")]
    pub next_webhook_id: u64,
    #[serde(default)]
    pub user_settings: HashMap<u64, UserSettings>,
    #[serde(default)]
    pub game_accounts: Vec<GameAccount>,
    #[serde(default)]
    pub gift_codes: HashMap<String, GiftCode>,
    #[serde(default)]
    pub redemption_history: Vec<RedemptionRecord>,
    #[serde(default)]
    pub guild_configs: HashMap<u64, GuildConfig>,
    #[serde(default)]
    pub guild_announcements: HashMap<u64, HashSet<String>>,
    #[serde(default)]
    pub connect_sessions: HashMap<String, ConnectSession>,
    #[serde(default)]
    pub source_watch_state: HashMap<String, SourceWatchState>,
    #[serde(default)]
    pub custom_sources: Vec<CustomSource>,
    #[serde(default)]
    pub webhooks: Vec<WebhookSubscription>,
    #[serde(default)]
    pub last_keepalive_sent_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub blocked_users: HashSet<u64>,
    #[serde(default)]
    pub stamina_trackers: HashMap<u64, StaminaTracker>,
}

fn default_next_id() -> u64 {
    1
}

const MAX_HISTORY_PER_ACCOUNT: usize = 500;
const MAX_OPEN_CONNECT_SESSIONS_PER_USER: usize = 5;

fn prune_expired_sessions(data: &mut StoreData, now: DateTime<Utc>) {
    data.connect_sessions.retain(|_, s| s.expires_at > now);
}

fn apply_source_watch_state(data: &mut StoreData, state: SourceWatchState) {
    let entry = data
        .source_watch_state
        .entry(state.url.clone())
        .or_insert_with(|| state.clone());
    if state.etag.is_some() {
        entry.etag = state.etag;
    }
    if state.last_modified.is_some() {
        entry.last_modified = state.last_modified;
    }
    if state.content_hash.is_some() {
        entry.content_hash = state.content_hash;
    }
    if state.last_status.is_some() {
        entry.last_status = state.last_status;
    }
    if state.last_checked_at.is_some() {
        entry.last_checked_at = state.last_checked_at;
    }
    if state.last_changed_at.is_some() {
        entry.last_changed_at = state.last_changed_at;
    }
    entry.last_error = state.last_error;
}

fn prune_account_history(data: &mut StoreData, account_id: u64) {
    let count = data
        .redemption_history
        .iter()
        .filter(|h| h.account_id == account_id)
        .count();
    if count <= MAX_HISTORY_PER_ACCOUNT {
        return;
    }

    let excess = count - MAX_HISTORY_PER_ACCOUNT;
    // Only evict oldest entries for inactive/non-existent codes; never drop active code records.
    let mut removable: Vec<(usize, DateTime<Utc>)> = data
        .redemption_history
        .iter()
        .enumerate()
        .filter(|(_, h)| {
            h.account_id == account_id && !data.gift_codes.get(&h.code).is_some_and(|c| c.is_active)
        })
        .map(|(idx, h)| (idx, h.redeemed_at))
        .collect();

    if removable.is_empty() {
        return;
    }

    removable.sort_by_key(|(_, ts)| *ts);
    let to_remove: HashSet<usize> = removable
        .into_iter()
        .take(excess)
        .map(|(idx, _)| idx)
        .collect();

    let mut idx = 0usize;
    data.redemption_history.retain(|_| {
        let keep = !to_remove.contains(&idx);
        idx += 1;
        keep
    });
}

#[derive(Clone)]
pub struct Store {
    path: PathBuf,
    default_locale: Locale,
    inner: Arc<RwLock<StoreData>>,
}

impl Store {
    pub async fn open(path: impl AsRef<Path>, default_locale: Locale) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|e| format!("Failed creating store directory: {e}"))?;
        }

        let data = if path.exists() {
            let raw = tokio::fs::read_to_string(&path)
                .await
                .map_err(|e| format!("Failed reading store file: {e}"))?;
            if raw.trim().is_empty() {
                StoreData::default()
            } else {
                serde_json::from_str::<StoreData>(&raw)
                    .map_err(|e| format!("Failed parsing store JSON: {e}"))?
            }
        } else {
            StoreData::default()
        };

        let store = Self {
            path,
            default_locale,
            inner: Arc::new(RwLock::new(data)),
        };
        {
            let mut guard = store.inner.write().await;
            store.save_locked(&mut guard).await?;
        }
        Ok(store)
    }

    async fn save_locked(&self, data: &mut StoreData) -> Result<(), String> {
        prune_expired_sessions(data, Utc::now());
        let serialized =
            serde_json::to_vec(data).map_err(|e| format!("Failed serializing store: {e}"))?;
        let tmp = self.path.with_extension("json.tmp");
        tokio::fs::write(&tmp, serialized)
            .await
            .map_err(|e| format!("Failed writing temp store: {e}"))?;
        // Windows rename fails if destination exists; handle both Linux & Windows cleanly.
        if let Err(err) = tokio::fs::rename(&tmp, &self.path).await {
            if self.path.exists() {
                let _ = tokio::fs::remove_file(&self.path).await;
                tokio::fs::rename(&tmp, &self.path)
                    .await
                    .map_err(|e| format!("Failed atomic replace store: {e} (orig: {err})"))?;
            } else {
                return Err(format!("Failed renaming store: {err}"));
            }
        }
        Ok(())
    }

    // --- Gift Codes ---

    pub async fn upsert_code(
        &self,
        mut item: GiftCode,
        reactivate: bool,
    ) -> Result<(GiftCode, bool), String> {
        let code = normalize_gift_code(&item.code).ok_or_else(|| "Invalid gift code".to_string())?;
        item.code = code.clone();
        item.server_scope = normalize_server_scope(Some(&item.server_scope));

        let mut guard = self.inner.write().await;
        let result = if let Some(existing) = guard.gift_codes.get_mut(&code) {
            if !item.rewards.is_empty() && item.rewards.len() > existing.rewards.len() {
                existing.rewards = item.rewards;
            }
            if existing.server_scope == "all" && item.server_scope != "all" {
                existing.server_scope = item.server_scope;
            }
            if existing.expires_at.is_none() && item.expires_at.is_some() {
                existing.expires_at = item.expires_at;
            }
            if item.verified {
                existing.verified = true;
                if !item.source.is_empty() {
                    existing.source = item.source;
                }
            }
            if reactivate {
                existing.is_active = item.is_active;
                if item.is_active {
                    existing.expired_reason = None;
                } else if item.expired_reason.is_some() {
                    existing.expired_reason = item.expired_reason;
                }
            } else if !item.is_active {
                existing.is_active = false;
                if item.expired_reason.is_some() {
                    existing.expired_reason = item.expired_reason;
                }
            }
            if let Some(checked) = item
                .last_checked_at
                .filter(|&ts| existing.last_checked_at.is_none_or(|prev| ts > prev))
            {
                existing.last_checked_at = Some(checked);
            }
            (existing.clone(), false)
        } else {
            guard.gift_codes.insert(code, item.clone());
            (item, true)
        };
        self.save_locked(&mut guard).await?;
        Ok(result)
    }

    #[allow(dead_code)]
    pub async fn get_code(&self, code: &str) -> Option<GiftCode> {
        let norm = normalize_gift_code(code)?;
        let guard = self.inner.read().await;
        guard.gift_codes.get(&norm).cloned()
    }

    pub async fn list_codes(&self, active_only: bool, server_scope: Option<&str>) -> Vec<GiftCode> {
        let now = Utc::now();
        let scope_filter = server_scope.map(|s| normalize_server_scope(Some(s)));
        let guard = self.inner.read().await;
        let mut items: Vec<GiftCode> = guard
            .gift_codes
            .values()
            .filter(|c| {
                if active_only && (!c.is_active || c.expires_at.is_some_and(|exp| exp <= now)) {
                    return false;
                }
                if scope_filter
                    .as_deref()
                    .is_some_and(|f| f != "all" && c.server_scope != "all" && c.server_scope != f)
                {
                    return false;
                }
                true
            })
            .cloned()
            .collect();
        items.sort_by(|a, b| b.discovered_at.cmp(&a.discovered_at).then(a.code.cmp(&b.code)));
        items
    }

    pub async fn mark_code_expired(&self, code: &str) -> Result<bool, String> {
        self.mark_code_expired_with_reason(code, "Expired or invalid")
            .await
    }

    #[allow(dead_code)]
    pub async fn mark_code_expired_with_reason(
        &self,
        code: &str,
        reason: &str,
    ) -> Result<bool, String> {
        let Some(norm) = normalize_gift_code(code) else {
            return Ok(false);
        };
        let now = Utc::now();
        let clean_reason = reason.trim();
        let resolved_reason = if clean_reason.is_empty() {
            "Expired or invalid".to_string()
        } else {
            clean_reason.to_string()
        };

        let mut guard = self.inner.write().await;
        let mut should_save = false;
        let was_active = if let Some(entry) = guard.gift_codes.get_mut(&norm) {
            let active_before = entry.is_active;
            entry.is_active = false;
            entry.last_checked_at = Some(now);
            if active_before || entry.expired_reason.is_none() {
                entry.expired_reason = Some(resolved_reason);
                should_save = true;
            }
            active_before
        } else {
            false
        };
        if should_save {
            self.save_locked(&mut guard).await?;
        }
        Ok(was_active)
    }

    #[allow(dead_code)]
    pub async fn touch_code_checked(&self, code: &str, ts: DateTime<Utc>) -> Result<(), String> {
        let Some(norm) = normalize_gift_code(code) else {
            return Ok(());
        };
        let mut guard = self.inner.write().await;
        if let Some(entry) = guard.gift_codes.get_mut(&norm) {
            entry.last_checked_at = Some(ts);
            self.save_locked(&mut guard).await?;
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub async fn prune_time_expired_codes(&self) -> Result<Vec<String>, String> {
        let now = Utc::now();
        let mut guard = self.inner.write().await;
        let mut removed = Vec::new();
        for entry in guard.gift_codes.values_mut() {
            if entry.is_active && entry.expires_at.is_some_and(|exp| exp <= now) {
                entry.is_active = false;
                entry.expired_reason = Some("Past expires_at deadline".to_string());
                entry.last_checked_at = Some(now);
                removed.push(entry.code.clone());
            }
        }
        if !removed.is_empty() {
            removed.sort();
            self.save_locked(&mut guard).await?;
        }
        Ok(removed)
    }

    #[allow(dead_code)]
    pub async fn list_expired_codes(&self, limit: usize) -> Vec<GiftCode> {
        let now = Utc::now();
        let guard = self.inner.read().await;
        let mut items: Vec<GiftCode> = guard
            .gift_codes
            .values()
            .filter(|c| !c.is_active || c.expires_at.is_some_and(|exp| exp <= now))
            .cloned()
            .collect();
        items.sort_by(|a, b| {
            let a_ts = a.last_checked_at.unwrap_or(a.discovered_at);
            let b_ts = b.last_checked_at.unwrap_or(b.discovered_at);
            b_ts.cmp(&a_ts).then(a.code.cmp(&b.code))
        });
        items.truncate(limit);
        items
    }

    pub async fn get_unredeemed_codes_for_account(&self, account_id: u64) -> Vec<GiftCode> {
        let now = Utc::now();
        let guard = self.inner.read().await;
        let Some(account) = guard.game_accounts.iter().find(|a| a.id == account_id) else {
            return Vec::new();
        };
        let done_codes: HashSet<&str> = guard
            .redemption_history
            .iter()
            .filter(|h| h.account_id == account_id && h.status.is_terminal())
            .map(|h| h.code.as_str())
            .collect();

        let mut list: Vec<GiftCode> = guard
            .gift_codes
            .values()
            .filter(|c| {
                if !c.is_active || c.expires_at.is_some_and(|exp| exp <= now) {
                    return false;
                }
                if c.server_scope != "all"
                    && account.server != "GLOBAL"
                    && c.server_scope != account.server
                {
                    return false;
                }
                !done_codes.contains(c.code.as_str())
            })
            .cloned()
            .collect();
        list.sort_by_key(|a| a.discovered_at);
        list
    }

    // --- Accounts ---

    #[allow(clippy::too_many_arguments)]
    pub async fn add_account(
        &self,
        discord_user_id: u64,
        uid: String,
        nickname: String,
        server: String,
        avatar_url: Option<String>,
        auth_token_encrypted: String,
        auto_redeem_enabled: bool,
        is_valid: bool,
    ) -> Result<GameAccount, String> {
        let norm_server = normalize_server(&server);
        let clean_uid = uid.trim().to_string();
        let clean_nick = nickname.trim().to_string();
        let now = Utc::now();

        let mut guard = self.inner.write().await;
        let user_has_any = guard
            .game_accounts
            .iter()
            .any(|a| a.discord_user_id == discord_user_id);

        let saved = if let Some(existing) = guard.game_accounts.iter_mut().find(|a| {
            a.discord_user_id == discord_user_id
                && a.uid == clean_uid
                && a.server == norm_server
        }) {
            existing.nickname = clean_nick;
            if avatar_url.is_some() {
                existing.avatar_url = avatar_url;
            }
            existing.auth_token_encrypted = auth_token_encrypted;
            existing.auto_redeem_enabled = auto_redeem_enabled;
            existing.is_valid = is_valid;
            existing.updated_at = now;
            existing.clone()
        } else {
            let id = guard.next_account_id;
            guard.next_account_id += 1;
            let acc = GameAccount {
                id,
                discord_user_id,
                uid: clean_uid,
                nickname: clean_nick,
                server: norm_server,
                avatar_url,
                auth_token_encrypted,
                is_default: !user_has_any,
                auto_redeem_enabled,
                is_valid,
                last_auto_redeem_at: None,
                last_verified_at: None,
                created_at: now,
                updated_at: now,
            };
            guard.game_accounts.push(acc.clone());
            acc
        };
        self.save_locked(&mut guard).await?;
        Ok(saved)
    }

    pub async fn list_accounts(&self, discord_user_id: u64) -> Vec<GameAccount> {
        let guard = self.inner.read().await;
        let mut accs: Vec<GameAccount> = guard
            .game_accounts
            .iter()
            .filter(|a| a.discord_user_id == discord_user_id)
            .cloned()
            .collect();
        accs.sort_by(|a, b| b.is_default.cmp(&a.is_default).then(a.id.cmp(&b.id)));
        accs
    }

    pub async fn list_all_accounts(&self) -> Vec<GameAccount> {
        let guard = self.inner.read().await;
        let mut accs = guard.game_accounts.clone();
        accs.sort_by_key(|a| (a.discord_user_id, !a.is_default, a.id));
        accs
    }

    pub async fn list_blocked_users(&self) -> Vec<u64> {
        let guard = self.inner.read().await;
        let mut ids: Vec<u64> = guard.blocked_users.iter().copied().collect();
        ids.sort_unstable();
        ids
    }

    pub async fn is_user_blocked(&self, discord_user_id: u64) -> bool {
        let guard = self.inner.read().await;
        guard.blocked_users.contains(&discord_user_id)
    }

    pub async fn block_user(&self, discord_user_id: u64) -> Result<bool, String> {
        let mut guard = self.inner.write().await;
        let inserted = guard.blocked_users.insert(discord_user_id);
        let before_sessions = guard.connect_sessions.len();
        guard
            .connect_sessions
            .retain(|_, s| s.discord_user_id != discord_user_id);
        let cleared_sessions = guard.connect_sessions.len() < before_sessions;
        if inserted || cleared_sessions {
            self.save_locked(&mut guard).await?;
        }
        Ok(inserted)
    }

    pub async fn unblock_user(&self, discord_user_id: u64) -> Result<bool, String> {
        let mut guard = self.inner.write().await;
        let removed = guard.blocked_users.remove(&discord_user_id);
        if removed {
            self.save_locked(&mut guard).await?;
        }
        Ok(removed)
    }

    pub async fn delete_all_accounts_for_user(
        &self,
        discord_user_id: u64,
    ) -> Result<usize, String> {
        let mut guard = self.inner.write().await;
        let removed_ids: HashSet<u64> = guard
            .game_accounts
            .iter()
            .filter(|a| a.discord_user_id == discord_user_id)
            .map(|a| a.id)
            .collect();
        if !removed_ids.is_empty() {
            guard
                .game_accounts
                .retain(|a| a.discord_user_id != discord_user_id);
            guard
                .redemption_history
                .retain(|h| !removed_ids.contains(&h.account_id));
        }
        let before_sessions = guard.connect_sessions.len();
        guard
            .connect_sessions
            .retain(|_, s| s.discord_user_id != discord_user_id);
        let cleared_sessions = guard.connect_sessions.len() < before_sessions;
        if !removed_ids.is_empty() || cleared_sessions {
            self.save_locked(&mut guard).await?;
        }
        Ok(removed_ids.len())
    }

    pub async fn get_account_by_uid(&self, discord_user_id: u64, uid: &str) -> Option<GameAccount> {
        let clean = uid.trim();
        let guard = self.inner.read().await;
        guard
            .game_accounts
            .iter()
            .find(|a| a.discord_user_id == discord_user_id && a.uid == clean)
            .cloned()
    }

    #[allow(dead_code)]
    pub async fn get_account_by_id(
        &self,
        discord_user_id: u64,
        account_id: u64,
    ) -> Option<GameAccount> {
        let guard = self.inner.read().await;
        guard
            .game_accounts
            .iter()
            .find(|a| a.discord_user_id == discord_user_id && a.id == account_id)
            .cloned()
    }

    #[allow(dead_code)]
    pub async fn set_default_account(
        &self,
        discord_user_id: u64,
        account_id: u64,
    ) -> Result<Option<GameAccount>, String> {
        let mut guard = self.inner.write().await;
        if !guard
            .game_accounts
            .iter()
            .any(|a| a.discord_user_id == discord_user_id && a.id == account_id)
        {
            return Ok(None);
        }

        let now = Utc::now();
        let mut selected = None;
        for acc in guard
            .game_accounts
            .iter_mut()
            .filter(|a| a.discord_user_id == discord_user_id)
        {
            let should_be_default = acc.id == account_id;
            if acc.is_default != should_be_default {
                acc.is_default = should_be_default;
                acc.updated_at = now;
            }
            if should_be_default {
                selected = Some(acc.clone());
            }
        }
        self.save_locked(&mut guard).await?;
        Ok(selected)
    }

    #[allow(dead_code)]
    pub async fn rename_account(
        &self,
        account_id: u64,
        discord_user_id: u64,
        nickname: String,
    ) -> Result<Option<GameAccount>, String> {
        let clean_nick = nickname.trim().to_string();
        if clean_nick.is_empty() {
            return Err("Nickname cannot be empty.".to_string());
        }

        let mut guard = self.inner.write().await;
        let updated = if let Some(acc) = guard
            .game_accounts
            .iter_mut()
            .find(|a| a.id == account_id && a.discord_user_id == discord_user_id)
        {
            acc.nickname = clean_nick;
            acc.updated_at = Utc::now();
            Some(acc.clone())
        } else {
            None
        };
        if updated.is_some() {
            self.save_locked(&mut guard).await?;
        }
        Ok(updated)
    }

    #[allow(dead_code)]
    pub async fn touch_account_auto_redeem(
        &self,
        account_id: u64,
        ts: DateTime<Utc>,
    ) -> Result<(), String> {
        let mut guard = self.inner.write().await;
        if let Some(acc) = guard.game_accounts.iter_mut().find(|a| a.id == account_id) {
            acc.last_auto_redeem_at = Some(ts);
            acc.updated_at = ts;
            self.save_locked(&mut guard).await?;
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub async fn touch_account_verified(
        &self,
        account_id: u64,
        is_valid: bool,
        ts: DateTime<Utc>,
    ) -> Result<(), String> {
        let mut guard = self.inner.write().await;
        if let Some(acc) = guard.game_accounts.iter_mut().find(|a| a.id == account_id) {
            acc.is_valid = is_valid;
            acc.last_verified_at = Some(ts);
            acc.updated_at = ts;
            self.save_locked(&mut guard).await?;
        }
        Ok(())
    }

    pub async fn delete_account(
        &self,
        account_id: u64,
        discord_user_id: u64,
    ) -> Result<bool, String> {
        let mut guard = self.inner.write().await;
        let was_default = guard
            .game_accounts
            .iter()
            .find(|a| a.id == account_id && a.discord_user_id == discord_user_id)
            .is_some_and(|a| a.is_default);

        let before = guard.game_accounts.len();
        guard
            .game_accounts
            .retain(|a| !(a.id == account_id && a.discord_user_id == discord_user_id));
        let deleted = guard.game_accounts.len() < before;
        if deleted {
            guard
                .redemption_history
                .retain(|h| h.account_id != account_id);
            if was_default {
                if let Some(next_default) = guard
                    .game_accounts
                    .iter_mut()
                    .filter(|a| a.discord_user_id == discord_user_id)
                    .min_by_key(|a| a.id)
                {
                    next_default.is_default = true;
                    next_default.updated_at = Utc::now();
                }
            }
            self.save_locked(&mut guard).await?;
        }
        Ok(deleted)
    }

    pub async fn set_account_auto_redeem(
        &self,
        account_id: u64,
        discord_user_id: u64,
        enabled: bool,
    ) -> Result<bool, String> {
        let mut guard = self.inner.write().await;
        let updated = if let Some(acc) = guard
            .game_accounts
            .iter_mut()
            .find(|a| a.id == account_id && a.discord_user_id == discord_user_id)
        {
            acc.auto_redeem_enabled = enabled;
            acc.updated_at = Utc::now();
            true
        } else {
            false
        };
        if updated {
            self.save_locked(&mut guard).await?;
        }
        Ok(updated)
    }

    #[allow(dead_code)]
    pub async fn mark_account_auth_validity(
        &self,
        account_id: u64,
        is_valid: bool,
    ) -> Result<(), String> {
        let mut guard = self.inner.write().await;
        if let Some(acc) = guard.game_accounts.iter_mut().find(|a| a.id == account_id) {
            acc.is_valid = is_valid;
            acc.updated_at = Utc::now();
            self.save_locked(&mut guard).await?;
        }
        Ok(())
    }

    pub async fn list_auto_redeem_accounts(&self) -> Vec<GameAccount> {
        let guard = self.inner.read().await;
        guard
            .game_accounts
            .iter()
            .filter(|a| {
                if !a.auto_redeem_enabled
                    || !a.is_valid
                    || guard.blocked_users.contains(&a.discord_user_id)
                {
                    return false;
                }
                guard
                    .user_settings
                    .get(&a.discord_user_id)
                    .is_none_or(|s| s.auto_redeem)
            })
            .cloned()
            .collect()
    }

    #[allow(dead_code)]
    pub async fn pick_probe_account(&self, admin_ids: &[u64]) -> Option<GameAccount> {
        let guard = self.inner.read().await;
        guard
            .game_accounts
            .iter()
            .filter(|a| {
                a.is_valid
                    && a.auto_redeem_enabled
                    && !guard.blocked_users.contains(&a.discord_user_id)
            })
            .min_by_key(|a| {
                (
                    !admin_ids.contains(&a.discord_user_id),
                    !a.is_default,
                    a.id,
                )
            })
            .cloned()
    }

    // --- Redemption History ---

    pub async fn record_redemption(
        &self,
        account_id: u64,
        code: &str,
        status: RedeemStatus,
        message: &str,
    ) -> Result<(), String> {
        let norm = normalize_gift_code(code).unwrap_or_else(|| code.trim().to_ascii_uppercase());
        let now = Utc::now();
        let mut guard = self.inner.write().await;
        if let Some(existing) = guard
            .redemption_history
            .iter_mut()
            .find(|h| h.account_id == account_id && h.code == norm)
        {
            existing.status = status;
            existing.message = message.to_string();
            existing.redeemed_at = now;
        } else {
            guard.redemption_history.push(RedemptionRecord {
                account_id,
                code: norm,
                status,
                message: message.to_string(),
                redeemed_at: now,
            });
            prune_account_history(&mut guard, account_id);
        }
        self.save_locked(&mut guard).await
    }

    pub async fn get_redemption_history(
        &self,
        account_id: u64,
        limit: usize,
    ) -> Vec<RedemptionRecord> {
        let guard = self.inner.read().await;
        let mut rows: Vec<RedemptionRecord> = guard
            .redemption_history
            .iter()
            .filter(|h| h.account_id == account_id)
            .cloned()
            .collect();
        rows.sort_by_key(|a| Reverse(a.redeemed_at));
        rows.truncate(limit);
        rows
    }

    // --- User Settings ---

    pub async fn get_user_settings(&self, discord_user_id: u64) -> UserSettings {
        let guard = self.inner.read().await;
        guard
            .user_settings
            .get(&discord_user_id)
            .cloned()
            .unwrap_or_else(|| UserSettings::default_for(discord_user_id, self.default_locale))
    }

    pub async fn update_user_settings(
        &self,
        discord_user_id: u64,
        auto_redeem: Option<bool>,
        dm_notifications: Option<bool>,
        notify_on_already_redeemed: Option<bool>,
        locale: Option<Locale>,
    ) -> Result<UserSettings, String> {
        let mut guard = self.inner.write().await;
        let entry = guard
            .user_settings
            .entry(discord_user_id)
            .or_insert_with(|| UserSettings::default_for(discord_user_id, self.default_locale));
        if let Some(v) = auto_redeem {
            entry.auto_redeem = v;
        }
        if let Some(v) = dm_notifications {
            entry.dm_notifications = v;
        }
        if let Some(v) = notify_on_already_redeemed {
            entry.notify_on_already_redeemed = v;
        }
        if let Some(v) = locale {
            entry.locale = v;
        }
        entry.updated_at = Utc::now();
        let saved = entry.clone();
        self.save_locked(&mut guard).await?;
        Ok(saved)
    }

    #[allow(dead_code)]
    pub async fn update_user_theme(
        &self,
        discord_user_id: u64,
        theme: String,
    ) -> Result<UserSettings, String> {
        let clean_theme = theme.trim().to_ascii_lowercase();
        let resolved = if clean_theme == "light" {
            "light".to_string()
        } else {
            "dark".to_string()
        };
        let mut guard = self.inner.write().await;
        let entry = guard
            .user_settings
            .entry(discord_user_id)
            .or_insert_with(|| UserSettings::default_for(discord_user_id, self.default_locale));
        entry.theme = resolved;
        entry.updated_at = Utc::now();
        let saved = entry.clone();
        self.save_locked(&mut guard).await?;
        Ok(saved)
    }

    // --- Connect Sessions ---

    pub async fn create_connect_session(
        &self,
        discord_user_id: u64,
        discord_username: String,
        locale: Locale,
        ttl_seconds: i64,
    ) -> Result<ConnectSession, String> {
        let now = Utc::now();
        let session = ConnectSession {
            token: generate_session_token(),
            discord_user_id,
            discord_username,
            locale,
            expires_at: now + Duration::seconds(ttl_seconds),
            consumed_at: None,
            created_at: now,
        };
        let mut guard = self.inner.write().await;
        prune_expired_sessions(&mut guard, now);
        // Cap open connect sessions per Discord user to prevent spam bloat.
        let mut open_for_user: Vec<(DateTime<Utc>, String)> = guard
            .connect_sessions
            .values()
            .filter(|s| {
                s.discord_user_id == discord_user_id
                    && s.consumed_at.is_none()
                    && s.expires_at > now
            })
            .map(|s| (s.created_at, s.token.clone()))
            .collect();
        if open_for_user.len() >= MAX_OPEN_CONNECT_SESSIONS_PER_USER {
            open_for_user.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
            let evict_count = open_for_user.len() + 1 - MAX_OPEN_CONNECT_SESSIONS_PER_USER;
            for (_, old_token) in open_for_user.into_iter().take(evict_count) {
                guard.connect_sessions.remove(&old_token);
            }
        }
        guard
            .connect_sessions
            .insert(session.token.clone(), session.clone());
        self.save_locked(&mut guard).await?;
        Ok(session)
    }

    pub async fn get_connect_session(&self, token: &str) -> Option<ConnectSession> {
        let guard = self.inner.read().await;
        guard.connect_sessions.get(token.trim()).cloned()
    }

    pub async fn consume_connect_session(&self, token: &str) -> Result<bool, String> {
        let now = Utc::now();
        let mut guard = self.inner.write().await;
        let ok = if let Some(s) = guard.connect_sessions.get_mut(token.trim()) {
            if s.consumed_at.is_none() && s.expires_at > now {
                s.consumed_at = Some(now);
                true
            } else {
                false
            }
        } else {
            false
        };
        if ok {
            self.save_locked(&mut guard).await?;
        }
        Ok(ok)
    }

    // --- Guilds & Announcements ---

    pub async fn upsert_guild_config(&self, cfg: GuildConfig) -> Result<GuildConfig, String> {
        let mut guard = self.inner.write().await;
        guard.guild_configs.insert(cfg.guild_id, cfg.clone());
        self.save_locked(&mut guard).await?;
        Ok(cfg)
    }

    pub async fn delete_guild_config(&self, guild_id: u64) -> Result<bool, String> {
        let mut guard = self.inner.write().await;
        let removed = guard.guild_configs.remove(&guild_id).is_some();
        if removed {
            guard.guild_announcements.remove(&guild_id);
            self.save_locked(&mut guard).await?;
        }
        Ok(removed)
    }

    pub async fn list_enabled_guild_configs(&self) -> Vec<GuildConfig> {
        let guard = self.inner.read().await;
        guard
            .guild_configs
            .values()
            .filter(|g| g.enabled)
            .cloned()
            .collect()
    }

    pub async fn get_unannounced_codes_for_guild(&self, guild_id: u64) -> Vec<GiftCode> {
        let active = self.list_codes(true, None).await;
        let guard = self.inner.read().await;
        let announced = guard.guild_announcements.get(&guild_id);
        active
            .into_iter()
            .filter(|c| announced.is_none_or(|s| !s.contains(&c.code)))
            .collect()
    }

    pub async fn mark_code_announced(&self, guild_id: u64, code: &str) -> Result<(), String> {
        let mut guard = self.inner.write().await;
        guard
            .guild_announcements
            .entry(guild_id)
            .or_default()
            .insert(code.to_string());
        self.save_locked(&mut guard).await
    }

    // --- Watch State & Custom Sources ---

    pub async fn get_source_watch_state(&self, url: &str) -> Option<SourceWatchState> {
        let guard = self.inner.read().await;
        guard.source_watch_state.get(url).cloned()
    }

    #[allow(dead_code)]
    pub async fn upsert_source_watch_state(&self, state: SourceWatchState) -> Result<(), String> {
        let mut guard = self.inner.write().await;
        apply_source_watch_state(&mut guard, state);
        self.save_locked(&mut guard).await
    }

    pub async fn upsert_source_watch_states_batch(
        &self,
        states: Vec<SourceWatchState>,
    ) -> Result<(), String> {
        if states.is_empty() {
            return Ok(());
        }
        let mut guard = self.inner.write().await;
        for state in states {
            apply_source_watch_state(&mut guard, state);
        }
        self.save_locked(&mut guard).await
    }

    pub async fn list_source_watch_states(&self) -> Vec<SourceWatchState> {
        let guard = self.inner.read().await;
        let mut list: Vec<SourceWatchState> = guard.source_watch_state.values().cloned().collect();
        list.sort_by(|a, b| a.url.cmp(&b.url));
        list
    }

    pub async fn add_custom_source(
        &self,
        url: String,
        kind: String,
        label: String,
    ) -> Result<CustomSource, String> {
        let clean_url = url.trim().to_string();
        let mut guard = self.inner.write().await;
        if let Some(existing) = guard.custom_sources.iter_mut().find(|s| s.url == clean_url) {
            existing.kind = kind;
            existing.label = label;
            existing.enabled = true;
            let saved = existing.clone();
            self.save_locked(&mut guard).await?;
            return Ok(saved);
        }
        let id = guard.next_source_id;
        guard.next_source_id += 1;
        let src = CustomSource {
            id,
            url: clean_url,
            kind,
            label,
            enabled: true,
            created_at: Utc::now(),
        };
        guard.custom_sources.push(src.clone());
        self.save_locked(&mut guard).await?;
        Ok(src)
    }

    pub async fn list_custom_sources(&self, enabled_only: bool) -> Vec<CustomSource> {
        let guard = self.inner.read().await;
        guard
            .custom_sources
            .iter()
            .filter(|s| !enabled_only || s.enabled)
            .cloned()
            .collect()
    }

    pub async fn delete_custom_source(&self, id: u64) -> Result<bool, String> {
        let mut guard = self.inner.write().await;
        let before = guard.custom_sources.len();
        guard.custom_sources.retain(|s| s.id != id);
        let removed = guard.custom_sources.len() < before;
        if removed {
            self.save_locked(&mut guard).await?;
        }
        Ok(removed)
    }

    // --- Webhooks ---

    pub async fn add_webhook(
        &self,
        url: String,
        kind: String,
        secret: Option<String>,
    ) -> Result<WebhookSubscription, String> {
        let mut guard = self.inner.write().await;
        let id = guard.next_webhook_id;
        guard.next_webhook_id += 1;
        let sub = WebhookSubscription {
            id,
            url: url.trim().to_string(),
            secret,
            kind,
            enabled: true,
            created_at: Utc::now(),
        };
        guard.webhooks.push(sub.clone());
        self.save_locked(&mut guard).await?;
        Ok(sub)
    }

    pub async fn list_webhooks(&self, enabled_only: bool) -> Vec<WebhookSubscription> {
        let guard = self.inner.read().await;
        guard
            .webhooks
            .iter()
            .filter(|w| !enabled_only || w.enabled)
            .cloned()
            .collect()
    }

    pub async fn delete_webhook(&self, id: u64) -> Result<bool, String> {
        let mut guard = self.inner.write().await;
        let before = guard.webhooks.len();
        guard.webhooks.retain(|w| w.id != id);
        let removed = guard.webhooks.len() < before;
        if removed {
            self.save_locked(&mut guard).await?;
        }
        Ok(removed)
    }

    // --- Keep-alive Reminder State ---

    pub async fn get_last_keepalive_sent_at(&self) -> Option<DateTime<Utc>> {
        self.inner.read().await.last_keepalive_sent_at
    }

    pub async fn set_last_keepalive_sent_at(&self, ts: DateTime<Utc>) -> Result<(), String> {
        let mut guard = self.inner.write().await;
        guard.last_keepalive_sent_at = Some(ts);
        self.save_locked(&mut guard).await
    }

    // --- Vitality / Stamina Trackers ---

    #[allow(dead_code)]
    pub async fn get_stamina(&self, discord_user_id: u64) -> Option<StaminaTracker> {
        let guard = self.inner.read().await;
        guard.stamina_trackers.get(&discord_user_id).cloned()
    }

    #[allow(dead_code)]
    pub async fn set_stamina(
        &self,
        discord_user_id: u64,
        value: u32,
        threshold: Option<u32>,
        alert_enabled: Option<bool>,
    ) -> Result<StaminaTracker, String> {
        let now = Utc::now();
        let clamped_val = value.min(VITALITY_MAX_STORED);
        let mut guard = self.inner.write().await;
        let existing = guard.stamina_trackers.get(&discord_user_id).cloned();
        let resolved_threshold = threshold
            .map(|t| t.clamp(30, VITALITY_CAP))
            .unwrap_or_else(|| {
                existing
                    .as_ref()
                    .map_or(220, |e| e.alert_threshold.clamp(30, VITALITY_CAP))
            });
        let resolved_enabled = alert_enabled
            .unwrap_or_else(|| existing.as_ref().is_none_or(|e| e.alert_enabled));

        let tracker = StaminaTracker {
            discord_user_id,
            base_value: clamped_val,
            synced_at: now,
            alert_threshold: resolved_threshold,
            alert_enabled: resolved_enabled,
            last_alerted_for_sync_at: None,
            live_channel_id: existing.as_ref().and_then(|e| e.live_channel_id.clone()),
            live_message_id: existing.as_ref().and_then(|e| e.live_message_id.clone()),
            last_live_value: existing.as_ref().and_then(|e| e.last_live_value),
            updated_at: now,
        };
        guard
            .stamina_trackers
            .insert(discord_user_id, tracker.clone());
        self.save_locked(&mut guard).await?;
        Ok(tracker)
    }

    #[allow(dead_code)]
    pub async fn adjust_stamina(
        &self,
        discord_user_id: u64,
        delta: i32,
    ) -> Result<Option<StaminaTracker>, String> {
        let now = Utc::now();
        let mut guard = self.inner.write().await;
        let saved = if let Some(entry) = guard.stamina_trackers.get_mut(&discord_user_id) {
            let old_current = entry.current_value(now);
            let new_val = (i64::from(old_current) + i64::from(delta))
                .clamp(0, i64::from(VITALITY_MAX_STORED)) as u32;

            // Preserve fractional 6-minute regeneration tick phase when staying below cap.
            let new_synced_at = if old_current < VITALITY_CAP && new_val < VITALITY_CAP {
                let elapsed = now
                    .signed_duration_since(entry.synced_at)
                    .num_seconds()
                    .max(0);
                let rem = elapsed % VITALITY_REGEN_SECS;
                now - Duration::seconds(rem)
            } else {
                now
            };

            entry.base_value = new_val;
            entry.synced_at = new_synced_at;
            entry.last_alerted_for_sync_at = None;
            entry.updated_at = now;
            Some(entry.clone())
        } else {
            None
        };
        if saved.is_some() {
            self.save_locked(&mut guard).await?;
        }
        Ok(saved)
    }

    #[allow(dead_code)]
    pub async fn update_stamina_prefs(
        &self,
        discord_user_id: u64,
        threshold: Option<u32>,
        alert_enabled: Option<bool>,
    ) -> Result<Option<StaminaTracker>, String> {
        let now = Utc::now();
        let mut guard = self.inner.write().await;
        let saved = if let Some(entry) = guard.stamina_trackers.get_mut(&discord_user_id) {
            if let Some(t) = threshold {
                let clamped = t.clamp(30, VITALITY_CAP);
                if entry.alert_threshold != clamped {
                    entry.alert_threshold = clamped;
                    entry.last_alerted_for_sync_at = None;
                }
            }
            if let Some(enabled) = alert_enabled {
                entry.alert_enabled = enabled;
            }
            entry.updated_at = now;
            Some(entry.clone())
        } else {
            None
        };
        if saved.is_some() {
            self.save_locked(&mut guard).await?;
        }
        Ok(saved)
    }

    #[allow(dead_code)]
    pub async fn list_due_stamina_alerts(&self, now: DateTime<Utc>) -> Vec<StaminaTracker> {
        let guard = self.inner.read().await;
        let mut due: Vec<StaminaTracker> = guard
            .stamina_trackers
            .values()
            .filter(|t| !guard.blocked_users.contains(&t.discord_user_id) && t.should_alert(now))
            .cloned()
            .collect();
        due.sort_by_key(|t| t.discord_user_id);
        due
    }

    #[allow(dead_code)]
    pub async fn mark_stamina_alerted(
        &self,
        discord_user_id: u64,
        synced_at: DateTime<Utc>,
    ) -> Result<(), String> {
        let mut guard = self.inner.write().await;
        let updated = if let Some(entry) = guard.stamina_trackers.get_mut(&discord_user_id) {
            if entry.synced_at == synced_at {
                entry.last_alerted_for_sync_at = Some(synced_at);
                entry.updated_at = Utc::now();
                true
            } else {
                false
            }
        } else {
            false
        };
        if updated {
            self.save_locked(&mut guard).await?;
        }
        Ok(())
    }

    pub async fn set_stamina_live_message(
        &self,
        discord_user_id: u64,
        channel_id: Option<String>,
        message_id: Option<String>,
        rendered_value: Option<u32>,
    ) -> Result<Option<StaminaTracker>, String> {
        let mut guard = self.inner.write().await;
        let saved = if let Some(entry) = guard.stamina_trackers.get_mut(&discord_user_id) {
            entry.live_channel_id = channel_id.filter(|s| !s.trim().is_empty());
            entry.live_message_id = message_id.filter(|s| !s.trim().is_empty());
            entry.last_live_value = rendered_value;
            entry.updated_at = Utc::now();
            Some(entry.clone())
        } else {
            None
        };
        if saved.is_some() {
            self.save_locked(&mut guard).await?;
        }
        Ok(saved)
    }

    pub async fn set_stamina_last_live_value_in_memory(
        &self,
        discord_user_id: u64,
        rendered_value: u32,
    ) {
        let mut guard = self.inner.write().await;
        if let Some(entry) = guard.stamina_trackers.get_mut(&discord_user_id) {
            entry.last_live_value = Some(rendered_value);
        }
    }

    pub async fn list_live_stamina_trackers(&self) -> Vec<StaminaTracker> {
        let guard = self.inner.read().await;
        let mut live: Vec<StaminaTracker> = guard
            .stamina_trackers
            .values()
            .filter(|t| !guard.blocked_users.contains(&t.discord_user_id) && t.has_live_card())
            .cloned()
            .collect();
        live.sort_by_key(|t| t.discord_user_id);
        live
    }

    /// Compute the exact sleep duration until the next LIVE Vitality +1 tick or threshold DM alert.
    /// Clamped to `[500ms, 15s]` with a `+350ms` cushion so LIVE cards flip within `<1s` of each +1 tick
    /// instead of waiting up to 60s and showing "XX seconds ago".
    pub async fn next_stamina_wake_delay(&self, now: DateTime<Utc>) -> std::time::Duration {
        let guard = self.inner.read().await;
        let mut min_ms: Option<i64> = None;

        for t in guard.stamina_trackers.values() {
            if guard.blocked_users.contains(&t.discord_user_id) {
                continue;
            }
            let live = t.has_live_card();
            if live && t.last_live_value != Some(t.current_value(now)) {
                return std::time::Duration::from_millis(500);
            }
            if t.should_alert(now) {
                return std::time::Duration::from_millis(500);
            }
            if live {
                if let Some(next_ts) = t.next_point_at(now) {
                    let rem = next_ts.signed_duration_since(now).num_milliseconds().max(0);
                    min_ms = Some(min_ms.map_or(rem, |cur| cur.min(rem)));
                }
            }
            if t.alert_enabled && t.last_alerted_for_sync_at != Some(t.synced_at) {
                if let Some(target_ts) = t.target_at(t.alert_threshold, now) {
                    let rem = target_ts
                        .signed_duration_since(now)
                        .num_milliseconds()
                        .max(0);
                    min_ms = Some(min_ms.map_or(rem, |cur| cur.min(rem)));
                }
            }
        }

        match min_ms {
            Some(rem_ms) => {
                let wake_ms = (rem_ms + 350).clamp(500, 15_000) as u64;
                std::time::Duration::from_millis(wake_ms)
            }
            None => std::time::Duration::from_secs(15),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "sp_buddy_v03_store_{}_{}_{}.json",
            label,
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ))
    }

    #[test]
    fn compact_json_get_code_and_session_pruning() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let path = temp_store_path("compact");
            let store = Store::open(&path, Locale::Vi).await.unwrap();

            let (saved, created) = store
                .upsert_code(
                    GiftCode {
                        code: "sp777".to_string(),
                        rewards: "60 Silver".to_string(),
                        source: "test".to_string(),
                        server_scope: "all".to_string(),
                        is_active: true,
                        discovered_at: Utc::now(),
                        expires_at: None,
                        verified: true,
                        last_checked_at: None,
                        expired_reason: None,
                    },
                    false,
                )
                .await
                .unwrap();
            assert!(created);
            assert_eq!(saved.code, "SP777");
            assert!(store.get_code("sp777").await.is_some());

            // Verify compact serialization (no pretty-print newlines).
            let raw = tokio::fs::read_to_string(&path).await.unwrap();
            assert!(!raw.contains('\n'));

            // Active session survives writes while expired session is pruned on write.
            let active_sess = store
                .create_connect_session(42, "Shim".to_string(), Locale::En, 900)
                .await
                .unwrap();
            {
                let mut guard = store.inner.write().await;
                guard.connect_sessions.insert(
                    "expired_tok".to_string(),
                    ConnectSession {
                        token: "expired_tok".to_string(),
                        discord_user_id: 42,
                        discord_username: "Shim".to_string(),
                        locale: Locale::En,
                        expires_at: Utc::now() - Duration::seconds(10),
                        consumed_at: None,
                        created_at: Utc::now() - Duration::seconds(910),
                    },
                );
                store.save_locked(&mut guard).await.unwrap();
            }
            assert!(store.get_connect_session(&active_sess.token).await.is_some());
            assert!(store.get_connect_session("expired_tok").await.is_none());

            let _ = tokio::fs::remove_file(&path).await;
        });
    }

    #[test]
    fn history_cap_preserves_active_codes() {
        let mut data = StoreData::default();
        let now = Utc::now();
        data.gift_codes.insert(
            "ACTIVE01".to_string(),
            GiftCode {
                code: "ACTIVE01".to_string(),
                rewards: String::new(),
                source: "test".to_string(),
                server_scope: "all".to_string(),
                is_active: true,
                discovered_at: now - Duration::days(30),
                expires_at: None,
                verified: true,
                last_checked_at: None,
                expired_reason: None,
            },
        );
        // Active code is the oldest record; it must NEVER be evicted.
        data.redemption_history.push(RedemptionRecord {
            account_id: 1,
            code: "ACTIVE01".to_string(),
            status: RedeemStatus::Success,
            message: String::new(),
            redeemed_at: now - Duration::days(30),
        });
        for i in 0..(MAX_HISTORY_PER_ACCOUNT + 25) {
            data.redemption_history.push(RedemptionRecord {
                account_id: 1,
                code: format!("OLD{i:04}"),
                status: RedeemStatus::Success,
                message: String::new(),
                redeemed_at: now - Duration::seconds((MAX_HISTORY_PER_ACCOUNT + 25 - i) as i64),
            });
        }

        prune_account_history(&mut data, 1);
        assert_eq!(data.redemption_history.len(), MAX_HISTORY_PER_ACCOUNT);
        assert!(data.redemption_history.iter().any(|h| h.code == "ACTIVE01"));
        assert!(!data.redemption_history.iter().any(|h| h.code == "OLD0000"));
        assert!(data
            .redemption_history
            .iter()
            .any(|h| h.code == format!("OLD{:04}", MAX_HISTORY_PER_ACCOUNT + 24)));
    }

    #[test]
    fn legacy_v020_store_json_and_account_helpers() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let path = temp_store_path("legacy_v020");
            // Legacy v0.2.0 payload missing `last_auto_redeem_at`, `last_verified_at`, and `theme`.
            let legacy_json = r#"{
                "next_account_id": 3,
                "next_source_id": 1,
                "next_webhook_id": 1,
                "user_settings": {
                    "1001": {
                        "discord_user_id": 1001,
                        "auto_redeem": true,
                        "dm_notifications": true,
                        "notify_on_already_redeemed": false,
                        "locale": "vi",
                        "updated_at": "2026-12-25T10:00:00Z"
                    }
                },
                "game_accounts": [
                    {
                        "id": 1,
                        "discord_user_id": 1001,
                        "uid": "100000002",
                        "nickname": "Shim",
                        "server": "ASIA",
                        "avatar_url": null,
                        "auth_token_encrypted": "gAAAAA_legacy_ciphertext_1",
                        "is_default": true,
                        "auto_redeem_enabled": true,
                        "is_valid": true,
                        "created_at": "2026-12-25T10:00:00Z",
                        "updated_at": "2026-12-25T10:00:00Z"
                    },
                    {
                        "id": 2,
                        "discord_user_id": 1001,
                        "uid": "900000002",
                        "nickname": "Alt",
                        "server": "AMERICA",
                        "avatar_url": null,
                        "auth_token_encrypted": "gAAAAA_legacy_ciphertext_2",
                        "is_default": false,
                        "auto_redeem_enabled": true,
                        "is_valid": true,
                        "created_at": "2026-12-25T10:05:00Z",
                        "updated_at": "2026-12-25T10:05:00Z"
                    }
                ],
                "gift_codes": {},
                "redemption_history": [],
                "guild_configs": {},
                "guild_announcements": {},
                "connect_sessions": {},
                "source_watch_state": {},
                "custom_sources": [],
                "webhooks": [],
                "last_keepalive_sent_at": null
            }"#;
            tokio::fs::write(&path, legacy_json).await.unwrap();

            let store = Store::open(&path, Locale::Vi).await.unwrap();

            // Verify defaults populated for missing v0.3.0 fields.
            let settings = store.get_user_settings(1001).await;
            assert_eq!(settings.theme, "dark");

            let acc1 = store.get_account_by_id(1001, 1).await.unwrap();
            assert_eq!(acc1.uid, "100000002");
            assert!(acc1.last_auto_redeem_at.is_none());
            assert!(acc1.last_verified_at.is_none());

            // Test set_default_account.
            let switched = store.set_default_account(1001, 2).await.unwrap().unwrap();
            assert!(switched.is_default);
            assert!(!store.get_account_by_id(1001, 1).await.unwrap().is_default);

            // Test rename_account.
            let renamed = store
                .rename_account(2, 1001, "  SilverMain  ".to_string())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(renamed.nickname, "SilverMain");
            assert!(store.rename_account(2, 1001, "   ".to_string()).await.is_err());

            // Test touch_account_auto_redeem & touch_account_verified.
            let ts = Utc::now();
            store.touch_account_auto_redeem(2, ts).await.unwrap();
            store.touch_account_verified(2, false, ts).await.unwrap();
            let refreshed = store.get_account_by_id(1001, 2).await.unwrap();
            assert_eq!(refreshed.last_auto_redeem_at, Some(ts));
            assert_eq!(refreshed.last_verified_at, Some(ts));
            assert!(!refreshed.is_valid);

            let _ = tokio::fs::remove_file(&path).await;
        });
    }

    #[test]
    fn expiry_checking_helpers_and_v03_legacy_compat() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let path = temp_store_path("expiry_v03");
            // Legacy v0.2/v0.3 store JSON where gift_codes omit last_checked_at & expired_reason.
            let legacy_json = r#"{
                "next_account_id": 1,
                "next_source_id": 1,
                "next_webhook_id": 1,
                "user_settings": {},
                "game_accounts": [],
                "gift_codes": {
                    "OLDDEAD1": {
                        "code": "OLDDEAD1",
                        "rewards": "50 Silver",
                        "source": "legacy",
                        "server_scope": "all",
                        "is_active": true,
                        "discovered_at": "2026-12-20T00:00:00Z",
                        "expires_at": "2026-12-21T00:00:00Z",
                        "verified": true
                    },
                    "STILLLIVE": {
                        "code": "STILLLIVE",
                        "rewards": "100 Silver",
                        "source": "legacy",
                        "server_scope": "all",
                        "is_active": true,
                        "discovered_at": "2026-12-25T00:00:00Z",
                        "expires_at": null,
                        "verified": true
                    }
                },
                "redemption_history": [],
                "guild_configs": {},
                "guild_announcements": {},
                "connect_sessions": {},
                "source_watch_state": {},
                "custom_sources": [],
                "webhooks": [],
                "last_keepalive_sent_at": null
            }"#;
            tokio::fs::write(&path, legacy_json).await.unwrap();

            let store = Store::open(&path, Locale::Vi).await.unwrap();
            let loaded = store.get_code("OLDDEAD1").await.unwrap();
            assert!(loaded.last_checked_at.is_none());
            assert!(loaded.expired_reason.is_none());

            // Time-based deadline pruning removes only past-deadline codes.
            let pruned = store.prune_time_expired_codes().await.unwrap();
            assert_eq!(pruned, vec!["OLDDEAD1".to_string()]);
            let dead = store.get_code("OLDDEAD1").await.unwrap();
            assert!(!dead.is_active);
            assert_eq!(
                dead.expired_reason.as_deref(),
                Some("Past expires_at deadline")
            );
            assert!(dead.last_checked_at.is_some());

            // touch_code_checked + mark_code_expired_with_reason + list_expired_codes.
            assert!(store
                .mark_code_expired_with_reason("STILLLIVE", "Portal returned -14")
                .await
                .unwrap());
            let newer = Utc::now() + Duration::seconds(5);
            store.touch_code_checked("STILLLIVE", newer).await.unwrap();
            assert_eq!(
                store.get_code("STILLLIVE").await.unwrap().last_checked_at,
                Some(newer)
            );
            let expired_list = store.list_expired_codes(10).await;
            assert_eq!(expired_list.len(), 2);
            assert_eq!(expired_list[0].code, "STILLLIVE");
            assert_eq!(
                expired_list[0].expired_reason.as_deref(),
                Some("Portal returned -14")
            );

            // Reactivating via upsert_code clears expired_reason.
            let (reactivated, created) = store
                .upsert_code(
                    GiftCode {
                        code: "STILLLIVE".to_string(),
                        is_active: true,
                        ..GiftCode::default()
                    },
                    true,
                )
                .await
                .unwrap();
            assert!(!created);
            assert!(reactivated.is_active);
            assert!(reactivated.expired_reason.is_none());

            // pick_probe_account prefers valid auto-redeem admin default account.
            let _user_acc = store
                .add_account(
                    2002,
                    "20001".to_string(),
                    "UserMain".to_string(),
                    "ASIA".to_string(),
                    None,
                    "enc1".to_string(),
                    true,
                    true,
                )
                .await
                .unwrap();
            let _admin_invalid = store
                .add_account(
                    1001,
                    "10001".to_string(),
                    "AdminExpired".to_string(),
                    "ASIA".to_string(),
                    None,
                    "enc2".to_string(),
                    true,
                    false,
                )
                .await
                .unwrap();
            let admin_alt = store
                .add_account(
                    1001,
                    "10002".to_string(),
                    "AdminAlt".to_string(),
                    "ASIA".to_string(),
                    None,
                    "enc3".to_string(),
                    true,
                    true,
                )
                .await
                .unwrap();
            let admin_main = store
                .add_account(
                    1001,
                    "10003".to_string(),
                    "AdminMain".to_string(),
                    "ASIA".to_string(),
                    None,
                    "enc4".to_string(),
                    true,
                    true,
                )
                .await
                .unwrap();
            store
                .set_default_account(1001, admin_main.id)
                .await
                .unwrap();

            let picked = store.pick_probe_account(&[1001]).await.unwrap();
            assert_eq!(picked.id, admin_main.id);

            // Disabling auto_redeem on admin_main falls back to admin_alt before non-admin user.
            store
                .set_account_auto_redeem(admin_main.id, 1001, false)
                .await
                .unwrap();
            let picked2 = store.pick_probe_account(&[1001]).await.unwrap();
            assert_eq!(picked2.id, admin_alt.id);

            let _ = tokio::fs::remove_file(&path).await;
        });
    }

    #[test]
    fn admin_user_listing_removal_blocking_and_legacy_compat() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let path = temp_store_path("admin_users_compat");
            // Legacy JSON without blocked_users field must deserialize cleanly.
            let legacy_json = r#"{
                "next_account_id": 1,
                "next_source_id": 1,
                "next_webhook_id": 1,
                "user_settings": {},
                "game_accounts": [],
                "gift_codes": {},
                "redemption_history": [],
                "guild_configs": {},
                "guild_announcements": {},
                "connect_sessions": {},
                "source_watch_state": {},
                "custom_sources": [],
                "webhooks": [],
                "last_keepalive_sent_at": null
            }"#;
            tokio::fs::write(&path, legacy_json).await.unwrap();

            let store = Store::open(&path, Locale::Vi).await.unwrap();
            assert!(store.list_blocked_users().await.is_empty());

            let u2_a1 = store
                .add_account(
                    2002,
                    "20001".to_string(),
                    "UserTwoMain".to_string(),
                    "ASIA".to_string(),
                    None,
                    "enc".to_string(),
                    true,
                    true,
                )
                .await
                .unwrap();
            let u2_a2 = store
                .add_account(
                    2002,
                    "20002".to_string(),
                    "UserTwoAlt".to_string(),
                    "EUROPE".to_string(),
                    None,
                    "enc".to_string(),
                    true,
                    true,
                )
                .await
                .unwrap();
            store.set_default_account(2002, u2_a2.id).await.unwrap();

            let u1_a1 = store
                .add_account(
                    1001,
                    "10001".to_string(),
                    "UserOneMain".to_string(),
                    "ASIA".to_string(),
                    None,
                    "enc".to_string(),
                    true,
                    true,
                )
                .await
                .unwrap();

            // list_all_accounts groups by discord_user_id, default first.
            let listed = store.list_all_accounts().await;
            assert_eq!(listed.len(), 3);
            assert_eq!(listed[0].id, u1_a1.id);
            assert_eq!(listed[1].id, u2_a2.id);
            assert_eq!(listed[2].id, u2_a1.id);

            // Create connect sessions and redemption history.
            let s1 = store
                .create_connect_session(1001, "u1".to_string(), Locale::En, 900)
                .await
                .unwrap();
            let s2 = store
                .create_connect_session(2002, "u2".to_string(), Locale::Vi, 900)
                .await
                .unwrap();
            store
                .record_redemption(u2_a1.id, "SP111", RedeemStatus::Success, "ok")
                .await
                .unwrap();
            store
                .record_redemption(u1_a1.id, "SP111", RedeemStatus::Success, "ok")
                .await
                .unwrap();

            // block_user clears open sessions and excludes from auto-redeem & probe.
            assert!(store.block_user(1001).await.unwrap());
            assert!(store.is_user_blocked(1001).await);
            assert!(!store.block_user(1001).await.unwrap());
            assert_eq!(store.list_blocked_users().await, vec![1001]);
            assert!(store.get_connect_session(&s1.token).await.is_none());
            assert!(store.get_connect_session(&s2.token).await.is_some());
            assert!(store
                .list_auto_redeem_accounts()
                .await
                .iter()
                .all(|a| a.discord_user_id != 1001));
            assert_eq!(store.pick_probe_account(&[1001]).await.unwrap().discord_user_id, 2002);

            // unblock_user restores eligibility.
            assert!(store.unblock_user(1001).await.unwrap());
            assert!(!store.is_user_blocked(1001).await);
            assert!(!store.unblock_user(1001).await.unwrap());
            assert_eq!(store.pick_probe_account(&[1001]).await.unwrap().discord_user_id, 1001);

            // delete_all_accounts_for_user deletes accounts, history, and sessions for target only.
            let removed = store.delete_all_accounts_for_user(2002).await.unwrap();
            assert_eq!(removed, 2);
            assert!(store.list_accounts(2002).await.is_empty());
            assert!(store.get_redemption_history(u2_a1.id, 10).await.is_empty());
            assert!(store.get_connect_session(&s2.token).await.is_none());
            assert_eq!(store.list_accounts(1001).await.len(), 1);
            assert_eq!(store.get_redemption_history(u1_a1.id, 10).await.len(), 1);

            let _ = tokio::fs::remove_file(&path).await;
        });
    }

    #[test]
    fn batch_watch_states_and_connect_session_cap() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let path = temp_store_path("batch_watch_and_cap");
            let store = Store::open(&path, Locale::Vi).await.unwrap();

            // Empty batch is a clean no-op.
            store
                .upsert_source_watch_states_batch(Vec::new())
                .await
                .unwrap();
            assert!(store.list_source_watch_states().await.is_empty());

            let t1 = Utc::now();
            store
                .upsert_source_watch_states_batch(vec![
                    SourceWatchState {
                        url: "https://a.example/codes".to_string(),
                        etag: Some("\"v1\"".to_string()),
                        last_modified: Some("Fri, 25 Dec 2026 00:00:00 GMT".to_string()),
                        content_hash: Some("hash_a".to_string()),
                        last_status: Some(200),
                        last_checked_at: Some(t1),
                        last_changed_at: Some(t1),
                        last_error: Some("transient".to_string()),
                    },
                    SourceWatchState {
                        url: "https://b.example/codes".to_string(),
                        etag: None,
                        last_modified: None,
                        content_hash: Some("hash_b".to_string()),
                        last_status: Some(200),
                        last_checked_at: Some(t1),
                        last_changed_at: Some(t1),
                        last_error: None,
                    },
                ])
                .await
                .unwrap();

            // Second batch with 304 preserves prior etag/content_hash and clears last_error.
            let t2 = t1 + Duration::seconds(180);
            store
                .upsert_source_watch_states_batch(vec![SourceWatchState {
                    url: "https://a.example/codes".to_string(),
                    etag: None,
                    last_modified: None,
                    content_hash: None,
                    last_status: Some(304),
                    last_checked_at: Some(t2),
                    last_changed_at: None,
                    last_error: None,
                }])
                .await
                .unwrap();

            let states = store.list_source_watch_states().await;
            assert_eq!(states.len(), 2);
            let st_a = store
                .get_source_watch_state("https://a.example/codes")
                .await
                .unwrap();
            assert_eq!(st_a.etag.as_deref(), Some("\"v1\""));
            assert_eq!(st_a.content_hash.as_deref(), Some("hash_a"));
            assert_eq!(st_a.last_status, Some(304));
            assert_eq!(st_a.last_checked_at, Some(t2));
            assert_eq!(st_a.last_changed_at, Some(t1));
            assert!(st_a.last_error.is_none());

            // Connect session cap: seed 5 sessions with distinct creation timestamps for user 5005,
            // plus 1 session for user 6006, then create 2 more for user 5005 -> max 5 open remain.
            let other = store
                .create_connect_session(6006, "other".to_string(), Locale::En, 900)
                .await
                .unwrap();
            let base = Utc::now() - Duration::seconds(30);
            {
                let mut guard = store.inner.write().await;
                for i in 0..5i64 {
                    let tok = format!("seed_tok_{i}");
                    guard.connect_sessions.insert(
                        tok.clone(),
                        ConnectSession {
                            token: tok,
                            discord_user_id: 5005,
                            discord_username: "spammer".to_string(),
                            locale: Locale::Vi,
                            expires_at: base + Duration::seconds(900 + i),
                            consumed_at: None,
                            created_at: base + Duration::seconds(i),
                        },
                    );
                }
                store.save_locked(&mut guard).await.unwrap();
            }

            let fresh1 = store
                .create_connect_session(5005, "spammer".to_string(), Locale::Vi, 900)
                .await
                .unwrap();
            let fresh2 = store
                .create_connect_session(5005, "spammer".to_string(), Locale::Vi, 900)
                .await
                .unwrap();

            // Oldest two seeded sessions (0 and 1) must be evicted; 2, 3, 4 + fresh1 + fresh2 remain.
            assert!(store.get_connect_session("seed_tok_0").await.is_none());
            assert!(store.get_connect_session("seed_tok_1").await.is_none());
            assert!(store.get_connect_session("seed_tok_2").await.is_some());
            assert!(store.get_connect_session("seed_tok_3").await.is_some());
            assert!(store.get_connect_session("seed_tok_4").await.is_some());
            assert!(store.get_connect_session(&fresh1.token).await.is_some());
            assert!(store.get_connect_session(&fresh2.token).await.is_some());
            // Other user's session is completely unaffected.
            assert!(store.get_connect_session(&other.token).await.is_some());

            let _ = tokio::fs::remove_file(&path).await;
        });
    }

    #[test]
    fn stamina_tracker_math_phase_preservation_and_alerts() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            // 1. Pure math: 171/240 -> 69 * 6m = 414m (6h 54m) to full cap 240.
            let t0 = DateTime::parse_from_rfc3339("2026-12-26T12:00:00Z")
                .unwrap()
                .with_timezone(&Utc);
            let tracker = StaminaTracker {
                discord_user_id: 7007,
                base_value: 171,
                synced_at: t0,
                alert_threshold: 220,
                alert_enabled: true,
                last_alerted_for_sync_at: None,
                live_channel_id: None,
                live_message_id: None,
                last_live_value: None,
                updated_at: t0,
            };
            assert_eq!(tracker.current_value(t0), 171);
            assert_eq!(tracker.next_point_at(t0), Some(t0 + Duration::seconds(360)));
            assert_eq!(
                tracker.full_at(t0),
                Some(t0 + Duration::minutes(6 * 60 + 54))
            );
            assert_eq!(
                tracker.target_at(220, t0),
                Some(t0 + Duration::seconds(49 * 360))
            );
            assert!(!tracker.should_alert(t0 + Duration::seconds(49 * 360 - 1)));
            assert!(tracker.should_alert(t0 + Duration::seconds(49 * 360)));
            // Capped at 240 even after 48 hours.
            assert_eq!(tracker.current_value(t0 + Duration::hours(48)), VITALITY_CAP);
            assert_eq!(tracker.full_at(t0 + Duration::hours(48)), None);
            assert_eq!(tracker.next_point_at(t0 + Duration::hours(48)), None);

            // 2. Over-cap Stabiliser (260): zero natural regen above 240, never alerts.
            let over_cap = StaminaTracker {
                base_value: 260,
                ..tracker.clone()
            };
            assert_eq!(over_cap.current_value(t0 + Duration::hours(12)), 260);
            assert_eq!(over_cap.next_point_at(t0), None);
            assert_eq!(over_cap.full_at(t0), None);
            assert!(!over_cap.should_alert(t0 + Duration::hours(12)));

            // 3. Store persistence, fractional phase preservation, once-per-sync & blocked skip.
            let path = temp_store_path("stamina");
            let store = Store::open(&path, Locale::Vi).await.unwrap();

            let s1 = store
                .set_stamina(8008, 100, Some(220), Some(true))
                .await
                .unwrap();
            assert_eq!(s1.base_value, 100);
            assert_eq!(s1.alert_threshold, 220);

            // Backdate synced_at by 500s (1 full tick + 140s fractional phase) -> live = 101.
            let before_adj = Utc::now();
            {
                let mut guard = store.inner.write().await;
                let entry = guard.stamina_trackers.get_mut(&8008).unwrap();
                entry.synced_at = before_adj - Duration::seconds(500);
                store.save_locked(&mut guard).await.unwrap();
            }
            let adjusted = store.adjust_stamina(8008, -30).await.unwrap().unwrap();
            assert_eq!(adjusted.base_value, 71);
            // Remaining time to next point should be ~220s (360 - 140), NOT reset to 360s!
            let secs_to_next = adjusted
                .next_point_at(Utc::now())
                .unwrap()
                .signed_duration_since(Utc::now())
                .num_seconds();
            assert!((215..=222).contains(&secs_to_next), "secs_to_next={secs_to_next}");

            // Alert fires once per sync and skips blocked users.
            let due_time = adjusted.synced_at + Duration::seconds(150 * 360);
            assert_eq!(store.list_due_stamina_alerts(due_time).await.len(), 1);
            store.block_user(8008).await.unwrap();
            assert!(store.list_due_stamina_alerts(due_time).await.is_empty());
            store.unblock_user(8008).await.unwrap();
            assert_eq!(store.list_due_stamina_alerts(due_time).await.len(), 1);

            store
                .mark_stamina_alerted(8008, adjusted.synced_at)
                .await
                .unwrap();
            assert!(store.list_due_stamina_alerts(due_time).await.is_empty());

            // Raising threshold clears last_alerted_for_sync_at so new threshold can fire.
            let updated_prefs = store
                .update_stamina_prefs(8008, Some(240), None)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(updated_prefs.alert_threshold, 240);
            assert!(updated_prefs.last_alerted_for_sync_at.is_none());

            // Live DM card attachment persists across set_stamina updates and skips blocked users.
            let attached = store
                .set_stamina_live_message(
                    8008,
                    Some("dm_ch_1".to_string()),
                    Some("dm_msg_1".to_string()),
                    Some(71),
                )
                .await
                .unwrap()
                .unwrap();
            assert!(attached.has_live_card());
            assert_eq!(store.list_live_stamina_trackers().await.len(), 1);

            let resynced = store.set_stamina(8008, 120, None, None).await.unwrap();
            assert_eq!(resynced.live_channel_id.as_deref(), Some("dm_ch_1"));
            assert_eq!(resynced.live_message_id.as_deref(), Some("dm_msg_1"));
            store.set_stamina_last_live_value_in_memory(8008, 120).await;
            assert_eq!(
                store.get_stamina(8008).await.unwrap().last_live_value,
                Some(120)
            );

            // Dynamic wake delay: capped at 15s when far from next tick, exact +350ms when within 15s, 500ms when due.
            let live_synced = store.get_stamina(8008).await.unwrap().synced_at;
            assert_eq!(
                store.next_stamina_wake_delay(live_synced).await,
                std::time::Duration::from_secs(15)
            );
            let five_secs_before = live_synced + Duration::seconds(355);
            assert_eq!(
                store.next_stamina_wake_delay(five_secs_before).await,
                std::time::Duration::from_millis(5350)
            );
            let past_tick = live_synced + Duration::seconds(361);
            assert_eq!(
                store.next_stamina_wake_delay(past_tick).await,
                std::time::Duration::from_millis(500)
            );

            store.block_user(8008).await.unwrap();
            assert!(store.list_live_stamina_trackers().await.is_empty());
            store.unblock_user(8008).await.unwrap();
            assert_eq!(store.list_live_stamina_trackers().await.len(), 1);

            store
                .set_stamina_live_message(8008, None, None, None)
                .await
                .unwrap();
            assert!(store.list_live_stamina_trackers().await.is_empty());

            let _ = tokio::fs::remove_file(&path).await;
        });
    }
}
