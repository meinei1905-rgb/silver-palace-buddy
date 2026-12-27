// src/embeds.rs
// Rust 2021 | HoyoBuddy-exact /accounts panel & DM embed builders (VI/EN) | Silver Palace Buddy

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use crate::elementa::GIFT_PORTAL_URL;
use crate::models::{
    CodeCheckAction, CodeCheckReport, ConnectSession, CustomSource, GameAccount, GiftCode, Locale,
    RedeemResult, RedeemStatus, RedemptionRecord, SourceWatchState, StaminaTracker, UserSettings,
    VITALITY_CAP,
};

pub const COLOR_REDEEM_RESULTS: u32 = 0x5865F2;
pub const COLOR_NEW_CODES: u32 = 0x7C93C3;
pub const COLOR_ACCOUNTS_PANEL: u32 = 0x8FA8D6;
pub const COLOR_STAMINA: u32 = 0x4CC9F0;
pub const COLOR_AUTH_ERROR: u32 = 0xED4245;
pub const COLOR_SUCCESS: u32 = 0x57F287;
pub const COLOR_REMINDER: u32 = 0xFEE75C;

fn safe_http(url: &Option<String>) -> Option<&str> {
    url.as_deref()
        .map(str::trim)
        .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
}

fn truncate_utf8(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

/// Exact HoyoBuddy DM layout:
/// Author `Nickname (UID)` + avatar, Title `Code Redemption Results` / `Kết quả nhập code`,
/// stacked `✅ **CODE**\nResult`, Footer `Turn off auto code redemption with /settings` + timestamp.
pub fn build_redemption_results_embed(
    account: &GameAccount,
    results: &[RedeemResult],
    locale: Locale,
    auto_redeem: bool,
) -> Value {
    let has_auth_err = results.iter().any(|r| r.status.should_abort_batch());
    let color = if has_auth_err {
        COLOR_AUTH_ERROR
    } else {
        COLOR_REDEEM_RESULTS
    };

    let mut blocks = Vec::with_capacity(results.len());
    for r in results {
        let mut detail = r.status.label(locale).to_string();
        if r.status == RedeemStatus::Success && !r.rewards.is_empty() {
            detail = format!("{detail} • {}", r.rewards);
        }
        blocks.push(format!("{} **{}**\n{}", r.status.icon(), r.code, detail));
    }
    let description = if blocks.is_empty() {
        match locale {
            Locale::En => "No codes were processed.".to_string(),
            Locale::Vi => "Không có code nào được xử lý.".to_string(),
        }
    } else {
        let joined = blocks.join("\n\n");
        if joined.len() > 3900 {
            format!("{}...", truncate_utf8(&joined, 3897))
        } else {
            joined
        }
    };

    let title = match locale {
        Locale::En => "Code Redemption Results",
        Locale::Vi => "Kết quả nhập code",
    };
    let footer = match (locale, auto_redeem) {
        (Locale::En, true) => "Turn off auto code redemption with /settings",
        (Locale::En, false) => "Enable auto code redemption with /settings",
        (Locale::Vi, true) => "Tắt tự động nhập code bằng lệnh /settings",
        (Locale::Vi, false) => "Bật tự động nhập code bằng lệnh /settings",
    };

    let mut author = json!({ "name": format!("{} ({})", account.nickname, account.uid) });
    if let Some(icon) = safe_http(&account.avatar_url) {
        author["icon_url"] = Value::String(icon.to_string());
    }

    json!({
        "author": author,
        "title": title,
        "description": description,
        "color": color,
        "footer": { "text": footer },
        "timestamp": Utc::now().to_rfc3339(),
    })
}

/// HoyoBuddy-exact interactive `/accounts` panel:
/// Returns `(ephemeral_tip_content, embed, components)`.
pub fn build_accounts_panel(
    accounts: &[GameAccount],
    user_settings: &UserSettings,
    last_poll_at: Option<DateTime<Utc>>,
) -> (String, Value, Value) {
    let loc = user_settings.locale;
    let tip = match loc {
        Locale::En => "ⓘ Did you know? You can toggle theme & auto-redeem using /settings",
        Locale::Vi => "ⓘ Mẹo: Bạn có thể đổi giao diện & cài đặt tự nhập code bằng /settings",
    }
    .to_string();

    let (
        btn_add,
        btn_rename,
        btn_delete,
        btn_settings,
        btn_redeem,
        btn_verify,
        btn_stamina,
        footer,
    ) = match loc {
        Locale::En => (
            "+ Add accounts",
            "✏️ Edit nickname",
            "🗑️ Delete selected account",
            "⚙️ Settings",
            "🎁 Redeem now",
            "🔄 Verify",
            "⚡ Vitality",
            "Selected account will be the default one used for all commands",
        ),
        Locale::Vi => (
            "+ Thêm tài khoản",
            "✏️ Đổi tên",
            "🗑️ Xóa tài khoản",
            "⚙️ Cài đặt",
            "🎁 Nhập code ngay",
            "🔄 Kiểm tra phiên",
            "⚡ Tinh Lực",
            "Tài khoản đang chọn sẽ là mặc định cho mọi lệnh",
        ),
    };

    if accounts.is_empty() {
        let (title, desc) = match loc {
            Locale::En => (
                "No Linked Silver Palace Accounts",
                "Click **+ Add accounts** below to sign in with your Elementa account (Email / OTP) or paste a session.\n\nOnce linked, Ashley the Assistant automatically redeems every confirmed gift code 24/7 and sends results straight to your DM.",
            ),
            Locale::Vi => (
                "Chưa có tài khoản Silver Palace nào",
                "Bấm **+ Thêm tài khoản** bên dưới để đăng nhập Elementa (Email / OTP) hoặc dán phiên thủ công.\n\nSau khi liên kết, Ashley the Assistant sẽ tự động nhập mọi gift code mới 24/7 và gửi kết quả qua DM.",
            ),
        };
        let embed = json!({
            "title": title,
            "description": desc,
            "color": COLOR_ACCOUNTS_PANEL,
            "footer": { "text": footer },
            "timestamp": Utc::now().to_rfc3339(),
        });
        let components = json!([{
            "type": 1,
            "components": [
                { "type": 2, "style": 1, "label": btn_add, "custom_id": "sp_acc:add" },
                { "type": 2, "style": 1, "label": btn_settings, "custom_id": "sp_acc:settings" },
                { "type": 2, "style": 2, "label": btn_stamina, "custom_id": "sp_acc:stamina" },
            ]
        }]);
        return (tip, embed, components);
    }

    let selected = accounts
        .iter()
        .find(|a| a.is_default)
        .unwrap_or(&accounts[0]);

    let (game_field_name, status_field_name) = match loc {
        Locale::En => ("Game", "Auto Task Status"),
        Locale::Vi => ("Trò chơi", "Trạng thái tự động"),
    };

    let auto_active = selected.auto_redeem_enabled && user_settings.auto_redeem;
    let auto_line = match (loc, auto_active, selected.last_auto_redeem_at) {
        (Locale::En, false, _) => "Auto code redemption: ✗ Off".to_string(),
        (Locale::En, true, Some(ts)) => {
            format!("Auto code redemption: ✓ <t:{}:R>", ts.timestamp())
        }
        (Locale::En, true, None) => "Auto code redemption: ✓ Ready".to_string(),
        (Locale::Vi, false, _) => "Tự động nhập code: ✗ Tắt".to_string(),
        (Locale::Vi, true, Some(ts)) => format!("Tự động nhập code: ✓ <t:{}:R>", ts.timestamp()),
        (Locale::Vi, true, None) => "Tự động nhập code: ✓ Sẵn sàng".to_string(),
    };

    let session_line = match (loc, selected.is_valid, selected.last_verified_at) {
        (Locale::En, true, Some(ts)) => {
            format!("Session status: ✓ Valid (<t:{}:R>)", ts.timestamp())
        }
        (Locale::En, true, None) => "Session status: ✓ Valid".to_string(),
        (Locale::En, false, _) => "Session status: ✗ Expired".to_string(),
        (Locale::Vi, true, Some(ts)) => {
            format!("Trạng thái phiên: ✓ Hợp lệ (<t:{}:R>)", ts.timestamp())
        }
        (Locale::Vi, true, None) => "Trạng thái phiên: ✓ Hợp lệ".to_string(),
        (Locale::Vi, false, _) => "Trạng thái phiên: ✗ Hết hạn".to_string(),
    };

    let watcher_line = match (loc, last_poll_at) {
        (Locale::En, Some(ts)) => format!("Watcher sync: ✓ <t:{}:R>", ts.timestamp()),
        (Locale::En, None) => "Watcher sync: ✓ Active".to_string(),
        (Locale::Vi, Some(ts)) => format!("Đồng bộ nguồn code: ✓ <t:{}:R>", ts.timestamp()),
        (Locale::Vi, None) => "Đồng bộ nguồn code: ✓ Đang chạy".to_string(),
    };

    let mut embed = json!({
        "title": format!("{} ({})", selected.nickname, selected.uid),
        "color": COLOR_ACCOUNTS_PANEL,
        "fields": [
            {
                "name": game_field_name,
                "value": format!("Silver Palace\nServer: `{}`", selected.server),
                "inline": false
            },
            {
                "name": status_field_name,
                "value": format!("{auto_line}\n{session_line}\n{watcher_line}"),
                "inline": false
            }
        ],
        "footer": { "text": footer },
        "timestamp": Utc::now().to_rfc3339(),
    });
    if let Some(icon) = safe_http(&selected.avatar_url) {
        embed["thumbnail"] = json!({ "url": icon });
    }

    let mut visible_accounts: Vec<&GameAccount> = Vec::with_capacity(accounts.len().min(25));
    if accounts.iter().take(25).any(|a| a.id == selected.id) {
        visible_accounts.extend(accounts.iter().take(25));
    } else {
        visible_accounts.push(selected);
        visible_accounts.extend(accounts.iter().filter(|a| a.id != selected.id).take(24));
    }

    let select_options: Vec<Value> = visible_accounts
        .into_iter()
        .map(|acc| {
            let label = format!("{} ({})", acc.nickname, acc.uid);
            let status_txt = match (loc, acc.is_valid) {
                (Locale::En, true) => "Valid",
                (Locale::En, false) => "Expired",
                (Locale::Vi, true) => "Hợp lệ",
                (Locale::Vi, false) => "Hết hạn",
            };
            json!({
                "label": truncate_utf8(&label, 100),
                "value": acc.id.to_string(),
                "description": format!("Silver Palace • {} • {}", acc.server, status_txt),
                "default": acc.id == selected.id,
            })
        })
        .collect();

    let placeholder = match loc {
        Locale::En => "Select your default Silver Palace account",
        Locale::Vi => "Chọn tài khoản Silver Palace mặc định",
    };

    let components = json!([
        {
            "type": 1,
            "components": [{
                "type": 3,
                "custom_id": "sp_acc:select",
                "placeholder": placeholder,
                "options": select_options
            }]
        },
        {
            "type": 1,
            "components": [
                { "type": 2, "style": 1, "label": btn_add, "custom_id": "sp_acc:add" },
                { "type": 2, "style": 2, "label": btn_rename, "custom_id": "sp_acc:rename" },
                { "type": 2, "style": 4, "label": btn_delete, "custom_id": "sp_acc:delete" },
            ]
        },
        {
            "type": 1,
            "components": [
                { "type": 2, "style": 1, "label": btn_settings, "custom_id": "sp_acc:settings" },
                { "type": 2, "style": 3, "label": btn_redeem, "custom_id": "sp_acc:redeem" },
                { "type": 2, "style": 2, "label": btn_verify, "custom_id": "sp_acc:verify" },
                { "type": 2, "style": 2, "label": btn_stamina, "custom_id": "sp_acc:stamina" },
            ]
        }
    ]);

    (tip, embed, components)
}

/// Ephemeral chooser shown when clicking `+ Add accounts` on `/accounts`:
/// Offers direct web Email/OTP Connect Portal link AND manual paste modal button.
pub fn build_add_account_chooser(
    connect_url: &str,
    session: &ConnectSession,
    ttl_seconds: i64,
) -> (Value, Value) {
    let mins = (ttl_seconds / 60).max(1);
    let (title, desc, footer, login_btn, manual_btn, portal_btn) = match session.locale {
        Locale::En => (
            "Add Silver Palace Account",
            "Choose your preferred way to link your Silver Palace account:\n\
            1. **Sign in via Connect Portal (Recommended):** Log in with **Email / OTP** or **Password** (or Bookmarklet / Copy as fetch) and auto-select your character.\n\
            2. **Paste Session Manually:** Open a quick Discord modal to paste JSON / Copy as fetch / Copy as cURL directly.\n\n\
            Your credentials are encrypted with Fernet at rest and never logged.",
            format!("Single-use signed link — expires in {mins} minute(s)"),
            "🔗 Sign in Silver Palace (Email / OTP)",
            "📝 Paste Session Manually",
            "🌐 Gift Portal",
        ),
        Locale::Vi => (
            "Thêm tài khoản Silver Palace",
            "Chọn cách liên kết tài khoản Silver Palace:\n\
            1. **Đăng nhập qua Web Connect Portal (Khuyên dùng):** Đăng nhập trực tiếp bằng **Email / OTP** hoặc **Mật khẩu** (hoặc Bookmarklet / Copy as fetch) và tự nhận danh sách nhân vật.\n\
            2. **Dán phiên thủ công:** Mở form ngay trong Discord để dán JSON / Copy as fetch / Copy as cURL.\n\n\
            Token được mã hóa Fernet an toàn khi lưu trữ và không bao giờ ghi log.",
            format!("Liên kết dùng 1 lần — hết hạn sau {mins} phút"),
            "🔗 Đăng nhập Silver Palace (Email / OTP)",
            "📝 Dán phiên thủ công",
            "🌐 Trang nhập code",
        ),
    };

    let embed = json!({
        "title": title,
        "description": desc,
        "color": COLOR_ACCOUNTS_PANEL,
        "footer": { "text": footer },
        "timestamp": Utc::now().to_rfc3339(),
    });
    let components = json!([{
        "type": 1,
        "components": [
            { "type": 2, "style": 5, "label": login_btn, "url": connect_url },
            { "type": 2, "style": 2, "label": manual_btn, "custom_id": "sp_acc:manual_modal" },
            { "type": 2, "style": 5, "label": portal_btn, "url": GIFT_PORTAL_URL },
        ]
    }]);
    (embed, components)
}

pub fn build_auth_error_embed(account: &GameAccount, locale: Locale) -> Value {
    let (title, desc, footer) = match locale {
        Locale::En => (
            "Account Session Expired",
            format!(
                "Auto-redemption was paused for **{} ({})** because its stored session expired.\n\nClick **Reconnect** below to refresh your session.",
                account.nickname, account.uid
            ),
            "Your credentials are encrypted with Fernet and never logged.",
        ),
        Locale::Vi => (
            "Phiên đăng nhập tài khoản đã hết hạn",
            format!(
                "Tự động nhập code đã tạm dừng cho **{} ({})** vì phiên đăng nhập đã hết hạn.\n\nBấm **Đăng nhập lại** bên dưới để làm mới phiên qua trang kết nối.",
                account.nickname, account.uid
            ),
            "Token của bạn được mã hóa Fernet an toàn và không bao giờ ghi log.",
        ),
    };
    let mut author = json!({ "name": format!("{} ({})", account.nickname, account.uid) });
    if let Some(icon) = safe_http(&account.avatar_url) {
        author["icon_url"] = Value::String(icon.to_string());
    }
    json!({
        "author": author,
        "title": title,
        "description": desc,
        "color": COLOR_AUTH_ERROR,
        "footer": { "text": footer },
        "timestamp": Utc::now().to_rfc3339(),
    })
}

pub fn build_connect_portal_embed(session: &ConnectSession, ttl_seconds: i64) -> Value {
    let mins = (ttl_seconds / 60).max(1);
    let (title, desc, footer) = match session.locale {
        Locale::En => (
            "Connect Your Silver Palace Account",
            "Link your account securely in 2 quick steps:\n\
            1. Click **Open Connect Portal** below.\n\
            2. Sign in directly with **Email / OTP** or **Password**, OR use the **1-Click Bookmarklet** / **Smart Paste** (`Copy as fetch` / `Copy as cURL` / JSON).\n\n\
            Your credentials are encrypted with Fernet at rest and never logged.",
            format!("Single-use signed link — expires in {mins} minute(s)"),
        ),
        Locale::Vi => (
            "Kết nối tài khoản Silver Palace",
            "Liên kết tài khoản an toàn chỉ với 2 bước:\n\
            1. Bấm **Mở trang kết nối** bên dưới.\n\
            2. Đăng nhập trực tiếp bằng **Email / OTP** hoặc **Mật khẩu**, HOẶC dùng **Bookmarklet 1 chạm** / dán **Copy as fetch / Copy as cURL / JSON**.\n\n\
            Token của bạn được mã hóa Fernet khi lưu trữ và không bao giờ ghi log.",
            format!("Liên kết dùng 1 lần — hết hạn sau {mins} phút"),
        ),
    };
    json!({
        "title": title,
        "description": desc,
        "color": COLOR_NEW_CODES,
        "footer": { "text": footer },
        "timestamp": Utc::now().to_rfc3339(),
    })
}

pub fn build_link_buttons(connect_url: &str, locale: Locale, is_reconnect: bool) -> Value {
    let (primary_label, portal_label) = match (locale, is_reconnect) {
        (Locale::En, false) => ("🔗 Open Connect Portal", "🌐 Silver Palace Gift Portal"),
        (Locale::En, true) => ("🔑 Reconnect", "🌐 Silver Palace Gift Portal"),
        (Locale::Vi, false) => ("🔗 Mở trang kết nối", "🌐 Trang nhập code chính thức"),
        (Locale::Vi, true) => ("🔑 Đăng nhập lại", "🌐 Trang nhập code chính thức"),
    };
    json!([{
        "type": 1,
        "components": [
            { "type": 2, "style": 5, "label": primary_label, "url": connect_url },
            { "type": 2, "style": 5, "label": portal_label, "url": GIFT_PORTAL_URL },
        ]
    }])
}

pub fn build_account_connected_embed(
    account: &GameAccount,
    history_synced: usize,
    locale: Locale,
) -> Value {
    let (title, mut desc, footer) = match locale {
        Locale::En => (
            "Account Connected Successfully!",
            format!(
                "Your Silver Palace account **{} ({})** on **{}** is now linked and ready.",
                account.nickname, account.uid, account.server
            ),
            "Manage your accounts anytime with /accounts or /settings",
        ),
        Locale::Vi => (
            "Kết nối tài khoản thành công!",
            format!(
                "Tài khoản Silver Palace **{} ({})** (Server **{}**) đã được liên kết sẵn sàng.",
                account.nickname, account.uid, account.server
            ),
            "Quản lý tài khoản bất cứ lúc nào bằng /accounts hoặc /settings",
        ),
    };
    if history_synced > 0 {
        let extra = match locale {
            Locale::En => format!(
                "\nSynced **{history_synced}** previously claimed code(s) from official history."
            ),
            Locale::Vi => format!(
                "\nĐã đồng bộ **{history_synced}** code đã nhập trước đó từ lịch sử chính thức."
            ),
        };
        desc.push_str(&extra);
    }
    json!({
        "title": title,
        "description": desc,
        "color": COLOR_SUCCESS,
        "footer": { "text": footer },
        "timestamp": Utc::now().to_rfc3339(),
    })
}

pub fn build_new_codes_alert_embed(codes: &[GiftCode], locale: Locale) -> (Value, Value) {
    let (title, intro, footer, btn_redeem, btn_portal) = match locale {
        Locale::En => (
            if codes.len() == 1 {
                "New Silver Palace Gift Code!"
            } else {
                "New Silver Palace Gift Codes!"
            },
            "Fresh verified gift code(s) are now available for Silver Palace:",
            "Click 'Redeem Now' below or use /redeem in chat",
            "🎁 Redeem Now",
            "🌐 Gift Portal",
        ),
        Locale::Vi => (
            if codes.len() == 1 {
                "Code Silver Palace mới!"
            } else {
                "Các code Silver Palace mới!"
            },
            "Vừa xác nhận gift code mới cho Silver Palace:",
            "Bấm 'Nhập ngay' bên dưới hoặc dùng lệnh /redeem",
            "🎁 Nhập ngay",
            "🌐 Trang nhập code",
        ),
    };

    let mut lines = Vec::with_capacity(codes.len() + 2);
    lines.push(intro.to_string());
    lines.push(String::new());
    for c in codes {
        let rew = if c.rewards.is_empty() {
            "In-game rewards"
        } else {
            &c.rewards
        };
        lines.push(format!("🎁 **`{}`** — {} (`{}`)", c.code, rew, c.server_scope));
    }

    let embed = json!({
        "title": title,
        "description": lines.join("\n"),
        "color": COLOR_NEW_CODES,
        "footer": { "text": footer },
        "timestamp": Utc::now().to_rfc3339(),
    });

    let portal_link = if codes.len() == 1 {
        format!("{GIFT_PORTAL_URL}?code={}", codes[0].code)
    } else {
        GIFT_PORTAL_URL.to_string()
    };

    let components = json!([{
        "type": 1,
        "components": [
            { "type": 2, "style": 3, "label": btn_redeem, "custom_id": "sp_buddy:new_code_redeem_now" },
            { "type": 2, "style": 5, "label": btn_portal, "url": portal_link },
        ]
    }]);

    (embed, components)
}

pub fn build_accounts_embed(accounts: &[GameAccount], locale: Locale) -> Value {
    if accounts.is_empty() {
        let (title, desc) = match locale {
            Locale::En => (
                "Linked Silver Palace Accounts (0)",
                "No linked accounts yet. Run `/accounts` or `/account connect` to link yours.",
            ),
            Locale::Vi => (
                "Tài khoản Silver Palace đã liên kết (0)",
                "Bạn chưa liên kết tài khoản nào. Dùng `/accounts` hoặc `/account connect` để kết nối.",
            ),
        };
        return json!({ "title": title, "description": desc, "color": COLOR_NEW_CODES });
    }
    let fields: Vec<Value> = accounts
        .iter()
        .map(|a| {
            let def = if a.is_default { " ⭐" } else { "" };
            let auto_s = if a.auto_redeem_enabled { "ON ✅" } else { "OFF ⏸️" };
            let auth_s = if a.is_valid { "Valid ✅" } else { "Expired 🔒" };
            json!({
                "name": format!("{} ({}){def}", a.nickname, a.uid),
                "value": format!("Server: `{}` • Auto: **{}** • Session: **{}**", a.server, auto_s, auth_s),
                "inline": false
            })
        })
        .collect();
    let title = match locale {
        Locale::En => format!("Linked Silver Palace Accounts ({})", accounts.len()),
        Locale::Vi => format!("Tài khoản Silver Palace đã liên kết ({})", accounts.len()),
    };
    json!({
        "title": title,
        "fields": fields,
        "color": COLOR_NEW_CODES,
        "footer": { "text": "Tokens encrypted with Fernet AES-128-CBC + HMAC-SHA256" },
        "timestamp": Utc::now().to_rfc3339(),
    })
}

pub fn build_settings_embed_and_components(settings: &UserSettings) -> (Value, Value) {
    let loc = settings.locale;
    let is_light = settings.theme.eq_ignore_ascii_case("light");
    let on_off = |b: bool| match (loc, b) {
        (Locale::En, true) => "ON",
        (Locale::En, false) => "OFF",
        (Locale::Vi, true) => "BẬT",
        (Locale::Vi, false) => "TẮT",
    };
    let theme_label = match (loc, is_light) {
        (Locale::En, true) => "Light",
        (Locale::En, false) => "Dark",
        (Locale::Vi, true) => "Sáng (Light)",
        (Locale::Vi, false) => "Tối (Dark)",
    };

    let (title, desc, b_auto, b_dm, b_alr, b_theme, b_lang) = match loc {
        Locale::En => (
            "Ashley the Assistant Settings",
            format!(
                "• **Auto Code Redemption:** `{}`\n• **DM Notifications:** `{}`\n• **Notify Already Redeemed:** `{}`\n• **Theme:** `{theme_label}`\n• **Language:** `EN`",
                on_off(settings.auto_redeem),
                on_off(settings.dm_notifications),
                on_off(settings.notify_on_already_redeemed),
            ),
            format!("Auto Redeem: {}", on_off(settings.auto_redeem)),
            format!("DM Alerts: {}", on_off(settings.dm_notifications)),
            format!(
                "Already Redeemed: {}",
                on_off(settings.notify_on_already_redeemed)
            ),
            if is_light {
                "☀️ Theme: Light → Dark".to_string()
            } else {
                "🌙 Theme: Dark → Light".to_string()
            },
            "🌐 Language: EN → VI".to_string(),
        ),
        Locale::Vi => (
            "Cài đặt Ashley the Assistant",
            format!(
                "• **Tự động nhập code:** `{}`\n• **Thông báo DM:** `{}`\n• **Báo code đã nhập:** `{}`\n• **Giao diện:** `{theme_label}`\n• **Ngôn ngữ:** `VI`",
                on_off(settings.auto_redeem),
                on_off(settings.dm_notifications),
                on_off(settings.notify_on_already_redeemed),
            ),
            format!("Tự nhập code: {}", on_off(settings.auto_redeem)),
            format!("Thông báo DM: {}", on_off(settings.dm_notifications)),
            format!(
                "Báo đã nhập: {}",
                on_off(settings.notify_on_already_redeemed)
            ),
            if is_light {
                "☀️ Giao diện: Sáng → Tối".to_string()
            } else {
                "🌙 Giao diện: Tối → Sáng".to_string()
            },
            "🌐 Ngôn ngữ: VI → EN".to_string(),
        ),
    };

    let embed = json!({
        "title": title,
        "description": desc,
        "color": COLOR_REDEEM_RESULTS,
        "timestamp": Utc::now().to_rfc3339(),
    });

    let uid = settings.discord_user_id;
    let components = json!([
        {
            "type": 1,
            "components": [
                {
                    "type": 2,
                    "style": if settings.auto_redeem { 3 } else { 2 },
                    "label": b_auto,
                    "custom_id": format!("sp_settings:{uid}:auto")
                },
                {
                    "type": 2,
                    "style": if settings.dm_notifications { 3 } else { 2 },
                    "label": b_dm,
                    "custom_id": format!("sp_settings:{uid}:dm")
                },
                {
                    "type": 2,
                    "style": if settings.notify_on_already_redeemed { 3 } else { 2 },
                    "label": b_alr,
                    "custom_id": format!("sp_settings:{uid}:already")
                }
            ]
        },
        {
            "type": 1,
            "components": [
                {
                    "type": 2,
                    "style": 2,
                    "label": b_theme,
                    "custom_id": format!("sp_settings:{uid}:theme")
                },
                {
                    "type": 2,
                    "style": 1,
                    "label": b_lang,
                    "custom_id": format!("sp_settings:{uid}:lang")
                }
            ]
        }
    ]);

    (embed, components)
}

pub fn build_active_codes_embed(codes: &[GiftCode], locale: Locale) -> Value {
    let title = match locale {
        Locale::En => format!("Active Silver Palace Codes ({})", codes.len()),
        Locale::Vi => format!("Code Silver Palace đang hoạt động ({})", codes.len()),
    };
    let desc = if codes.is_empty() {
        match locale {
            Locale::En => "No active codes currently recorded.".to_string(),
            Locale::Vi => "Hiện chưa có gift code nào đang hoạt động.".to_string(),
        }
    } else {
        codes
            .iter()
            .map(|c| {
                let rew = if c.rewards.is_empty() {
                    "In-game rewards"
                } else {
                    &c.rewards
                };
                format!(
                    "🎁 **`{}`** — {}\n`{}` • `{}`",
                    c.code, rew, c.server_scope, c.source
                )
            })
            .collect::<Vec<_>>()
            .join("\n\n")
    };
    json!({
        "title": title,
        "description": desc,
        "color": COLOR_NEW_CODES,
        "timestamp": Utc::now().to_rfc3339(),
    })
}

pub fn build_history_embed(
    account: &GameAccount,
    records: &[RedemptionRecord],
    locale: Locale,
) -> Value {
    let title = match locale {
        Locale::En => format!("Redemption History — {} ({})", account.nickname, account.uid),
        Locale::Vi => format!("Lịch sử nhập code — {} ({})", account.nickname, account.uid),
    };
    let desc = if records.is_empty() {
        match locale {
            Locale::En => "No redemption history yet.".to_string(),
            Locale::Vi => "Chưa có lịch sử nhập code nào.".to_string(),
        }
    } else {
        records
            .iter()
            .map(|r| {
                format!(
                    "{} **`{}`** — {} (`{}`)",
                    r.status.icon(),
                    r.code,
                    r.status.label(locale),
                    r.redeemed_at.format("%Y-%m-%d %H:%M UTC")
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    json!({
        "title": title,
        "description": desc,
        "color": COLOR_REDEEM_RESULTS,
        "timestamp": Utc::now().to_rfc3339(),
    })
}

pub fn build_status_embed(
    mode: &str,
    active_codes_count: usize,
    dashboard_url: &str,
    watch_states: &[SourceWatchState],
    locale: Locale,
) -> Value {
    let title = match locale {
        Locale::En => "Ashley the Assistant — Passive Rust Daemon Status",
        Locale::Vi => "Ashley the Assistant — Trạng thái hệ thống Rust 24/7",
    };
    let sources_text = if watch_states.is_empty() {
        "—".to_string()
    } else {
        watch_states
            .iter()
            .take(8)
            .map(|s| {
                let st = s
                    .last_status
                    .map_or_else(|| "pending".to_string(), |c| format!("HTTP {c}"));
                format!("• `{st}` {}", s.url)
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    json!({
        "title": title,
        "color": COLOR_SUCCESS,
        "fields": [
            { "name": "Runtime", "value": "`Rust v0.3 (static musl)`", "inline": true },
            { "name": "Mode", "value": format!("`{mode}`"), "inline": true },
            { "name": "Active Codes", "value": format!("`{active_codes_count}`"), "inline": true },
            { "name": "Dashboard", "value": dashboard_url, "inline": false },
            { "name": format!("Watched Sources ({})", watch_states.len()), "value": sources_text, "inline": false },
        ],
        "timestamp": Utc::now().to_rfc3339(),
    })
}

pub fn build_sources_embed(
    watch_states: &[SourceWatchState],
    custom_sources: &[CustomSource],
    x_handles: &[String],
    locale: Locale,
) -> Value {
    let (title, x_header, custom_header) = match locale {
        Locale::En => (
            "Watched Silver Palace Code Sources",
            "**X (Twitter) Handles:**",
            "**Custom Sources:**",
        ),
        Locale::Vi => (
            "Nguồn theo dõi code Silver Palace",
            "**Tài khoản X (Twitter):**",
            "**Nguồn tùy chỉnh:**",
        ),
    };
    let mut lines = Vec::with_capacity(watch_states.len() + custom_sources.len() + x_handles.len() + 4);
    for s in watch_states {
        let st = s
            .last_status
            .map_or_else(|| "pending".to_string(), |c| format!("HTTP {c}"));
        lines.push(format!("• `{st}` {}", s.url));
    }
    if !x_handles.is_empty() {
        if !lines.is_empty() {
            lines.push(String::new());
        }
        lines.push(x_header.to_string());
        for handle in x_handles {
            let clean = handle.trim_start_matches('@');
            lines.push(format!("• `@{clean}` — https://x.com/{clean}"));
        }
    }
    if !custom_sources.is_empty() {
        if !lines.is_empty() {
            lines.push(String::new());
        }
        lines.push(custom_header.to_string());
        for c in custom_sources {
            lines.push(format!("• `#{} [{}]` {} — {}", c.id, c.kind, c.label, c.url));
        }
    }
    json!({
        "title": title,
        "description": if lines.is_empty() { "None".to_string() } else { lines.join("\n") },
        "color": COLOR_NEW_CODES,
        "timestamp": Utc::now().to_rfc3339(),
    })
}

pub fn build_code_check_report_embed(report: &CodeCheckReport, locale: Locale) -> Value {
    let (title, empty_desc, f_checked, f_kept, f_removed, f_skipped, footer) = match locale {
        Locale::En => (
            "Gift Code Expiry Check Report",
            "No active gift codes to check.",
            "Checked",
            "Kept Active",
            "Removed",
            "Skipped",
            "Expired or invalid codes are automatically removed from the active list",
        ),
        Locale::Vi => (
            "Báo cáo kiểm tra hạn Gift Code",
            "Không có gift code nào đang hoạt động để kiểm tra.",
            "Đã kiểm tra",
            "Còn hoạt động",
            "Đã loại bỏ",
            "Bỏ qua",
            "Các code hết hạn hoặc không hợp lệ đã tự động bị loại khỏi danh sách hoạt động",
        ),
    };

    let description = if report.entries.is_empty() {
        empty_desc.to_string()
    } else {
        let lines: Vec<String> = report
            .entries
            .iter()
            .map(|e| {
                let icon = match e.action {
                    CodeCheckAction::KeptActive => "✅",
                    CodeCheckAction::RemovedExpired => "⌛",
                    CodeCheckAction::RemovedInvalid => "❌",
                    CodeCheckAction::Skipped => "⏭️",
                };
                format!("{icon} **`{}`** — {}", e.code, e.reason)
            })
            .collect();
        let joined = lines.join("\n");
        if joined.len() > 3900 {
            format!("{}...", truncate_utf8(&joined, 3897))
        } else {
            joined
        }
    };

    let color = if report.removed > 0 {
        COLOR_REMINDER
    } else if report.kept_active > 0 {
        COLOR_SUCCESS
    } else {
        COLOR_NEW_CODES
    };

    json!({
        "title": title,
        "description": description,
        "color": color,
        "fields": [
            { "name": f_checked, "value": format!("`{}`", report.checked), "inline": true },
            { "name": f_kept, "value": format!("`{}`", report.kept_active), "inline": true },
            { "name": f_removed, "value": format!("`{}`", report.removed), "inline": true },
            { "name": f_skipped, "value": format!("`{}`", report.skipped), "inline": true },
        ],
        "footer": { "text": footer },
        "timestamp": report.checked_at.to_rfc3339(),
    })
}

/// Legit 12-day keep-alive DM reminder for Wispbyte Free Tier (14-day dashboard check-in policy).
pub fn build_keepalive_reminder_embed(url: &str, days: u64, locale: Locale) -> (Value, Value) {
    let (title, desc, btn) = match locale {
        Locale::En => (
            "⏰ Hosting Keep-Alive Check-In Reminder",
            format!(
                "It has been **{days} days** since your last check-in reminder. Click the button below to open your Wispbyte dashboard once so your free 24/7 server stays active!"
            ),
            "🔗 Open Wispbyte Dashboard",
        ),
        Locale::Vi => (
            "⏰ Nhắc điểm danh giữ server 24/7 trên Wispbyte",
            format!(
                "Đã qua **{days} ngày** rồi — bấm nút bên dưới để mở nhanh Wispbyte Dashboard (3 giây) giúp server miễn phí của bạn duy trì 24/7 không bị tạm dừng nha!"
            ),
            "🔗 Mở Wispbyte Dashboard",
        ),
    };
    let embed = json!({
        "title": title,
        "description": desc,
        "color": COLOR_REMINDER,
        "footer": { "text": "Ashley the Assistant • 24/7 Keep-Alive Reminder" },
        "timestamp": Utc::now().to_rfc3339(),
    });
    let components = json!([{
        "type": 1,
        "components": [{ "type": 2, "style": 5, "label": btn, "url": url }]
    }]);
    (embed, components)
}

/// Render a 10-slot Vitality progress bar using Discord Twemoji squares so PC (Windows/macOS/Linux)
/// and mobile clients render identical heights with zero system-font fallback overlap.
fn render_vitality_bar(current: u32, cap: u32) -> String {
    let blocks = 10usize;
    let filled = ((current.min(cap) as usize) * blocks)
        .checked_div(cap as usize)
        .unwrap_or(blocks);
    let empty = blocks.saturating_sub(filled);
    let pct = (current.min(cap) * 100).checked_div(cap).unwrap_or(100);
    let fill_glyph = if current > cap {
        '🟪'
    } else if current >= cap {
        '🟥'
    } else if pct >= 85 {
        '🟨'
    } else {
        '🟦'
    };
    let mut bar = String::with_capacity(blocks * 4);
    for _ in 0..filled {
        bar.push(fill_glyph);
    }
    for _ in 0..empty {
        bar.push('⬛');
    }
    if current > cap {
        format!("{bar} **100%+** (+{})", current - cap)
    } else {
        format!("{bar} **{pct}%**")
    }
}

/// Interactive `/stamina` panel for Silver Palace Vitality / Tinh Lực (cap 240, 1 per 6m).
pub fn build_stamina_panel(
    tracker: Option<&StaminaTracker>,
    default_account: Option<&GameAccount>,
    now: DateTime<Utc>,
    locale: Locale,
) -> (Value, Value) {
    let has_live = tracker.is_some_and(StaminaTracker::has_live_card);
    let (
        title,
        footer,
        lbl_set,
        lbl_empty,
        lbl_alert_on,
        lbl_alert_off,
        lbl_thresh_prefix,
        lbl_live_on,
        lbl_live_off,
    ) = match locale {
        Locale::En => (
            if has_live {
                "⚡ Vitality Tracker — Silver Palace • LIVE"
            } else {
                "⚡ Vitality Tracker — Silver Palace"
            },
            if has_live {
                "LIVE DM card auto-updates every +1 Vitality (6 min) • Tap -30 / -60 after farming"
            } else {
                "No official web Vitality API yet — tap Live DM Card for auto-updates every +1 (6 min)"
            },
            "✏️ Set Value",
            "0 (Empty)",
            "🔔 DM Alert: ON",
            "🔕 DM Alert: OFF",
            "🎯 Alert",
            "📡 Live DM: ON",
            "📡 Live DM Card",
        ),
        Locale::Vi => (
            if has_live {
                "⚡ Theo dõi Tinh Lực — Silver Palace • LIVE"
            } else {
                "⚡ Theo dõi Tinh Lực — Silver Palace"
            },
            if has_live {
                "Bảng LIVE DM tự cập nhật mỗi +1 Tinh Lực (6 phút) • Bấm -30 / -60 sau khi đi phụ bản"
            } else {
                "Game chưa có API Tinh Lực trên web — bấm Bảng Live (DM) để tự nhảy số mỗi +1 (6 phút)"
            },
            "✏️ Nhập số",
            "0 (Hết)",
            "🔔 Báo DM: BẬT",
            "🔕 Báo DM: TẮT",
            "🎯 Mốc",
            "📡 Live DM: BẬT",
            "📡 Bảng Live (DM)",
        ),
    };

    let mut embed = if let Some(tr) = tracker {
        let current = tr.current_value(now);
        let threshold = tr.alert_threshold.min(VITALITY_CAP);
        let bar = render_vitality_bar(current, VITALITY_CAP);

        let next_txt = match (locale, tr.next_point_at(now)) {
            (_, Some(ts)) => format!("<t:{}:R>", ts.timestamp()),
            (Locale::En, None) => "Capped (no natural regen)".to_string(),
            (Locale::Vi, None) => "Đã đạt trần (ngừng hồi tự nhiên)".to_string(),
        };
        let target_txt = match (locale, tr.target_at(threshold, now)) {
            (_, Some(ts)) => format!("<t:{}:t> (<t:{}:R>)", ts.timestamp(), ts.timestamp()),
            (Locale::En, None) => "Reached ✅".to_string(),
            (Locale::Vi, None) => "Đã đạt mốc ✅".to_string(),
        };
        let full_txt = match (locale, tr.full_at(now)) {
            (_, Some(ts)) => format!("<t:{}:t> (<t:{}:R>)", ts.timestamp(), ts.timestamp()),
            (Locale::En, None) => "Full ✅".to_string(),
            (Locale::Vi, None) => "Đã đầy ✅".to_string(),
        };

        let (f_vit, f_regen, f_next, f_thresh, f_full, f_alert, regen_val, alert_val) =
            match locale {
                Locale::En => (
                    "Current Vitality",
                    "Regen Rate",
                    "Next +1",
                    format!("Alert Target ({threshold}/{VITALITY_CAP})"),
                    format!("Full ({VITALITY_CAP}/{VITALITY_CAP})"),
                    "DM Alert",
                    "`1 / 6 min` (`10 / hr`)",
                    if tr.alert_enabled {
                        format!("🟢 **ON** at `{threshold}/{VITALITY_CAP}`")
                    } else {
                        "⚪ **OFF**".to_string()
                    },
                ),
                Locale::Vi => (
                    "Tinh Lực hiện tại",
                    "Tốc độ hồi",
                    "Hồi +1 tiếp theo",
                    format!("Đạt mốc báo ({threshold}/{VITALITY_CAP})"),
                    format!("Đầy ({VITALITY_CAP}/{VITALITY_CAP})"),
                    "Nhắc qua DM",
                    "`1 / 6 phút` (`10 / giờ`)",
                    if tr.alert_enabled {
                        format!("🟢 **BẬT** tại `{threshold}/{VITALITY_CAP}`")
                    } else {
                        "⚪ **TẮT**".to_string()
                    },
                ),
            };

        let color = if current >= VITALITY_CAP {
            COLOR_AUTH_ERROR
        } else if current >= threshold {
            COLOR_REMINDER
        } else {
            COLOR_STAMINA
        };

        json!({
            "title": title,
            "description": format!("⚡ **{current} / {VITALITY_CAP}**\n{bar}"),
            "color": color,
            "fields": [
                { "name": f_vit, "value": format!("`{current}/{VITALITY_CAP}`"), "inline": true },
                { "name": f_regen, "value": regen_val, "inline": true },
                { "name": f_next, "value": next_txt, "inline": true },
                { "name": f_thresh, "value": target_txt, "inline": true },
                { "name": f_full, "value": full_txt, "inline": true },
                { "name": f_alert, "value": alert_val, "inline": true },
            ],
            "footer": { "text": footer },
            "timestamp": now.to_rfc3339(),
        })
    } else {
        let desc = match locale {
            Locale::En => format!(
                "No Vitality value synced yet.\n\n\
                • **Max Cap:** `{VITALITY_CAP}` (no natural overflow)\n\
                • **Regen Rate:** `1` every `6 min` (`10/hr`, `24h` from `0 → {VITALITY_CAP}`)\n\
                • **Quick Controls:** `-30` (standard run), `-60` (2× run), `+60` (Stabiliser)\n\n\
                Tap **✏️ Set Value** below or run `/stamina current:120` to start live tracking & DM alerts!"
            ),
            Locale::Vi => format!(
                "Bạn chưa đồng bộ số Tinh Lực hiện tại.\n\n\
                • **Giới hạn tối đa:** `{VITALITY_CAP}` (không tự tích lũy tràn)\n\
                • **Tốc độ hồi:** `1` mỗi `6 phút` (`10/giờ`, `24 giờ` từ `0 → {VITALITY_CAP}`)\n\
                • **Nút thao tác nhanh:** `-30` (1 lượt), `-60` (lượt ×2), `+60` (Stabiliser)\n\n\
                Bấm **✏️ Nhập số** bên dưới hoặc chạy `/stamina current:120` để bắt đầu đếm giờ và nhận nhắc DM!"
            ),
        };
        json!({
            "title": title,
            "description": desc,
            "color": COLOR_STAMINA,
            "footer": { "text": footer },
            "timestamp": now.to_rfc3339(),
        })
    };

    if let Some(acc) = default_account {
        let mut author = json!({ "name": format!("{} ({})", acc.nickname, acc.uid) });
        if let Some(icon) = safe_http(&acc.avatar_url) {
            author["icon_url"] = Value::String(icon.to_string());
        }
        embed["author"] = author;
    }

    let no_tracker = tracker.is_none();
    let alert_on = tracker.is_some_and(|t| t.alert_enabled);
    let thresh = tracker.map_or(220, |t| t.alert_threshold.min(VITALITY_CAP));

    let components = json!([
        {
            "type": 1,
            "components": [
                {
                    "type": 2,
                    "style": 1,
                    "label": lbl_set,
                    "custom_id": "sp_stam:modal",
                    "disabled": false
                },
                {
                    "type": 2,
                    "style": 2,
                    "label": "-30",
                    "custom_id": "sp_stam:adj:-30",
                    "disabled": no_tracker
                },
                {
                    "type": 2,
                    "style": 2,
                    "label": "-60",
                    "custom_id": "sp_stam:adj:-60",
                    "disabled": no_tracker
                },
                {
                    "type": 2,
                    "style": 3,
                    "label": "+60",
                    "custom_id": "sp_stam:adj:+60",
                    "disabled": no_tracker
                },
                {
                    "type": 2,
                    "style": 2,
                    "label": "↻",
                    "custom_id": "sp_stam:refresh",
                    "disabled": false
                }
            ]
        },
        {
            "type": 1,
            "components": [
                {
                    "type": 2,
                    "style": 4,
                    "label": lbl_empty,
                    "custom_id": "sp_stam:set0",
                    "disabled": no_tracker
                },
                {
                    "type": 2,
                    "style": if alert_on { 3 } else { 2 },
                    "label": if alert_on { lbl_alert_on } else { lbl_alert_off },
                    "custom_id": "sp_stam:toggle",
                    "disabled": no_tracker
                },
                {
                    "type": 2,
                    "style": 2,
                    "label": format!("{lbl_thresh_prefix}: {thresh}/{VITALITY_CAP}"),
                    "custom_id": "sp_stam:cycle_thresh",
                    "disabled": no_tracker
                },
                {
                    "type": 2,
                    "style": if has_live { 3 } else { 1 },
                    "label": if has_live { lbl_live_on } else { lbl_live_off },
                    "custom_id": "sp_stam:pin_live",
                    "disabled": no_tracker
                }
            ]
        }
    ]);

    (embed, components)
}

/// Proactive HoyoBuddy-style DM alert sent when Vitality reaches the user's configured threshold.
pub fn build_stamina_alert_embed(
    tracker: &StaminaTracker,
    default_account: Option<&GameAccount>,
    now: DateTime<Utc>,
    locale: Locale,
) -> (Value, Value) {
    let current = tracker.current_value(now);
    let threshold = tracker.alert_threshold.min(VITALITY_CAP);
    let bar = render_vitality_bar(current, VITALITY_CAP);
    let is_full = current >= VITALITY_CAP;

    let full_line = match (locale, tracker.full_at(now)) {
        (Locale::En, Some(ts)) => {
            format!(
                "Full `{VITALITY_CAP}/{VITALITY_CAP}` at <t:{}:t> (<t:{}:R>)",
                ts.timestamp(),
                ts.timestamp()
            )
        }
        (Locale::En, None) => format!(
            "Vitality is **FULL ({current}/{VITALITY_CAP})** — spend soon so regen isn't wasted!"
        ),
        (Locale::Vi, Some(ts)) => {
            format!(
                "Đầy `{VITALITY_CAP}/{VITALITY_CAP}` lúc <t:{}:t> (<t:{}:R>)",
                ts.timestamp(),
                ts.timestamp()
            )
        }
        (Locale::Vi, None) => format!(
            "Tinh Lực đã **ĐẦY ({current}/{VITALITY_CAP})** — vào xả ngay để tránh tràn nhé!"
        ),
    };

    let (title, footer, lbl_empty, lbl_set) = match locale {
        Locale::En => (
            if is_full {
                "⚡ Vitality Full!"
            } else {
                "⚡ Vitality Alert — Almost Full!"
            },
            "Tap a button below after farming or configure with /stamina",
            "0 (Empty)",
            "✏️ Set Value",
        ),
        Locale::Vi => (
            if is_full {
                "⚡ Tinh Lực đã đầy!"
            } else {
                "⚡ Nhắc Tinh Lực — Sắp đầy rồi!"
            },
            "Bấm nhanh bên dưới sau khi xả hoặc điều chỉnh bằng /stamina",
            "0 (Hết)",
            "✏️ Nhập số",
        ),
    };

    let desc = match locale {
        Locale::En => format!(
            "⚡ **{current} / {VITALITY_CAP}** (reached alert threshold `{threshold}/{VITALITY_CAP}`)\n{bar}\n\n{full_line}"
        ),
        Locale::Vi => format!(
            "⚡ **{current} / {VITALITY_CAP}** (đã chạm mốc nhắc `{threshold}/{VITALITY_CAP}`)\n{bar}\n\n{full_line}"
        ),
    };

    let mut embed = json!({
        "title": title,
        "description": desc,
        "color": if is_full { COLOR_AUTH_ERROR } else { COLOR_REMINDER },
        "footer": { "text": footer },
        "timestamp": now.to_rfc3339(),
    });
    if let Some(acc) = default_account {
        let mut author = json!({ "name": format!("{} ({})", acc.nickname, acc.uid) });
        if let Some(icon) = safe_http(&acc.avatar_url) {
            author["icon_url"] = Value::String(icon.to_string());
        }
        embed["author"] = author;
    }

    let components = json!([{
        "type": 1,
        "components": [
            { "type": 2, "style": 2, "label": "-30", "custom_id": "sp_stam:adj:-30" },
            { "type": 2, "style": 2, "label": "-60", "custom_id": "sp_stam:adj:-60" },
            { "type": 2, "style": 4, "label": lbl_empty, "custom_id": "sp_stam:set0" },
            { "type": 2, "style": 1, "label": lbl_set, "custom_id": "sp_stam:modal" }
        ]
    }]);

    (embed, components)
}

pub const ADMIN_USERS_PAGE_SIZE: usize = 10;

/// Admin-only paginated user & account overview embed. Never includes auth tokens or passwords.
pub fn build_admin_users_embed_and_components(
    accounts: &[GameAccount],
    blocked_users: &[u64],
    page: usize,
    locale: Locale,
) -> (Value, Value) {
    let unique_users: HashSet<u64> = accounts.iter().map(|a| a.discord_user_id).collect();
    let total_accounts = accounts.len();
    let valid_accounts = accounts.iter().filter(|a| a.is_valid).count();
    let expired_accounts = total_accounts.saturating_sub(valid_accounts);
    let auto_on = accounts.iter().filter(|a| a.auto_redeem_enabled).count();
    let blocked_count = blocked_users.len();

    let total_pages = total_accounts.div_ceil(ADMIN_USERS_PAGE_SIZE).max(1);
    let current_page = page.clamp(1, total_pages);
    let start = (current_page - 1) * ADMIN_USERS_PAGE_SIZE;
    let end = (start + ADMIN_USERS_PAGE_SIZE).min(total_accounts);

    let description = if accounts.is_empty() {
        match locale {
            Locale::En => "No users have linked an account yet.".to_string(),
            Locale::Vi => "Chưa có người dùng nào liên kết tài khoản.".to_string(),
        }
    } else {
        let mut lines = Vec::with_capacity(end - start);
        for (offset, acc) in accounts[start..end].iter().enumerate() {
            let idx = start + offset + 1;
            let star = if acc.is_default { "★ " } else { "" };
            let validity = if acc.is_valid { "✅" } else { "🔒" };
            let auto_label = if acc.auto_redeem_enabled {
                "Auto ON"
            } else {
                "Auto OFF"
            };
            let last_ts = match acc.last_auto_redeem_at {
                Some(ts) => format!("<t:{}:R>", ts.timestamp()),
                None => "—".to_string(),
            };
            lines.push(format!(
                "`#{idx}` <@{}> (`{}`)\n{star}**{}** (`{}`) • `{}` • {validity} • {auto_label} • {last_ts}",
                acc.discord_user_id,
                acc.discord_user_id,
                acc.nickname,
                acc.uid,
                acc.server
            ));
        }
        let joined = lines.join("\n\n");
        if joined.len() > 3900 {
            format!("{}...", truncate_utf8(&joined, 3897))
        } else {
            joined
        }
    };

    let (title, f_users, f_users_val, f_status, f_status_val, f_blocked, f_blocked_list, footer, lbl_prev, lbl_refresh, lbl_next) =
        match locale {
            Locale::En => (
                "🛡️ Admin — Linked Users & Accounts",
                "Users / Accounts",
                format!("`{}` users • `{}` accs", unique_users.len(), total_accounts),
                "Session Status",
                format!("✅ `{valid_accounts}` • 🔒 `{expired_accounts}` • Auto ON: `{auto_on}`"),
                "Blocked",
                "Blocked Users (up to 10)",
                format!("Page {current_page}/{total_pages} • Tokens & passwords are never displayed"),
                "◀ Prev",
                "↻ Refresh",
                "Next ▶",
            ),
            Locale::Vi => (
                "🛡️ Admin — Danh sách người dùng & tài khoản",
                "Người dùng / Tài khoản",
                format!("`{}` người • `{}` acc", unique_users.len(), total_accounts),
                "Trạng thái phiên",
                format!("✅ `{valid_accounts}` • 🔒 `{expired_accounts}` • Auto ON: `{auto_on}`"),
                "Đang chặn",
                "Danh sách bị chặn (tối đa 10)",
                format!("Trang {current_page}/{total_pages} • Không bao giờ hiển thị token hay mật khẩu"),
                "◀ Trước",
                "↻ Làm mới",
                "Sau ▶",
            ),
        };

    let mut fields = vec![
        json!({ "name": f_users, "value": f_users_val, "inline": true }),
        json!({ "name": f_status, "value": f_status_val, "inline": true }),
        json!({ "name": f_blocked, "value": format!("`{blocked_count}`"), "inline": true }),
    ];
    if !blocked_users.is_empty() {
        let shown: Vec<String> = blocked_users
            .iter()
            .take(10)
            .map(|id| format!("<@{id}> (`{id}`)"))
            .collect();
        let mut val = shown.join(", ");
        if blocked_users.len() > 10 {
            val.push_str(&format!(" (+{})", blocked_users.len() - 10));
        }
        fields.push(json!({ "name": f_blocked_list, "value": val, "inline": false }));
    }

    let embed = json!({
        "title": title,
        "description": description,
        "color": COLOR_ACCOUNTS_PANEL,
        "fields": fields,
        "footer": { "text": footer },
        "timestamp": Utc::now().to_rfc3339(),
    });

    let prev_page = current_page.saturating_sub(1).max(1);
    let next_page = (current_page + 1).min(total_pages);
    let components = json!([{
        "type": 1,
        "components": [
            {
                "type": 2,
                "style": 2,
                "label": lbl_prev,
                "custom_id": format!("sp_admin:users:prev:{prev_page}"),
                "disabled": current_page <= 1
            },
            {
                "type": 2,
                "style": 1,
                "label": lbl_refresh,
                "custom_id": format!("sp_admin:users:refresh:{current_page}"),
                "disabled": false
            },
            {
                "type": 2,
                "style": 2,
                "label": lbl_next,
                "custom_id": format!("sp_admin:users:next:{next_page}"),
                "disabled": current_page >= total_pages
            }
        ]
    }]);

    (embed, components)
}

#[cfg(test)]
mod tests {
    use super::{
        build_accounts_panel, build_admin_users_embed_and_components,
        build_code_check_report_embed, build_redemption_results_embed, build_sources_embed,
        build_stamina_alert_embed, build_stamina_panel, truncate_utf8, COLOR_ACCOUNTS_PANEL,
        COLOR_AUTH_ERROR, COLOR_REDEEM_RESULTS, COLOR_REMINDER, COLOR_STAMINA,
    };
    use crate::models::{
        CodeCheckAction, CodeCheckEntry, CodeCheckReport, GameAccount, Locale, RedeemResult,
        RedeemStatus, StaminaTracker, UserSettings,
    };
    use chrono::Utc;
    use std::collections::HashSet;

    fn sample_account(id: u64, uid: &str, nick: &str, is_default: bool) -> GameAccount {
        let now = Utc::now();
        GameAccount {
            id,
            discord_user_id: 42,
            uid: uid.to_string(),
            nickname: nick.to_string(),
            server: "ASIA".to_string(),
            avatar_url: Some("https://cdn.example.com/shim.png".to_string()),
            auth_token_encrypted: "enc".to_string(),
            is_default,
            auto_redeem_enabled: true,
            is_valid: true,
            last_auto_redeem_at: Some(now),
            last_verified_at: Some(now),
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn hoyobuddy_embed_matches_en_vi_and_auth_color() {
        let acc = sample_account(1, "100000002", "Detective", true);
        let ok_res = [RedeemResult {
            code: "5A5VAMGNBAV3".to_string(),
            status: RedeemStatus::Success,
            message: String::new(),
            rewards: String::new(),
        }];
        let en = build_redemption_results_embed(&acc, &ok_res, Locale::En, true);
        assert_eq!(en["author"]["name"], "Detective (100000002)");
        assert_eq!(en["title"], "Code Redemption Results");
        assert_eq!(en["color"], COLOR_REDEEM_RESULTS);
        assert_eq!(
            en["description"],
            "✅ **5A5VAMGNBAV3**\nSuccessfully redeemed"
        );
        assert_eq!(
            en["footer"]["text"],
            "Turn off auto code redemption with /settings"
        );

        let vi = build_redemption_results_embed(&acc, &ok_res, Locale::Vi, true);
        assert_eq!(vi["title"], "Kết quả nhập code");
        assert_eq!(
            vi["footer"]["text"],
            "Tắt tự động nhập code bằng lệnh /settings"
        );

        let err_res = [RedeemResult {
            code: "SP777".to_string(),
            status: RedeemStatus::AuthExpired,
            message: String::new(),
            rewards: String::new(),
        }];
        let err = build_redemption_results_embed(&acc, &err_res, Locale::En, true);
        assert_eq!(err["color"], COLOR_AUTH_ERROR);
    }

    #[test]
    fn accounts_panel_renders_select_menu_and_empty_state() {
        let us_en = UserSettings::default_for(42, Locale::En);
        let (tip_empty, emb_empty, comp_empty) = build_accounts_panel(&[], &us_en, None);
        assert!(tip_empty.contains("/settings"));
        assert_eq!(emb_empty["color"], COLOR_ACCOUNTS_PANEL);
        assert_eq!(comp_empty.as_array().unwrap().len(), 1);
        assert_eq!(comp_empty[0]["components"][0]["custom_id"], "sp_acc:add");

        let now = Utc::now();
        let accs = vec![
            sample_account(1, "100000002", "Detective", true),
            sample_account(2, "803502905", "Alt", false),
        ];
        let (tip, emb, comps) = build_accounts_panel(&accs, &us_en, Some(now));
        assert!(tip.starts_with("ⓘ"));
        assert_eq!(emb["title"], "Detective (100000002)");
        assert_eq!(emb["color"], COLOR_ACCOUNTS_PANEL);
        assert!(emb["fields"][1]["value"]
            .as_str()
            .unwrap()
            .contains("Auto code redemption: ✓ <t:"));
        assert_eq!(
            emb["footer"]["text"],
            "Selected account will be the default one used for all commands"
        );
        assert_eq!(comps.as_array().unwrap().len(), 3);
        let select = &comps[0]["components"][0];
        assert_eq!(select["type"], 3);
        assert_eq!(select["custom_id"], "sp_acc:select");
        assert_eq!(select["options"][0]["default"], true);
        assert_eq!(select["options"][1]["default"], false);
        assert_eq!(comps[1]["components"][0]["custom_id"], "sp_acc:add");
        assert_eq!(comps[1]["components"][1]["custom_id"], "sp_acc:rename");
        assert_eq!(comps[1]["components"][2]["custom_id"], "sp_acc:delete");
        assert_eq!(comps[2]["components"][0]["custom_id"], "sp_acc:settings");
        assert_eq!(comps[2]["components"][1]["custom_id"], "sp_acc:redeem");
        assert_eq!(comps[2]["components"][2]["custom_id"], "sp_acc:verify");
    }

    #[test]
    fn code_check_report_embed_renders_actions_en_vi() {
        let now = Utc::now();
        let report = CodeCheckReport {
            checked: 4,
            removed: 2,
            kept_active: 1,
            skipped: 1,
            checked_at: now,
            entries: vec![
                CodeCheckEntry {
                    code: "SP1214".to_string(),
                    action: CodeCheckAction::KeptActive,
                    reason: "Accepted by portal".to_string(),
                    checked_at: now,
                },
                CodeCheckEntry {
                    code: "OLD001".to_string(),
                    action: CodeCheckAction::RemovedExpired,
                    reason: "Elementa portal: code expired".to_string(),
                    checked_at: now,
                },
                CodeCheckEntry {
                    code: "BAD002".to_string(),
                    action: CodeCheckAction::RemovedInvalid,
                    reason: "Elementa portal: invalid code".to_string(),
                    checked_at: now,
                },
                CodeCheckEntry {
                    code: "SKIP03".to_string(),
                    action: CodeCheckAction::Skipped,
                    reason: "Rate limited".to_string(),
                    checked_at: now,
                },
            ],
        };

        let emb_en = build_code_check_report_embed(&report, Locale::En);
        assert_eq!(emb_en["title"], "Gift Code Expiry Check Report");
        assert_eq!(emb_en["color"], COLOR_REMINDER);
        let desc = emb_en["description"].as_str().unwrap();
        assert!(desc.contains("✅ **`SP1214`**"));
        assert!(desc.contains("⌛ **`OLD001`**"));
        assert!(desc.contains("❌ **`BAD002`**"));
        assert!(desc.contains("⏭️ **`SKIP03`**"));
        assert_eq!(emb_en["fields"][0]["value"], "`4`");
        assert_eq!(emb_en["fields"][2]["value"], "`2`");

        let emb_vi = build_code_check_report_embed(&report, Locale::Vi);
        assert_eq!(emb_vi["title"], "Báo cáo kiểm tra hạn Gift Code");

        let x_handles = vec!["Scyrptor".to_string(), "silverpalaceEN".to_string()];
        let src_emb = build_sources_embed(&[], &[], &x_handles, Locale::Vi);
        let src_desc = src_emb["description"].as_str().unwrap();
        assert!(src_desc.contains("@Scyrptor"));
        assert!(src_desc.contains("https://x.com/silverpalaceEN"));
    }

    #[test]
    fn utf8_truncation_never_splits_multibyte_chars() {
        let sample = "✅ Kết quả nhập code tiếng Việt";
        for max_b in 0..=sample.len() {
            let cut = truncate_utf8(sample, max_b);
            assert!(cut.len() <= max_b);
        }
    }

    #[test]
    fn admin_users_embed_paginates_and_never_exposes_tokens() {
        // Empty state
        let (empty_emb, empty_comps) = build_admin_users_embed_and_components(&[], &[], 1, Locale::Vi);
        assert_eq!(empty_emb["title"], "🛡️ Admin — Danh sách người dùng & tài khoản");
        assert!(empty_emb["footer"]["text"].as_str().unwrap().contains("Trang 1/1"));
        let btns = empty_comps[0]["components"].as_array().unwrap();
        assert_eq!(btns.len(), 3);
        assert_eq!(btns[0]["disabled"], true);
        assert_eq!(btns[1]["disabled"], false);
        assert_eq!(btns[2]["disabled"], true);
        assert_ne!(btns[0]["custom_id"], btns[1]["custom_id"]);
        assert_ne!(btns[1]["custom_id"], btns[2]["custom_id"]);
        assert_ne!(btns[0]["custom_id"], btns[2]["custom_id"]);

        // 12 accounts across 5 users + 2 blocked users
        let now = Utc::now();
        let mut accs = Vec::new();
        for i in 0..12usize {
            let user_id = 1000 + (i % 5) as u64;
            accs.push(GameAccount {
                id: (i + 1) as u64,
                discord_user_id: user_id,
                uid: format!("100000{:03}", i + 1),
                nickname: format!("Detective{}", i + 1),
                server: "ASIA".to_string(),
                avatar_url: None,
                auth_token_encrypted: "SECRET_FERNET_TOKEN".to_string(),
                is_default: i < 5,
                auto_redeem_enabled: i % 2 == 0,
                is_valid: i % 3 != 0,
                last_auto_redeem_at: Some(now),
                last_verified_at: Some(now),
                created_at: now,
                updated_at: now,
            });
        }
        let blocked = vec![9001u64, 9002u64];

        let (emb1, comps1) = build_admin_users_embed_and_components(&accs, &blocked, 1, Locale::En);
        assert_eq!(emb1["title"], "🛡️ Admin — Linked Users & Accounts");
        assert_eq!(emb1["fields"][0]["value"], "`5` users • `12` accs");
        assert_eq!(emb1["fields"][2]["value"], "`2`");
        assert!(emb1["fields"][3]["value"].as_str().unwrap().contains("<@9001>"));
        let desc1 = emb1["description"].as_str().unwrap();
        assert!(desc1.contains("`#1`"));
        assert!(desc1.contains("`#10`"));
        assert!(!desc1.contains("`#11`"));
        assert!(!emb1.to_string().contains("SECRET_FERNET_TOKEN"));
        assert_eq!(comps1[0]["components"][0]["disabled"], true);
        assert_eq!(comps1[0]["components"][2]["disabled"], false);
        assert_eq!(comps1[0]["components"][2]["custom_id"], "sp_admin:users:next:2");

        let (emb2, comps2) = build_admin_users_embed_and_components(&accs, &blocked, 2, Locale::En);
        let desc2 = emb2["description"].as_str().unwrap();
        assert!(desc2.contains("`#11`"));
        assert!(desc2.contains("`#12`"));
        assert!(!desc2.contains("`#10`"));
        assert!(emb2["footer"]["text"].as_str().unwrap().contains("Page 2/2"));
        assert_eq!(comps2[0]["components"][0]["disabled"], false);
        assert_eq!(comps2[0]["components"][2]["disabled"], true);
        assert_eq!(comps2[0]["components"][0]["custom_id"], "sp_admin:users:prev:1");
    }

    #[test]
    fn stamina_panel_and_alert_embed_render_en_vi_and_unique_ids() {
        let now = Utc::now();
        let acc = sample_account(1, "100000002", "Detective", true);

        let (empty_emb, empty_comps) = build_stamina_panel(None, Some(&acc), now, Locale::Vi);
        assert_eq!(empty_emb["author"]["name"], "Detective (100000002)");
        assert_eq!(empty_emb["color"], COLOR_STAMINA);
        assert_eq!(empty_comps.as_array().unwrap().len(), 2);
        let mut ids = HashSet::new();
        for row in empty_comps.as_array().unwrap() {
            for btn in row["components"].as_array().unwrap() {
                let cid = btn["custom_id"].as_str().unwrap();
                assert!(ids.insert(cid.to_string()), "duplicate custom_id: {cid}");
                if cid == "sp_stam:modal" || cid == "sp_stam:refresh" {
                    assert_eq!(btn["disabled"], false);
                } else {
                    assert_eq!(btn["disabled"], true);
                }
            }
        }
        assert_eq!(ids.len(), 9);
        assert!(ids.contains("sp_stam:pin_live"));

        let tr = StaminaTracker {
            discord_user_id: 42,
            base_value: 171,
            synced_at: now,
            alert_threshold: 220,
            alert_enabled: true,
            last_alerted_for_sync_at: None,
            live_channel_id: None,
            live_message_id: None,
            last_live_value: None,
            updated_at: now,
        };
        let (en_emb, en_comps) = build_stamina_panel(Some(&tr), Some(&acc), now, Locale::En);
        assert_eq!(en_emb["title"], "⚡ Vitality Tracker — Silver Palace");
        let en_desc = en_emb["description"].as_str().unwrap();
        assert!(en_desc.contains("171 / 240"));
        assert!(en_desc.contains('🟦') && en_desc.contains('⬛'));
        assert!(!en_desc.contains('░') && !en_desc.contains('█'));
        assert!(en_emb["footer"]["text"]
            .as_str()
            .unwrap()
            .contains("Live DM Card"));
        for row in en_comps.as_array().unwrap() {
            for btn in row["components"].as_array().unwrap() {
                assert_eq!(btn["disabled"], false);
            }
        }

        let live_tr = StaminaTracker {
            live_channel_id: Some("dm_1".to_string()),
            live_message_id: Some("msg_1".to_string()),
            last_live_value: Some(171),
            ..tr.clone()
        };
        let (live_emb, live_comps) = build_stamina_panel(Some(&live_tr), Some(&acc), now, Locale::Vi);
        assert_eq!(
            live_emb["title"],
            "⚡ Theo dõi Tinh Lực — Silver Palace • LIVE"
        );
        assert_eq!(live_comps[1]["components"][3]["label"], "📡 Live DM: BẬT");

        let alert_tr = StaminaTracker {
            base_value: 220,
            ..tr
        };
        let (dm_emb, dm_comps) = build_stamina_alert_embed(&alert_tr, Some(&acc), now, Locale::Vi);
        assert_eq!(dm_emb["author"]["name"], "Detective (100000002)");
        assert_eq!(dm_emb["color"], COLOR_REMINDER);
        assert!(dm_emb["description"].as_str().unwrap().contains("220 / 240"));
        let dm_btns = dm_comps[0]["components"].as_array().unwrap();
        assert_eq!(dm_btns.len(), 4);
        let dm_ids: HashSet<&str> = dm_btns
            .iter()
            .map(|b| b["custom_id"].as_str().unwrap())
            .collect();
        assert_eq!(dm_ids.len(), 4);
        assert!(dm_ids.contains("sp_stam:adj:-30"));
        assert!(dm_ids.contains("sp_stam:adj:-60"));
        assert!(dm_ids.contains("sp_stam:set0"));
        assert!(dm_ids.contains("sp_stam:modal"));
    }

    #[test]
    fn accounts_panel_caps_select_menu_at_25_options() {
        let us = UserSettings::default_for(42, Locale::En);
        let mut accs = Vec::new();
        for i in 1..=30u64 {
            accs.push(sample_account(
                i,
                &format!("100000{:03}", i),
                &format!("Det{i}"),
                i == 29,
            ));
        }
        let (_, emb, comps) = build_accounts_panel(&accs, &us, None);
        assert_eq!(emb["title"], "Det29 (100000029)");
        let opts = comps[0]["components"][0]["options"].as_array().unwrap();
        assert_eq!(opts.len(), 25);
        assert!(opts
            .iter()
            .any(|o| o["value"] == "29" && o["default"] == true));
    }
}
