// src/web.rs
// Rust 2021 | Axum HTTP server, Elementa Passport v3 login portal, Bookmarklet bridge & dashboard

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Form, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::RwLock;

use crate::bot::BotEngine;
use crate::crypto::constant_time_eq_str;
use crate::elementa::{
    contains_captcha_signal, extract_credentials_from_capture, ParsedAuthSecret, GIFT_PORTAL_URL,
};
use crate::models::{
    normalize_gift_code, normalize_server, normalize_server_scope, ConnectSession, CustomSource,
    GameAccount, GiftCode, Locale, SourceWatchState, WebhookSubscription,
};
use crate::passport::{
    CaptchaChallenge, CaptchaSolution, PassportClient, PassportFlowContext, PassportOutcome,
    PassportRole, PassportSession,
};

pub const PORTAL_CORS_ORIGINS: &[&str] = &[
    "https://silverpalace.elementagames.com",
    "https://silverpalace.leyuansu.com",
];

const PENDING_LOGIN_TTL_MINUTES: i64 = 10;
const MAX_PENDING_LOGINS: usize = 512;

#[derive(Clone)]
pub struct AppState {
    pub bot: Arc<BotEngine>,
    pub passport: PassportClient,
}

#[derive(Clone)]
struct PendingPassportEntry {
    session: PassportSession,
    roles: Vec<PassportRole>,
    expires_at: DateTime<Utc>,
}

impl std::fmt::Debug for PendingPassportEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingPassportEntry")
            .field("role_count", &self.roles.len())
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

#[derive(Clone, Default)]
struct PendingPassportLogins {
    inner: Arc<RwLock<HashMap<String, PendingPassportEntry>>>,
}

impl PendingPassportLogins {
    fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    async fn insert(
        &self,
        connect_token: String,
        session: PassportSession,
        roles: Vec<PassportRole>,
    ) {
        let now = Utc::now();
        let mut guard = self.inner.write().await;
        guard.retain(|_, entry| entry.expires_at > now);
        if guard.len() >= MAX_PENDING_LOGINS {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(
            connect_token,
            PendingPassportEntry {
                session,
                roles,
                expires_at: now + Duration::minutes(PENDING_LOGIN_TTL_MINUTES),
            },
        );
    }

    async fn get(&self, connect_token: &str) -> Option<PendingPassportEntry> {
        let now = Utc::now();
        let guard = self.inner.read().await;
        guard
            .get(connect_token.trim())
            .filter(|entry| entry.expires_at > now)
            .cloned()
    }

    async fn remove(&self, connect_token: &str) {
        let now = Utc::now();
        let mut guard = self.inner.write().await;
        guard.remove(connect_token.trim());
        guard.retain(|_, entry| entry.expires_at > now);
    }
}

#[derive(Clone)]
struct RouterState {
    bot: Arc<BotEngine>,
    passport: PassportClient,
    pending_logins: PendingPassportLogins,
}

pub fn build_router(state: AppState) -> Router {
    let router_state = RouterState {
        bot: state.bot,
        passport: state.passport,
        pending_logins: PendingPassportLogins::new(),
    };

    Router::new()
        .route("/health", get(health_handler))
        .route("/dashboard", get(dashboard_handler))
        .route("/connect", get(connect_page_handler))
        .route("/api/v1/connect/status", get(connect_status_handler))
        .route(
            "/api/v1/connect/passport/send-otp",
            post(passport_send_otp_handler),
        )
        .route(
            "/api/v1/connect/passport/login",
            post(passport_login_handler),
        )
        .route(
            "/api/v1/connect/passport/select-role",
            post(passport_select_role_handler),
        )
        .route(
            "/api/v1/connect/submit",
            post(connect_submit_handler).options(connect_submit_options_handler),
        )
        .route("/api/v1/connect/form", post(connect_form_handler))
        .route("/api/v1/codes", get(list_codes_handler))
        .route("/api/v1/codes/submit", post(submit_code_handler))
        .route("/api/v1/codes/{code}/expire", patch(expire_code_handler))
        .route("/api/v1/codes/sync", post(sync_codes_handler))
        .route("/api/v1/codes/check", post(check_codes_handler))
        .route(
            "/api/v1/sources",
            get(list_sources_handler).post(add_source_handler),
        )
        .route("/api/v1/sources/{id}", delete(delete_source_handler))
        .route(
            "/api/v1/webhooks",
            get(list_webhooks_handler).post(add_webhook_handler),
        )
        .route("/api/v1/webhooks/{id}", delete(delete_webhook_handler))
        .with_state(router_state)
}

// ---------------------------------------------------------------------------
// Shared Security, CORS & Error Helpers
// ---------------------------------------------------------------------------

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(ch),
        }
    }
    out
}

fn safe_json_for_script(value: &Value) -> String {
    let raw = value.to_string();
    let mut out = String::with_capacity(raw.len() + 16);
    for ch in raw.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    out
}

fn safe_http_url(url: &str) -> &str {
    let trimmed = url.trim();
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        trimmed
    } else {
        "#"
    }
}

fn html_response_with_security(status: StatusCode, body: String) -> Response {
    let mut resp = (status, Html(body)).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    resp
}

fn matching_cors_origin(headers: &HeaderMap) -> Option<&'static str> {
    let origin = headers.get(header::ORIGIN)?.to_str().ok()?.trim();
    PORTAL_CORS_ORIGINS
        .iter()
        .copied()
        .find(|allowed| origin.eq_ignore_ascii_case(allowed))
}

fn attach_portal_cors(resp: &mut Response, origin: Option<&'static str>) {
    let headers = resp.headers_mut();
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    if let Some(allowed) = origin {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static(allowed),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("POST, OPTIONS"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Content-Type"),
        );
        headers.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("600"),
        );
    }
}

fn json_error(status: StatusCode, detail: impl Into<String>) -> Response {
    (
        status,
        Json(json!({
            "ok": false,
            "detail": detail.into(),
        })),
    )
        .into_response()
}

fn check_api_key(state: &RouterState, headers: &HeaderMap) -> Result<(), Response> {
    let configured = state.bot.settings.codes_api_key.trim();
    let provided = headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if configured.is_empty() || provided.is_empty() || !constant_time_eq_str(configured, provided) {
        return Err(json_error(
            StatusCode::UNAUTHORIZED,
            "Invalid or missing API key.",
        ));
    }
    Ok(())
}

fn is_auth_expired_verify_message(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    if contains_captcha_signal(&lower) {
        return false;
    }
    [
        "authexpired",
        "auth_expired",
        "auth expired",
        "unauthorized",
        "session expired",
        "401",
        "passport",
        "re-link",
        "missing required elementa portal tokens",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn validate_uid(uid: &str) -> Result<String, String> {
    let clean = uid.trim();
    if clean.is_empty() {
        return Err(
            "Character UID is required (enter 'uid' or include 'roleId' in captured credentials)."
                .to_string(),
        );
    }
    if clean.len() > 64 || clean.chars().any(|c| c.is_control()) {
        return Err("Character UID contains invalid characters or exceeds 64 chars.".to_string());
    }
    Ok(clean.to_string())
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn parse_bool_flag(raw: Option<&str>, default_val: bool) -> bool {
    match raw.map(str::trim) {
        None => default_val,
        Some("") => default_val,
        Some(v) if v.eq_ignore_ascii_case("false") || v == "0" || v.eq_ignore_ascii_case("off") => {
            false
        }
        Some(_) => true,
    }
}

fn localized_connect_ok(locale: Locale, verified: bool, note: &str) -> String {
    match locale {
        Locale::En => {
            if verified {
                "Account connected and session verified.".to_string()
            } else if !note.is_empty() {
                format!("Account saved (verification note: {note}).")
            } else {
                "Account connected successfully.".to_string()
            }
        }
        Locale::Vi => {
            if verified {
                "Đã kết nối tài khoản và xác thực phiên thành công.".to_string()
            } else if !note.is_empty() {
                format!("Đã lưu tài khoản (ghi chú xác thực: {note}).")
            } else {
                "Đã kết nối tài khoản thành công.".to_string()
            }
        }
    }
}

async fn validate_active_connect_session(
    state: &RouterState,
    token: &str,
) -> Result<ConnectSession, (StatusCode, String)> {
    let clean = token.trim();
    if clean.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "Missing connect session token. Run /account connect in Discord.".to_string(),
        ));
    }
    let Some(session) = state.bot.store.get_connect_session(clean).await else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid connect session token. Run /account connect in Discord.".to_string(),
        ));
    };
    if session.is_consumed() {
        return Err((
            StatusCode::GONE,
            "This connect link has already been used. Run /account connect in Discord for a new link."
                .to_string(),
        ));
    }
    if session.is_expired() {
        return Err((
            StatusCode::GONE,
            "This connect link has expired. Run /account connect in Discord for a new link."
                .to_string(),
        ));
    }
    if !state.bot.settings.is_admin(session.discord_user_id)
        && state.bot.store.is_user_blocked(session.discord_user_id).await
    {
        return Err((
            StatusCode::FORBIDDEN,
            "Access to this bot has been restricted by an administrator.".to_string(),
        ));
    }
    Ok(session)
}

fn default_true() -> bool {
    true
}

// ---------------------------------------------------------------------------
// Health & Dashboard Handlers
// ---------------------------------------------------------------------------

async fn health_handler(State(state): State<RouterState>) -> impl IntoResponse {
    let active_codes = state.bot.store.list_codes(true, None).await.len();
    let last_poll_at = state.bot.collector.last_poll_at().await;
    Json(json!({
        "status": "ok",
        "runtime": "rust",
        "database": "ok",
        "mode": state.bot.settings.redeem_mode,
        "active_codes": active_codes,
        "last_poll_at": last_poll_at,
        "poll_interval_seconds": state.bot.settings.code_poll_interval_seconds,
    }))
}

#[derive(Deserialize)]
struct DashboardQuery {
    #[serde(default)]
    lang: Option<String>,
}

async fn dashboard_handler(
    State(state): State<RouterState>,
    Query(query): Query<DashboardQuery>,
) -> Response {
    let locale = query
        .lang
        .as_deref()
        .map(Locale::from_str_lossy)
        .unwrap_or(state.bot.settings.default_locale);

    let codes = state.bot.store.list_codes(true, None).await;
    let expired_codes = state.bot.store.list_expired_codes(15).await;
    let watch_states = state.bot.store.list_source_watch_states().await;
    let custom_sources = state.bot.store.list_custom_sources(true).await;
    let last_poll_at = state.bot.collector.last_poll_at().await;

    let view = DashboardView {
        redeem_mode: &state.bot.settings.redeem_mode,
        codes: &codes,
        expired_codes: &expired_codes,
        watch_states: &watch_states,
        custom_sources: &custom_sources,
        x_handles: &state.bot.settings.x_watch.handles,
        last_poll_at,
        poll_interval_seconds: state.bot.settings.code_poll_interval_seconds,
        locale,
    };
    let body = render_dashboard_html(&view);
    html_response_with_security(StatusCode::OK, body)
}

// ---------------------------------------------------------------------------
// Connect Portal Page & Status Handlers
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct TokenQuery {
    #[serde(default)]
    token: Option<String>,
}

async fn connect_page_handler(
    State(state): State<RouterState>,
    Query(query): Query<TokenQuery>,
) -> Response {
    let default_locale = state.bot.settings.default_locale;
    let token = query.token.as_deref().map(str::trim).unwrap_or("");
    if token.is_empty() {
        return html_response_with_security(
            StatusCode::BAD_REQUEST,
            render_error_html(ErrorKind::Missing, None, default_locale, 400),
        );
    }

    let Some(session) = state.bot.store.get_connect_session(token).await else {
        return html_response_with_security(
            StatusCode::BAD_REQUEST,
            render_error_html(ErrorKind::Invalid, None, default_locale, 400),
        );
    };

    if session.is_consumed() {
        return html_response_with_security(
            StatusCode::GONE,
            render_error_html(ErrorKind::Consumed, None, session.locale, 410),
        );
    }
    if session.is_expired() {
        return html_response_with_security(
            StatusCode::GONE,
            render_error_html(ErrorKind::Expired, None, session.locale, 410),
        );
    }
    if !state.bot.settings.is_admin(session.discord_user_id)
        && state.bot.store.is_user_blocked(session.discord_user_id).await
    {
        return html_response_with_security(
            StatusCode::FORBIDDEN,
            render_error_html(ErrorKind::Invalid, None, session.locale, 403),
        );
    }

    let body = render_connect_html(
        &session,
        &state.bot.settings.public_base_url,
        &state.bot.settings.redeem_mode,
    );
    html_response_with_security(StatusCode::OK, body)
}

async fn connect_status_handler(
    State(state): State<RouterState>,
    Query(query): Query<TokenQuery>,
) -> impl IntoResponse {
    let token = query.token.as_deref().map(str::trim).unwrap_or("");
    if token.is_empty() {
        return (StatusCode::OK, Json(json!({ "status": "invalid" })));
    }
    let status = match state.bot.store.get_connect_session(token).await {
        None => "invalid",
        Some(sess) if sess.is_consumed() => "connected",
        Some(sess) if sess.is_expired() => "expired",
        Some(sess)
            if !state.bot.settings.is_admin(sess.discord_user_id)
                && state.bot.store.is_user_blocked(sess.discord_user_id).await =>
        {
            "invalid"
        }
        Some(_) => "pending",
    };
    (StatusCode::OK, Json(json!({ "status": status })))
}

// ---------------------------------------------------------------------------
// Elementa Passport v3 Direct Login API
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct PassportSendOtpRequest {
    token: String,
    email: String,
    #[serde(default)]
    udid: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    captcha: Option<CaptchaSolution>,
}

fn captcha_required_json(ch: CaptchaChallenge, ctx: &PassportFlowContext) -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "ok": false,
            "captcha_required": true,
            "verifier_type": ch.verifier_type,
            "app_id": ch.app_id,
            "site_key": ch.site_key,
            "script_url": ch.script_url,
            "message": ch.message,
            "udid": ctx.udid,
            "session_id": ctx.session_id,
        })),
    )
        .into_response()
}

async fn passport_send_otp_handler(
    State(state): State<RouterState>,
    Json(req): Json<PassportSendOtpRequest>,
) -> Response {
    let session = match validate_active_connect_session(&state, &req.token).await {
        Ok(s) => s,
        Err((code, msg)) => return json_error(code, msg),
    };

    let ctx = PassportFlowContext::from_optional(req.udid.as_deref(), req.session_id.as_deref());
    let lang_id = PassportClient::map_locale_to_lang_id(session.locale);

    match state
        .passport
        .send_email_otp(&req.email, &ctx, Some(lang_id), req.captcha.as_ref())
        .await
    {
        PassportOutcome::Ok(()) => {
            let msg = match session.locale {
                Locale::Vi => "Đã gửi mã xác nhận 6 số tới email của bạn. Kiểm tra hộp thư (kể cả Spam).",
                Locale::En => "A 6-digit verification code has been sent to your email. Check your inbox (and Spam).",
            };
            (
                StatusCode::OK,
                Json(json!({
                    "ok": true,
                    "udid": ctx.udid,
                    "session_id": ctx.session_id,
                    "message": msg,
                })),
            )
                .into_response()
        }
        PassportOutcome::CaptchaRequired(ch) => captcha_required_json(ch, &ctx),
        PassportOutcome::Error { code, message } => {
            tracing::warn!(
                "Elementa Passport send-otp error: code={code:?} msg={message}"
            );
            let detail = if code != Some(41) {
                let hint = match session.locale {
                    Locale::Vi => " (Lưu ý: Elementa Global hiện mặc định tắt đăng nhập OTP — hãy chuyển sang 'Email & Mật khẩu'.)",
                    Locale::En => " (Note: Elementa Global currently disables OTP login by default — switch to 'Email & Password'.)",
                };
                format!("{message}{hint}")
            } else {
                message
            };
            (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "code": code,
                    "detail": detail,
                    "udid": ctx.udid,
                    "session_id": ctx.session_id,
                })),
            )
                .into_response()
        }
    }
}

#[derive(Deserialize)]
struct PassportLoginRequest {
    token: String,
    #[serde(default = "default_otp_mode")]
    mode: String,
    email: String,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    captcha: Option<CaptchaSolution>,
    #[serde(default)]
    udid: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default = "default_true")]
    auto_redeem: bool,
}

fn default_otp_mode() -> String {
    "otp".to_string()
}

struct PassportRoleLink<'a> {
    connect_token: &'a str,
    role_uid: &'a str,
    world_id: &'a str,
    nickname: String,
    server: String,
    auto_redeem: bool,
}

async fn finalize_passport_connection(
    state: &RouterState,
    session: &ConnectSession,
    passport_session: &PassportSession,
    link: PassportRoleLink<'_>,
) -> Result<Value, (StatusCode, String)> {
    let PassportRoleLink {
        connect_token,
        role_uid,
        world_id,
        nickname,
        server,
        auto_redeem,
    } = link;
    let canonical = passport_session.to_gift_credentials_json(role_uid, world_id, Some("en-us"));
    let norm_server = normalize_server(&server);
    let clean_nick = truncate_chars(nickname.trim(), 64);
    let final_nick = if clean_nick.is_empty() {
        if !session.discord_username.trim().is_empty() {
            truncate_chars(session.discord_username.trim(), 64)
        } else {
            format!("Silver-{role_uid}")
        }
    } else {
        clean_nick
    };

    let probe = GameAccount {
        id: 0,
        discord_user_id: session.discord_user_id,
        uid: role_uid.to_string(),
        nickname: final_nick.clone(),
        server: norm_server.clone(),
        avatar_url: None,
        auth_token_encrypted: String::new(),
        is_default: false,
        auto_redeem_enabled: auto_redeem,
        is_valid: true,
        last_auto_redeem_at: None,
        last_verified_at: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };

    let (verified, verify_note) = state.bot.client.verify_session(&probe, &canonical).await;
    if !verified
        && state.bot.settings.redeem_mode.eq_ignore_ascii_case("live")
        && is_auth_expired_verify_message(&verify_note)
    {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Session verification failed (AUTH_EXPIRED): {verify_note}"),
        ));
    }

    let consumed = state
        .bot
        .store
        .consume_connect_session(connect_token)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    if !consumed {
        return Err((
            StatusCode::GONE,
            "This connect link was already used or expired. Run /account connect in Discord."
                .to_string(),
        ));
    }
    state.pending_logins.remove(connect_token).await;

    let encrypted = state
        .bot
        .cipher
        .encrypt(&canonical)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let saved = state
        .bot
        .store
        .add_account(
            session.discord_user_id,
            role_uid.to_string(),
            final_nick,
            norm_server,
            None,
            encrypted,
            auto_redeem,
            true,
        )
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;

    tracing::info!(
        "Connected account via Elementa Passport v3: user={} uid={} server={} verified={}",
        session.discord_user_id,
        saved.uid,
        saved.server,
        verified
    );

    let bot_clone = state.bot.clone();
    let uid_owner = session.discord_user_id;
    let saved_clone = saved.clone();
    tokio::spawn(async move {
        bot_clone
            .handle_account_connected(uid_owner, saved_clone)
            .await;
    });

    Ok(json!({
        "ok": true,
        "status": "connected",
        "uid": saved.uid,
        "nickname": saved.nickname,
        "server": saved.server,
        "auto_redeem": saved.auto_redeem_enabled,
        "verified": verified,
        "message": localized_connect_ok(session.locale, verified, if verified { "" } else { &verify_note }),
    }))
}

async fn passport_login_handler(
    State(state): State<RouterState>,
    Json(req): Json<PassportLoginRequest>,
) -> Response {
    let session = match validate_active_connect_session(&state, &req.token).await {
        Ok(s) => s,
        Err((code, msg)) => return json_error(code, msg),
    };

    let ctx = PassportFlowContext::from_optional(req.udid.as_deref(), req.session_id.as_deref());
    let mode_norm = req.mode.trim().to_ascii_lowercase();

    let login_outcome = match mode_norm.as_str() {
        "otp" | "code" | "email_code" => {
            let code = req.code.as_deref().map(str::trim).unwrap_or("");
            if code.is_empty() {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    match session.locale {
                        Locale::Vi => "Vui lòng nhập mã xác nhận 6 số đã gửi về email.",
                        Locale::En => "Please enter the 6-digit verification code from your email.",
                    },
                );
            }
            state
                .passport
                .login_with_email_otp(&req.email, code, &ctx, req.captcha.as_ref())
                .await
        }
        "password" | "pwd" | "email_password" => {
            let pwd = req.password.as_deref().unwrap_or("");
            if pwd.is_empty() {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    match session.locale {
                        Locale::Vi => "Vui lòng nhập mật khẩu Elementa Passport.",
                        Locale::En => "Please enter your Elementa Passport password.",
                    },
                );
            }
            state
                .passport
                .login_with_password(&req.email, pwd, &ctx, req.captcha.as_ref())
                .await
        }
        _ => {
            return json_error(
                StatusCode::BAD_REQUEST,
                "Invalid login mode (expected 'otp' or 'password').",
            );
        }
    };

    let passport_session = match login_outcome {
        PassportOutcome::Ok(ps) => ps,
        PassportOutcome::CaptchaRequired(ch) => return captcha_required_json(ch, &ctx),
        PassportOutcome::Error { code, message } => {
            tracing::warn!(
                "Elementa Passport login error: mode={mode_norm} code={code:?} msg={message}"
            );
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({
                    "ok": false,
                    "code": code,
                    "detail": message,
                    "udid": ctx.udid,
                    "session_id": ctx.session_id,
                })),
            )
                .into_response();
        }
    };

    let (roles, role_query_note) = match state.passport.query_roles(&passport_session).await {
        Ok(list) => (list, None),
        Err(err) => {
            tracing::warn!(
                "Passport role query returned error for user={}: {}",
                session.discord_user_id,
                err
            );
            (Vec::new(), Some(err))
        }
    };

    // Fast path: exactly 1 character found -> immediately encrypt, save, and notify Discord!
    if roles.len() == 1 && !roles[0].role_uid.trim().is_empty() {
        let role = &roles[0];
        let nick = if !role.role_name.trim().is_empty() {
            role.role_name.clone()
        } else if !session.discord_username.trim().is_empty() {
            session.discord_username.clone()
        } else {
            format!("Silver-{}", role.role_uid)
        };
        return match finalize_passport_connection(
            &state,
            &session,
            &passport_session,
            PassportRoleLink {
                connect_token: &req.token,
                role_uid: role.role_uid.trim(),
                world_id: role.server_id.trim(),
                nickname: nick,
                server: role.normalized_server(),
                auto_redeem: req.auto_redeem,
            },
        )
        .await
        {
            Ok(payload) => (StatusCode::OK, Json(payload)).into_response(),
            Err((code, msg)) => json_error(code, msg),
        };
    }

    // Multiple roles OR 0 roles (manual UID fallback): keep session strictly in-memory for 10m.
    let roles_json: Vec<Value> = roles
        .iter()
        .map(|r| {
            json!({
                "role_uid": r.role_uid,
                "role_name": r.role_name,
                "server_id": r.server_id,
                "server_name": r.server_name,
                "server": r.normalized_server(),
                "channel_name": r.channel_name,
                "app_name": r.app_name,
            })
        })
        .collect();

    state
        .pending_logins
        .insert(req.token.trim().to_string(), passport_session, roles)
        .await;

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "status": "select_role",
            "roles": roles_json,
            "allow_manual_uid": true,
            "role_query_note": role_query_note,
            "auto_redeem": req.auto_redeem,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct PassportSelectRoleRequest {
    token: String,
    role_uid: String,
    #[serde(default)]
    server_id: Option<String>,
    #[serde(default)]
    role_name: Option<String>,
    #[serde(default)]
    server_name: Option<String>,
    #[serde(default = "default_true")]
    auto_redeem: bool,
}

async fn passport_select_role_handler(
    State(state): State<RouterState>,
    Json(req): Json<PassportSelectRoleRequest>,
) -> Response {
    let session = match validate_active_connect_session(&state, &req.token).await {
        Ok(s) => s,
        Err((code, msg)) => return json_error(code, msg),
    };

    let clean_uid = match validate_uid(&req.role_uid) {
        Ok(u) => u,
        Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
    };

    let Some(pending) = state.pending_logins.get(&req.token).await else {
        return json_error(
            StatusCode::GONE,
            match session.locale {
                Locale::Vi => "Phiên chọn nhân vật đã hết hạn. Vui lòng đăng nhập lại.",
                Locale::En => "Pending character selection expired. Please sign in again.",
            },
        );
    };

    let matched_role = pending.roles.iter().find(|r| {
        r.role_uid.trim() == clean_uid
            && req
                .server_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none_or(|sid| r.server_id.trim() == sid)
    });

    let world_id = req
        .server_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| matched_role.map(|r| r.server_id.trim()))
        .unwrap_or("")
        .to_string();

    let server = req
        .server_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_server)
        .or_else(|| matched_role.map(PassportRole::normalized_server))
        .unwrap_or_else(|| "GLOBAL".to_string());

    let nickname = req
        .role_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            matched_role
                .map(|r| r.role_name.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| {
            if !session.discord_username.trim().is_empty() {
                session.discord_username.clone()
            } else {
                format!("Silver-{clean_uid}")
            }
        });

    match finalize_passport_connection(
        &state,
        &session,
        &pending.session,
        PassportRoleLink {
            connect_token: &req.token,
            role_uid: &clean_uid,
            world_id: &world_id,
            nickname,
            server,
            auto_redeem: req.auto_redeem,
        },
    )
    .await
    {
        Ok(payload) => (StatusCode::OK, Json(payload)).into_response(),
        Err((code, msg)) => json_error(code, msg),
    }
}

// ---------------------------------------------------------------------------
// Bookmarklet & Smart Paste Connect Endpoints (/submit + /form)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ConnectSubmitRequest {
    token: String,
    #[serde(default)]
    raw_input: Option<String>,
    #[serde(default)]
    credentials: Option<Value>,
    #[serde(default)]
    nickname: Option<String>,
    #[serde(default)]
    uid: Option<String>,
    #[serde(default)]
    server: Option<String>,
    #[serde(default)]
    avatar_url: Option<String>,
    #[serde(default = "default_true")]
    auto_redeem: bool,
    #[serde(default)]
    skip_verify: bool,
}

#[derive(Deserialize)]
struct ConnectFormPayload {
    token: String,
    #[serde(default)]
    raw_input: Option<String>,
    #[serde(default)]
    credentials: Option<String>,
    #[serde(default)]
    nickname: Option<String>,
    #[serde(default)]
    uid: Option<String>,
    #[serde(default)]
    server: Option<String>,
    #[serde(default)]
    avatar_url: Option<String>,
    #[serde(default)]
    auto_redeem: Option<String>,
    #[serde(default)]
    skip_verify: Option<String>,
}

struct ConnectSubmissionOutcome {
    uid: String,
    nickname: String,
    server: String,
    auto_redeem: bool,
    verified: bool,
    message: String,
    locale: Locale,
}

fn extract_raw_input_from_fields(
    raw_input: Option<&str>,
    credentials: Option<&Value>,
) -> Result<String, String> {
    if let Some(raw) = raw_input.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(raw.to_string());
    }
    if let Some(val) = credentials {
        match val {
            Value::String(s) if !s.trim().is_empty() => return Ok(s.trim().to_string()),
            Value::Object(map) if !map.is_empty() => return Ok(val.to_string()),
            _ => {}
        }
    }
    Err(
        "Provide 'raw_input' (Copy as fetch / Copy as cURL / JSON) or 'credentials' JSON object."
            .to_string(),
    )
}

#[allow(clippy::too_many_arguments)]
async fn process_capture_connect(
    state: &RouterState,
    token: &str,
    raw_capture: &str,
    explicit_uid: Option<&str>,
    explicit_nickname: Option<&str>,
    explicit_server: Option<&str>,
    explicit_avatar_url: Option<&str>,
    auto_redeem: bool,
    skip_verify: bool,
) -> Result<ConnectSubmissionOutcome, (StatusCode, String, Locale)> {
    let default_locale = state.bot.settings.default_locale;
    let session = match validate_active_connect_session(state, token).await {
        Ok(s) => s,
        Err((code, msg)) => return Err((code, msg, default_locale)),
    };

    let parsed: ParsedAuthSecret = extract_credentials_from_capture(raw_capture)
        .map_err(|e| (StatusCode::BAD_REQUEST, e, session.locale))?;
    if !parsed.has_any_credential() {
        return Err((
            StatusCode::BAD_REQUEST,
            "No authentication tokens found in captured input. Capture /gift/history or /gift/exchange after logging in."
                .to_string(),
            session.locale,
        ));
    }

    let uid_candidate = explicit_uid
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| parsed.role_id.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("");
    let resolved_uid =
        validate_uid(uid_candidate).map_err(|e| (StatusCode::BAD_REQUEST, e, session.locale))?;

    let resolved_nickname = explicit_nickname
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| truncate_chars(s, 64))
        .or_else(|| {
            let u = session.discord_username.trim();
            (!u.is_empty()).then(|| truncate_chars(u, 64))
        })
        .unwrap_or_else(|| format!("Silver-{resolved_uid}"));

    let resolved_server = explicit_server
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(normalize_server)
        .unwrap_or_else(|| "GLOBAL".to_string());

    let resolved_avatar = match explicit_avatar_url.map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(url) if url.starts_with("https://") || url.starts_with("http://") => {
            Some(url.to_string())
        }
        Some(_) => {
            return Err((
                StatusCode::BAD_REQUEST,
                "Avatar URL must start with http:// or https://.".to_string(),
                session.locale,
            ));
        }
    };

    let canonical_secret = parsed.to_canonical_json();
    let mut verified = false;
    let mut verify_note = String::new();
    let mut is_valid = true;

    if !skip_verify {
        let probe = GameAccount {
            id: 0,
            discord_user_id: session.discord_user_id,
            uid: resolved_uid.clone(),
            nickname: resolved_nickname.clone(),
            server: resolved_server.clone(),
            avatar_url: resolved_avatar.clone(),
            auth_token_encrypted: String::new(),
            is_default: false,
            auto_redeem_enabled: auto_redeem,
            is_valid: true,
            last_auto_redeem_at: None,
            last_verified_at: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };
        let (ok, msg) = state
            .bot
            .client
            .verify_session(&probe, &canonical_secret)
            .await;
        if ok {
            verified = true;
        } else {
            verify_note = msg;
            let auth_expired = is_auth_expired_verify_message(&verify_note);
            if state.bot.settings.redeem_mode.eq_ignore_ascii_case("live") && auth_expired {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("Session verification failed (AUTH_EXPIRED): {verify_note}"),
                    session.locale,
                ));
            }
            if auth_expired {
                is_valid = false;
            }
        }
    }

    let consumed = state
        .bot
        .store
        .consume_connect_session(token)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e, session.locale))?;
    if !consumed {
        return Err((
            StatusCode::GONE,
            "This connect session was already used or expired. Run /account connect in Discord."
                .to_string(),
            session.locale,
        ));
    }
    state.pending_logins.remove(token).await;

    let encrypted = state
        .bot
        .cipher
        .encrypt(&canonical_secret)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e, session.locale))?;

    let saved = state
        .bot
        .store
        .add_account(
            session.discord_user_id,
            resolved_uid,
            resolved_nickname,
            resolved_server,
            resolved_avatar,
            encrypted,
            auto_redeem,
            is_valid,
        )
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e, session.locale))?;

    tracing::info!(
        "Connected account via capture submit: user={} uid={} server={} verified={}",
        session.discord_user_id,
        saved.uid,
        saved.server,
        verified
    );

    let bot_clone = state.bot.clone();
    let uid_owner = session.discord_user_id;
    let saved_clone = saved.clone();
    tokio::spawn(async move {
        bot_clone
            .handle_account_connected(uid_owner, saved_clone)
            .await;
    });

    let message = localized_connect_ok(session.locale, verified, &verify_note);
    Ok(ConnectSubmissionOutcome {
        uid: saved.uid,
        nickname: saved.nickname,
        server: saved.server,
        auto_redeem: saved.auto_redeem_enabled,
        verified,
        message,
        locale: session.locale,
    })
}

async fn connect_submit_options_handler(headers: HeaderMap) -> Response {
    let origin = matching_cors_origin(&headers);
    let mut resp = StatusCode::NO_CONTENT.into_response();
    attach_portal_cors(&mut resp, origin);
    resp
}

async fn connect_submit_handler(
    State(state): State<RouterState>,
    headers: HeaderMap,
    Json(req): Json<ConnectSubmitRequest>,
) -> Response {
    let origin = matching_cors_origin(&headers);
    let raw_capture = match extract_raw_input_from_fields(
        req.raw_input.as_deref(),
        req.credentials.as_ref(),
    ) {
        Ok(r) => r,
        Err(msg) => {
            let mut resp = json_error(StatusCode::BAD_REQUEST, msg);
            attach_portal_cors(&mut resp, origin);
            return resp;
        }
    };

    let mut resp = match process_capture_connect(
        &state,
        &req.token,
        &raw_capture,
        req.uid.as_deref(),
        req.nickname.as_deref(),
        req.server.as_deref(),
        req.avatar_url.as_deref(),
        req.auto_redeem,
        req.skip_verify,
    )
    .await
    {
        Ok(out) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "status": "connected",
                "uid": out.uid,
                "nickname": out.nickname,
                "server": out.server,
                "auto_redeem": out.auto_redeem,
                "verified": out.verified,
                "message": out.message,
            })),
        )
            .into_response(),
        Err((code, msg, _)) => json_error(code, msg),
    };

    attach_portal_cors(&mut resp, origin);
    resp
}

async fn connect_form_handler(
    State(state): State<RouterState>,
    Form(form): Form<ConnectFormPayload>,
) -> Response {
    let default_locale = state.bot.settings.default_locale;
    let raw_capture = form
        .raw_input
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            form.credentials
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .unwrap_or("");

    if raw_capture.is_empty() {
        return html_response_with_security(
            StatusCode::BAD_REQUEST,
            render_error_html(
                ErrorKind::Custom,
                Some("Missing credentials in bookmarklet form submission."),
                default_locale,
                400,
            ),
        );
    }

    let auto_redeem = parse_bool_flag(form.auto_redeem.as_deref(), true);
    let skip_verify = parse_bool_flag(form.skip_verify.as_deref(), false);

    match process_capture_connect(
        &state,
        &form.token,
        raw_capture,
        form.uid.as_deref(),
        form.nickname.as_deref(),
        form.server.as_deref(),
        form.avatar_url.as_deref(),
        auto_redeem,
        skip_verify,
    )
    .await
    {
        Ok(out) => html_response_with_security(
            StatusCode::OK,
            render_form_success_html(&out),
        ),
        Err((code, msg, locale)) => html_response_with_security(
            code,
            render_error_html(ErrorKind::Custom, Some(&msg), locale, code.as_u16()),
        ),
    }
}

// ---------------------------------------------------------------------------
// Codes, Sources & Webhooks REST API
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ListCodesQuery {
    #[serde(default = "default_true")]
    active_only: bool,
    #[serde(default)]
    server: Option<String>,
}

async fn list_codes_handler(
    State(state): State<RouterState>,
    Query(query): Query<ListCodesQuery>,
) -> impl IntoResponse {
    let codes = state
        .bot
        .store
        .list_codes(query.active_only, query.server.as_deref())
        .await;
    Json(json!({
        "count": codes.len(),
        "codes": codes,
    }))
}

#[derive(Deserialize)]
struct SubmitCodeRequest {
    code: String,
    #[serde(default)]
    rewards: String,
    #[serde(default = "default_manual_source")]
    source: String,
    #[serde(default, alias = "server")]
    server_scope: Option<String>,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
    #[serde(default = "default_true")]
    verified: bool,
    #[serde(default = "default_true")]
    is_active: bool,
    #[serde(default = "default_true")]
    notify: bool,
}

fn default_manual_source() -> String {
    "manual".to_string()
}

async fn submit_code_handler(
    State(state): State<RouterState>,
    headers: HeaderMap,
    Json(req): Json<SubmitCodeRequest>,
) -> Response {
    if let Err(resp) = check_api_key(&state, &headers) {
        return resp;
    }

    let Some(norm_code) = normalize_gift_code(&req.code) else {
        return json_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Gift code must match ^[A-Z0-9]{4,32}$.",
        );
    };

    let item = GiftCode {
        code: norm_code,
        rewards: req.rewards.trim().to_string(),
        source: req.source.trim().to_string(),
        server_scope: normalize_server_scope(req.server_scope.as_deref()),
        is_active: req.is_active,
        discovered_at: Utc::now(),
        expires_at: req.expires_at,
        verified: req.verified,
        ..GiftCode::default()
    };

    let (persisted, created) = match state.bot.store.upsert_code(item, req.is_active).await {
        Ok(res) => res,
        Err(e) => return json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    };

    let not_expired = persisted.expires_at.is_none_or(|exp| exp > Utc::now());
    if created && persisted.is_active && not_expired {
        state.bot.trigger_cycle_now();
        if req.notify {
            let collector = state.bot.collector.clone();
            let code_clone = persisted.clone();
            tokio::spawn(async move {
                collector.dispatch_webhooks(&[code_clone]).await;
            });
        }
    }

    (
        StatusCode::OK,
        Json(json!({
            "code": persisted,
            "created": created,
        })),
    )
        .into_response()
}

async fn expire_code_handler(
    State(state): State<RouterState>,
    headers: HeaderMap,
    Path(code): Path<String>,
) -> Response {
    if let Err(resp) = check_api_key(&state, &headers) {
        return resp;
    }

    let Some(norm) = normalize_gift_code(&code) else {
        return json_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "Gift code must match ^[A-Z0-9]{4,32}$.",
        );
    };

    if state.bot.store.get_code(&norm).await.is_none() {
        return json_error(
            StatusCode::NOT_FOUND,
            format!("Gift code '{norm}' not found."),
        );
    }

    match state.bot.store.mark_code_expired(&norm).await {
        Ok(expired) => (
            StatusCode::OK,
            Json(json!({
                "code": norm,
                "is_active": false,
                "expired": expired,
            })),
        )
            .into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn sync_codes_handler(State(state): State<RouterState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_api_key(&state, &headers) {
        return resp;
    }

    let new_codes = state.bot.collector.collect().await;
    if !new_codes.is_empty() {
        state.bot.trigger_cycle_now();
    }
    let synced_at = state
        .bot
        .collector
        .last_poll_at()
        .await
        .unwrap_or_else(Utc::now);

    (
        StatusCode::OK,
        Json(json!({
            "new_count": new_codes.len(),
            "new_codes": new_codes,
            "synced_at": synced_at,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct CodeCheckRequest {
    #[serde(default)]
    code: Option<String>,
    #[serde(default = "default_true")]
    sync_sources: bool,
}

async fn check_codes_handler(
    State(state): State<RouterState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_api_key(&state, &headers) {
        return resp;
    }

    let req = if body.iter().all(|b| b.is_ascii_whitespace()) {
        CodeCheckRequest {
            code: None,
            sync_sources: true,
        }
    } else {
        match serde_json::from_slice::<CodeCheckRequest>(&body) {
            Ok(parsed) => parsed,
            Err(e) => {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    format!("Invalid JSON body for /api/v1/codes/check: {e}"),
                );
            }
        }
    };

    let target_code = req
        .code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let report = state
        .bot
        .run_code_expiry_check(target_code, req.sync_sources)
        .await;
    (StatusCode::OK, Json(report)).into_response()
}

pub fn normalize_x_source_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("X handle or profile URL cannot be empty.".to_string());
    }

    let candidate = if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        let without_scheme = trimmed
            .strip_prefix("https://")
            .or_else(|| trimmed.strip_prefix("http://"))
            .unwrap_or(trimmed);
        let Some((host, rest)) = without_scheme.split_once('/') else {
            return Err(
                "X URL must include a handle (e.g. https://x.com/silverpalaceEN).".to_string(),
            );
        };
        let host_lower = host.to_ascii_lowercase();
        let valid_host = matches!(
            host_lower.as_str(),
            "x.com" | "www.x.com" | "mobile.x.com" | "twitter.com" | "www.twitter.com" | "mobile.twitter.com"
        );
        if !valid_host {
            return Err(
                "X source URL must be on x.com or twitter.com (or pass @handle).".to_string(),
            );
        }
        rest.split(['/', '?', '#'])
            .next()
            .unwrap_or("")
            .trim()
            .trim_start_matches('@')
    } else {
        let bare = trimmed.trim_start_matches('@');
        if bare.contains('/') || bare.contains('?') || bare.contains('#') {
            return Err(
                "Invalid X handle. Pass @handle or https://x.com/<handle>.".to_string(),
            );
        }
        bare
    };

    if candidate.is_empty()
        || candidate.len() > 32
        || !candidate
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(
            "Invalid X handle (expected 1-32 ASCII letters, digits, or underscores).".to_string(),
        );
    }

    Ok(format!("https://x.com/{candidate}"))
}

async fn list_sources_handler(State(state): State<RouterState>) -> impl IntoResponse {
    let watch_states = state.bot.store.list_source_watch_states().await;
    let custom_sources = state.bot.store.list_custom_sources(false).await;
    Json(json!({
        "count": watch_states.len(),
        "watch_states": watch_states,
        "custom_sources": custom_sources,
        "x_handles": state.bot.settings.x_watch.handles,
    }))
}

#[derive(Deserialize)]
struct AddSourceRequest {
    url: String,
    #[serde(default = "default_webpage_kind")]
    kind: String,
    #[serde(default)]
    label: String,
}

fn default_webpage_kind() -> String {
    "webpage".to_string()
}

async fn add_source_handler(
    State(state): State<RouterState>,
    headers: HeaderMap,
    Json(req): Json<AddSourceRequest>,
) -> Response {
    if let Err(resp) = check_api_key(&state, &headers) {
        return resp;
    }

    let raw_kind = req.kind.trim();
    let (resolved_url, kind) = if raw_kind.eq_ignore_ascii_case("x") {
        match normalize_x_source_url(&req.url) {
            Ok(canonical) => (canonical, "x".to_string()),
            Err(msg) => return json_error(StatusCode::BAD_REQUEST, msg),
        }
    } else {
        let clean_url = req.url.trim();
        if !clean_url.starts_with("https://") && !clean_url.starts_with("http://") {
            return json_error(
                StatusCode::BAD_REQUEST,
                "Source URL must start with http:// or https://.",
            );
        }
        let kind = if raw_kind.eq_ignore_ascii_case("json") {
            "json".to_string()
        } else {
            "webpage".to_string()
        };
        (clean_url.to_string(), kind)
    };

    match state
        .bot
        .store
        .add_custom_source(resolved_url, kind, req.label.trim().to_string())
        .await
    {
        Ok(saved) => (StatusCode::OK, Json(saved)).into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn delete_source_handler(
    State(state): State<RouterState>,
    headers: HeaderMap,
    Path(id): Path<u64>,
) -> Response {
    if let Err(resp) = check_api_key(&state, &headers) {
        return resp;
    }
    match state.bot.store.delete_custom_source(id).await {
        Ok(true) => (
            StatusCode::OK,
            Json(json!({ "deleted": true, "source_id": id })),
        )
            .into_response(),
        Ok(false) => json_error(
            StatusCode::NOT_FOUND,
            format!("Custom source {id} not found."),
        ),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[derive(Serialize)]
struct WebhookPublicView {
    id: u64,
    url: String,
    kind: String,
    enabled: bool,
    has_secret: bool,
    created_at: DateTime<Utc>,
}

impl From<WebhookSubscription> for WebhookPublicView {
    fn from(sub: WebhookSubscription) -> Self {
        Self {
            id: sub.id,
            url: sub.url,
            kind: sub.kind,
            enabled: sub.enabled,
            has_secret: sub.secret.as_deref().is_some_and(|s| !s.is_empty()),
            created_at: sub.created_at,
        }
    }
}

async fn list_webhooks_handler(State(state): State<RouterState>, headers: HeaderMap) -> Response {
    if let Err(resp) = check_api_key(&state, &headers) {
        return resp;
    }
    let webhooks: Vec<WebhookPublicView> = state
        .bot
        .store
        .list_webhooks(false)
        .await
        .into_iter()
        .map(WebhookPublicView::from)
        .collect();
    (
        StatusCode::OK,
        Json(json!({
            "count": webhooks.len(),
            "webhooks": webhooks,
        })),
    )
        .into_response()
}

#[derive(Deserialize)]
struct AddWebhookRequest {
    url: String,
    #[serde(default = "default_discord_kind")]
    kind: String,
    #[serde(default)]
    secret: Option<String>,
}

fn default_discord_kind() -> String {
    "discord".to_string()
}

async fn add_webhook_handler(
    State(state): State<RouterState>,
    headers: HeaderMap,
    Json(req): Json<AddWebhookRequest>,
) -> Response {
    if let Err(resp) = check_api_key(&state, &headers) {
        return resp;
    }
    let clean_url = req.url.trim();
    if !clean_url.starts_with("https://") && !clean_url.starts_with("http://") {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Webhook URL must start with http:// or https://.",
        );
    }
    let kind = if req.kind.trim().eq_ignore_ascii_case("generic") {
        "generic".to_string()
    } else {
        "discord".to_string()
    };
    let secret = req
        .secret
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    match state
        .bot
        .store
        .add_webhook(clean_url.to_string(), kind, secret)
        .await
    {
        Ok(saved) => (StatusCode::OK, Json(WebhookPublicView::from(saved))).into_response(),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

async fn delete_webhook_handler(
    State(state): State<RouterState>,
    headers: HeaderMap,
    Path(id): Path<u64>,
) -> Response {
    if let Err(resp) = check_api_key(&state, &headers) {
        return resp;
    }
    match state.bot.store.delete_webhook(id).await {
        Ok(true) => (
            StatusCode::OK,
            Json(json!({ "deleted": true, "webhook_id": id })),
        )
            .into_response(),
        Ok(false) => json_error(
            StatusCode::NOT_FOUND,
            format!("Webhook subscription {id} not found."),
        ),
        Err(e) => json_error(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

// ---------------------------------------------------------------------------
// Bookmarklet & Console Bridge Script Builder (Mixed-Content Safe)
// ---------------------------------------------------------------------------

pub fn build_console_bridge_js(
    token: &str,
    submit_url: &str,
    form_url: &str,
    locale: Locale,
) -> String {
    let tok_js = serde_json::to_string(token).unwrap_or_else(|_| "\"\"".to_string());
    let submit_js = serde_json::to_string(submit_url).unwrap_or_else(|_| "\"\"".to_string());
    let form_js = serde_json::to_string(form_url).unwrap_or_else(|_| "\"\"".to_string());
    let msgs = match locale {
        Locale::Vi => json!({
            "wrongHost": "Hãy chạy script này trên tab silverpalace.elementagames.com/special/gift/ sau khi đăng nhập!",
            "armed": "Ashley the Assistant đã sẵn sàng — hãy bấm 'Redemption History / Lịch sử đổi quà' trên trang này.",
            "sending": "Đã bắt phiên! Đang gửi về Ashley the Assistant...",
            "done": "Kết nối thành công! Hãy quay lại Discord kiểm tra DM.",
            "formSent": "Đang gửi phiên qua tab mới an toàn (Mixed-Content fallback)...",
            "fail": "Kết nối thất bại: ",
        }),
        Locale::En => json!({
            "wrongHost": "Run this script on https://silverpalace.elementagames.com/special/gift/ after signing in!",
            "armed": "Ashley the Assistant ready — click 'Redemption History' on this page to finish linking.",
            "sending": "Session captured! Sending to Ashley the Assistant...",
            "done": "Connected! Check your Discord DM for confirmation.",
            "formSent": "Submitting session via safe form tab (Mixed-Content fallback)...",
            "fail": "Connection failed: ",
        }),
    };
    let msgs_js = msgs.to_string();

    format!(
        "(() => {{\
const T={tok_js},U={submit_js},F={form_js},M={msgs_js};\
const okHost=/(?:elementagames|leyuansu)\\.com$/i.test(location.hostname);\
const id='sp-buddy-bridge-toast';\
let box=document.getElementById(id);\
if(!box){{box=document.createElement('div');box.id=id;\
Object.assign(box.style,{{position:'fixed',top:'16px',right:'16px',zIndex:'2147483647',\
maxWidth:'360px',padding:'12px 16px',borderRadius:'12px',background:'#111726',\
color:'#EDF2FA',border:'1px solid #D8B571',fontFamily:'system-ui,-apple-system,sans-serif',\
fontSize:'13px',lineHeight:'1.45',boxShadow:'0 12px 32px rgba(0,0,0,.6)'}});\
document.body.appendChild(box);}}\
const say=(t,c)=>{{box.textContent=t;box.style.borderColor=c||'#D8B571';}};\
if(!okHost){{say(M.wrongHost,'#F87171');return;}}\
if(window.__spBuddyRestore){{try{{window.__spBuddyRestore();}}catch(_){{}}}}\
const origFetch=window.fetch.bind(window);\
const origOpen=XMLHttpRequest.prototype.open;\
const origSend=XMLHttpRequest.prototype.send;\
const origSetHdr=XMLHttpRequest.prototype.setRequestHeader;\
let sent=false;\
const restore=()=>{{window.fetch=origFetch;XMLHttpRequest.prototype.open=origOpen;\
XMLHttpRequest.prototype.send=origSend;XMLHttpRequest.prototype.setRequestHeader=origSetHdr;\
delete window.__spBuddyRestore;}};\
window.__spBuddyRestore=restore;\
const postForm=(cred)=>{{const f=document.createElement('form');f.method='POST';f.action=F;f.target='_blank';f.style.display='none';\
const add=(k,v)=>{{const i=document.createElement('input');i.type='hidden';i.name=k;i.value=v;f.appendChild(i);}};\
add('token',T);add('credentials',JSON.stringify(cred));if(cred.roleId)add('uid',cred.roleId);add('auto_redeem','true');\
document.body.appendChild(f);f.submit();setTimeout(()=>f.remove(),1500);say(M.formSent,'#34D399');}};\
const isMixed=location.protocol==='https:'&&/^http:\\/\\//i.test(U)&&!/^http:\\/\\/(?:127\\.0\\.0\\.1|localhost)(?::|\\/|$)/i.test(U);\
const pick=(rawBody,spAuth)=>{{if(sent||typeof rawBody!=='string')return;\
let d;try{{d=JSON.parse(rawBody);}}catch(_){{return;}}if(!d||typeof d!=='object')return;\
const keys=['channelToken','channelName','heiToken','passportId','roleId','worldId','lang'];\
const cred={{}};for(const k of keys){{if(d[k]!=null&&String(d[k]).trim())cred[k]=String(d[k]);}}\
if(spAuth)cred.spAuth=String(spAuth);\
if(!cred.channelToken&&!cred.heiToken&&!cred.passportId)return;\
sent=true;restore();say(M.sending,'#D8B571');\
if(isMixed){{postForm(cred);return;}}\
const body={{token:T,credentials:cred,auto_redeem:true}};if(cred.roleId)body.uid=cred.roleId;\
origFetch(U,{{method:'POST',mode:'cors',headers:{{'Content-Type':'application/json'}},body:JSON.stringify(body)}})\
.then(async r=>{{const j=await r.json().catch(()=>({{}}));\
if(r.ok&&j.ok){{say(M.done+' (UID: '+(j.uid||'')+')','#34D399');}}\
else{{say(M.fail+(j.detail||j.message||('HTTP '+r.status)),'#F87171');}}}})\
.catch(()=>{{postForm(cred);}});}};\
const isTarget=u=>typeof u==='string'&&/\\/gift\\/(?:history|exchange)/i.test(u);\
window.fetch=function(input,init){{try{{const reqUrl=typeof input==='string'?input:(input&&input.url)||'';\
if(isTarget(reqUrl)&&init&&typeof init.body==='string'){{let sp='';const h=init.headers;\
if(h instanceof Headers)sp=h.get('SP-AUTH')||h.get('sp-auth')||'';\
else if(h&&typeof h==='object')sp=h['SP-AUTH']||h['sp-auth']||'';pick(init.body,sp);}}}}catch(_){{}}\
return origFetch(input,init);}};\
XMLHttpRequest.prototype.open=function(m,u){{this.__spUrl=typeof u==='string'?u:'';this.__spAuth='';return origOpen.apply(this,arguments);}};\
XMLHttpRequest.prototype.setRequestHeader=function(k,v){{if(String(k).toLowerCase()==='sp-auth')this.__spAuth=String(v||'');return origSetHdr.apply(this,arguments);}};\
XMLHttpRequest.prototype.send=function(b){{try{{if(isTarget(this.__spUrl)&&typeof b==='string')pick(b,this.__spAuth);}}catch(_){{}}return origSend.apply(this,arguments);}};\
setTimeout(()=>{{if(!sent&&window.__spBuddyRestore)restore();}},180000);\
say(M.armed,'#D8B571');\
}})();"
    )
}

fn percent_encode_bookmarklet(js: &str) -> String {
    let mut out = String::with_capacity(js.len() + js.len() / 4);
    for byte in js.bytes() {
        let keep = byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')' | b';' | b',' | b'/' | b':' | b'+' | b'$'
            );
        if keep {
            out.push(byte as char);
        } else {
            out.push('%');
            let hi = b"0123456789ABCDEF"[(byte >> 4) as usize] as char;
            let lo = b"0123456789ABCDEF"[(byte & 0x0F) as usize] as char;
            out.push(hi);
            out.push(lo);
        }
    }
    out
}

pub fn build_bookmarklet_href(
    token: &str,
    submit_url: &str,
    form_url: &str,
    locale: Locale,
) -> String {
    let js = build_console_bridge_js(token, submit_url, form_url, locale);
    format!("javascript:{}", percent_encode_bookmarklet(&js))
}

// ---------------------------------------------------------------------------
// Victorian-Noir Silver Palace HTML / CSS / JS Templates
// ---------------------------------------------------------------------------

const VICTORIAN_CSS: &str = r#"
:root {
  --bg-obsidian: #080B12;
  --bg-surface: #111726;
  --bg-elevated: #161E31;
  --bg-well: #0B101C;
  --border-silver: rgba(203, 213, 232, 0.14);
  --border-gold: rgba(216, 181, 113, 0.38);
  --text-primary: #EDF2FA;
  --text-secondary: #9FB0CC;
  --text-muted: #6C7D9B;
  --gold-start: #D8B571;
  --gold-end: #B5893D;
  --gold-bright: #EED59F;
  --emerald: #34D399;
  --emerald-bg: rgba(52, 211, 153, 0.12);
  --amber: #F59E0B;
  --amber-bg: rgba(245, 158, 11, 0.12);
  --crimson: #F87171;
  --crimson-bg: rgba(248, 113, 113, 0.12);
  --moon-blue: #8FA8D6;
  --shadow-lg: 0 24px 56px rgba(2, 5, 12, 0.65);
  --radius-xl: 18px;
  --radius-lg: 14px;
  --radius-md: 10px;
  --font-sans: 'Be Vietnam Pro', system-ui, -apple-system, 'Segoe UI', Roboto, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, 'Cascadia Code', Menlo, Consolas, monospace;
}
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  min-height: 100%;
  background:
    radial-gradient(620px 340px at 18% -4%, rgba(216, 181, 113, 0.10), transparent 65%),
    radial-gradient(540px 320px at 88% 4%, rgba(143, 168, 214, 0.08), transparent 60%),
    linear-gradient(180deg, #080B12 0%, #0C111D 100%);
  color: var(--text-primary);
  font-family: var(--font-sans);
  font-size: 15px;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
a { color: var(--gold-bright); text-decoration: none; }
a:hover { text-decoration: underline; }
.wrap-connect {
  max-width: 540px;
  margin: 0 auto;
  padding: 24px 16px 48px;
}
.wrap-dash {
  max-width: 1020px;
  margin: 0 auto;
  padding: 28px 18px 56px;
}
.topbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 16px;
}
.brand {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  font-weight: 700;
  font-size: 0.84rem;
  letter-spacing: 0.13em;
  text-transform: uppercase;
  color: var(--gold-start);
}
.brand-gem {
  font-size: 0.92rem;
  color: var(--gold-bright);
  text-shadow: 0 0 14px rgba(216, 181, 113, 0.55);
}
.panel {
  position: relative;
  background: linear-gradient(160deg, rgba(22, 30, 49, 0.94), rgba(17, 23, 38, 0.98));
  border: 1px solid var(--border-silver);
  border-radius: var(--radius-xl);
  padding: 24px 22px;
  box-shadow: var(--shadow-lg);
  overflow: hidden;
}
.panel::before {
  content: "";
  position: absolute;
  inset: 0 0 auto 0;
  height: 2px;
  background: linear-gradient(90deg, transparent, var(--gold-start), transparent);
}
.panel-gold { border-color: var(--border-gold); }
.title {
  margin: 0 0 6px;
  font-size: 1.38rem;
  font-weight: 700;
  letter-spacing: -0.01em;
  color: var(--text-primary);
}
.subtitle {
  margin: 0;
  font-size: 0.89rem;
  color: var(--text-secondary);
}
.ornament {
  display: flex;
  align-items: center;
  gap: 12px;
  margin: 16px 0;
  color: var(--gold-start);
  font-size: 0.78rem;
  opacity: 0.75;
}
.ornament::before, .ornament::after {
  content: "";
  flex: 1;
  height: 1px;
  background: linear-gradient(90deg, transparent, var(--border-silver), transparent);
}
.meta-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 14px;
}
.pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 5px 11px;
  border-radius: 999px;
  background: rgba(11, 16, 28, 0.9);
  border: 1px solid var(--border-silver);
  font-size: 0.8rem;
  color: var(--text-secondary);
}
.pill strong { color: var(--text-primary); font-weight: 600; }
.pill.gold { border-color: var(--border-gold); color: var(--gold-bright); }
.pill.ok { border-color: rgba(52, 211, 153, 0.4); color: #6EE7B7; background: var(--emerald-bg); }
.pill.warn { border-color: rgba(245, 158, 11, 0.42); color: #FCD34D; background: var(--amber-bg); }
.pill.err { border-color: rgba(248, 113, 113, 0.45); color: #FCA5A5; background: var(--crimson-bg); }
.pill.info { border-color: rgba(143, 168, 214, 0.38); color: #BDD0F4; }
.dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; display: inline-block; }
.mono { font-family: var(--font-mono); font-size: 0.83rem; }

/* Step Progress Bar */
.stepper {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 8px;
  margin: 18px 0 16px;
}
.step-item {
  display: flex;
  align-items: center;
  gap: 7px;
  padding: 8px 10px;
  border-radius: var(--radius-md);
  background: var(--bg-well);
  border: 1px solid var(--border-silver);
  font-size: 0.78rem;
  font-weight: 600;
  color: var(--text-muted);
  transition: border-color 0.2s ease, color 0.2s ease, background 0.2s ease;
}
.step-num {
  width: 20px;
  height: 20px;
  border-radius: 50%;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 0.72rem;
  background: rgba(203, 213, 232, 0.1);
  color: var(--text-secondary);
  flex-shrink: 0;
}
.step-item.active {
  border-color: var(--border-gold);
  color: var(--gold-bright);
  background: rgba(216, 181, 113, 0.08);
}
.step-item.active .step-num {
  background: linear-gradient(135deg, var(--gold-start), var(--gold-end));
  color: #0B0E16;
}
.step-item.done {
  border-color: rgba(52, 211, 153, 0.42);
  color: #6EE7B7;
  background: var(--emerald-bg);
}
.step-item.done .step-num {
  background: var(--emerald);
  color: #071913;
}

/* Tabs & Mode Pills */
.tabs {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 6px;
  padding: 4px;
  background: var(--bg-well);
  border: 1px solid var(--border-silver);
  border-radius: 12px;
  margin-bottom: 16px;
}
.tab-btn {
  padding: 9px 10px;
  border: 1px solid transparent;
  border-radius: 9px;
  background: transparent;
  color: var(--text-secondary);
  font-family: var(--font-sans);
  font-size: 0.81rem;
  font-weight: 600;
  cursor: pointer;
  transition: all 0.16s ease;
}
.tab-btn:hover { color: var(--text-primary); }
.tab-btn.active {
  background: var(--bg-elevated);
  border-color: var(--border-gold);
  color: var(--gold-bright);
  box-shadow: 0 4px 14px rgba(0, 0, 0, 0.28);
}
.sub-pills {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 8px;
  margin-bottom: 14px;
}
.sub-pill {
  padding: 8px 10px;
  border-radius: var(--radius-md);
  border: 1px solid var(--border-silver);
  background: var(--bg-well);
  color: var(--text-secondary);
  font-family: var(--font-sans);
  font-size: 0.8rem;
  font-weight: 600;
  cursor: pointer;
  transition: all 0.16s ease;
}
.sub-pill.active {
  border-color: var(--gold-start);
  background: rgba(216, 181, 113, 0.12);
  color: var(--gold-bright);
}

/* Inputs & Buttons */
.field { display: flex; flex-direction: column; gap: 6px; margin-bottom: 12px; }
.field label {
  font-size: 0.82rem;
  font-weight: 600;
  color: var(--text-secondary);
}
.field input[type="email"],
.field input[type="text"],
.field input[type="password"],
.field input[type="url"],
.field select,
.field textarea {
  width: 100%;
  background: var(--bg-well);
  color: var(--text-primary);
  border: 1px solid var(--border-silver);
  border-radius: var(--radius-md);
  padding: 10px 12px;
  font-family: var(--font-sans);
  font-size: 0.92rem;
  outline: none;
  transition: border-color 0.15s ease, box-shadow 0.15s ease;
}
.field textarea {
  font-family: var(--font-mono);
  font-size: 0.8rem;
  min-height: 112px;
  resize: vertical;
}
.field input:focus, .field select:focus, .field textarea:focus {
  border-color: var(--gold-start);
  box-shadow: 0 0 0 3px rgba(216, 181, 113, 0.15);
}
.input-group {
  display: flex;
  gap: 8px;
  align-items: stretch;
}
.input-group input { flex: 1; min-width: 0; }
.grid-2 {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 10px;
}
.btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 7px;
  padding: 10px 16px;
  border-radius: var(--radius-md);
  font-family: var(--font-sans);
  font-weight: 600;
  font-size: 0.9rem;
  border: 1px solid transparent;
  cursor: pointer;
  transition: transform 0.12s ease, filter 0.15s ease, border-color 0.15s ease;
  text-decoration: none;
  white-space: nowrap;
}
.btn:hover { transform: translateY(-1px); filter: brightness(1.06); text-decoration: none; }
.btn:active { transform: translateY(0); }
.btn:disabled { opacity: 0.55; cursor: not-allowed; transform: none; }
.btn-gold {
  background: linear-gradient(135deg, var(--gold-start) 0%, var(--gold-end) 100%);
  color: #0B0E16;
  border-color: rgba(238, 213, 159, 0.65);
  box-shadow: 0 8px 22px rgba(216, 181, 113, 0.22);
}
.btn-slate {
  background: var(--bg-elevated);
  color: var(--text-primary);
  border-color: var(--border-silver);
}
.btn-slate:hover { border-color: var(--border-gold); }
.btn-full { width: 100%; padding: 12px 18px; font-size: 0.95rem; }
.btn-sm { padding: 6px 11px; font-size: 0.8rem; border-radius: 8px; }

.check-row {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 9px 12px;
  background: var(--bg-well);
  border: 1px solid var(--border-silver);
  border-radius: var(--radius-md);
  margin: 6px 0 14px;
}
.check-row input { width: 17px; height: 17px; accent-color: var(--gold-start); cursor: pointer; }
.check-row label { font-size: 0.86rem; color: var(--text-primary); cursor: pointer; }

.alert {
  display: none;
  padding: 12px 14px;
  border-radius: var(--radius-md);
  margin-top: 12px;
  font-size: 0.86rem;
  border: 1px solid var(--border-silver);
}
.alert.show { display: block; }
.alert.ok { background: var(--emerald-bg); border-color: rgba(52, 211, 153, 0.45); color: #A7F3D0; }
.alert.err { background: var(--crimson-bg); border-color: rgba(248, 113, 113, 0.48); color: #FECACA; }
.alert.warn { background: var(--amber-bg); border-color: rgba(245, 158, 11, 0.45); color: #FDE68A; }

/* Role Picker Cards */
.role-list { display: flex; flex-direction: column; gap: 10px; margin: 12px 0; }
.role-card {
  width: 100%;
  text-align: left;
  padding: 14px 16px;
  border-radius: var(--radius-lg);
  background: var(--bg-well);
  border: 1px solid var(--border-silver);
  color: var(--text-primary);
  font-family: var(--font-sans);
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  transition: border-color 0.16s ease, transform 0.12s ease, background 0.16s ease;
}
.role-card:hover {
  border-color: var(--gold-start);
  background: rgba(216, 181, 113, 0.08);
  transform: translateY(-1px);
}
.role-name { font-weight: 700; font-size: 0.98rem; color: var(--text-primary); }
.role-meta { font-size: 0.8rem; color: var(--text-secondary); margin-top: 3px; }

/* Success Celebration */
.success-card {
  text-align: center;
  padding: 14px 6px 6px;
}
.check-badge {
  width: 64px;
  height: 64px;
  margin: 0 auto 14px;
  border-radius: 50%;
  background: var(--emerald-bg);
  border: 2px solid var(--emerald);
  display: flex;
  align-items: center;
  justify-content: center;
  box-shadow: 0 0 28px rgba(52, 211, 153, 0.28);
}
.check-badge svg { width: 32px; height: 32px; stroke: var(--emerald); stroke-width: 2.8; fill: none; }

/* Bookmarklet & Code Box */
.bm-box {
  background: var(--bg-well);
  border: 1px dashed var(--border-gold);
  border-radius: var(--radius-md);
  padding: 13px;
  margin: 10px 0 12px;
}
.bm-link {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 8px 14px;
  border-radius: 9px;
  background: rgba(216, 181, 113, 0.16);
  border: 1px solid var(--gold-start);
  color: var(--gold-bright);
  font-weight: 600;
  font-size: 0.84rem;
  cursor: grab;
  user-select: none;
}
.bm-link:hover { text-decoration: none; filter: brightness(1.1); }
.code-pre {
  background: var(--bg-well);
  border: 1px solid var(--border-silver);
  border-radius: var(--radius-md);
  padding: 10px 12px;
  max-height: 98px;
  overflow: auto;
  font-family: var(--font-mono);
  font-size: 0.74rem;
  color: var(--text-secondary);
  margin: 6px 0 8px;
  word-break: break-all;
}
.hint { margin: 8px 0 0; font-size: 0.8rem; color: var(--text-muted); }
.privacy-bar {
  margin-top: 16px;
  padding: 10px 12px;
  border-radius: var(--radius-md);
  background: rgba(11, 16, 28, 0.78);
  border: 1px solid var(--border-silver);
  font-size: 0.77rem;
  color: var(--text-muted);
  text-align: center;
}
.hidden { display: none !important; }
details.manual-fold {
  margin-top: 14px;
  border: 1px solid var(--border-silver);
  border-radius: var(--radius-md);
  padding: 10px 12px;
  background: rgba(11, 16, 28, 0.65);
}
details.manual-fold summary {
  cursor: pointer;
  font-size: 0.84rem;
  font-weight: 600;
  color: var(--gold-bright);
}
#captcha-mount {
  margin-top: 12px;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
}

/* Dashboard Specific */
.kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
  margin: 18px 0;
}
.kpi {
  background: var(--bg-surface);
  border: 1px solid var(--border-silver);
  border-radius: var(--radius-lg);
  padding: 15px 16px;
}
.kpi-label {
  font-size: 0.74rem;
  font-weight: 600;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--text-muted);
  margin-bottom: 6px;
}
.kpi-val {
  font-size: 1.38rem;
  font-weight: 700;
  color: var(--text-primary);
}
.codes-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
  margin-top: 14px;
}
.code-card {
  background: var(--bg-well);
  border: 1px solid var(--border-silver);
  border-radius: var(--radius-lg);
  padding: 15px 16px;
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 10px;
  transition: border-color 0.16s ease;
}
.code-card:hover { border-color: var(--border-gold); }
.code-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.code-badge {
  font-family: var(--font-mono);
  font-weight: 700;
  font-size: 0.96rem;
  padding: 4px 10px;
  border-radius: 7px;
  background: rgba(216, 181, 113, 0.14);
  border: 1px solid var(--border-gold);
  color: var(--gold-bright);
  letter-spacing: 0.04em;
}
.code-rewards { font-size: 0.86rem; color: var(--text-secondary); }
.code-foot {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding-top: 8px;
  border-top: 1px solid rgba(203, 213, 232, 0.08);
}
.table-wrap { overflow-x: auto; margin-top: 12px; }
table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
th, td {
  text-align: left;
  padding: 11px 10px;
  border-bottom: 1px solid rgba(203, 213, 232, 0.09);
  vertical-align: middle;
}
th {
  font-size: 0.73rem;
  text-transform: uppercase;
  letter-spacing: 0.08em;
  color: var(--text-muted);
  font-weight: 600;
}
.url-cell { max-width: 340px; word-break: break-all; }
.empty-box {
  padding: 20px;
  text-align: center;
  color: var(--text-muted);
  background: var(--bg-well);
  border: 1px dashed var(--border-silver);
  border-radius: var(--radius-md);
  margin-top: 12px;
}
.dash-section { margin-bottom: 18px; }
.section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
}
.section-head h2 {
  margin: 0;
  font-size: 1.08rem;
  font-weight: 700;
  color: var(--text-primary);
}
.pill.x-badge {
  border-color: rgba(203, 213, 232, 0.32);
  background: rgba(203, 213, 232, 0.08);
  color: var(--text-primary);
  font-weight: 600;
}
details.expired-fold {
  margin-top: 16px;
  border: 1px solid var(--border-silver);
  border-radius: var(--radius-lg);
  background: rgba(11, 16, 28, 0.72);
  padding: 12px 16px;
}
details.expired-fold summary {
  cursor: pointer;
  list-style: none;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  font-size: 0.9rem;
  font-weight: 600;
  color: var(--text-secondary);
}
details.expired-fold summary::-webkit-details-marker { display: none; }
details.expired-fold summary:hover { color: var(--text-primary); }
.code-badge-expired {
  font-family: var(--font-mono);
  font-weight: 600;
  font-size: 0.84rem;
  padding: 3px 8px;
  border-radius: 6px;
  background: rgba(248, 113, 113, 0.08);
  border: 1px solid rgba(248, 113, 113, 0.25);
  color: #FCA5A5;
  text-decoration: line-through;
  display: inline-block;
}
.footer-note {
  margin-top: 22px;
  padding-top: 14px;
  border-top: 1px solid var(--border-silver);
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 10px;
  font-size: 0.79rem;
  color: var(--text-muted);
}
@media (max-width: 780px) {
  .kpi-grid { grid-template-columns: repeat(2, 1fr); }
  .codes-grid { grid-template-columns: 1fr; }
}
@media (max-width: 520px) {
  .panel { padding: 18px 15px; }
  .stepper { gap: 5px; }
  .step-item { padding: 7px 7px; font-size: 0.72rem; }
  .grid-2, .sub-pills { grid-template-columns: 1fr; }
  .kpi-grid { grid-template-columns: 1fr; }
}
"#;

fn html_shell(title: &str, locale: Locale, body: &str, script: &str) -> String {
    let script_tag = if script.is_empty() {
        String::new()
    } else {
        format!("<script>\n{script}\n</script>")
    };
    format!(
        "<!DOCTYPE html>\n\
<html lang=\"{lang}\">\n\
<head>\n\
  <meta charset=\"utf-8\">\n\
  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
  <meta name=\"referrer\" content=\"no-referrer\">\n\
  <title>{title}</title>\n\
  <link rel=\"preconnect\" href=\"https://fonts.googleapis.com\">\n\
  <link rel=\"preconnect\" href=\"https://fonts.gstatic.com\" crossorigin>\n\
  <link href=\"https://fonts.googleapis.com/css2?family=Be+Vietnam+Pro:wght@400;500;600;700&display=swap\" rel=\"stylesheet\">\n\
  <style>{css}</style>\n\
</head>\n\
<body>\n\
{body}\n\
{script_tag}\n\
</body>\n\
</html>\n",
        lang = locale.as_str(),
        title = html_escape(title),
        css = VICTORIAN_CSS,
    )
}

fn format_utc(ts: Option<DateTime<Utc>>) -> String {
    match ts {
        Some(dt) => dt.format("%Y-%m-%d %H:%M UTC").to_string(),
        None => "—".to_string(),
    }
}

#[derive(Clone, Copy)]
enum ErrorKind {
    Missing,
    Invalid,
    Expired,
    Consumed,
    Custom,
}

fn render_error_html(
    kind: ErrorKind,
    custom_message: Option<&str>,
    locale: Locale,
    status_code: u16,
) -> String {
    let (title, msg, cmd_hint, dash_lbl, portal_lbl) = match (locale, kind) {
        (Locale::Vi, ErrorKind::Missing) => (
            "Thiếu mã phiên kết nối",
            "Liên kết này không có mã token hợp lệ. Hãy chạy /account connect hoặc /accounts trong Discord để tạo liên kết mới.",
            "Lệnh Discord: /accounts hoặc /account connect",
            "Bảng trạng thái",
            "Cổng nhập code Silver Palace",
        ),
        (Locale::Vi, ErrorKind::Invalid) => (
            "Liên kết không hợp lệ",
            "Không tìm thấy phiên kết nối tương ứng. Hãy chạy /accounts trong Discord để lấy liên kết mới.",
            "Lệnh Discord: /accounts hoặc /account connect",
            "Bảng trạng thái",
            "Cổng nhập code Silver Palace",
        ),
        (Locale::Vi, ErrorKind::Expired) => (
            "Liên kết đã hết hạn",
            "Liên kết kết nối chỉ có hiệu lực ngắn để bảo vệ tài khoản của bạn. Hãy quay lại Discord và chạy /accounts để tạo liên kết mới.",
            "Lệnh Discord: /accounts hoặc /account connect",
            "Bảng trạng thái",
            "Cổng nhập code Silver Palace",
        ),
        (Locale::Vi, ErrorKind::Consumed) => (
            "Liên kết đã được sử dụng",
            "Mỗi liên kết kết nối chỉ dùng một lần duy nhất. Chạy /accounts trong Discord nếu bạn muốn thêm hoặc làm mới tài khoản.",
            "Lệnh Discord: /accounts hoặc /account connect",
            "Bảng trạng thái",
            "Cổng nhập code Silver Palace",
        ),
        (Locale::Vi, ErrorKind::Custom) => (
            "Không thể kết nối tài khoản",
            custom_message.unwrap_or("Đã xảy ra lỗi khi xử lý phiên đăng nhập."),
            "Lệnh Discord: /accounts hoặc /account connect",
            "Bảng trạng thái",
            "Cổng nhập code Silver Palace",
        ),
        (Locale::En, ErrorKind::Missing) => (
            "Missing Connect Token",
            "This link is missing a valid session token. Run /accounts or /account connect in Discord to generate a fresh link.",
            "Discord command: /accounts or /account connect",
            "Live Dashboard",
            "Silver Palace Gift Portal",
        ),
        (Locale::En, ErrorKind::Invalid) => (
            "Invalid Connect Link",
            "This connect session was not found. Run /accounts in Discord to request a new link.",
            "Discord command: /accounts or /account connect",
            "Live Dashboard",
            "Silver Palace Gift Portal",
        ),
        (Locale::En, ErrorKind::Expired) => (
            "Connect Link Expired",
            "Connect links expire automatically for your security. Run /accounts in Discord to get a fresh link.",
            "Discord command: /accounts or /account connect",
            "Live Dashboard",
            "Silver Palace Gift Portal",
        ),
        (Locale::En, ErrorKind::Consumed) => (
            "Connect Link Already Used",
            "Each connect link is single-use. Run /accounts in Discord if you want to link another account or refresh your session.",
            "Discord command: /accounts or /account connect",
            "Live Dashboard",
            "Silver Palace Gift Portal",
        ),
        (Locale::En, ErrorKind::Custom) => (
            "Connection Error",
            custom_message.unwrap_or("Unable to process this connection request."),
            "Discord command: /accounts or /account connect",
            "Live Dashboard",
            "Silver Palace Gift Portal",
        ),
    };

    let body = format!(
        r#"<main class="wrap-connect">
  <div class="topbar">
    <div class="brand"><span class="brand-gem">✦</span><span>Ashley the Assistant</span></div>
    <a class="btn btn-slate btn-sm" href="/dashboard">{dash_lbl}</a>
  </div>
  <section class="panel panel-gold" style="text-align:center;padding:32px 22px;">
    <div style="font-size:2.4rem;font-weight:700;color:var(--gold-start);margin-bottom:6px;">{status_code}</div>
    <h1 class="title">{title}</h1>
    <p class="subtitle" style="margin:10px auto 18px;">{msg}</p>
    <div style="margin-bottom:20px;"><span class="pill gold mono">{cmd_hint}</span></div>
    <div style="display:flex;flex-wrap:wrap;justify-content:center;gap:10px;">
      <a class="btn btn-gold" href="/dashboard">{dash_lbl}</a>
      <a class="btn btn-slate" href="{portal}" target="_blank" rel="noopener noreferrer">{portal_lbl} ↗</a>
    </div>
  </section>
</main>"#,
        dash_lbl = html_escape(dash_lbl),
        title = html_escape(title),
        msg = html_escape(msg),
        cmd_hint = html_escape(cmd_hint),
        portal = html_escape(GIFT_PORTAL_URL),
        portal_lbl = html_escape(portal_lbl),
    );
    html_shell(&format!("{title} — Ashley the Assistant"), locale, &body, "")
}

fn render_form_success_html(out: &ConnectSubmissionOutcome) -> String {
    let (heading, sub, btn_dash) = match out.locale {
        Locale::Vi => (
            "Đã kết nối thành công — quay lại Discord ngay!",
            "Phiên Silver Palace đã được mã hóa Fernet cục bộ. Hãy kiểm tra tin nhắn DM từ bot trên Discord.",
            "Xem bảng trạng thái",
        ),
        Locale::En => (
            "Connected successfully — return to Discord now!",
            "Your Silver Palace session is Fernet-encrypted at rest. Check your Discord DM for confirmation.",
            "Open Live Dashboard",
        ),
    };

    let body = format!(
        r#"<main class="wrap-connect">
  <div class="topbar">
    <div class="brand"><span class="brand-gem">✦</span><span>Ashley the Assistant</span></div>
    <a class="btn btn-slate btn-sm" href="/dashboard">{btn_dash}</a>
  </div>
  <section class="panel panel-gold success-card" style="padding:30px 22px;">
    <div class="check-badge">
      <svg viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"></polyline></svg>
    </div>
    <h1 class="title">{heading}</h1>
    <p class="subtitle" style="margin:8px 0 16px;">{sub}</p>
    <div class="meta-row" style="justify-content:center;margin-bottom:16px;">
      <span class="pill gold"><strong>{nick}</strong></span>
      <span class="pill info mono">UID: {uid}</span>
      <span class="pill ok">{server}</span>
    </div>
    <p class="hint" style="margin-bottom:18px;">{msg}</p>
    <a class="btn btn-gold" href="/dashboard">{btn_dash}</a>
  </section>
</main>"#,
        btn_dash = html_escape(btn_dash),
        heading = html_escape(heading),
        sub = html_escape(sub),
        nick = html_escape(&out.nickname),
        uid = html_escape(&out.uid),
        server = html_escape(&out.server),
        msg = html_escape(&out.message),
    );
    html_shell("Connected — Ashley the Assistant", out.locale, &body, "")
}

fn render_connect_html(
    session: &ConnectSession,
    public_base_url: &str,
    redeem_mode: &str,
) -> String {
    let locale = session.locale;
    let clean_base = public_base_url.trim().trim_end_matches('/');
    let submit_url = if clean_base.is_empty() {
        "/api/v1/connect/submit".to_string()
    } else {
        format!("{clean_base}/api/v1/connect/submit")
    };
    let form_url = if clean_base.is_empty() {
        "/api/v1/connect/form".to_string()
    } else {
        format!("{clean_base}/api/v1/connect/form")
    };

    let display_user = if session.discord_username.trim().is_empty() {
        format!("User #{}", session.discord_user_id)
    } else {
        session.discord_username.trim().to_string()
    };

    let remaining_secs = (session.expires_at - Utc::now()).num_seconds().max(0);
    let init_timer = format!("{:02}:{:02}", remaining_secs / 60, remaining_secs % 60);
    let mode_upper = redeem_mode.trim().to_ascii_uppercase();
    let mode_cls = if mode_upper == "LIVE" { "ok" } else { "warn" };

    let console_js = build_console_bridge_js(&session.token, &submit_url, &form_url, locale);
    let bookmarklet_href = build_bookmarklet_href(&session.token, &submit_url, &form_url, locale);

    let (
        title,
        subtitle,
        dash_lbl,
        step1_lbl,
        step2_lbl,
        step3_lbl,
        tab1_lbl,
        tab2_lbl,
        pill_otp,
        pill_pwd,
        email_lbl,
        otp_lbl,
        send_otp_btn,
        pwd_lbl,
        auto_lbl,
        login_btn,
        role_heading,
        role_sub,
        manual_summary,
        manual_uid_lbl,
        manual_nick_lbl,
        manual_srv_lbl,
        manual_submit_btn,
        back_login_btn,
        done_heading,
        done_sub,
        tab2_intro,
        portal_btn,
        bm_btn,
        bm_hint,
        console_lbl,
        copy_btn,
        paste_lbl,
        paste_ph,
        paste_submit_btn,
        privacy_badge,
    ) = match locale {
        Locale::Vi => (
            "Kết Nối Tài Khoản Silver Palace",
            "Đăng nhập trực tiếp qua Elementa Passport v3 (mã hóa ECDH P-256 + AES-256-GCM) — nhanh gọn như HoyoBuddy.",
            "Trạng thái",
            "Đăng nhập",
            "Nhân vật",
            "Hoàn tất",
            "Đăng nhập Email & Mật khẩu",
            "Google / Apple / Bookmarklet",
            "Mã OTP (nếu máy chủ mở)",
            "Email & Mật khẩu — Khuyên dùng",
            "Email Elementa Passport",
            "Mã xác nhận 6 số (OTP)",
            "Gửi mã OTP",
            "Mật khẩu Elementa Passport",
            "Tự động nhập gift code mới ngay khi phát hiện",
            "Đăng nhập & Tìm nhân vật",
            "Chọn nhân vật Silver Palace",
            "Bấm vào nhân vật bạn muốn liên kết với Discord.",
            "Không thấy nhân vật? Nhập UID & máy chủ thủ công",
            "UID nhân vật (Role UID)",
            "Tên hiển thị (tùy chọn)",
            "Máy chủ",
            "Liên kết nhân vật này",
            "← Quay lại đăng nhập",
            "Đã kết nối thành công — quay lại Discord ngay!",
            "Bot đã nhận tài khoản, đồng bộ lịch sử code và gửi xác nhận qua DM Discord của bạn.",
            "Dành cho tài khoản đăng nhập bằng Google / Apple / Facebook: đăng nhập trên cổng chính thức rồi dùng Bookmarklet 1 chạm hoặc dán Copy as fetch / cURL.",
            "Mở cổng nhập code Silver Palace ↗",
            "✦ Kết nối Ashley the Assistant (Kéo lên Bookmark)",
            "Kéo nút vàng lên thanh Dấu trang (Ctrl+Shift+B) → đăng nhập trên trang Silver Palace → bấm dấu trang → bấm Lịch sử đổi quà.",
            "Hoặc sao chép Console Script (F12 → Console → Dán → Enter):",
            "Sao chép Script",
            "Dán thông minh (Copy as fetch / Copy as cURL / JSON)",
            "Dán Copy as fetch, Copy as cURL (bash/cmd), hoặc JSON từ /gift/history...",
            "Xác thực & Kết Nối",
            "🔒 Mã hóa Fernet AES-128-CBC + HMAC-SHA256 • Mật khẩu/OTP không bao giờ được lưu",
        ),
        Locale::En => (
            "Connect Silver Palace Account",
            "Direct Elementa Passport v3 login (ECDH P-256 + AES-256-GCM) — fast HoyoBuddy-style setup.",
            "Dashboard",
            "Sign In",
            "Character",
            "Complete",
            "Email & Password Login",
            "Google / Apple / Bookmarklet",
            "Email OTP (if enabled)",
            "Email & Password — Recommended",
            "Elementa Passport Email",
            "6-Digit Verification Code (OTP)",
            "Send OTP",
            "Elementa Passport Password",
            "Automatically redeem newly discovered gift codes",
            "Sign In & Find Characters",
            "Select Your Silver Palace Character",
            "Click the character you want to link to Discord.",
            "Don't see your character? Enter UID & server manually",
            "Character UID (Role UID)",
            "Nickname (optional)",
            "Server Region",
            "Link This Character",
            "← Back to sign in",
            "Connected successfully — return to Discord now!",
            "Your account is linked, synced with official history, and confirmed via Discord DM.",
            "For Google / Apple / Facebook accounts: sign in on the official Silver Palace portal, then click the 1-touch Bookmarklet or paste Copy as fetch / cURL.",
            "Open Silver Palace Gift Portal ↗",
            "✦ Connect Ashley the Assistant (Drag to Bookmarks)",
            "Drag the gold pill to your Bookmarks Bar (Ctrl+Shift+B) → sign in on Silver Palace → click the bookmark → open Redemption History.",
            "Or copy Console Script (F12 → Console → Paste → Enter):",
            "Copy Script",
            "Smart Paste (Copy as fetch / Copy as cURL / JSON)",
            "Paste Copy as fetch, Copy as cURL (bash/cmd), or JSON from /gift/history...",
            "Verify & Connect",
            "🔒 Fernet AES-128-CBC + HMAC-SHA256 Encrypted • Passwords & OTPs are never stored",
        ),
    };

    let server_opts = r#"<option value="ASIA" selected>ASIA (Asia)</option>
<option value="AMERICA">AMERICA (Americas)</option>
<option value="EUROPE">EUROPE (Europe)</option>
<option value="HK_MO_TW">HK_MO_TW (HK, MO, TW)</option>
<option value="JP">JP (Japan)</option>
<option value="GLOBAL">GLOBAL (Global)</option>"#;

    let body = format!(
        r#"<main class="wrap-connect">
  <div class="topbar">
    <div class="brand"><span class="brand-gem">✦</span><span>Ashley the Assistant</span></div>
    <a class="btn btn-slate btn-sm" href="/dashboard">{dash_lbl}</a>
  </div>

  <section class="panel panel-gold">
    <h1 class="title">{title}</h1>
    <p class="subtitle">{subtitle}</p>
    <div class="meta-row">
      <span class="pill gold"><strong>{display_user}</strong></span>
      <span class="pill info" id="timer-pill"><span class="mono" id="timer-val">{init_timer}</span></span>
      <span class="pill {mode_cls}"><span class="dot"></span><strong>{mode_upper}</strong></span>
    </div>

    <div class="stepper" aria-label="Progress">
      <div class="step-item active" id="st-1"><span class="step-num">1</span><span>{step1_lbl}</span></div>
      <div class="step-item" id="st-2"><span class="step-num">2</span><span>{step2_lbl}</span></div>
      <div class="step-item" id="st-3"><span class="step-num">3</span><span>{step3_lbl}</span></div>
    </div>

    <!-- STEP 1: SIGN IN -->
    <div id="view-step-1">
      <div class="tabs" role="tablist">
        <button type="button" class="tab-btn active" id="tab-passport" role="tab">{tab1_lbl}</button>
        <button type="button" class="tab-btn" id="tab-oauth" role="tab">{tab2_lbl}</button>
      </div>

      <!-- TAB 1: DIRECT ELEMENTA PASSPORT -->
      <div id="pane-passport">
        <div class="sub-pills">
          <button type="button" class="sub-pill active" id="mode-pwd">{pill_pwd}</button>
          <button type="button" class="sub-pill" id="mode-otp">{pill_otp}</button>
        </div>

        <form id="passport-form" novalidate>
          <div class="field">
            <label for="p-email">{email_lbl}</label>
            <input type="email" id="p-email" autocomplete="email" placeholder="you@gmail.com" required>
          </div>

          <div class="field hidden" id="otp-row">
            <label for="p-otp">{otp_lbl}</label>
            <div class="input-group">
              <input type="text" id="p-otp" inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="123456">
              <button type="button" class="btn btn-slate" id="send-otp-btn">{send_otp_btn}</button>
            </div>
          </div>

          <div class="field" id="pwd-row">
            <label for="p-pwd">{pwd_lbl}</label>
            <input type="password" id="p-pwd" autocomplete="current-password" maxlength="32" placeholder="••••••••">
          </div>

          <div class="check-row">
            <input type="checkbox" id="p-auto" checked>
            <label for="p-auto">{auto_lbl}</label>
          </div>

          <button type="submit" class="btn btn-gold btn-full" id="passport-submit">{login_btn}</button>
          <div id="captcha-mount" class="hidden"></div>
          <div id="passport-feedback" class="alert" role="status" aria-live="polite"></div>
        </form>
      </div>

      <!-- TAB 2: OAUTH BOOKMARKLET & SMART PASTE -->
      <div id="pane-oauth" class="hidden">
        <p class="subtitle" style="margin-bottom:12px;">{tab2_intro}</p>
        <a class="btn btn-gold btn-full" href="{portal_url}" target="_blank" rel="noopener noreferrer">{portal_btn}</a>

        <div class="bm-box">
          <a class="bm-link" href="{bm_href}" draggable="true">{bm_btn}</a>
          <p class="hint">{bm_hint}</p>
        </div>

        <div class="field">
          <label for="console-code">{console_lbl}</label>
          <pre class="code-pre" id="console-code">{console_js}</pre>
          <div>
            <button type="button" class="btn btn-slate btn-sm" id="copy-script-btn">{copy_btn}</button>
          </div>
        </div>

        <div class="ornament">✦</div>

        <form id="paste-form" novalidate>
          <div class="field">
            <label for="raw-input">{paste_lbl}</label>
            <textarea id="raw-input" spellcheck="false" autocomplete="off" placeholder="{paste_ph}"></textarea>
          </div>
          <div class="grid-2">
            <div class="field">
              <label for="c-nick">{manual_nick_lbl}</label>
              <input type="text" id="c-nick" maxlength="64" placeholder="Detective">
            </div>
            <div class="field">
              <label for="c-uid">{manual_uid_lbl}</label>
              <input type="text" id="c-uid" maxlength="64" placeholder="Auto (roleId)">
            </div>
          </div>
          <div class="field">
            <label for="c-server">{manual_srv_lbl}</label>
            <select id="c-server">{server_opts}</select>
          </div>
          <div class="check-row">
            <input type="checkbox" id="c-auto" checked>
            <label for="c-auto">{auto_lbl}</label>
          </div>
          <button type="submit" class="btn btn-gold btn-full" id="paste-submit">{paste_submit_btn}</button>
          <div id="paste-feedback" class="alert" role="status" aria-live="polite"></div>
        </form>
      </div>
    </div>

    <!-- STEP 2: SELECT CHARACTER -->
    <div id="view-step-2" class="hidden">
      <h2 style="margin:0 0 4px;font-size:1.1rem;">{role_heading}</h2>
      <p class="subtitle" id="role-sub">{role_sub}</p>
      <div id="role-list" class="role-list"></div>

      <details class="manual-fold" id="manual-role-fold">
        <summary>{manual_summary}</summary>
        <form id="manual-role-form" style="margin-top:12px;" novalidate>
          <div class="grid-2">
            <div class="field">
              <label for="m-uid">{manual_uid_lbl}</label>
              <input type="text" id="m-uid" maxlength="64" required placeholder="100000001">
            </div>
            <div class="field">
              <label for="m-server">{manual_srv_lbl}</label>
              <select id="m-server">{server_opts}</select>
            </div>
          </div>
          <div class="field">
            <label for="m-nick">{manual_nick_lbl}</label>
            <input type="text" id="m-nick" maxlength="64" placeholder="Detective">
          </div>
          <button type="submit" class="btn btn-gold btn-full" id="manual-role-submit">{manual_submit_btn}</button>
        </form>
      </details>

      <div id="role-feedback" class="alert" role="status" aria-live="polite"></div>
      <div style="margin-top:12px;">
        <button type="button" class="btn btn-slate btn-sm" id="back-step1">{back_login_btn}</button>
      </div>
    </div>

    <!-- STEP 3: CONNECTED -->
    <div id="view-step-3" class="hidden success-card">
      <div class="check-badge">
        <svg viewBox="0 0 24 24"><polyline points="20 6 9 17 4 12"></polyline></svg>
      </div>
      <h2 style="margin:0 0 6px;font-size:1.22rem;color:#6EE7B7;">{done_heading}</h2>
      <p class="subtitle" style="margin-bottom:16px;">{done_sub}</p>
      <div class="meta-row" style="justify-content:center;margin-bottom:14px;" id="done-badges"></div>
      <p class="hint" id="done-msg" style="margin-bottom:18px;"></p>
      <a class="btn btn-slate" href="/dashboard">{dash_lbl}</a>
    </div>

    <div class="privacy-bar">{privacy_badge}</div>
  </section>
</main>"#,
        dash_lbl = html_escape(dash_lbl),
        title = html_escape(title),
        subtitle = html_escape(subtitle),
        display_user = html_escape(&display_user),
        init_timer = html_escape(&init_timer),
        mode_cls = mode_cls,
        mode_upper = html_escape(&mode_upper),
        step1_lbl = html_escape(step1_lbl),
        step2_lbl = html_escape(step2_lbl),
        step3_lbl = html_escape(step3_lbl),
        tab1_lbl = html_escape(tab1_lbl),
        tab2_lbl = html_escape(tab2_lbl),
        pill_otp = html_escape(pill_otp),
        pill_pwd = html_escape(pill_pwd),
        email_lbl = html_escape(email_lbl),
        otp_lbl = html_escape(otp_lbl),
        send_otp_btn = html_escape(send_otp_btn),
        pwd_lbl = html_escape(pwd_lbl),
        auto_lbl = html_escape(auto_lbl),
        login_btn = html_escape(login_btn),
        role_heading = html_escape(role_heading),
        role_sub = html_escape(role_sub),
        manual_summary = html_escape(manual_summary),
        manual_uid_lbl = html_escape(manual_uid_lbl),
        manual_nick_lbl = html_escape(manual_nick_lbl),
        manual_srv_lbl = html_escape(manual_srv_lbl),
        manual_submit_btn = html_escape(manual_submit_btn),
        back_login_btn = html_escape(back_login_btn),
        done_heading = html_escape(done_heading),
        done_sub = html_escape(done_sub),
        tab2_intro = html_escape(tab2_intro),
        portal_url = html_escape(GIFT_PORTAL_URL),
        portal_btn = html_escape(portal_btn),
        bm_href = html_escape(&bookmarklet_href),
        bm_btn = html_escape(bm_btn),
        bm_hint = html_escape(bm_hint),
        console_lbl = html_escape(console_lbl),
        console_js = html_escape(&console_js),
        copy_btn = html_escape(copy_btn),
        paste_lbl = html_escape(paste_lbl),
        paste_ph = html_escape(paste_ph),
        paste_submit_btn = html_escape(paste_submit_btn),
        privacy_badge = html_escape(privacy_badge),
    );

    let js_cfg = safe_json_for_script(&json!({
        "token": session.token,
        "locale": locale.as_str(),
        "expiresAtMs": session.expires_at.timestamp_millis(),
        "sendOtpLabel": send_otp_btn,
        "loginLabel": login_btn,
        "copyLabel": copy_btn,
        "pasteLabel": paste_submit_btn,
        "i18n": match locale {
            Locale::Vi => json!({
                "expired": "Đã hết hạn",
                "copied": "Đã sao chép!",
                "sendingOtp": "Đang gửi...",
                "signingIn": "Đang đăng nhập...",
                "linking": "Đang liên kết...",
                "needEmail": "Vui lòng nhập email Elementa Passport hợp lệ.",
                "needOtp": "Vui lòng nhập mã OTP 6 số.",
                "needPwd": "Vui lòng nhập mật khẩu.",
                "needPaste": "Vui lòng dán dữ liệu Copy as fetch, Copy as cURL hoặc JSON.",
                "needUid": "Vui lòng nhập UID nhân vật.",
                "netErr": "Không thể kết nối máy chủ. Vui lòng thử lại.",
                "captchaLoading": "Elementa yêu cầu xác minh CAPTCHA hợp lệ — đang mở hộp xác minh...",
                "captchaCancel": "Bạn đã đóng hộp CAPTCHA. Hãy bấm lại nút để xác minh.",
                "captchaFallback": "Không thể hiển thị CAPTCHA trên tên miền này — hãy chuyển sang tab Bookmarklet / Dán phiên!",
                "switchOauth": "Chuyển sang tab Bookmarklet / Dán phiên",
                "noRolesFound": "Đăng nhập thành công nhưng chưa truy vấn được danh sách nhân vật tự động. Hãy nhập UID & máy chủ ở bên dưới để hoàn tất.",
                "selectRoleHint": "Chọn",
                "verifiedYes": "Đã xác thực",
                "verifiedNo": "Đã lưu",
                "bookmarkletDone": "Phiên đã được kết nối từ tab Silver Palace!"
            }),
            Locale::En => json!({
                "expired": "Expired",
                "copied": "Copied!",
                "sendingOtp": "Sending...",
                "signingIn": "Signing in...",
                "linking": "Linking...",
                "needEmail": "Please enter a valid Elementa Passport email.",
                "needOtp": "Please enter the 6-digit OTP code.",
                "needPwd": "Please enter your password.",
                "needPaste": "Please paste Copy as fetch, Copy as cURL, or raw JSON first.",
                "needUid": "Please enter your character UID.",
                "netErr": "Could not reach server. Please retry.",
                "captchaLoading": "Elementa requires human CAPTCHA verification — opening official widget...",
                "captchaCancel": "CAPTCHA was cancelled. Click the button again to verify.",
                "captchaFallback": "CAPTCHA widget could not run on this domain — switch to the Bookmarklet / Smart Paste tab!",
                "switchOauth": "Switch to Bookmarklet / Paste Tab",
                "noRolesFound": "Signed in, but no character list was returned automatically. Enter your UID & server below to finish.",
                "selectRoleHint": "Select",
                "verifiedYes": "Verified",
                "verifiedNo": "Saved",
                "bookmarkletDone": "Account linked via Silver Palace tab!"
            }),
        }
    }));

    let script = format!(
        r#"(() => {{
  const CFG = {js_cfg};
  const T = CFG.i18n;
  const $ = (id) => document.getElementById(id);

  let loginMode = "password";
  let flowUdid = null;
  let flowSessionId = null;
  let otpCooldown = 0;
  let currentStep = 1;
  const loadedScripts = new Set();

  const setStep = (step) => {{
    currentStep = step;
    [1, 2, 3].forEach((n) => {{
      const el = $("st-" + n);
      el.classList.remove("active", "done");
      if (n < step) el.classList.add("done");
      else if (n === step) el.classList.add("active");
      $("view-step-" + n).classList.toggle("hidden", n !== step);
    }});
  }};

  const showAlert = (boxId, kind, msg, extraBtn) => {{
    const box = $(boxId);
    box.className = "alert show " + kind;
    box.textContent = "";
    const p = document.createElement("div");
    p.textContent = msg;
    box.appendChild(p);
    if (extraBtn) {{
      const b = document.createElement("button");
      b.type = "button";
      b.className = "btn btn-slate btn-sm";
      b.style.marginTop = "10px";
      b.textContent = extraBtn.label;
      b.addEventListener("click", extraBtn.onClick);
      box.appendChild(b);
    }}
  }};
  const hideAlert = (boxId) => {{ $(boxId).className = "alert"; }};

  // Countdown Timer
  const tickTimer = () => {{
    const diff = Math.max(0, Math.floor((CFG.expiresAtMs - Date.now()) / 1000));
    if (diff <= 0) {{
      $("timer-val").textContent = T.expired;
      $("timer-pill").className = "pill err";
      $("passport-submit").disabled = true;
      $("paste-submit").disabled = true;
      return;
    }}
    const m = String(Math.floor(diff / 60)).padStart(2, "0");
    const s = String(diff % 60).padStart(2, "0");
    $("timer-val").textContent = m + ":" + s;
    if (diff < 120) $("timer-pill").className = "pill warn";
  }};
  tickTimer();
  setInterval(tickTimer, 1000);

  // Tab switching
  const switchTab = (which) => {{
    const isPass = which === "passport";
    $("tab-passport").classList.toggle("active", isPass);
    $("tab-oauth").classList.toggle("active", !isPass);
    $("pane-passport").classList.toggle("hidden", !isPass);
    $("pane-oauth").classList.toggle("hidden", isPass);
  }};
  $("tab-passport").addEventListener("click", () => switchTab("passport"));
  $("tab-oauth").addEventListener("click", () => switchTab("oauth"));

  // OTP vs Password pill toggle
  const setLoginMode = (mode) => {{
    loginMode = mode;
    $("mode-otp").classList.toggle("active", mode === "otp");
    $("mode-pwd").classList.toggle("active", mode === "password");
    $("otp-row").classList.toggle("hidden", mode !== "otp");
    $("pwd-row").classList.toggle("hidden", mode !== "password");
    hideAlert("passport-feedback");
  }};
  $("mode-otp").addEventListener("click", () => setLoginMode("otp"));
  $("mode-pwd").addEventListener("click", () => setLoginMode("password"));

  // Dynamic official CAPTCHA loader (never bypasses; opens Elementa's real human widget)
  const loadExternalScript = (src) => new Promise((resolve, reject) => {{
    if (loadedScripts.has(src)) {{ resolve(); return; }}
    const sc = document.createElement("script");
    sc.src = src;
    sc.async = true;
    sc.onload = () => {{ loadedScripts.add(src); resolve(); }};
    sc.onerror = () => reject(new Error("script_load_failed"));
    document.head.appendChild(sc);
  }});

  const triggerCaptcha = async (data, onSolved) => {{
    const mount = $("captcha-mount");
    mount.textContent = "";
    mount.classList.add("hidden");
    showAlert("passport-feedback", "warn", T.captchaLoading);

    const vtype = data.verifier_type || "tianyuIntl";
    const fallbackBtn = {{ label: T.switchOauth, onClick: () => switchTab("oauth") }};

    try {{
      if (vtype === "tianyuIntl") {{
        await loadExternalScript(data.script_url);
        if (typeof window.TencentCaptcha !== "function") throw new Error("missing_tc");
        if (!document.getElementById("__sp_tc_global_style")) {{
          const st = document.createElement("style");
          st.id = "__sp_tc_global_style";
          st.textContent = ".tencent-captcha-dy__warp .tencent-captcha-dy__header-close{{display:block !important;top:16px !important;right:16px !important;z-index:10 !important;width:24px !important;height:24px !important;opacity:1 !important;}}";
          document.head.appendChild(st);
        }}
        let tcBox = document.getElementById("__sp_tc_global_box");
        if (tcBox) tcBox.remove();
        tcBox = document.createElement("div");
        tcBox.id = "__sp_tc_global_box";
        tcBox.style.cssText = "position:fixed;top:80px;left:50%;transform:translateX(-50%);z-index:99999;";
        document.body.appendChild(tcBox);
        const cleanupTcBox = () => {{
          const el = document.getElementById("__sp_tc_global_box");
          if (el) el.remove();
        }};
        const appId = data.app_id || "189907502";
        const tc = new window.TencentCaptcha(tcBox, appId, (res) => {{
          cleanupTcBox();
          if (res && res.ret === 0 && res.ticket && res.randstr) {{
            hideAlert("passport-feedback");
            onSolved({{ verifier_type: vtype, ticket: res.ticket, randStr: res.randstr }});
          }} else if (res && res.ret === 2) {{
            showAlert("passport-feedback", "warn", T.captchaCancel);
          }} else {{
            const extra = res ? (" [code=" + (res.errorCode || res.ret || "?") + (res.errorMessage ? (": " + res.errorMessage) : "") + "]") : "";
            showAlert("passport-feedback", "err", T.captchaFallback + extra, fallbackBtn);
          }}
        }}, {{ userLanguage: "en" }});
        tc.show();
      }} else if (vtype === "tianyu") {{
        await loadExternalScript(data.script_url);
        if (typeof window.TencentCaptcha !== "function") throw new Error("missing_tc");
        const appId = data.app_id || "192591142";
        const tc = new window.TencentCaptcha(appId, (res) => {{
          if (res && res.ret === 0 && res.ticket && res.randstr) {{
            hideAlert("passport-feedback");
            onSolved({{ verifier_type: vtype, ticket: res.ticket, randStr: res.randstr }});
          }} else if (res && res.ret === 2) {{
            showAlert("passport-feedback", "warn", T.captchaCancel);
          }} else {{
            const extra = res ? (" [code=" + (res.errorCode || res.ret || "?") + (res.errorMessage ? (": " + res.errorMessage) : "") + "]") : "";
            showAlert("passport-feedback", "err", T.captchaFallback + extra, fallbackBtn);
          }}
        }}, {{ userLanguage: "zh-cn" }});
        tc.show();
      }} else if (vtype === "google" && data.site_key) {{
        await loadExternalScript(data.script_url);
        mount.classList.remove("hidden");
        const holder = document.createElement("div");
        mount.appendChild(holder);
        const renderRecaptcha = () => {{
          try {{
            window.grecaptcha.render(holder, {{
              sitekey: data.site_key,
              theme: "dark",
              callback: (tok) => {{
                mount.classList.add("hidden");
                hideAlert("passport-feedback");
                onSolved({{ verifier_type: "google", token: tok }});
              }}
            }});
          }} catch (err) {{
            const extra = (err && err.message) ? (" [" + err.message + "]") : "";
            showAlert("passport-feedback", "err", T.captchaFallback + extra, fallbackBtn);
          }}
        }};
        if (window.grecaptcha && window.grecaptcha.ready) {{
          window.grecaptcha.ready(renderRecaptcha);
        }} else {{
          showAlert("passport-feedback", "err", T.captchaFallback, fallbackBtn);
        }}
        showAlert("passport-feedback", "warn", T.captchaFallback, fallbackBtn);
      }} else {{
        showAlert("passport-feedback", "err", T.captchaFallback, fallbackBtn);
      }}
    }} catch (err) {{
      const el = document.getElementById("__sp_tc_global_box");
      if (el) el.remove();
      const extra = (err && err.message) ? (" [" + err.message + "]") : "";
      showAlert("passport-feedback", "err", T.captchaFallback + extra, fallbackBtn);
    }}
  }};

  // 60s OTP resend timer
  const startOtpCooldown = () => {{
    otpCooldown = 60;
    const btn = $("send-otp-btn");
    btn.disabled = true;
    btn.textContent = "60s";
    const iv = setInterval(() => {{
      otpCooldown -= 1;
      if (otpCooldown <= 0) {{
        clearInterval(iv);
        btn.disabled = false;
        btn.textContent = CFG.sendOtpLabel;
      }} else {{
        btn.textContent = otpCooldown + "s";
      }}
    }}, 1000);
  }};

  const doSendOtp = async (captchaSol) => {{
    const email = ($("p-email").value || "").trim();
    if (!email || !email.includes("@")) {{
      showAlert("passport-feedback", "err", T.needEmail);
      return;
    }}
    const btn = $("send-otp-btn");
    btn.disabled = true;
    btn.textContent = T.sendingOtp;
    hideAlert("passport-feedback");
    try {{
      const resp = await fetch("/api/v1/connect/passport/send-otp", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{
          token: CFG.token,
          email,
          udid: flowUdid,
          session_id: flowSessionId,
          captcha: captchaSol || null
        }})
      }});
      const data = await resp.json().catch(() => ({{}}));
      if (data.udid) flowUdid = data.udid;
      if (data.session_id) flowSessionId = data.session_id;
      if (data.captcha_required) {{
        btn.disabled = false;
        btn.textContent = CFG.sendOtpLabel;
        triggerCaptcha(data, (sol) => doSendOtp(sol));
        return;
      }}
      if (resp.ok && data.ok) {{
        showAlert("passport-feedback", "ok", data.message || "OTP sent!");
        startOtpCooldown();
      }} else {{
        btn.disabled = false;
        btn.textContent = CFG.sendOtpLabel;
        showAlert("passport-feedback", "err", data.detail || data.message || ("HTTP " + resp.status));
      }}
    }} catch (_) {{
      btn.disabled = false;
      btn.textContent = CFG.sendOtpLabel;
      showAlert("passport-feedback", "err", T.netErr);
    }}
  }};

  $("send-otp-btn").addEventListener("click", () => doSendOtp(null));

  const showConnected = (data) => {{
    const badges = $("done-badges");
    badges.textContent = "";
    const mk = (txt, cls) => {{
      const s = document.createElement("span");
      s.className = "pill " + cls;
      s.textContent = txt;
      badges.appendChild(s);
    }};
    if (data.nickname) mk(data.nickname, "gold");
    if (data.uid) mk("UID: " + data.uid, "info mono");
    if (data.server) mk(data.server, "ok");
    mk(data.verified ? T.verifiedYes : T.verifiedNo, data.verified ? "ok" : "warn");
    $("done-msg").textContent = data.message || "";
    $("p-pwd").value = "";
    $("p-otp").value = "";
    $("raw-input").value = "";
    setStep(3);
  }};

  const submitSelectRole = async (roleObj) => {{
    hideAlert("role-feedback");
    const autoRedeem = Boolean($("p-auto").checked);
    try {{
      const resp = await fetch("/api/v1/connect/passport/select-role", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{
          token: CFG.token,
          role_uid: roleObj.role_uid,
          server_id: roleObj.server_id || null,
          role_name: roleObj.role_name || null,
          server_name: roleObj.server_name || roleObj.server || null,
          auto_redeem: autoRedeem
        }})
      }});
      const data = await resp.json().catch(() => ({{}}));
      if (resp.ok && data.ok) {{
        showConnected(data);
      }} else {{
        showAlert("role-feedback", "err", data.detail || data.message || ("HTTP " + resp.status));
      }}
    }} catch (_) {{
      showAlert("role-feedback", "err", T.netErr);
    }}
  }};

  const renderRoles = (roles, note) => {{
    const list = $("role-list");
    list.textContent = "";
    const fold = $("manual-role-fold");
    if (!roles || roles.length === 0) {{
      $("role-sub").textContent = T.noRolesFound + (note ? " (" + note + ")" : "");
      fold.open = true;
    }} else {{
      fold.open = false;
      roles.forEach((r) => {{
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "role-card";
        const left = document.createElement("div");
        const nm = document.createElement("div");
        nm.className = "role-name";
        nm.textContent = r.role_name || ("UID " + r.role_uid);
        const mt = document.createElement("div");
        mt.className = "role-meta mono";
        mt.textContent = "UID: " + r.role_uid + " • " + (r.server_name || r.server || "GLOBAL");
        left.appendChild(nm);
        left.appendChild(mt);
        const tag = document.createElement("span");
        tag.className = "pill gold";
        tag.textContent = T.selectRoleHint + " →";
        btn.appendChild(left);
        btn.appendChild(tag);
        btn.addEventListener("click", () => submitSelectRole(r));
        list.appendChild(btn);
      }});
    }}
    setStep(2);
  }};

  const doPassportLogin = async (captchaSol) => {{
    const email = ($("p-email").value || "").trim();
    if (!email || !email.includes("@")) {{
      showAlert("passport-feedback", "err", T.needEmail);
      return;
    }}
    const code = ($("p-otp").value || "").trim();
    const password = $("p-pwd").value || "";
    if (loginMode === "otp" && !code) {{
      showAlert("passport-feedback", "err", T.needOtp);
      return;
    }}
    if (loginMode === "password" && !password) {{
      showAlert("passport-feedback", "err", T.needPwd);
      return;
    }}
    const btn = $("passport-submit");
    btn.disabled = true;
    btn.textContent = T.signingIn;
    hideAlert("passport-feedback");
    try {{
      const resp = await fetch("/api/v1/connect/passport/login", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{
          token: CFG.token,
          mode: loginMode,
          email,
          code: loginMode === "otp" ? code : null,
          password: loginMode === "password" ? password : null,
          captcha: captchaSol || null,
          udid: flowUdid,
          session_id: flowSessionId,
          auto_redeem: Boolean($("p-auto").checked)
        }})
      }});
      const data = await resp.json().catch(() => ({{}}));
      if (data.udid) flowUdid = data.udid;
      if (data.session_id) flowSessionId = data.session_id;
      if (data.captcha_required) {{
        btn.disabled = false;
        btn.textContent = CFG.loginLabel;
        triggerCaptcha(data, (sol) => doPassportLogin(sol));
        return;
      }}
      if (resp.ok && data.ok) {{
        if (data.status === "connected") {{
          showConnected(data);
        }} else if (data.status === "select_role") {{
          renderRoles(data.roles || [], data.role_query_note || "");
        }}
      }} else {{
        showAlert("passport-feedback", "err", data.detail || data.message || ("HTTP " + resp.status));
      }}
    }} catch (_) {{
      showAlert("passport-feedback", "err", T.netErr);
    }} finally {{
      btn.disabled = false;
      btn.textContent = CFG.loginLabel;
    }}
  }};

  $("passport-form").addEventListener("submit", (ev) => {{
    ev.preventDefault();
    doPassportLogin(null);
  }});

  $("manual-role-form").addEventListener("submit", async (ev) => {{
    ev.preventDefault();
    const uid = ($("m-uid").value || "").trim();
    if (!uid) {{
      showAlert("role-feedback", "err", T.needUid);
      return;
    }}
    const btn = $("manual-role-submit");
    btn.disabled = true;
    btn.textContent = T.linking;
    await submitSelectRole({{
      role_uid: uid,
      server_name: $("m-server").value || "ASIA",
      role_name: ($("m-nick").value || "").trim() || null
    }});
    btn.disabled = false;
  }});

  $("back-step1").addEventListener("click", () => setStep(1));

  // Copy Console Script
  $("copy-script-btn").addEventListener("click", async () => {{
    const text = $("console-code").textContent || "";
    try {{ await navigator.clipboard.writeText(text); }} catch (_) {{
      const ta = document.createElement("textarea");
      ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta); ta.select(); document.execCommand("copy");
      document.body.removeChild(ta);
    }}
    $("copy-script-btn").textContent = T.copied;
    setTimeout(() => {{ $("copy-script-btn").textContent = CFG.copyLabel; }}, 1600);
  }});

  // Smart Paste submit
  $("paste-form").addEventListener("submit", async (ev) => {{
    ev.preventDefault();
    const raw = ($("raw-input").value || "").trim();
    if (!raw) {{
      showAlert("paste-feedback", "err", T.needPaste);
      return;
    }}
    const btn = $("paste-submit");
    btn.disabled = true;
    btn.textContent = T.linking;
    hideAlert("paste-feedback");
    try {{
      const resp = await fetch("/api/v1/connect/submit", {{
        method: "POST",
        headers: {{ "Content-Type": "application/json" }},
        body: JSON.stringify({{
          token: CFG.token,
          raw_input: raw,
          nickname: ($("c-nick").value || "").trim() || null,
          uid: ($("c-uid").value || "").trim() || null,
          server: $("c-server").value || null,
          auto_redeem: Boolean($("c-auto").checked)
        }})
      }});
      const data = await resp.json().catch(() => ({{}}));
      if (resp.ok && data.ok) {{
        showConnected(data);
      }} else {{
        showAlert("paste-feedback", "err", data.detail || data.message || ("HTTP " + resp.status));
      }}
    }} catch (_) {{
      showAlert("paste-feedback", "err", T.netErr);
    }} finally {{
      btn.disabled = false;
      btn.textContent = CFG.pasteLabel;
    }}
  }});

  // Background status poll (auto-advances to Step 3 when user completes via Bookmarklet tab)
  const statusPoller = setInterval(async () => {{
    if (currentStep === 3) {{ clearInterval(statusPoller); return; }}
    try {{
      const r = await fetch("/api/v1/connect/status?token=" + encodeURIComponent(CFG.token));
      const d = await r.json().catch(() => ({{}}));
      if (d.status === "connected") {{
        clearInterval(statusPoller);
        showConnected({{ ok: true, verified: true, message: T.bookmarkletDone }});
      }}
    }} catch (_) {{}}
  }}, 3500);
}})();"#
    );

    html_shell(&format!("{title} — Ashley the Assistant"), locale, &body, &script)
}

struct DashboardView<'a> {
    redeem_mode: &'a str,
    codes: &'a [GiftCode],
    expired_codes: &'a [GiftCode],
    watch_states: &'a [SourceWatchState],
    custom_sources: &'a [CustomSource],
    x_handles: &'a [String],
    last_poll_at: Option<DateTime<Utc>>,
    poll_interval_seconds: u64,
    locale: Locale,
}

fn extract_x_handle_from_url(url: &str) -> Option<&str> {
    let rest = url
        .trim()
        .strip_prefix("https://x.com/")
        .or_else(|| url.trim().strip_prefix("http://x.com/"))
        .or_else(|| url.trim().strip_prefix("https://twitter.com/"))
        .or_else(|| url.trim().strip_prefix("http://twitter.com/"))?;
    let handle = rest.split(['/', '?', '#']).next()?.trim().trim_start_matches('@');
    if !handle.is_empty()
        && handle.len() <= 32
        && handle.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        Some(handle)
    } else {
        None
    }
}

fn render_dashboard_html(view: &DashboardView<'_>) -> String {
    let redeem_mode = view.redeem_mode;
    let codes = view.codes;
    let expired_codes = view.expired_codes;
    let watch_states = view.watch_states;
    let custom_sources = view.custom_sources;
    let x_handles = view.x_handles;
    let last_poll_at = view.last_poll_at;
    let poll_interval_seconds = view.poll_interval_seconds;
    let locale = view.locale;

    let mode_upper = redeem_mode.trim().to_ascii_uppercase();
    let mode_cls = if mode_upper == "LIVE" { "ok" } else { "warn" };

    let (
        title,
        subtitle,
        refresh_lbl,
        kpi_codes,
        kpi_sources,
        kpi_runtime,
        kpi_mode,
        codes_title,
        codes_empty,
        copy_lbl,
        copied_lbl,
        redeem_lbl,
        pruned_pill_lbl,
        expired_summary_lbl,
        expired_empty_lbl,
        col_exp_code,
        col_exp_reason,
        col_exp_time,
        default_exp_reason,
        sources_title,
        sources_empty,
        col_url,
        col_http,
        col_checked,
        col_changed,
        col_note,
        status_ok,
        status_pending,
        custom_tag,
        footer_privacy,
        portal_lbl,
    ) = match locale {
        Locale::Vi => (
            "Bảng Trạng Thái Trực Tiếp",
            "Giám sát thụ động 24/7 nguồn gift code Silver Palace — chỉ đọc công khai, tuyệt đối không lộ token hay UID người dùng.",
            "Làm mới",
            "Gift Code Hoạt Động",
            "Nguồn Đang Giám Sát",
            "Runtime",
            "Chế Độ Đổi Code",
            "Gift Code Đang Hoạt Động",
            "Chưa có gift code đang hoạt động nào.",
            "Sao chép",
            "Đã sao chép!",
            "Đổi ngay ↗",
            "Đã tự động lọc hết hạn",
            "Code đã hết hạn / đã loại bỏ gần đây",
            "Chưa có code hết hạn nào được ghi nhận.",
            "Mã Code",
            "Lý do loại bỏ",
            "Thời gian (UTC)",
            "Hết hạn / không hợp lệ",
            "Trang Web, X (Twitter) & Nguồn Code Đang Theo Dõi",
            "Chưa có lịch sử quét nguồn (đang chờ chu kỳ đầu tiên).",
            "Địa chỉ nguồn",
            "HTTP",
            "Kiểm tra cuối",
            "Thay đổi cuối",
            "Trạng thái",
            "Ổn định",
            "Chờ quét",
            "Tùy chỉnh",
            "Chế độ công khai chỉ đọc — không truy xuất tài khoản, cookie hay token cá nhân.",
            "Cổng nhập code Silver Palace ↗",
        ),
        Locale::En => (
            "Live Status Dashboard",
            "24/7 passive Silver Palace gift code watcher — strictly read-only public view with zero user tokens or UIDs exposed.",
            "Refresh",
            "Active Gift Codes",
            "Watched Sources",
            "Runtime",
            "Redeem Mode",
            "Active Gift Codes",
            "No active gift codes are currently tracked.",
            "Copy Code",
            "Copied!",
            "Redeem ↗",
            "Auto-pruned expired",
            "Recently Expired / Auto-Pruned Codes",
            "No expired codes recorded yet.",
            "Code",
            "Reason",
            "Time (UTC)",
            "Expired or invalid",
            "Watched Websites, X (Twitter) & Code Feeds",
            "No watched source checks recorded yet (waiting for first cycle).",
            "Source URL",
            "HTTP",
            "Last Checked",
            "Last Changed",
            "Status",
            "Healthy",
            "Pending",
            "Custom",
            "Read-only public status view — never queries or exposes user accounts, cookies, or tokens.",
            "Silver Palace Gift Portal ↗",
        ),
    };

    let custom_map: HashMap<String, &CustomSource> = custom_sources
        .iter()
        .map(|s| (s.url.to_ascii_lowercase(), s))
        .collect();
    let watched_lower: HashMap<String, &SourceWatchState> = watch_states
        .iter()
        .map(|w| (w.url.to_ascii_lowercase(), w))
        .collect();

    let mut pending_x_urls: Vec<(String, String)> = Vec::new();
    for handle in x_handles {
        let clean = handle.trim().trim_start_matches('@');
        if clean.is_empty() {
            continue;
        }
        let canonical = format!("https://x.com/{clean}");
        let lower = canonical.to_ascii_lowercase();
        if !watched_lower.contains_key(&lower) && !custom_map.contains_key(&lower) {
            pending_x_urls.push((canonical, clean.to_string()));
        }
    }

    let pending_custom: Vec<&CustomSource> = custom_sources
        .iter()
        .filter(|c| !watched_lower.contains_key(&c.url.to_ascii_lowercase()))
        .collect();
    let total_sources = watch_states.len() + pending_x_urls.len() + pending_custom.len();

    let codes_block = if codes.is_empty() {
        format!(r#"<div class="empty-box">{}</div>"#, html_escape(codes_empty))
    } else {
        let mut cards = String::with_capacity(codes.len() * 480);
        for item in codes {
            let prefill = format!("{GIFT_PORTAL_URL}?code={}", html_escape(&item.code));
            let rewards = if item.rewards.trim().is_empty() {
                "—".to_string()
            } else {
                html_escape(&item.rewards)
            };
            cards.push_str(&format!(
                r#"<article class="code-card">
  <div>
    <div class="code-head">
      <span class="code-badge">{code}</span>
      <span class="pill">{scope}</span>
    </div>
    <p class="code-rewards" style="margin:9px 0 0;">{rewards}</p>
  </div>
  <div class="code-foot">
    <span class="mono" style="color:var(--text-muted);font-size:0.75rem;">{src} • {disc}</span>
    <div style="display:flex;gap:6px;">
      <button type="button" class="btn btn-slate btn-sm copy-code-btn" data-code="{code}">{copy_lbl}</button>
      <a class="btn btn-gold btn-sm" href="{prefill}" target="_blank" rel="noopener noreferrer">{redeem_lbl}</a>
    </div>
  </div>
</article>"#,
                code = html_escape(&item.code),
                scope = html_escape(&item.server_scope),
                src = html_escape(&item.source),
                disc = html_escape(&format_utc(Some(item.discovered_at))),
                copy_lbl = html_escape(copy_lbl),
                redeem_lbl = html_escape(redeem_lbl),
            ));
        }
        format!(r#"<div class="codes-grid">{cards}</div>"#)
    };

    let expired_block = if expired_codes.is_empty() {
        format!(
            r#"<div class="empty-box" style="margin-top:10px;">{}</div>"#,
            html_escape(expired_empty_lbl)
        )
    } else {
        let mut exp_rows = String::with_capacity(expired_codes.len() * 240);
        for item in expired_codes {
            let reason = item
                .expired_reason
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(default_exp_reason);
            let ts = item
                .last_checked_at
                .or(item.expires_at)
                .or(Some(item.discovered_at));
            exp_rows.push_str(&format!(
                r#"<tr>
  <td><span class="code-badge-expired">{code}</span></td>
  <td>{reason}</td>
  <td class="mono">{time}</td>
</tr>"#,
                code = html_escape(&item.code),
                reason = html_escape(reason),
                time = html_escape(&format_utc(ts)),
            ));
        }
        format!(
            r#"<div class="table-wrap">
  <table>
    <thead>
      <tr>
        <th>{col_exp_code}</th>
        <th>{col_exp_reason}</th>
        <th>{col_exp_time}</th>
      </tr>
    </thead>
    <tbody>{exp_rows}</tbody>
  </table>
</div>"#,
            col_exp_code = html_escape(col_exp_code),
            col_exp_reason = html_escape(col_exp_reason),
            col_exp_time = html_escape(col_exp_time),
        )
    };

    let sources_block = if total_sources == 0 {
        format!(
            r#"<div class="empty-box">{}</div>"#,
            html_escape(sources_empty)
        )
    } else {
        let mut rows = String::with_capacity(total_sources * 400);
        for st in watch_states {
            let safe_u = html_escape(safe_http_url(&st.url));
            let display_u = html_escape(&st.url);
            let lower_u = st.url.to_ascii_lowercase();
            let custom_meta = custom_map.get(&lower_u).copied();
            let x_badge = if let Some(handle) = extract_x_handle_from_url(&st.url) {
                format!(
                    r#"<span class="pill x-badge">𝕏 @{}</span> "#,
                    html_escape(handle)
                )
            } else if custom_meta.is_some_and(|c| c.kind.eq_ignore_ascii_case("x")) {
                r#"<span class="pill x-badge">𝕏</span> "#.to_string()
            } else {
                String::new()
            };
            let custom_badge = if custom_meta.is_some() {
                format!(
                    r#" <span class="pill gold">{}</span>"#,
                    html_escape(custom_tag)
                )
            } else {
                String::new()
            };
            let http_pill = match st.last_status {
                None => format!(r#"<span class="pill">{}</span>"#, html_escape(status_pending)),
                Some(200..=299) => format!(
                    r#"<span class="pill ok mono">{}</span>"#,
                    st.last_status.unwrap_or(200)
                ),
                Some(304) => r#"<span class="pill info mono">304</span>"#.to_string(),
                Some(code) => format!(r#"<span class="pill err mono">{code}</span>"#),
            };
            let (note_cls, note_txt) = match st.last_error.as_deref() {
                Some(err) if !err.trim().is_empty() => ("err", html_escape(err)),
                _ => ("ok", html_escape(status_ok)),
            };
            rows.push_str(&format!(
                r#"<tr>
  <td class="url-cell">{x_badge}<a class="mono" href="{safe_u}" target="_blank" rel="noopener noreferrer">{display_u}</a>{custom_badge}</td>
  <td>{http_pill}</td>
  <td class="mono">{checked}</td>
  <td class="mono">{changed}</td>
  <td><span class="pill {note_cls}">{note_txt}</span></td>
</tr>"#,
                checked = html_escape(&format_utc(st.last_checked_at)),
                changed = html_escape(&format_utc(st.last_changed_at)),
            ));
        }
        for (x_url, handle) in &pending_x_urls {
            let safe_u = html_escape(safe_http_url(x_url));
            let display_u = html_escape(x_url);
            rows.push_str(&format!(
                r#"<tr>
  <td class="url-cell"><span class="pill x-badge">𝕏 @{handle}</span> <a class="mono" href="{safe_u}" target="_blank" rel="noopener noreferrer">{display_u}</a></td>
  <td><span class="pill">{pending}</span></td>
  <td class="mono">—</td>
  <td class="mono">—</td>
  <td><span class="pill info">X/Twitter</span></td>
</tr>"#,
                handle = html_escape(handle),
                pending = html_escape(status_pending),
            ));
        }
        for src in pending_custom {
            let safe_u = html_escape(safe_http_url(&src.url));
            let display_u = html_escape(&src.url);
            let x_badge = if let Some(handle) = extract_x_handle_from_url(&src.url) {
                format!(
                    r#"<span class="pill x-badge">𝕏 @{}</span> "#,
                    html_escape(handle)
                )
            } else if src.kind.eq_ignore_ascii_case("x") {
                r#"<span class="pill x-badge">𝕏</span> "#.to_string()
            } else {
                String::new()
            };
            rows.push_str(&format!(
                r#"<tr>
  <td class="url-cell">{x_badge}<a class="mono" href="{safe_u}" target="_blank" rel="noopener noreferrer">{display_u}</a> <span class="pill gold">{custom_tag}</span></td>
  <td><span class="pill">{pending}</span></td>
  <td class="mono">—</td>
  <td class="mono">—</td>
  <td><span class="pill">{kind}</span></td>
</tr>"#,
                custom_tag = html_escape(custom_tag),
                pending = html_escape(status_pending),
                kind = html_escape(&src.kind),
            ));
        }
        format!(
            r#"<div class="table-wrap">
  <table>
    <thead>
      <tr>
        <th>{col_url}</th>
        <th>{col_http}</th>
        <th>{col_checked}</th>
        <th>{col_changed}</th>
        <th>{col_note}</th>
      </tr>
    </thead>
    <tbody>{rows}</tbody>
  </table>
</div>"#,
            col_url = html_escape(col_url),
            col_http = html_escape(col_http),
            col_checked = html_escape(col_checked),
            col_changed = html_escape(col_changed),
            col_note = html_escape(col_note),
        )
    };

    let body = format!(
        r#"<main class="wrap-dash">
  <div class="topbar">
    <div class="brand"><span class="brand-gem">✦</span><span>Ashley the Assistant</span></div>
    <div style="display:flex;gap:6px;">
      <a class="btn btn-slate btn-sm" href="/dashboard?lang=vi">VI</a>
      <a class="btn btn-slate btn-sm" href="/dashboard?lang=en">EN</a>
      <button type="button" class="btn btn-gold btn-sm" id="dash-refresh">{refresh_lbl}</button>
    </div>
  </div>

  <header class="panel panel-gold dash-section">
    <h1 class="title">{title}</h1>
    <p class="subtitle">{subtitle}</p>
    <div class="meta-row">
      <span class="pill ok"><span class="dot"></span><strong>OK</strong></span>
      <span class="pill {mode_cls}"><span class="dot"></span><strong>{mode_upper}</strong></span>
      <span class="pill info mono">Rust v{ver}</span>
      <span class="pill mono">Poll: {poll_interval_seconds}s</span>
      <span class="pill mono">Sync: {last_poll}</span>
      <span class="pill warn">{pruned_pill_lbl}: <strong>{exp_cnt}</strong></span>
    </div>
  </header>

  <section class="kpi-grid">
    <div class="kpi"><div class="kpi-label">{kpi_codes}</div><div class="kpi-val">{code_cnt}</div></div>
    <div class="kpi"><div class="kpi-label">{kpi_sources}</div><div class="kpi-val">{total_sources}</div></div>
    <div class="kpi"><div class="kpi-label">{kpi_runtime}</div><div class="kpi-val">Rust</div></div>
    <div class="kpi"><div class="kpi-label">{kpi_mode}</div><div class="kpi-val">{mode_upper}</div></div>
  </section>

  <section class="panel dash-section">
    <div class="section-head">
      <h2>{codes_title}</h2>
      <div style="display:flex;gap:6px;align-items:center;">
        <span class="pill gold mono">{code_cnt}</span>
        <span class="pill warn mono">{pruned_pill_lbl}: {exp_cnt}</span>
      </div>
    </div>
    {codes_block}
    <details class="expired-fold">
      <summary>
        <span>{expired_summary_lbl}</span>
        <span class="pill err mono">{exp_cnt}</span>
      </summary>
      {expired_block}
    </details>
  </section>

  <section class="panel dash-section">
    <div class="section-head">
      <h2>{sources_title}</h2>
      <span class="pill info mono">{total_sources}</span>
    </div>
    {sources_block}
  </section>

  <footer class="footer-note">
    <span>{footer_privacy}</span>
    <a href="{portal_url}" target="_blank" rel="noopener noreferrer">{portal_lbl}</a>
  </footer>
</main>"#,
        refresh_lbl = html_escape(refresh_lbl),
        title = html_escape(title),
        subtitle = html_escape(subtitle),
        mode_cls = mode_cls,
        mode_upper = html_escape(&mode_upper),
        ver = html_escape(env!("CARGO_PKG_VERSION")),
        last_poll = html_escape(&format_utc(last_poll_at)),
        pruned_pill_lbl = html_escape(pruned_pill_lbl),
        exp_cnt = expired_codes.len(),
        kpi_codes = html_escape(kpi_codes),
        code_cnt = codes.len(),
        kpi_sources = html_escape(kpi_sources),
        kpi_runtime = html_escape(kpi_runtime),
        kpi_mode = html_escape(kpi_mode),
        codes_title = html_escape(codes_title),
        expired_summary_lbl = html_escape(expired_summary_lbl),
        sources_title = html_escape(sources_title),
        footer_privacy = html_escape(footer_privacy),
        portal_url = html_escape(GIFT_PORTAL_URL),
        portal_lbl = html_escape(portal_lbl),
    );

    let dash_cfg = safe_json_for_script(&json!({
        "copy": copy_lbl,
        "copied": copied_lbl,
    }));
    let script = format!(
        r#"(() => {{
  const C = {dash_cfg};
  const rf = document.getElementById("dash-refresh");
  if (rf) rf.addEventListener("click", () => location.reload());
  document.querySelectorAll(".copy-code-btn").forEach((btn) => {{
    btn.addEventListener("click", async () => {{
      const code = btn.getAttribute("data-code") || "";
      try {{ await navigator.clipboard.writeText(code); }} catch (_) {{
        const ta = document.createElement("textarea");
        ta.value = code; ta.style.position = "fixed"; ta.style.opacity = "0";
        document.body.appendChild(ta); ta.select(); document.execCommand("copy");
        document.body.removeChild(ta);
      }}
      btn.textContent = C.copied;
      setTimeout(() => {{ btn.textContent = C.copy; }}, 1500);
    }});
  }});
}})();"#
    );

    html_shell(&format!("{title} — Ashley the Assistant"), locale, &body, &script)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escape_neutralizes_xss_payloads() {
        let raw = r#"<script>alert("x&'y'")</script>"#;
        let escaped = html_escape(raw);
        assert_eq!(
            escaped,
            "&lt;script&gt;alert(&quot;x&amp;&#x27;y&#x27;&quot;)&lt;/script&gt;"
        );
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
    }

    #[test]
    fn safe_json_for_script_prevents_script_tag_breakout() {
        let val = json!({ "user": "</script><img onerror=alert(1)>&" });
        let out = safe_json_for_script(&val);
        assert!(!out.contains("</script>"));
        assert!(out.contains("\\u003c/script\\u003e"));
        assert!(out.contains("\\u0026"));
    }

    #[test]
    fn build_console_bridge_js_includes_mixed_content_form_fallback() {
        let js = build_console_bridge_js(
            "tok_12345",
            "http://203.0.113.10:8088/api/v1/connect/submit",
            "http://203.0.113.10:8088/api/v1/connect/form",
            Locale::Vi,
        );
        assert!(js.contains("tok_12345"));
        assert!(js.contains("http://203.0.113.10:8088/api/v1/connect/submit"));
        assert!(js.contains("http://203.0.113.10:8088/api/v1/connect/form"));
        assert!(js.contains("f.method='POST'"));
        assert!(js.contains("isMixed"));
        assert!(js.contains("postForm(cred)"));
        assert!(js.contains(r"\/gift\/(?:history|exchange)"));

        let href = build_bookmarklet_href(
            "tok_12345",
            "http://203.0.113.10:8088/api/v1/connect/submit",
            "http://203.0.113.10:8088/api/v1/connect/form",
            Locale::En,
        );
        assert!(href.starts_with("javascript:"));
        assert!(!href.contains(' '));
        assert!(!href.contains('"'));
    }

    #[test]
    fn connect_and_dashboard_html_escape_and_use_vietnamese_typography() {
        let sess = ConnectSession {
            token: "tok_abc".to_string(),
            discord_user_id: 42,
            discord_username: "<script>alert(1)</script>Huy".to_string(),
            locale: Locale::Vi,
            expires_at: Utc::now() + Duration::minutes(15),
            consumed_at: None,
            created_at: Utc::now(),
        };
        let html = render_connect_html(&sess, "http://127.0.0.1:8088", "live");
        assert!(html.contains("Be Vietnam Pro"));
        assert!(!html.contains("Georgia"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;Huy"));
        assert!(html.contains("/api/v1/connect/passport/send-otp"));
        assert!(html.contains("/api/v1/connect/passport/login"));
        assert!(html.contains("/api/v1/connect/passport/select-role"));
        assert!(html.contains("/api/v1/connect/form"));

        let dash = render_dashboard_html(&DashboardView {
            redeem_mode: "live",
            codes: &[],
            expired_codes: &[],
            watch_states: &[],
            custom_sources: &[],
            x_handles: &[],
            last_poll_at: None,
            poll_interval_seconds: 300,
            locale: Locale::Vi,
        });
        assert!(dash.contains("Be Vietnam Pro"));
        assert!(!dash.contains("Georgia"));
        assert!(dash.contains("LIVE"));
    }

    #[test]
    fn normalize_x_source_url_handles_at_x_and_twitter_urls() {
        assert_eq!(
            normalize_x_source_url("@Scyrptor").unwrap(),
            "https://x.com/Scyrptor"
        );
        assert_eq!(
            normalize_x_source_url("https://twitter.com/silverpalaceEN/").unwrap(),
            "https://x.com/silverpalaceEN"
        );
        assert_eq!(
            normalize_x_source_url("https://x.com/SilverPalace_EN?s=20").unwrap(),
            "https://x.com/SilverPalace_EN"
        );
        assert!(normalize_x_source_url("https://example.com/Scyrptor").is_err());
        assert!(normalize_x_source_url("bad handle!").is_err());
    }

    #[test]
    fn dashboard_renders_x_sources_and_expired_codes_drawer_with_xss_escaping() {
        let now = Utc::now();
        let expired = vec![GiftCode {
            code: "OLDLAUNCH9".to_string(),
            rewards: "Crystal x100".to_string(),
            source: "x:Scyrptor".to_string(),
            server_scope: "all".to_string(),
            is_active: false,
            discovered_at: now - Duration::days(3),
            expires_at: Some(now - Duration::hours(2)),
            verified: true,
            last_checked_at: Some(now),
            expired_reason: Some(r#"<script>alert("xss")</script>Portal expired"#.to_string()),
        }];
        let states = vec![SourceWatchState {
            url: "https://x.com/Scyrptor".to_string(),
            etag: None,
            last_modified: None,
            content_hash: Some("abc".to_string()),
            last_status: Some(200),
            last_checked_at: Some(now),
            last_changed_at: Some(now),
            last_error: None,
        }];
        let handles = vec!["Scyrptor".to_string(), "silverpalaceEN".to_string()];

        let html = render_dashboard_html(&DashboardView {
            redeem_mode: "live",
            codes: &[],
            expired_codes: &expired,
            watch_states: &states,
            custom_sources: &[],
            x_handles: &handles,
            last_poll_at: Some(now),
            poll_interval_seconds: 300,
            locale: Locale::Vi,
        });

        assert!(html.contains("Code đã hết hạn / đã loại bỏ gần đây"));
        assert!(html.contains("OLDLAUNCH9"));
        assert!(!html.contains(r#"<script>alert("xss")</script>"#));
        assert!(html.contains("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;Portal expired"));
        assert!(html.contains("𝕏 @Scyrptor"));
        assert!(html.contains("𝕏 @silverpalaceEN"));
        assert!(html.contains("https://x.com/Scyrptor"));
        assert!(html.contains("https://x.com/silverpalaceEN"));
        assert!(html.contains("Be Vietnam Pro"));
        assert!(!html.contains("Georgia"));
    }

    #[test]
    fn pending_passport_logins_stores_and_removes_without_secret_debug() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let store = PendingPassportLogins::new();
            let sess = PassportSession {
                channel_token: "SECRET_CTOK".to_string(),
                channel_name: "email".to_string(),
                hei_token: "SECRET_HTOK".to_string(),
                passport_id: "998877".to_string(),
                sdk_uid: None,
                unionid: None,
                channel_uid: None,
                expire_time: None,
                udid: "u-1".to_string(),
                session_id: "s-1".to_string(),
                session_cookies: vec![("sid".to_string(), "SECRET_COOKIE".to_string())],
            };
            store.insert("conn_tok".to_string(), sess, Vec::new()).await;

            let entry = store.get("conn_tok").await.expect("entry present");
            let dbg = format!("{entry:?}");
            assert!(!dbg.contains("SECRET_CTOK"));
            assert!(!dbg.contains("SECRET_HTOK"));
            assert!(!dbg.contains("SECRET_COOKIE"));

            store.remove("conn_tok").await;
            assert!(store.get("conn_tok").await.is_none());
        });
    }
}
