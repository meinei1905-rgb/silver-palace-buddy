// src/discord_api.rs
// Rust 2021 | Pure-Rust Discord REST v10 (cached DMs + retry) & resilient Gateway v10 WS client

use std::collections::HashMap;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use futures_util::future::{select, Either};
use futures_util::{SinkExt, StreamExt};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE, RETRY_AFTER, USER_AGENT};
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use tokio::sync::{Mutex, Notify, RwLock};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::client_async;
use tokio_tungstenite::tungstenite::Message;

const DISCORD_API: &str = "https://discord.com/api/v10";
const MAX_CACHED_DM_CHANNELS: usize = 2048;
const FAST_RESUME_DELAY_MS: u64 = 400;

enum SendMessageErr {
    StaleChannel(StatusCode),
    Other(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditMessageOutcome {
    Updated,
    NotFoundOrForbidden,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseAction {
    Fatal,
    ClearSession,
    FastResume,
    ResumeBackoff,
}

pub fn classify_close_code(code: Option<u16>) -> CloseAction {
    match code {
        Some(4004 | 4010..=4014) => CloseAction::Fatal,
        Some(4003 | 4007 | 4009) => CloseAction::ClearSession,
        Some(1000 | 1001) => CloseAction::FastResume,
        _ => CloseAction::ResumeBackoff,
    }
}

#[derive(Clone)]
pub struct DiscordRest {
    http: reqwest::Client,
    auth_headers: Arc<HeaderMap>,
    app_id: Arc<Mutex<Option<String>>>,
    dm_channels: Arc<RwLock<HashMap<u64, String>>>,
}

impl DiscordRest {
    pub fn new(http: reqwest::Client, token: String) -> Self {
        let mut h = HeaderMap::new();
        if let Ok(v) = HeaderValue::from_str(&format!("Bot {token}")) {
            h.insert(AUTHORIZATION, v);
        }
        h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        h.insert(
            USER_AGENT,
            HeaderValue::from_static(
                "DiscordBot (https://silverpalace.elementagames.com, 0.3.0)",
            ),
        );
        Self {
            http,
            auth_headers: Arc::new(h),
            app_id: Arc::new(Mutex::new(None)),
            dm_channels: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn set_app_id(&self, id: String) {
        *self.app_id.lock().await = Some(id);
    }

    pub async fn app_id(&self) -> Option<String> {
        self.app_id.lock().await.clone()
    }

    fn cloned_headers(&self) -> HeaderMap {
        (*self.auth_headers).clone()
    }

    /// Execute a Discord REST JSON request with resilient single retries on:
    /// - transient transport errors (connect/request/body/timeout -> 200ms)
    /// - Discord 5xx server errors (300ms)
    /// - Discord 429 rate limits (Retry-After / JSON retry_after)
    async fn send_json_with_429_retry(
        &self,
        method: Method,
        url: &str,
        body: Option<&Value>,
        timeout: Duration,
    ) -> Result<(StatusCode, String), String> {
        let mut retried_transport = false;
        let mut retried_5xx = false;
        let mut retried_429 = false;

        loop {
            let mut req = self
                .http
                .request(method.clone(), url)
                .headers(self.cloned_headers())
                .timeout(timeout);
            if let Some(payload) = body {
                req = req.json(payload);
            }

            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    let transient =
                        e.is_connect() || e.is_request() || e.is_body() || e.is_timeout();
                    if transient && !retried_transport {
                        retried_transport = true;
                        tracing::debug!(
                            "Transient Discord transport error on {url} ({e}); retrying in 200ms."
                        );
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        continue;
                    }
                    return Err(format!("Discord HTTP error: {e}"));
                }
            };

            let status = resp.status();
            let header_retry = resp
                .headers()
                .get(RETRY_AFTER)
                .or_else(|| resp.headers().get("x-ratelimit-reset-after"))
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<f64>().ok());
            let text = resp.text().await.unwrap_or_default();

            if status == StatusCode::TOO_MANY_REQUESTS && !retried_429 {
                retried_429 = true;
                let wait_secs = parse_retry_after_secs(&text, header_retry);
                tracing::debug!(
                    "Discord 429 on {url}; sleeping {wait_secs:.2}s before single retry."
                );
                tokio::time::sleep(Duration::from_secs_f64(wait_secs)).await;
                continue;
            }

            if status.is_server_error() && !retried_5xx {
                retried_5xx = true;
                tracing::debug!(
                    "Discord HTTP {status} on {url}; retrying once in 300ms."
                );
                tokio::time::sleep(Duration::from_millis(300)).await;
                continue;
            }

            return Ok((status, text));
        }
    }

    pub async fn get_gateway_url(&self) -> Result<String, String> {
        let url = format!("{DISCORD_API}/gateway/bot");
        let (status, text) = self
            .send_json_with_429_retry(Method::GET, &url, None, Duration::from_secs(15))
            .await
            .map_err(|e| format!("Gateway fetch error: {e}"))?;
        let val: Value =
            serde_json::from_str(&text).map_err(|e| format!("Gateway JSON error: {e}"))?;
        if !status.is_success() {
            return Err(format!("Gateway HTTP {status}: {val}"));
        }
        let base = val
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("wss://gateway.discord.gg");
        Ok(format!("{}/?v=10&encoding=json", base.trim_end_matches('/')))
    }

    pub async fn register_commands(
        &self,
        app_id: &str,
        guild_id: Option<u64>,
        commands: &Value,
    ) -> Result<usize, String> {
        let url = match guild_id {
            Some(gid) => format!("{DISCORD_API}/applications/{app_id}/guilds/{gid}/commands"),
            None => format!("{DISCORD_API}/applications/{app_id}/commands"),
        };
        let (status, body) = self
            .send_json_with_429_retry(Method::PUT, &url, Some(commands), Duration::from_secs(20))
            .await
            .map_err(|e| format!("Command sync error: {e}"))?;
        if !status.is_success() {
            return Err(format!("Command sync HTTP {status}: {body}"));
        }
        let count = serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|v| v.as_array().map(Vec::len))
            .unwrap_or(0);
        Ok(count)
    }

    async fn open_dm_channel(&self, discord_user_id: u64) -> Result<String, String> {
        let url = format!("{DISCORD_API}/users/@me/channels");
        let payload = json!({ "recipient_id": discord_user_id.to_string() });
        let (status, text) = self
            .send_json_with_429_retry(Method::POST, &url, Some(&payload), Duration::from_secs(12))
            .await
            .map_err(|e| format!("DM channel error: {e}"))?;
        if !status.is_success() {
            return Err(format!("DM channel HTTP {status}"));
        }
        let ch_val: Value =
            serde_json::from_str(&text).map_err(|e| format!("DM channel JSON: {e}"))?;
        let ch_id = ch_val
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "Missing DM channel id".to_string())?
            .to_string();

        let mut cache = self.dm_channels.write().await;
        if cache.len() >= MAX_CACHED_DM_CHANNELS && !cache.contains_key(&discord_user_id) {
            cache.clear();
        }
        cache.insert(discord_user_id, ch_id.clone());
        Ok(ch_id)
    }

    async fn post_channel_message_body(
        &self,
        channel_id: &str,
        body: &Value,
    ) -> Result<Option<String>, SendMessageErr> {
        let url = format!("{DISCORD_API}/channels/{channel_id}/messages");
        let (status, text) = self
            .send_json_with_429_retry(Method::POST, &url, Some(body), Duration::from_secs(12))
            .await
            .map_err(|e| SendMessageErr::Other(format!("Send message error: {e}")))?;
        if status.is_success() {
            let msg_id = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v.get("id").and_then(Value::as_str).map(String::from));
            return Ok(msg_id);
        }
        if status == StatusCode::NOT_FOUND || status == StatusCode::FORBIDDEN {
            return Err(SendMessageErr::StaleChannel(status));
        }
        Err(SendMessageErr::Other(format!(
            "Send message HTTP {status}"
        )))
    }

    pub async fn send_dm_returning_ids(
        &self,
        discord_user_id: u64,
        embed: Value,
        components: Option<Value>,
    ) -> Result<(String, String), String> {
        let mut body = json!({ "embeds": [embed] });
        if let Some(comp) = components {
            body["components"] = comp;
        }

        let cached_id = self.dm_channels.read().await.get(&discord_user_id).cloned();
        if let Some(ch_id) = cached_id {
            match self.post_channel_message_body(&ch_id, &body).await {
                Ok(Some(msg_id)) => return Ok((ch_id, msg_id)),
                Ok(None) => return Err("Discord DM response missing message id".to_string()),
                Err(SendMessageErr::StaleChannel(_)) => {
                    self.dm_channels.write().await.remove(&discord_user_id);
                }
                Err(SendMessageErr::Other(e)) => return Err(e),
            }
        }

        let fresh_id = self.open_dm_channel(discord_user_id).await?;
        let msg_id = self
            .post_channel_message_body(&fresh_id, &body)
            .await
            .map_err(|err| match err {
                SendMessageErr::StaleChannel(st) => format!("Send message HTTP {st}"),
                SendMessageErr::Other(msg) => msg,
            })?
            .ok_or_else(|| "Discord DM response missing message id".to_string())?;
        Ok((fresh_id, msg_id))
    }

    pub async fn send_dm(
        &self,
        discord_user_id: u64,
        embed: Value,
        components: Option<Value>,
    ) -> Result<(), String> {
        self.send_dm_returning_ids(discord_user_id, embed, components)
            .await
            .map(|_| ())
    }

    pub async fn edit_channel_message(
        &self,
        channel_id: &str,
        message_id: &str,
        embed: Value,
        components: Option<Value>,
    ) -> Result<EditMessageOutcome, String> {
        let url = format!("{DISCORD_API}/channels/{channel_id}/messages/{message_id}");
        let mut body = json!({ "embeds": [embed] });
        if let Some(comp) = components {
            body["components"] = comp;
        }
        let (status, text) = self
            .send_json_with_429_retry(Method::PATCH, &url, Some(&body), Duration::from_secs(12))
            .await?;
        if status.is_success() {
            return Ok(EditMessageOutcome::Updated);
        }
        if status == StatusCode::NOT_FOUND || status == StatusCode::FORBIDDEN {
            return Ok(EditMessageOutcome::NotFoundOrForbidden);
        }
        Err(format!("Edit message HTTP {status}: {text}"))
    }

    pub async fn delete_channel_message(
        &self,
        channel_id: &str,
        message_id: &str,
    ) -> Result<(), String> {
        let url = format!("{DISCORD_API}/channels/{channel_id}/messages/{message_id}");
        let (status, text) = self
            .send_json_with_429_retry(Method::DELETE, &url, None, Duration::from_secs(10))
            .await?;
        if status.is_success() || status == StatusCode::NOT_FOUND {
            return Ok(());
        }
        Err(format!("Delete message HTTP {status}: {text}"))
    }

    pub async fn send_channel_message(
        &self,
        channel_id: &str,
        content: Option<String>,
        embeds: Vec<Value>,
        components: Option<Value>,
    ) -> Result<(), String> {
        let mut body = json!({ "embeds": embeds });
        if let Some(c) = content {
            body["content"] = Value::String(c);
        }
        if let Some(comp) = components {
            body["components"] = comp;
        }
        self.post_channel_message_body(channel_id, &body)
            .await
            .map(|_| ())
            .map_err(|err| match err {
                SendMessageErr::StaleChannel(st) => format!("Send message HTTP {st}"),
                SendMessageErr::Other(msg) => msg,
            })
    }

    pub async fn interaction_callback(
        &self,
        interaction_id: &str,
        interaction_token: &str,
        payload: Value,
    ) -> Result<(), String> {
        let url = format!(
            "{DISCORD_API}/interactions/{interaction_id}/{interaction_token}/callback"
        );
        match self
            .send_json_with_429_retry(Method::POST, &url, Some(&payload), Duration::from_secs(12))
            .await
        {
            Ok((status, txt)) if status.is_success() => {
                let _ = txt;
                Ok(())
            }
            Ok((status, txt)) => {
                tracing::warn!(
                    "Discord interaction_callback failed (interaction_id={interaction_id}, HTTP {status}): {txt}"
                );
                Err(format!("Interaction callback HTTP {status}: {txt}"))
            }
            Err(e) => {
                tracing::warn!(
                    "Discord interaction_callback transport failed (interaction_id={interaction_id}): {e}"
                );
                Err(format!("Interaction callback error: {e}"))
            }
        }
    }

    pub async fn respond_ephemeral_text(
        &self,
        id: &str,
        token: &str,
        content: &str,
    ) -> Result<(), String> {
        self.interaction_callback(
            id,
            token,
            json!({
                "type": 4,
                "data": { "content": content, "flags": 64 }
            }),
        )
        .await
    }

    pub async fn respond_ephemeral_embed(
        &self,
        id: &str,
        token: &str,
        embed: Value,
        components: Option<Value>,
    ) -> Result<(), String> {
        let mut data = json!({ "embeds": [embed], "flags": 64 });
        if let Some(comp) = components {
            data["components"] = comp;
        }
        self.interaction_callback(id, token, json!({ "type": 4, "data": data }))
            .await
    }

    pub async fn respond_ephemeral_with_content_and_embed(
        &self,
        id: &str,
        token: &str,
        content: &str,
        embed: Value,
        components: Option<Value>,
    ) -> Result<(), String> {
        let mut data = json!({
            "content": content,
            "embeds": [embed],
            "flags": 64
        });
        if let Some(comp) = components {
            data["components"] = comp;
        }
        self.interaction_callback(id, token, json!({ "type": 4, "data": data }))
            .await
    }

    pub async fn defer_ephemeral(&self, id: &str, token: &str) -> Result<(), String> {
        self.interaction_callback(id, token, json!({ "type": 5, "data": { "flags": 64 } }))
            .await
    }

    pub async fn update_message_embed(
        &self,
        id: &str,
        token: &str,
        embed: Value,
        components: Value,
    ) -> Result<(), String> {
        self.interaction_callback(
            id,
            token,
            json!({
                "type": 7,
                "data": { "embeds": [embed], "components": components }
            }),
        )
        .await
    }

    pub async fn update_message_with_content_and_embed(
        &self,
        id: &str,
        token: &str,
        content: &str,
        embed: Value,
        components: Value,
    ) -> Result<(), String> {
        self.interaction_callback(
            id,
            token,
            json!({
                "type": 7,
                "data": {
                    "content": content,
                    "embeds": [embed],
                    "components": components
                }
            }),
        )
        .await
    }

    pub async fn edit_original_embeds(
        &self,
        interaction_token: &str,
        content: Option<&str>,
        embeds: Vec<Value>,
    ) -> Result<(), String> {
        let Some(app_id) = self.app_id().await else {
            tracing::warn!("Discord edit_original_embeds skipped: missing app_id.");
            return Err("Missing app_id for webhook followup".to_string());
        };
        let mut body = json!({ "embeds": embeds });
        if let Some(c) = content {
            body["content"] = Value::String(c.to_string());
        }
        let url =
            format!("{DISCORD_API}/webhooks/{app_id}/{interaction_token}/messages/@original");
        match self
            .send_json_with_429_retry(Method::PATCH, &url, Some(&body), Duration::from_secs(12))
            .await
        {
            Ok((status, _)) if status.is_success() => Ok(()),
            Ok((status, txt)) => {
                tracing::warn!("Discord edit_original_embeds failed (HTTP {status}): {txt}");
                Err(format!("Followup edit HTTP {status}: {txt}"))
            }
            Err(e) => {
                tracing::warn!("Discord edit_original_embeds transport failed: {e}");
                Err(format!("Followup edit error: {e}"))
            }
        }
    }

    pub async fn show_modal(&self, id: &str, token: &str, modal_data: Value) -> Result<(), String> {
        self.interaction_callback(id, token, json!({ "type": 9, "data": modal_data }))
            .await
    }

    /// Ensure the live Discord Bot username and Application name match `desired_name`.
    /// Only sends PATCH requests when the live name differs (avoids wasting Discord rate limits).
    pub async fn sync_bot_name(&self, current_username: &str, desired_name: &str) {
        let target = desired_name.trim();
        if target.len() < 2 || target.len() > 32 {
            return;
        }

        if current_username != target {
            let url = format!("{DISCORD_API}/users/@me");
            let payload = json!({ "username": target });
            match self
                .send_json_with_429_retry(
                    Method::PATCH,
                    &url,
                    Some(&payload),
                    Duration::from_secs(15),
                )
                .await
            {
                Ok((status, _)) if status.is_success() => {
                    tracing::info!("Updated Discord bot username to '{target}'.");
                }
                Ok((status, body)) => {
                    tracing::warn!(
                        "Could not update Discord bot username to '{target}' (HTTP {status}): {body}"
                    );
                }
                Err(e) => {
                    tracing::warn!("Could not update Discord bot username to '{target}': {e}");
                }
            }
        }

        let app_url = format!("{DISCORD_API}/applications/@me");
        let current_app_name = match self
            .send_json_with_429_retry(Method::GET, &app_url, None, Duration::from_secs(12))
            .await
        {
            Ok((status, body)) if status.is_success() => serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v.get("name").and_then(Value::as_str).map(String::from)),
            _ => None,
        };

        if current_app_name.as_deref() != Some(target) {
            let payload = json!({ "name": target });
            match self
                .send_json_with_429_retry(
                    Method::PATCH,
                    &app_url,
                    Some(&payload),
                    Duration::from_secs(15),
                )
                .await
            {
                Ok((status, _)) if status.is_success() => {
                    tracing::info!("Updated Discord application name to '{target}'.");
                }
                Ok((status, body)) => {
                    tracing::warn!(
                        "Could not update Discord application name to '{target}' (HTTP {status}): {body}"
                    );
                }
                Err(e) => {
                    tracing::warn!("Could not update Discord application name to '{target}': {e}");
                }
            }
        }
    }
}

fn parse_retry_after_secs(body_text: &str, header_retry: Option<f64>) -> f64 {
    let json_retry = serde_json::from_str::<Value>(body_text)
        .ok()
        .and_then(|v| v.get("retry_after").and_then(Value::as_f64));
    let secs = json_retry.or(header_retry).unwrap_or(1.0);
    if secs.is_finite() {
        secs.clamp(0.1, 15.0)
    } else {
        1.0
    }
}

fn shared_rustls_config() -> Arc<rustls::ClientConfig> {
    static TLS_CFG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    Arc::clone(TLS_CFG.get_or_init(|| {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let cfg =
            rustls::ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
                .with_safe_default_protocol_versions()
                .expect("TLS protocol versions valid")
                .with_root_certificates(roots)
                .with_no_client_auth();
        Arc::new(cfg)
    }))
}

async fn sleep_or_shutdown(
    dur: Duration,
    shutdown: &mut tokio::sync::watch::Receiver<bool>,
) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    let woke_by_shutdown = {
        let sleep_fut = pin!(tokio::time::sleep(dur));
        let shut_fut = pin!(shutdown.changed());
        matches!(select(sleep_fut, shut_fut).await, Either::Right(_))
    };
    woke_by_shutdown || *shutdown.borrow()
}

async fn connect_wss(
    ws_url: &str,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    String,
> {
    let parsed = url::Url::parse(ws_url).map_err(|e| format!("Invalid WS URL: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "Missing WS host".to_string())?
        .to_string();
    let port = parsed.port_or_known_default().unwrap_or(443);
    let tcp = tokio::net::TcpStream::connect((host.as_str(), port))
        .await
        .map_err(|e| format!("TCP connect failed: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let connector = TlsConnector::from(shared_rustls_config());
    let server_name = rustls::pki_types::ServerName::try_from(host)
        .map_err(|_| "Invalid TLS server name".to_string())?;
    let tls_stream = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    let (ws_stream, _) = client_async(ws_url, tls_stream)
        .await
        .map_err(|e| format!("WebSocket handshake failed: {e}"))?;
    Ok(ws_stream)
}

enum ReadEvent<I> {
    Shutdown,
    Zombie,
    Timeout,
    Message(Option<I>),
}

/// Persistent Discord Gateway v10 WebSocket loop with ACK zombie watchdog,
/// Ping/Pong handling, read timeout, close-code classification, and fast resume.
pub async fn run_gateway<F, Fut>(
    rest: DiscordRest,
    token: String,
    desired_bot_name: Option<String>,
    guild_id: Option<u64>,
    commands_def: Value,
    on_interaction: F,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) where
    F: Fn(Value) -> Fut + Send + Sync + Clone + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let mut backoff_secs = 2u64;
    let mut session_id: Option<String> = None;
    let mut resume_url: Option<String> = None;
    let mut last_seq: Option<u64> = None;
    let mut commands_synced = false;
    let mut identity_synced = false;

    loop {
        if *shutdown.borrow() {
            break;
        }

        let ws_url = match resume_url.as_deref() {
            Some(u) => format!("{}/?v=10&encoding=json", u.trim_end_matches('/')),
            None => match rest.get_gateway_url().await {
                Ok(u) => u,
                Err(e) => {
                    tracing::error!("Discord gateway URL fetch failed: {e}");
                    if sleep_or_shutdown(Duration::from_secs(backoff_secs), &mut shutdown).await {
                        break;
                    }
                    backoff_secs = (backoff_secs * 2).min(60);
                    continue;
                }
            },
        };

        let ws_stream = match connect_wss(&ws_url).await {
            Ok(stream) => {
                backoff_secs = 2;
                stream
            }
            Err(e) => {
                tracing::error!("Discord gateway connect failed: {e}");
                resume_url = None;
                session_id = None;
                if sleep_or_shutdown(Duration::from_secs(backoff_secs), &mut shutdown).await {
                    break;
                }
                backoff_secs = (backoff_secs * 2).min(60);
                continue;
            }
        };

        let (mut write, mut read) = ws_stream.split();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Message>();

        let writer_task = tokio::spawn(async move {
            while let Some(msg) = rx.recv().await {
                if write.send(msg).await.is_err() {
                    break;
                }
            }
        });

        let seq_shared = Arc::new(Mutex::new(last_seq));
        let hb_ack_received = Arc::new(AtomicBool::new(true));
        let zombie_notify = Arc::new(Notify::new());
        let mut hb_interval_ms: u64 = 45_000;
        let mut hb_task: Option<tokio::task::JoinHandle<()>> = None;
        let mut fast_resume = false;
        let mut fatal_close = false;

        loop {
            if *shutdown.borrow() {
                break;
            }

            let read_timeout = Duration::from_millis((hb_interval_ms.saturating_mul(2)).max(90_000));
            let event = {
                let shut_fut = pin!(shutdown.changed());
                let zombie_fut = pin!(zombie_notify.notified());
                let timeout_fut = pin!(tokio::time::sleep(read_timeout));
                let read_fut = pin!(read.next());

                let ctrl_fut = select(shut_fut, zombie_fut);
                let io_fut = select(read_fut, timeout_fut);
                match select(ctrl_fut, io_fut).await {
                    Either::Left((Either::Left(_), _)) => ReadEvent::Shutdown,
                    Either::Left((Either::Right(_), _)) => ReadEvent::Zombie,
                    Either::Right((Either::Left((item, _)), _)) => ReadEvent::Message(item),
                    Either::Right((Either::Right(_), _)) => ReadEvent::Timeout,
                }
            };

            let maybe_msg = match event {
                ReadEvent::Shutdown => {
                    if *shutdown.borrow() {
                        break;
                    }
                    continue;
                }
                ReadEvent::Zombie => {
                    tracing::warn!(
                        "Discord gateway zombie watchdog fired (missed op 11 ACK); fast-resuming..."
                    );
                    fast_resume = true;
                    break;
                }
                ReadEvent::Timeout => {
                    tracing::warn!(
                        "Discord gateway read timeout after {}s; reconnecting...",
                        read_timeout.as_secs()
                    );
                    fast_resume = true;
                    break;
                }
                ReadEvent::Message(item) => item,
            };

            let Some(msg_res) = maybe_msg else {
                tracing::warn!("Discord gateway stream closed; reconnecting...");
                break;
            };
            let msg = match msg_res {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!("Discord gateway read error: {e}");
                    break;
                }
            };

            match msg {
                Message::Ping(data) => {
                    let _ = tx.send(Message::Pong(data));
                    continue;
                }
                Message::Pong(_) => continue,
                Message::Close(frame) => {
                    let code = frame.as_ref().map(|f| u16::from(f.code));
                    let reason = frame.as_ref().map_or("", |f| f.reason.as_str());
                    match classify_close_code(code) {
                        CloseAction::Fatal => {
                            tracing::error!(
                                "Discord gateway fatal close code {:?} ({reason}); stopping gateway.",
                                code
                            );
                            fatal_close = true;
                        }
                        CloseAction::ClearSession => {
                            tracing::warn!(
                                "Discord gateway close {:?} ({reason}); clearing session and reconnecting.",
                                code
                            );
                            session_id = None;
                            resume_url = None;
                            last_seq = None;
                        }
                        CloseAction::FastResume => {
                            tracing::info!(
                                "Discord gateway clean close {:?} ({reason}); fast-resuming in {}ms.",
                                code,
                                FAST_RESUME_DELAY_MS
                            );
                            fast_resume = true;
                        }
                        CloseAction::ResumeBackoff => {
                            tracing::warn!(
                                "Discord gateway close {:?} ({reason}); reconnecting with backoff.",
                                code
                            );
                        }
                    }
                    break;
                }
                _ => {}
            }

            let Ok(text) = msg.into_text() else {
                continue;
            };
            let Ok(payload) = serde_json::from_str::<Value>(&text) else {
                continue;
            };

            if let Some(s) = payload.get("s").and_then(Value::as_u64) {
                last_seq = Some(s);
                *seq_shared.lock().await = Some(s);
            }

            let op = payload.get("op").and_then(Value::as_u64).unwrap_or(999);
            match op {
                10 => {
                    // HELLO -> start ACK-monitored heartbeat & IDENTIFY / RESUME
                    hb_interval_ms = payload
                        .get("d")
                        .and_then(|d| d.get("heartbeat_interval"))
                        .and_then(Value::as_u64)
                        .unwrap_or(41_250);
                    hb_ack_received.store(true, Ordering::Release);
                    if let Some(old) = hb_task.take() {
                        old.abort();
                    }
                    let hb_tx = tx.clone();
                    let hb_seq = Arc::clone(&seq_shared);
                    let hb_ack = Arc::clone(&hb_ack_received);
                    let hb_zombie = Arc::clone(&zombie_notify);
                    let interval_ms = hb_interval_ms;
                    hb_task = Some(tokio::spawn(async move {
                        let mut ticker =
                            tokio::time::interval(Duration::from_millis(interval_ms));
                        ticker.tick().await;
                        tokio::time::sleep(Duration::from_millis(interval_ms / 4)).await;
                        loop {
                            if !hb_ack.swap(false, Ordering::AcqRel) {
                                hb_zombie.notify_one();
                                break;
                            }
                            let s = *hb_seq.lock().await;
                            let frame = Message::Text(json!({ "op": 1, "d": s }).to_string().into());
                            if hb_tx.send(frame).is_err() {
                                break;
                            }
                            ticker.tick().await;
                        }
                    }));

                    let auth_msg = if let (Some(ref sid), Some(seq)) = (&session_id, last_seq) {
                        json!({
                            "op": 6,
                            "d": { "token": token, "session_id": sid, "seq": seq }
                        })
                    } else {
                        json!({
                            "op": 2,
                            "d": {
                                "token": token,
                                "intents": 0,
                                "properties": {
                                    "os": std::env::consts::OS,
                                    "browser": "silver-palace-buddy-rs",
                                    "device": "silver-palace-buddy-rs"
                                }
                            }
                        })
                    };
                    let _ = tx.send(Message::Text(auth_msg.to_string().into()));
                }
                1 => {
                    let s = *seq_shared.lock().await;
                    let _ = tx.send(Message::Text(
                        json!({ "op": 1, "d": s }).to_string().into(),
                    ));
                }
                11 => {
                    hb_ack_received.store(true, Ordering::Release);
                }
                7 => {
                    tracing::info!(
                        "Discord requested RECONNECT (op 7); fast-resuming in {}ms.",
                        FAST_RESUME_DELAY_MS
                    );
                    fast_resume = true;
                    break;
                }
                9 => {
                    let resumable = payload
                        .get("d")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if !resumable {
                        session_id = None;
                        resume_url = None;
                        last_seq = None;
                    }
                    tracing::warn!(
                        "Discord INVALID_SESSION (resumable={resumable}); reconnecting..."
                    );
                    break;
                }
                0 => {
                    let evt = payload.get("t").and_then(Value::as_str).unwrap_or("");
                    let d = payload.get("d").cloned().unwrap_or(Value::Null);
                    if evt == "READY" {
                        backoff_secs = 2;
                        if let Some(sid) = d.get("session_id").and_then(Value::as_str) {
                            session_id = Some(sid.to_string());
                        }
                        if let Some(rurl) = d.get("resume_gateway_url").and_then(Value::as_str) {
                            resume_url = Some(rurl.to_string());
                        }
                        let user_name = d
                            .get("user")
                            .and_then(|u| u.get("username"))
                            .and_then(Value::as_str)
                            .unwrap_or("Ashley the Assistant");
                        let app_id = d
                            .get("application")
                            .and_then(|a| a.get("id"))
                            .and_then(Value::as_str)
                            .or_else(|| {
                                d.get("user")
                                    .and_then(|u| u.get("id"))
                                    .and_then(Value::as_str)
                            })
                            .unwrap_or("")
                            .to_string();
                        let guilds = d
                            .get("guilds")
                            .and_then(Value::as_array)
                            .map_or(0, Vec::len);
                        tracing::info!(
                            "Discord READY as '{}' (app_id={}, guilds={}).",
                            user_name,
                            app_id,
                            guilds
                        );
                        if !identity_synced {
                            identity_synced = true;
                            if let Some(ref target_name) = desired_bot_name {
                                rest.sync_bot_name(user_name, target_name).await;
                            }
                        }
                        if !app_id.is_empty() {
                            rest.set_app_id(app_id.clone()).await;
                            if !commands_synced {
                                match rest
                                    .register_commands(&app_id, guild_id, &commands_def)
                                    .await
                                {
                                    Ok(n) => {
                                        commands_synced = true;
                                        tracing::info!("Synced {n} Discord slash command(s).");
                                    }
                                    Err(e) => tracing::error!("Slash command sync error: {e}"),
                                }
                            }
                        }
                    } else if evt == "RESUMED" {
                        backoff_secs = 2;
                        tracing::info!("Discord gateway RESUMED session cleanly.");
                    } else if evt == "INTERACTION_CREATE" {
                        let handler = on_interaction.clone();
                        tokio::spawn(async move {
                            handler(d).await;
                        });
                    }
                }
                _ => {}
            }
        }

        if let Some(hb) = hb_task {
            hb.abort();
        }
        writer_task.abort();

        if fatal_close || *shutdown.borrow() {
            break;
        }
        let delay = if fast_resume {
            Duration::from_millis(FAST_RESUME_DELAY_MS)
        } else {
            let d = Duration::from_secs(backoff_secs);
            backoff_secs = (backoff_secs * 2).min(30);
            d
        };
        if sleep_or_shutdown(delay, &mut shutdown).await {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{classify_close_code, parse_retry_after_secs, CloseAction};

    #[test]
    fn retry_after_prefers_json_and_clamps() {
        let json_body = r#"{"message":"You are being rate limited.","retry_after":1.25}"#;
        assert!((parse_retry_after_secs(json_body, Some(5.0)) - 1.25).abs() < 1e-6);
        assert!((parse_retry_after_secs("{}", Some(2.5)) - 2.5).abs() < 1e-6);
        assert!((parse_retry_after_secs(r#"{"retry_after":999.0}"#, None) - 15.0).abs() < 1e-6);
        assert!((parse_retry_after_secs(r#"{"retry_after":0.01}"#, None) - 0.1).abs() < 1e-6);
    }

    #[test]
    fn classify_close_code_maps_gateway_codes() {
        assert_eq!(classify_close_code(Some(4004)), CloseAction::Fatal);
        for c in 4010..=4014 {
            assert_eq!(classify_close_code(Some(c)), CloseAction::Fatal);
        }
        assert_eq!(classify_close_code(Some(4003)), CloseAction::ClearSession);
        assert_eq!(classify_close_code(Some(4007)), CloseAction::ClearSession);
        assert_eq!(classify_close_code(Some(4009)), CloseAction::ClearSession);
        assert_eq!(classify_close_code(Some(1000)), CloseAction::FastResume);
        assert_eq!(classify_close_code(Some(1001)), CloseAction::FastResume);
        assert_eq!(classify_close_code(Some(4000)), CloseAction::ResumeBackoff);
        assert_eq!(classify_close_code(None), CloseAction::ResumeBackoff);
    }
}
