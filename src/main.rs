// src/main.rs
// Rust 2021 | Single-binary 24/7 Silver Palace Buddy v0.3.0 daemon (HTTP + Watcher + Discord Bot)

mod bot;
mod collector;
mod config;
mod crypto;
mod discord_api;
mod elementa;
mod embeds;
mod models;
mod passport;
mod store;
mod web;

use std::net::SocketAddr;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::{select, Either};
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;

use crate::bot::{slash_commands_definition, BotEngine};
use crate::collector::CodeCollector;
use crate::config::{compute_next_daily_restart_delay, Settings};
use crate::crypto::generate_encryption_key;
use crate::discord_api::{run_gateway, DiscordRest};
use crate::elementa::ElementaClient;
use crate::models::{CodeCheckAction, CodeCheckReport};
use crate::passport::PassportClient;
use crate::store::Store;
use crate::web::{build_router, AppState};

fn build_http_client() -> Result<reqwest::Client, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_cfg =
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS version config error: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();

    reqwest::Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .timeout(Duration::from_secs(20))
        .pool_max_idle_per_host(4)
        .pool_idle_timeout(Duration::from_secs(15))
        .tcp_keepalive(Some(Duration::from_secs(30)))
        .tcp_nodelay(true)
        .build()
        .map_err(|e| format!("Failed building HTTP client: {e}"))
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(err) => {
                tracing::warn!("Failed installing SIGTERM handler: {err}");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    let ctrl_c = pin!(ctrl_c);
    let terminate = pin!(terminate);

    match select(ctrl_c, terminate).await {
        Either::Left(_) => {
            tracing::info!("SIGINT / Ctrl+C received; stopping Ashley the Assistant...");
        }
        Either::Right(_) => {
            tracing::info!("SIGTERM received; stopping Ashley the Assistant...");
        }
    }
}

fn print_code_check_report(report: &CodeCheckReport) {
    println!("Ashley the Assistant v{} — Code Expiry Check", env!("CARGO_PKG_VERSION"));
    println!("Checked at : {}", report.checked_at.to_rfc3339());
    println!(
        "Summary    : checked={} | kept_active={} | removed={} | skipped={}",
        report.checked, report.kept_active, report.removed, report.skipped
    );
    if report.entries.is_empty() {
        println!("(No active codes checked.)");
        return;
    }
    println!("{:-<76}", "");
    println!("{:<20} {:<17} REASON", "CODE", "ACTION");
    println!("{:-<76}", "");
    for entry in &report.entries {
        println!(
            "{:<20} {:<17} {}",
            entry.code,
            entry.action.as_str(),
            entry.reason
        );
    }
}

#[cfg(unix)]
fn perform_self_exec() {
    use std::os::unix::process::CommandExt;
    use std::path::PathBuf;

    let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/proc/self/exe"));
    let err = std::process::Command::new(&exe)
        .args(std::env::args_os().skip(1))
        .exec();
    eprintln!(
        "Daily in-place restart failed to exec '{}': {err}",
        exe.display()
    );
    std::process::exit(1);
}

#[cfg(not(unix))]
fn perform_self_exec() {
    eprintln!(
        "Daily restart completed graceful shutdown (in-place exec is Unix-only; exiting cleanly)."
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--generate-key") {
        println!("{}", generate_encryption_key());
        return;
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("silver-palace-buddy {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let check_codes_once = args.iter().any(|a| a == "--check-codes");

    // Explicit compact Tokio runtime: avoids spawning 32-64 default worker threads
    // (64+ MB stack RAM) on multi-core Wispbyte host nodes with a 512 MB RAM ceiling.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(2)
        .thread_stack_size(1024 * 1024)
        .enable_all()
        .build()
        .unwrap_or_else(|e| {
            eprintln!("Failed to initialize Tokio runtime: {e}");
            std::process::exit(1);
        });

    let should_self_restart = runtime.block_on(async_main(check_codes_once));
    // Drop runtime explicitly before exec so all threads, sockets, and files are 100% released.
    drop(runtime);

    if should_self_restart {
        perform_self_exec();
    }
}

async fn async_main(check_codes_once: bool) -> bool {
    // Install pure-Rust TLS crypto provider (zero C dependencies for musl static binary).
    let _ = rustls::crypto::CryptoProvider::install_default(rustls_rustcrypto::provider());

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .compact()
        .init();

    let settings = Arc::new(Settings::load());
    let cipher = match settings.build_cipher() {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("Encryption key error: {e}");
            std::process::exit(1);
        }
    };

    let store = match Store::open(&settings.store_path, settings.default_locale).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("Store initialization failed: {e}");
            std::process::exit(1);
        }
    };

    let http = match build_http_client() {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("{e}");
            std::process::exit(1);
        }
    };

    let elementa = ElementaClient::from_mode(&settings.redeem_mode, http.clone());
    let collector = CodeCollector::new(
        store.clone(),
        http.clone(),
        settings.codes_feed_urls.clone(),
        settings.x_watch.clone(),
        settings.code_min_source_confirmations,
        settings.discord_alert_webhook_url.clone(),
        settings.codes_api_key.clone(),
    );
    let passport = PassportClient::new(http.clone());
    let discord = DiscordRest::new(http.clone(), settings.discord_bot_token.clone());

    let engine = Arc::new(BotEngine::new(
        settings.clone(),
        store,
        cipher,
        elementa,
        collector.clone(),
        discord.clone(),
    ));

    if check_codes_once {
        let report = engine.run_code_expiry_check(None, true).await;
        print_code_check_report(&report);
        return false;
    }

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let restart_requested = Arc::new(AtomicBool::new(false));

    // 1. HTTP Server (/health, /dashboard, /connect, /api/v1/*)
    let bind_addr: SocketAddr = format!("{}:{}", settings.codes_api_host, settings.codes_api_port)
        .parse()
        .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], settings.codes_api_port)));
    let router = build_router(AppState {
        bot: engine.clone(),
        passport,
    });
    let listener = match tokio::net::TcpListener::bind(bind_addr).await {
        Ok(l) => l,
        Err(e) => {
            tracing::error!("Failed to bind HTTP server on {bind_addr}: {e}");
            std::process::exit(1);
        }
    };
    tracing::info!(
        "Ashley the Assistant v{} (Rust) HTTP listening on http://{bind_addr} (public={}, mode={}, quorum={}, x_handles={}, code_poll={}s, redeem_poll={}s, expiry_check={}s)",
        env!("CARGO_PKG_VERSION"),
        settings.public_base_url,
        settings.redeem_mode,
        settings.code_min_source_confirmations,
        settings.x_watch.handles.len(),
        settings.code_poll_interval_seconds,
        settings.auto_redeem_poll_seconds,
        settings.code_expiry_check_interval_seconds
    );

    let mut http_shutdown = shutdown_rx.clone();
    let http_task = tokio::spawn(async move {
        let srv = axum::serve(listener, router).with_graceful_shutdown(async move {
            let _ = http_shutdown.changed().await;
        });
        if let Err(e) = srv.await {
            tracing::error!("HTTP server error: {e}");
        }
    });

    // 2. Periodic Code Collector + Auto-Redeem Poller (respects both intervals independently)
    let poll_engine = engine.clone();
    let code_poll_secs = settings.code_poll_interval_seconds;
    let redeem_poll_secs = settings.auto_redeem_poll_seconds;
    let mut poll_shutdown = shutdown_rx.clone();
    let poll_task = tokio::spawn(async move {
        // Startup pass: collect immediately, verify any suspect-expired codes, and auto-redeem.
        let initial_codes = poll_engine.collector.collect().await;
        if !initial_codes.is_empty() {
            let names: Vec<&str> = initial_codes.iter().map(|c| c.code.as_str()).collect();
            tracing::info!(
                "Confirmed {} new gift code(s) at startup: {}",
                names.len(),
                names.join(", ")
            );
        }
        let initial_suspects = poll_engine.collector.take_suspect_expired_codes().await;
        if !initial_suspects.is_empty() {
            poll_engine
                .verify_suspect_expired_codes(initial_suspects)
                .await;
        }
        poll_engine.run_auto_redeem_cycle().await;

        let mut code_tick = tokio::time::interval(Duration::from_secs(code_poll_secs));
        code_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut redeem_tick = tokio::time::interval(Duration::from_secs(redeem_poll_secs));
        redeem_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // Consume immediate t=0 ticks since startup pass already ran.
        code_tick.tick().await;
        redeem_tick.tick().await;

        loop {
            let code_fut = pin!(code_tick.tick());
            let redeem_fut = pin!(redeem_tick.tick());
            let next_tick = select(code_fut, redeem_fut);
            let shutdown = pin!(poll_shutdown.changed());
            match select(next_tick, shutdown).await {
                Either::Left((Either::Left(_), _)) => {
                    let new_codes = poll_engine.collector.collect().await;
                    if !new_codes.is_empty() {
                        let names: Vec<&str> = new_codes.iter().map(|c| c.code.as_str()).collect();
                        tracing::info!(
                            "Confirmed {} new gift code(s): {}",
                            names.len(),
                            names.join(", ")
                        );
                        poll_engine.trigger_cycle_now();
                    }
                    let suspects = poll_engine.collector.take_suspect_expired_codes().await;
                    if !suspects.is_empty() {
                        poll_engine.verify_suspect_expired_codes(suspects).await;
                    }
                }
                Either::Left((Either::Right(_), _)) => {
                    poll_engine.run_auto_redeem_cycle().await;
                }
                Either::Right(_) => break,
            }
        }
    });

    // 3. Periodic 6h Proactive Session Health Check + 12-day Wispbyte Keep-Alive Reminder
    let health_engine = engine.clone();
    let health_secs = settings.session_check_interval_seconds;
    let mut health_shutdown = shutdown_rx.clone();
    let health_task = tokio::spawn(async move {
        let interval_secs = if health_secs > 0 { health_secs } else { 21600 };
        // Seed keep-alive timestamp immediately on startup
        health_engine.run_keepalive_reminder_check().await;
        loop {
            let sleep_fut = pin!(tokio::time::sleep(Duration::from_secs(interval_secs)));
            let shutdown_fut = pin!(health_shutdown.changed());
            if matches!(select(sleep_fut, shutdown_fut).await, Either::Right(_)) {
                break;
            }
            if health_secs > 0 {
                health_engine.run_session_health_check().await;
            }
            health_engine.run_keepalive_reminder_check().await;
        }
    });

    // 3b. Periodic Active-Code Expiry Check (time deadlines + optional live probe)
    let expiry_task = if settings.code_expiry_check_interval_seconds > 0 {
        let expiry_engine = engine.clone();
        let expiry_secs = settings.code_expiry_check_interval_seconds;
        let mut expiry_shutdown = shutdown_rx.clone();
        Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(expiry_secs));
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            // Consume immediate t=0 tick so startup pass finishes first.
            tick.tick().await;
            loop {
                let tick_fut = pin!(tick.tick());
                let shut_fut = pin!(expiry_shutdown.changed());
                if matches!(select(tick_fut, shut_fut).await, Either::Right(_)) {
                    break;
                }
                let report = expiry_engine.run_code_expiry_check(None, false).await;
                if report.removed > 0 {
                    let removed_codes: Vec<&str> = report
                        .entries
                        .iter()
                        .filter(|e| {
                            matches!(
                                e.action,
                                CodeCheckAction::RemovedExpired | CodeCheckAction::RemovedInvalid
                            )
                        })
                        .map(|e| e.code.as_str())
                        .collect();
                    tracing::info!(
                        "Periodic code expiry check removed {} code(s) (checked={}, kept={}): {}",
                        report.removed,
                        report.checked,
                        report.kept_active,
                        removed_codes.join(", ")
                    );
                }
            }
        }))
    } else {
        None
    };

    // 3c. Clean Daily In-Place Restart (00:00 UTC+7 by default to reset heap/RAM to ~3 MB)
    let daily_restart_task = if let Some((hh, mm)) = settings.daily_restart_at {
        let tz = settings.timezone_offset_hours;
        let mut delay = compute_next_daily_restart_delay(chrono::Utc::now(), hh, mm, tz);
        // Guard minimum delay >= 60s on startup so booting right around HH:MM:00 never instant-loops.
        if delay < Duration::from_secs(60) {
            delay += Duration::from_secs(86_400);
        }
        tracing::info!(
            "Scheduled daily in-place restart at {:02}:{:02} UTC{:+} (in {}s).",
            hh,
            mm,
            tz,
            delay.as_secs()
        );
        let restart_flag = restart_requested.clone();
        let restart_shutdown_tx = shutdown_tx.clone();
        let mut restart_shutdown_rx = shutdown_rx.clone();
        Some(tokio::spawn(async move {
            let sleep_fut = pin!(tokio::time::sleep(delay));
            let shut_fut = pin!(restart_shutdown_rx.changed());
            if matches!(select(sleep_fut, shut_fut).await, Either::Left(_)) {
                tracing::info!(
                    "Daily restart trigger ({:02}:{:02} UTC{:+}) reached; draining tasks for clean in-place restart...",
                    hh,
                    mm,
                    tz
                );
                restart_flag.store(true, Ordering::SeqCst);
                let _ = restart_shutdown_tx.send(true);
            }
        }))
    } else {
        None
    };

    // 3d. Dynamic exact-second Vitality LIVE card & threshold DM alert loop
    let stamina_engine = engine.clone();
    let mut stamina_shutdown = shutdown_rx.clone();
    let stamina_task = tokio::spawn(async move {
        loop {
            stamina_engine.run_stamina_alert_check().await;
            let delay = stamina_engine
                .store
                .next_stamina_wake_delay(chrono::Utc::now())
                .await;
            let sleep_fut = pin!(tokio::time::sleep(delay));
            let shut_fut = pin!(stamina_shutdown.changed());
            if matches!(select(sleep_fut, shut_fut).await, Either::Right(_)) {
                break;
            }
        }
    });

    // 4. Discord Gateway v10 Bot (if token configured)
    let bot_task = if settings.discord_bot_token.is_empty() {
        tracing::warn!("DISCORD_BOT_TOKEN is empty; running in API/Portal-only mode.");
        None
    } else {
        let gw_engine = engine.clone();
        let gw_token = settings.discord_bot_token.clone();
        let gw_bot_name = settings.discord_bot_name.clone();
        let gw_guild = settings.discord_guild_id;
        let gw_shutdown = shutdown_rx.clone();
        let cmds = slash_commands_definition();
        Some(tokio::spawn(async move {
            run_gateway(
                discord,
                gw_token,
                gw_bot_name,
                gw_guild,
                cmds,
                move |interaction| {
                    let eng = gw_engine.clone();
                    async move { eng.handle_interaction(interaction).await }
                },
                gw_shutdown,
            )
            .await;
        }))
    };

    // Wait for Ctrl+C / SIGTERM or scheduled daily restart trigger
    let mut main_shutdown_rx = shutdown_rx.clone();
    {
        let sig_fut = pin!(wait_for_shutdown_signal());
        let internal_shut = pin!(main_shutdown_rx.changed());
        let _ = select(sig_fut, internal_shut).await;
    }
    let _ = shutdown_tx.send(true);

    let _ = http_task.await;
    let _ = poll_task.await;
    let _ = health_task.await;
    if let Some(t) = expiry_task {
        let _ = t.await;
    }
    if let Some(t) = daily_restart_task {
        let _ = t.await;
    }
    let _ = stamina_task.await;
    if let Some(t) = bot_task {
        let _ = t.await;
    }
    let should_restart = restart_requested.load(Ordering::SeqCst);
    if should_restart {
        tracing::info!("All tasks drained cleanly; performing in-place self-restart...");
    } else {
        tracing::info!("Shutdown complete.");
    }
    should_restart
}
