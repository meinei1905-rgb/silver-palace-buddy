# Silver Palace Buddy (Pure Rust — Static Linux Binary)

Ultra-lightweight (~4.5 MB binary, ~4 MB RAM) 24/7 passive Silver Palace gift-code watcher, HoyoBuddy-style Discord bot (`/accounts`, `/redeem`, `/codes check`, `/settings`, `/admin`), and Elementa Passport v3 (`hb-login`) web portal.

## Features
- **HoyoBuddy-Style Discord UI**: Interactive `/accounts` switcher, rename/delete/settings/verify buttons, exact `Code Redemption Results` DM embeds, VI/EN localization, and resilient Discord Gateway v10.
- **Direct Elementa Login (`hb-login`)**: Pure-Rust ECDH P-256 + SHA-256 + AES-256-GCM Elementa Passport v3 Email OTP / Password flow + fallback Bookmarklet/Smart Paste for Google/Apple/Facebook accounts.
- **Multi-Source Live Watcher**: Elementa Official News, `silverpalacetracker.com`, Pocket Gamer, Radio Times, GamesRadar+, plus X (Twitter) handles (`@Scyrptor`, `@silverpalaceEN`, `@SilverPalace_EN`) with multi-game relevance filtering and quorum verification.
- **Automatic & On-Demand Code Expiry Checker**:
  - Automatic deadline (`expires_at`) & multi-source expired consensus pruning every 5 minutes.
  - Periodic live Elementa `/gift/exchange` probe (`CODE_EXPIRY_CHECK_INTERVAL_SECONDS=3600`).
  - Discord `/codes check [code]` & `/codes expire <code>`, REST `POST /api/v1/codes/check`, and CLI `./silver-palace-buddy --check-codes`.
- **Zero C Dependencies**: Pure-Rust `rustls` + `rustls-rustcrypto` + `p256` + `aes-gcm` + Fernet AES-128-CBC/HMAC-SHA256.

## Wispbyte Auto-Update Startup Command
Every push to `main` automatically compiles the static Linux musl binary via GitHub Actions and publishes it to `releases/latest/download/silver-palace-buddy`.

Set your Wispbyte **Startup Command** to:

```sh
curl -fsSL "https://github.com/meinei1905-rgb/silver-palace-buddy/releases/latest/download/silver-palace-buddy" -o /home/container/silver-palace-buddy.new && mv -f /home/container/silver-palace-buddy.new /home/container/silver-palace-buddy && chmod +x /home/container/silver-palace-buddy; /home/container/silver-palace-buddy
```

Whenever a fix is pushed to GitHub:
1. GitHub Actions automatically tests, lints, builds, and updates the `latest` Release (~45s).
2. Click **Restart** on Wispbyte (or add `WISPBYTE_API_KEY` + `WISPBYTE_SERVER_ID` in GitHub Secrets for zero-click auto-restart) — Wispbyte fetches the fresh binary in ~2 seconds and starts immediately, keeping `.env` and `data/store.json` untouched.

## Security
- Never commit `.env` or `data/store.json` (`.gitignore` excludes them by default).
- All user credentials are encrypted at rest with Fernet (`ENCRYPTION_KEY`) and never logged.
