<!-- docs/x-sources-spec.md -->
<!-- Live read-only reconnaissance of public X (Twitter) read-only endpoints, Silver Palace handle verification, tweet parsing patterns, and pure-Rust fallback chain for src/collector.rs. -->

# Silver Palace X (Twitter) Code-Source Reconnaissance & Rust Collector Specification

**Reconnaissance Date:** 2026-12-26 (UTC)  
**Scope:** Strictly read-only unauthenticated HTTP GET probing of public X/Twitter syndication, RSS/Nitter bridges, FxTwitter/VxTwitter, Jina Reader, and official X API v2 documentation. Zero logins; zero CAPTCHA, Proof-of-Work, or Cloudflare WAF bypasses.  
**Target Consumer:** Pure-Rust `src/collector.rs` (`@codes-svc`, `reqwest` + `rustls`, zero headless browser, zero C dependencies).

---

## 1. Confidence Grading Legend

| Grade | Meaning |
| :--- | :--- |
| **Grade A** | Live-observed unauthenticated `HTTP` response during this reconnaissance (2026-12-26) |
| **Grade B** | Verified directly from official X API v2 / Elementa Games production schema |
| **Grade C** | Operational guidance / heuristic derived from observed rate limits & tweet layouts |

---

## 2. Handle Audit (Live-Verified 2026-12-26 — Grade A)

Every requested handle was verified read-only via `https://api.fxtwitter.com/<handle>` and `https://syndication.twitter.com/srv/timeline-profile/screen-name/<handle>`:

| Handle | Exists? | Live Identity & Stats (2026-12-26) | Syndication Response | Recommendation |
| :--- | :--- | :--- | :--- | :--- |
| **`@SilverPalace_EN`** *(Official Elementa)* | **YES** (Grade A) | **Silver Palace** (Official handle linked from `silverpalace.elementagames.com/server/index.php/home/index`), ID `1906988967662366720`, **320,823 followers**, 416 tweets | **`HTTP 200`** (135,234 B), **20 recent Dec 2026 tweets** | **Must watch!** Primary official source for launch/livestream drops & event announcements. |
| **`@silverpalaceEN`** *(Community Tracker)* | **YES** (Grade A) | **Silver Palace Tracker** (`"News, Updates and more for Silver Palace \| Not affiliated with @SilverPalace_EN"`), ID `1486690289590931459`, **31,438 followers**, 1,088 tweets. Operates **`https://silverpalacetracker.com/en/codes`** | **`HTTP 200`** (26,410 B), **8 entries** (Dec 13 2026 pinned launch tweet + older replies) | **Watch both `@silverpalaceEN` AND its companion site `https://silverpalacetracker.com/en/codes`** (see §6 — live `HTTP 200` semantic HTML with Active + Expired cards!). |
| **`@scryrptor`** *(User-requested)* | **NO (404)** (Grade A) | `api.fxtwitter.com/scryrptor` -> **`HTTP 404 {"code":404,"message":"User not found"}`**; close variants (`@scrytor`, `@scryraptor`, `@scrpytor`, `@Scryp_tor`) also `404`; `@scryptor` is an unrelated protected 2011 account with 0 tweets | **`HTTP 200`** (2,181 B), `hasResults: false`, `timeline.entries: []` | Keep supported cleanly when present in `X_WATCH_HANDLES` (treat `entries: []` / `hasResults: false` as a non-fatal warning `"Handle not found or no public tweets"` rather than an error, so the user can update `X_WATCH_HANDLES` anytime via `.env` or `/sources add`). |

> **Important Note on Handle Case & Naming:** Because `@silverpalaceEN` (community tracker, no underscore) and `@SilverPalace_EN` (official Elementa account, with underscore) are **two completely different live accounts**, watching both `SilverPalace_EN` and `silverpalaceEN` (plus any custom handle in `X_WATCH_HANDLES`) gives maximum coverage.

---

## 3. Live Public Endpoint Probe Matrix (2026-12-26 — Grade A)

All probes used standard read-only `GET` requests (no cookies, no login, no challenge bypass):

| Endpoint | Live HTTP Status | Format / Payload | Caching & Rate-Limit Headers | Verdict for Rust `collector.rs` |
| :--- | :--- | :--- | :--- | :--- |
| **`https://syndication.twitter.com/srv/timeline-profile/screen-name/{handle}`** | **`200 OK`** (135 KB for `@SilverPalace_EN`; 26 KB for `@silverpalaceEN`; works even with minimal UA `silver-palace-buddy/0.3`) | HTML containing `<script id="__NEXT_DATA__" type="application/json">` with up to 20 tweets (`props.pageProps.timeline.entries[].content.tweet`) | `Cache-Control: must-revalidate, max-age=60`, `x-rate-limit-limit: 30`, `x-rate-limit-remaining`, `x-rate-limit-reset` (15-min IP window); `ETag: None`, `Last-Modified: None` | **PRIMARY UNAUTHENTICATED SOURCE** (use SHA-256 hash over extracted tweet IDs + texts; respect `x-rate-limit-remaining` / `429`) |
| **`https://api.fxtwitter.com/{handle}/status/{id}`** | **`200 OK`** (7.6 KB JSON verified on `@silverpalaceEN` long tweet `2132122944650318241`) | Pure JSON (`tweet.text` contains **full untruncated Note Tweet** >280 chars!) | `Content-Type: application/json`, Cloudflare CDN (no challenge) | **SECONDARY LONG-TWEET EXPANDER** when a syndication tweet is truncated and mentions code/gift keywords |
| **`https://api.fxtwitter.com/{handle}`** | **`200 OK`** (`404` if nonexistent) | Pure JSON user profile (`id`, `screen_name`, `followers`, `tweets`, `description`, `website`) — **no timeline tweets** | `Content-Type: application/json` | Diagnostic / handle-existence check only |
| `https://xcancel.com/{handle}/rss` | `451` | Legal/geo block HTML | — | **UNUSABLE** (do not enable by default) |
| `https://nitter.net/{handle}/rss` | `410` (`/` says `"nitter.net is offline."`) | Offline notice | — | **UNUSABLE** |
| `https://nitter.poast.org/{handle}/rss` | DNS failure (`getaddrinfo failed`) | — | — | **UNUSABLE** |
| `https://nitter.privacyredirect.com/{handle}/rss` | `403` | Blocked HTML | — | **UNUSABLE** |
| `https://nitter.space/{handle}/rss` | `403` (Cloudflare) | WAF HTML | — | **UNUSABLE** |
| `https://nitter.tiekoetter.com/{handle}/rss` | `200` **TRAP!** (44 KB HTML) | **NOT RSS!** Serves `/.gandalf/` JS Proof-of-Work anti-bot page | — | **UNUSABLE — DO NOT BYPASS** (always verify RSS responses contain `<rss` / `<feed` / `<item>` before parsing!) |
| `https://nitter.catsarch.com/{handle}/rss` | `429` | Rate limited | — | **UNUSABLE** |
| `https://lightbrd.com/{handle}/rss` | `403` (Cloudflare) | WAF HTML | — | **UNUSABLE** |
| `https://nuku.trabun.org/{handle}/rss` | `403` (Cloudflare) | WAF HTML | — | **UNUSABLE** |
| `https://twiiit.com/{handle}/rss` | `403` (Cloudflare) | WAF HTML | — | **UNUSABLE** |
| `https://nitter.privacydev.net`, `nitter.unixfox.eu`, `nitter.d420.de` | DNS failures | — | — | **UNUSABLE** |
| `https://rsshub.app/twitter/user/{handle}` | `404` | Route disabled on public instance | — | **UNUSABLE** (only via self-hosted `X_RSS_MIRRORS`) |
| `https://r.jina.ai/https://x.com/{handle}` | `200` (login wall, ~991 B) or timeout | Returns X login prompt (`"Log in ... Something went wrong"`), zero tweets | — | **UNUSABLE** |
| `https://api.vxtwitter.com/{handle}` | `403` (`cf-mitigated: challenge`) | Cloudflare challenge | — | **UNUSABLE** |
| `https://cdn.syndication.twimg.com/tweet-result` | `403` (`{"error":"Forbidden."}`) | Requires dynamic token | — | **UNUSABLE** |

---

## 4. Detailed Wire Schemas for `src/collector.rs`

### 4.1 Tier 1 — Official X API v2 (Optional, Enabled When `X_BEARER_TOKEN` Is Set — Grade B)

1. **Resolve Username -> Numeric User ID (cache `handle.to_lowercase() -> user_id` in memory per daemon lifetime):**
   - `GET https://api.x.com/2/users/by/username/{username}`
   - Header: `Authorization: Bearer <X_BEARER_TOKEN>`
   - Response JSON:
     ```json
     {
       "data": {
         "id": "1906988967662366720",
         "name": "Silver Palace",
         "username": "SilverPalace_EN"
       }
     }
     ```
2. **Fetch Recent Original Tweets:**
   - `GET https://api.x.com/2/users/{id}/tweets?max_results=10&exclude=replies,retweets&tweet.fields=created_at,entities,note_tweet`
   - Header: `Authorization: Bearer <X_BEARER_TOKEN>`
   - Response JSON:
     ```json
     {
       "data": [
         {
           "id": "2136310980712014013",
           "created_at": "2026-12-25T04:00:03.000Z",
           "text": "Short tweet text...",
           "note_tweet": {
             "text": "Full untruncated long-form tweet text (present if >280 chars)"
           },
           "entities": {
             "urls": [
               {
                 "url": "https://t.co/xxxx",
                 "expanded_url": "https://silverpalace.elementagames.com/special/gift/?code=SP1214"
               }
             ]
           }
         }
       ]
     }
     ```
   - Prefer `note_tweet.text` over `text` whenever present; also inspect every `entities.urls[].expanded_url` for `?code=XXXX`.
   - Respect `x-rate-limit-remaining` / `x-rate-limit-reset` and `HTTP 429`.

### 4.2 Tier 2 — Custom User-Configured RSS Mirrors (`X_RSS_MIRRORS` — Grade C)

If the operator configures self-hosted Nitter or RSSHub URLs in `X_RSS_MIRRORS`:
- Template substitution:
  - If mirror string contains `{handle}`, replace `{handle}` with the username.
  - Otherwise append `/{handle}/rss` (stripping trailing `/`).
- Send `If-None-Match` / `If-Modified-Since` from `SourceWatchState` (handle `HTTP 304 Not Modified`).
- **Strict Anti-Trap Validation:** Before parsing, confirm the response body actually looks like RSS/Atom XML (`contains("<item") || contains("<entry")`, NOT HTML like `/.gandalf/` or Cloudflare `"Just a moment"`).
- Extract `<item>` blocks -> `<title>`, `<description>` (HTML-entity unescaped + strip HTML tags), `<pubDate>`, and any `silverpalace.elementagames.com/special/gift/?code=...` hrefs! Skip items whose title starts with `RT by @` or `R to @` (retweets/replies) unless they explicitly carry a Silver Palace gift link.

### 4.3 Tier 3 — X Public Syndication + FxTwitter Long-Tweet Expander (Primary Unauthenticated Default — Grade A)

1. **Fetch Timeline HTML:**
   - `GET https://syndication.twitter.com/srv/timeline-profile/screen-name/{handle}`
   - Standard headers (`User-Agent`, `Accept: text/html,application/xhtml+xml,*/*;q=0.8`).
   - Check rate-limit headers:
     - `x-rate-limit-limit: 30` (30 requests per 15 minutes per IP)
     - `x-rate-limit-remaining`: if `"0"` or HTTP `429`, record cooldown until `x-rate-limit-reset` (Unix seconds) so the daemon never hammers syndication!
     - With 2–3 handles polled every `CODE_POLL_INTERVAL_SECONDS=300` (5 min), usage is only **6–9 requests / 15 min** (well within the 30-request window).
2. **Extract `__NEXT_DATA__` JSON (zero DOM crate needed — pure string slicing!):**
   - Find `<script id="__NEXT_DATA__" type="application/json">` and closing `</script>`, then parse with `serde_json::from_str`.
   - Read `props.pageProps.contextProvider.hasResults` (`bool`) and `props.pageProps.timeline.entries` (JSON array).
   - If `hasResults == false` or `entries` is empty: return 0 codes cleanly and record `SourceWatchState` with `last_status = Some(200)` and `last_error = Some("No public timeline entries (handle missing, private, or empty)".into())`.
3. **Read Each Tweet Object (`entry.content.tweet`):**
   - Fields verified live (**Grade A**):
     - `id_str` (`String`)
     - `created_at` (`String`, RFC-2822-like format: `"Fri Dec 25 04:00:03 +0000 2026"`)
     - `full_text` or `text` (`String`)
     - `entities.urls[]` -> `expanded_url` (`String` — reveals real `https://silverpalace.elementagames.com/special/gift/?code=...` links behind `t.co`!)
     - `user.screen_name` (`String`)
     - `retweeted` (`bool`) — also check `!full_text.starts_with("RT @")` and skip pure replies (`full_text.starts_with('@')`) to avoid noise (note `@silverpalaceEN` syndication returned 7 old 2022–2024 `@reply` tweets alongside its Dec 2026 post!).
   - **Recency / Noise Guard:** Notice syndication on low-volume accounts can surface old 2022–2024 replies; skipping leading-`@` replies (unless the tweet contains `silverpalace.elementagames.com/special/gift` or `code`) prevents scanning ancient off-topic replies.
4. **Tier 3b — FxTwitter Long-Tweet Expansion (`HTTP 200` Verified — Grade A):**
   - Syndication truncates Note Tweets (>280 chars) near char ~270 (e.g., `@silverpalaceEN` tweet `2132122944650318241` was cut off right at `"2,500+ markers across 45 https://t.co/..."`, hiding the `Event Calendar & Codes` section!).
   - Whenever a non-RT, non-reply syndication tweet looks truncated (`full_text.len() >= 240` and ends with `https://t.co/...` or `…`) AND contains any trigger keyword (`code`, `gift`, `redeem`, `crystal`, `ounce`, `reward`, `livestream`, `special program`, `tracker`, `letter`), expand it (max 2–3 expansions per handle per poll) via:
     - `GET https://api.fxtwitter.com/{handle}/status/{id_str}`
     - Parse JSON `tweet.text` (complete untruncated text!) and `tweet.raw_text.facets[].replacement` (expanded URLs!).
5. **Stable SHA-256 Change Detection for `SourceWatchState`:**
   - Because `syndication.twitter.com` omits `ETag` and `Last-Modified` and embeds dynamic session/widget timestamps in `__NEXT_DATA__`, compute `content_hash` as `SHA-256` over the sorted/concatenated `id_str + "|" + text` of the extracted tweets (NOT raw HTML bytes!). Record under canonical URL `https://x.com/{handle}`.

---

## 5. Sample Tweet Patterns, Code Extraction Rules & False-Positive Guards

### 5.1 Real Observed Tweet Samples (Grade A)

From `@SilverPalace_EN` (official, Dec 2026):
- Event deadline format observed verbatim:
  - `From now until 2026/12/31 23:59 (UTC+8)`
  - `From now until 2026/12/25 23:59 (UTC+8)`
- Hashtags & boilerplate that MUST be stripped before token scanning:
  - `#SilverPalace`, `#SilverPalaceLaunch`, `#SilverPalaceOfficialGoods`, `#XmasInSilvernia`
  - `@SilverPalace_EN`, `@AppStore`, `RT @...`
  - `https://t.co/...`, `https://silverpalace.onelink.me/...`, `https://drive.google.com/...`
  - `"A Letter from Silver Studio: A Gift for You"` (in-game mail notice, NOT a redemption code!)
  - `"Winner Announcement"` (giveaway DM notice, NOT a redemption code!)

From `@silverpalaceEN` (Silver Palace Tracker, Dec 2026):
- Direct tracker link: `https://silverpalacetracker.com` (companion codes page: `https://silverpalacetracker.com/en/codes`).

### 5.2 Exact Extraction Patterns for Tweets (Zero False Positives)

1. **Pre-processing before regex matching:**
   - First extract any explicit official gift-portal prefill URLs from BOTH `entities.urls[].expanded_url` AND raw tweet text:
     - Regex: `silverpalace\.elementagames\.com/special/gift/?\?[^ \t\r\n"'<>]*\bcode=([A-Za-z0-9]{4,32})` (**highest confidence**, bypasses prose noise!).
   - Strip `@[A-Za-z0-9_]+`, `#[A-Za-z0-9_]+`, `https?://\S+`, and leading `RT @[A-Za-z0-9_]+:` before scanning tweet body text! (Prevents `@SilverPalace_EN`, `#XmasInSilvernia`, `t.co` shortcodes, or Drive IDs from EVER being parsed as gift codes!)
2. **Contextual Code Patterns in Tweet Body:**
   - Labeled code: `(?i)(?:gift|redeem|redemption|promo|bonus|livestream|new)?\s*code[s]?\s*[:\-–—=]\s*`?`?["']?([A-Z0-9]{4,32})["']?`?`?`
   - Backtick / bullet / arrow lines inside code-announcement tweets (ONLY when the tweet contains at least one Silver Palace code context keyword: `code`, `redeem`, `gift`, `crystal`, `ounce`, `bookmark`, `reward`, `livestream`, `special/gift`):
     - `` `([A-Z0-9]{4,32})` ``
     - Bullet line: `(?m)^[ \t]*(?:[-*•▪▸🔹🎁✅🎟️]|(?:\d+[.)]))[ \t]*([A-Z0-9]{4,32})(?:[ \t]*[:\-–—→=>|][ \t]*(.+))?$`
   - Require every extracted candidate to pass `is_probable_scraped_code` (`^[A-Z0-9]{4,32}$`, not in denylist, not pure digits, not 4-letter all-alpha English words).
   - **Additional X/Social Denylist Tokens** to ensure zero false positives: `HTTP`, `HTTPS`, `TWITTER`, `XCOM`, `RETWEET`, `FOLLOW`, `GIVEAWAY`, `WINNER`, `WINNERS`, `SILVERNIA`, `DETECTIVE`, `DETECTIVES`, `ASSISTANT`, `ASHLEY`, `CINDERELLA`, `REACTOR`, `CRYSTALS`, `MAILBOX`, `INBOX`, `INGAME`, `LAUNCH`, `GLOBAL`, `UTC8`, `STICKER`, `PACK`, `POST`, `LIKE`, `PARTICIPATE`, `PRIZES`, `PERIOD`, `EVENT`, `STAND`, `SCROLL`, `GOODS`, `TRACKER`, `WIKI`, `TOOLS`, `PLANNER`, `MAP`, `GUIDES`, `PATCH`, `NOTES`, `SERVER`, `SERVERS`, `AMERICAS`, `EUROPE`, `ASIA`, `DOWNLOAD`, `MOBILE`, `CONSOLE`, `ANDROID`, `PLAYSTATION`, `STEAM`, `EPIC`, `DISCORD`, `YOUTUBE`, `FACEBOOK`, `REDDIT`, `ONELINK`.
3. **Expiry Date Parsing from Tweet Text (for `GiftCode.expires_at`):**
   - Official Elementa format observed live on `@SilverPalace_EN`: `YYYY/MM/DD HH:MM (UTC+8)` or `YYYY-MM-DD HH:MM (UTC±H)` (convert offset to UTC!).
   - Common community formats:
     - `YYYY-MM-DD` / `YYYY/MM/DD` (after `until`, `expires`, `valid until`, `ends`, `deadline`) -> end of day `23:59:59Z`.
     - `Dec 21, 2026` / `December 21, 2026` / `21 Dec 2026` (after `until` / `expires` / `ends`).
   - Explicit expiry signal: if a tweet contains `(?i)\b(expired|no longer works?|invalid now)\b` next to a code, mark that candidate `is_active = false` so consensus expiry pruning can act on it!

---

## 6. Bonus Discovery: `@silverpalaceEN`'s Companion Codes Site (`silverpalacetracker.com/en/codes`) — Grade A

During handle inspection, `@silverpalaceEN`'s pinned tweet pointed to its own live companion site:
- **URL:** `https://silverpalacetracker.com/en/codes`
- **Live HTTP Status (2026-12-26):** **`200 OK`** (99,952 B, zero Cloudflare challenge, `Cache-Control: max-age=0, public, s-maxage=600`).
- **Exact Semantic HTML Structure (Zero-DOM Regex-Friendly!):**
  - Active cards:
    ```html
    <article class="code-card">
      <p class="code-card__code">SP1214</p>
      <span class="code-card__status code-card__status--active">Active</span>
      <ul class="code-card__rewards">
        <li class="code-reward">
          <span class="code-reward__name">Ounces</span>
          <span class="code-reward__amount">×20,000</span>
        </li>
      </ul>
    </article>
    ```
  - Expired cards (inside `<details class="codes-expired">`):
    ```html
    <article class="code-card code-card--expired">
      <p class="code-card__code">SILVERPALACE1214</p>
      <span class="code-card__status code-card__status--expired">Expired</span>
    </article>
    ```
- **Why this matters for `@codes-svc`:** Unlike PocketGamer/RadioTimes (which still listed `SILVERPALACE1214` as active), `silverpalacetracker.com/en/codes` is live `HTTP 200` on standard HTTP clients AND cleanly separates **Active** (`SP1214`, `SP777`, `SP888`, `SILVERGIFT`, `SILVERPALACESPB`, `JPOOH`) from **Expired** (`SILVERPALACE1214`)! Supporting `<article class="code-card...">` with `.code-card__code` + `code-card--expired` / `code-card__status--expired` in `collector.rs` (and adding `https://silverpalacetracker.com/en/codes` alongside the 4 existing web sources or as a default/custom source) makes expired-code consensus detection dramatically more accurate!

---

## 7. Recommended Fallback Chain for `src/collector.rs`

For each watched X handle (normalized lowercase without `@`, canonical watch URL `https://x.com/{handle}`):

1. **If `x_watch.bearer_token` is `Some(...)`**:
   - Call **Official X API v2** (`GET /2/users/by/username/{h}` cached -> `GET /2/users/{id}/tweets?max_results=10&exclude=replies,retweets&tweet.fields=created_at,entities,note_tweet`).
   - On `200`, parse & return; on `401`/`403`/`429`/network error, log warning and fall through to Tier 2/3.
2. **If `x_watch.rss_mirrors` is non-empty**:
   - Try each configured mirror in order (respecting `If-None-Match` / `If-Modified-Since` `304`), accepting only valid RSS/Atom XML (`<item` or `<entry`). If a mirror succeeds, parse & return.
3. **Default Zero-Config Unauthenticated Fallback (LIVE VERIFIED `HTTP 200`):**
   - Call **`GET https://syndication.twitter.com/srv/timeline-profile/screen-name/{handle}`**.
   - Respect `x-rate-limit-remaining` / `x-rate-limit-reset` (if `429` or remaining == 0, back off until reset without hammering).
   - Parse `<script id="__NEXT_DATA__" type="application/json">` -> `props.pageProps.timeline.entries[].content.tweet`.
   - For up to 3 recent non-reply, non-RT truncated tweets that match code/gift keywords, optionally call **`GET https://api.fxtwitter.com/{handle}/status/{id_str}`** to read full untruncated `tweet.text`.
4. **Honest Limitations Documented:**
   - Unauthenticated `syndication.twitter.com` is subject to X's `30 requests / 15 min` IP rate limit, returns at most 20 timeline entries per handle, and may change without notice. Operators wanting guaranteed SLA on high-volume timelines can supply `X_BEARER_TOKEN` or a self-hosted RSS bridge via `X_RSS_MIRRORS`.
   - Public Nitter instances (`nitter.net`, `xcancel.com`, `nitter.poast.org`, `nitter.space`, `nitter.tiekoetter.com`, `lightbrd.com`, etc.) are offline, `451`/`403` WAF-blocked, or gated by JS Proof-of-Work as of Dec 2026 and are intentionally **NOT** hardcoded as default mirrors.
