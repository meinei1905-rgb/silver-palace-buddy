// src/collector.rs
// Rust 2021 | Zero-DOM multi-source & X (Twitter) code watcher with ETag/304, SHA-256 diff, quorum & expiry pruning

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use regex::Regex;
use reqwest::header::{
    ACCEPT, AUTHORIZATION, ETAG, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, USER_AGENT,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use url::Url;

use crate::config::XWatchConfig;
use crate::crypto::compute_hmac_signature;
use crate::elementa::GIFT_PORTAL_URL;
use crate::models::{normalize_gift_code, GiftCode, SourceWatchState};
use crate::store::Store;

pub const OFFICIAL_NEWS_LIST_URL: &str =
    "https://silverpalace.elementagames.com/server/index.php/home/news_list";
pub const OFFICIAL_NEWS_DETAIL_URL: &str =
    "https://silverpalace.elementagames.com/server/index.php/home/news_detail";

pub const POCKETGAMER_CODES_URL: &str =
    "https://www.pocketgamer.com/silver-palace/available-codes-and-how-to-redeem-them/";
pub const RADIOTIMES_CODES_URL: &str =
    "https://www.radiotimes.com/technology/gaming/silver-palace-codes/";
pub const GAMESRADAR_CODES_URL: &str =
    "https://www.gamesradar.com/games/action-rpg/silver-palace-codes/";
pub const SILVERPALACETRACKER_CODES_URL: &str = "https://silverpalacetracker.com/en/codes";

pub const DEFAULT_SCRAPER_URLS: &[&str] = &[
    POCKETGAMER_CODES_URL,
    RADIOTIMES_CODES_URL,
    GAMESRADAR_CODES_URL,
    SILVERPALACETRACKER_CODES_URL,
];

const SCRAPER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) \
    AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const X_API_BASE_URL: &str = "https://api.x.com/2";
const X_SYNDICATION_BASE_URL: &str =
    "https://syndication.twitter.com/srv/timeline-profile/screen-name";
const FXTWITTER_API_BASE_URL: &str = "https://api.fxtwitter.com";

const MAX_SCRAPE_BODY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB hard cap per HTTP scrape response
const MAX_QUORUM_CANDIDATES: usize = 256;
const QUORUM_CANDIDATE_MAX_AGE_HOURS: i64 = 48;
const MAX_SUSPECT_EXPIRED_CODES: usize = 256;
const MAX_X_USER_ID_CACHE: usize = 128;

// Sorted uppercase false-positive denylist for O(log N) binary_search lookup.
const DENYLIST: &[&str] = &[
    "ABOUT",
    "ACCOUNT",
    "ACTIVE",
    "ADVERTISING",
    "AFFILIATE",
    "ALL",
    "ALPHA",
    "AMERICA",
    "AMERICAS",
    "ANDROID",
    "APPLE",
    "APRIL",
    "ARCHIVE",
    "ARTICLE",
    "ARTICLES",
    "ASHLEY",
    "ASIA",
    "ASSISTANT",
    "AUGUST",
    "AUTHOR",
    "BACK",
    "BELOW",
    "BETA",
    "BOOK",
    "BUILD",
    "BUILDS",
    "CATEGORIES",
    "CATEGORY",
    "CHARACTERS",
    "CHECK",
    "CHROME",
    "CINDERELLA",
    "CLICK",
    "CLOSE",
    "CODE",
    "CODES",
    "COMMENTS",
    "CONSOLE",
    "CONTACT",
    "COOKIE",
    "COPIED",
    "COPY",
    "CRYSTAL",
    "CRYSTALS",
    "DATE",
    "DECEMBER",
    "DEMO",
    "DETECTIVE",
    "DETECTIVES",
    "DISCLOSURE",
    "DISCORD",
    "DOWNLOAD",
    "EDGE",
    "ELEMENTA",
    "EMAIL",
    "ENTER",
    "EPIC",
    "EUROPE",
    "EVENT",
    "EVENTS",
    "EXCHANGE",
    "EXPIRED",
    "FACEBOOK",
    "FALSE",
    "FEATURES",
    "FEBRUARY",
    "FIREFOX",
    "FOLLOW",
    "FREE",
    "FRIDAY",
    "GAME",
    "GAMER",
    "GAMES",
    "GIFT",
    "GIFTS",
    "GIVEAWAY",
    "GLOBAL",
    "GOLD",
    "GOODS",
    "GUIDE",
    "GUIDES",
    "HELP",
    "HERE",
    "HISTORY",
    "HOME",
    "HOWTO",
    "HTML",
    "HTTP",
    "HTTPS",
    "ICON",
    "IMAGE",
    "INACTIVE",
    "INBOX",
    "INFO",
    "INGAME",
    "INPUT",
    "INSTALL",
    "INVALID",
    "IOS",
    "ITEM",
    "ITEMS",
    "JANUARY",
    "JAPAN",
    "JOIN",
    "JSON",
    "JULY",
    "JUNE",
    "LATEST",
    "LAUNCH",
    "LIKE",
    "LINK",
    "LINKS",
    "LINUX",
    "LIST",
    "LIVE",
    "LOGIN",
    "LOGOUT",
    "MACOS",
    "MAIL",
    "MAILBOX",
    "MAIN",
    "MARCH",
    "MENU",
    "MOBILE",
    "MONDAY",
    "MONTH",
    "MORE",
    "NAME",
    "NEWS",
    "NEWSLETTER",
    "NEXT",
    "NONE",
    "NOTE",
    "NOTES",
    "NOVEMBER",
    "NULL",
    "OCTOBER",
    "OFFICIAL",
    "ONELINK",
    "OPEN",
    "OUNCE",
    "OUNCES",
    "PACK",
    "PAGE",
    "PALACE",
    "PARTICIPATE",
    "PASSWORD",
    "PATCH",
    "PAUSE",
    "PERIOD",
    "PLANNER",
    "PLAY",
    "PLAYER",
    "PLAYSTATION",
    "POCKET",
    "POLICY",
    "PORTAL",
    "POST",
    "PRESS",
    "PREV",
    "PRIVACY",
    "PRIZES",
    "PROFILE",
    "PROMO",
    "PRYDWEN",
    "RADIO",
    "REACTOR",
    "REDDIT",
    "REDEEM",
    "RELEASE",
    "RETWEET",
    "REVIEWS",
    "REWARD",
    "REWARDS",
    "SAFARI",
    "SATURDAY",
    "SCROLL",
    "SEARCH",
    "SEPTEMBER",
    "SERVER",
    "SERVERS",
    "SHARE",
    "SIGN",
    "SIGNUP",
    "SILVER",
    "SILVERNIA",
    "SITE",
    "SOON",
    "SPONSORED",
    "STAND",
    "STEAM",
    "STEP",
    "STEPS",
    "STICKER",
    "SUBMIT",
    "SUBSCRIBE",
    "SUNDAY",
    "TERMS",
    "TEST",
    "THURSDAY",
    "TIERLIST",
    "TIME",
    "TIMES",
    "TIPS",
    "TODAY",
    "TOKEN",
    "TOOLS",
    "TRACKER",
    "TRAILERS",
    "TRUE",
    "TUESDAY",
    "TWITTER",
    "UPDATE",
    "UTC8",
    "UTF8",
    "VALID",
    "VERIFIED",
    "VIDEOS",
    "VOLUME",
    "WEAPONS",
    "WEDNESDAY",
    "WEEK",
    "WIKI",
    "WINDOWS",
    "WINNER",
    "WINNERS",
    "WORKING",
    "XCOM",
    "YEAR",
    "YOUTUBE",
];

// ---------------------------------------------------------------------------
// Static OnceLock-compiled regexes (zero unicode-perl dependency)
// ---------------------------------------------------------------------------

fn article_card_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)<article(?-u:\b)([^>]*)>(.*?)</article>")
            .expect("valid article_card_re")
    })
}

fn html_attr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)([a-z][a-z0-9_-]*)[ \t\r\n]*=[ \t\r\n]*(?:"([^"]*)"|'([^']*)'|([^ \t\r\n"'>]+))"#,
        )
        .expect("valid html_attr_re")
    })
}

fn code_rewards_open_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)<([a-z0-9]+)(?-u:\b)[^>]*class[ \t\r\n]*=[ \t\r\n]*(?:"[^"]*(?-u:\b)code-rewards(?-u:\b)[^"]*"|'[^']*(?-u:\b)code-rewards(?-u:\b)[^']*')[^>]*>"#,
        )
        .expect("valid code_rewards_open_re")
    })
}

fn tracker_code_open_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)<([a-z0-9]+)(?-u:\b)[^>]*class[ \t\r\n]*=[ \t\r\n]*(?:"[^"]*(?-u:\b)code-card__code(?-u:\b)[^"]*"|'[^']*(?-u:\b)code-card__code(?-u:\b)[^']*')[^>]*>"#,
        )
        .expect("valid tracker_code_open_re")
    })
}

fn tracker_rewards_open_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)<([a-z0-9]+)(?-u:\b)[^>]*class[ \t\r\n]*=[ \t\r\n]*(?:"[^"]*(?-u:\b)code-card__rewards(?-u:\b)[^"]*"|'[^']*(?-u:\b)code-card__rewards(?-u:\b)[^']*')[^>]*>"#,
        )
        .expect("valid tracker_rewards_open_re")
    })
}

fn strong_tag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)<(strong|b|code|del|s)(?-u:\b)[^>]*>(.*?)</(?:strong|b|code|del|s)>")
            .expect("valid strong_tag_re")
    })
}

fn list_item_code_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^[ \t\r\n]*([A-Za-z0-9]{4,32})[ \t\r\n]*(?:[:\-–—]|->|=>)[ \t\r\n]*(.+?)[ \t\r\n]*$",
        )
        .expect("valid list_item_code_re")
    })
}

fn contextual_code_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:gift|redeem|redemption|promo|bonus|livestream)[ \t\r\n]+code[ \t\r\n]*[:\-–—][ \t\r\n]*([A-Za-z0-9]{4,32})(?-u:\b)",
        )
        .expect("valid contextual_code_re")
    })
}

fn code_tag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)<code(?-u:\b)[^>]*>(.*?)</code>").expect("valid code_tag_re")
    })
}

fn table_row_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)<tr(?-u:\b)[^>]*>(.*?)</tr>").expect("valid table_row_re")
    })
}

fn table_cell_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)<td(?-u:\b)[^>]*>(.*?)</td>").expect("valid table_cell_re")
    })
}

fn gift_portal_code_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)silverpalace\.elementagames\.com/special/gift/?\?(?:[^ \t\r\n"'<>]*&)?code=([A-Za-z0-9]{4,32})(?-u:\b)"#,
        )
        .expect("valid gift_portal_code_re")
    })
}

fn x_strip_url_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"https?://[^ \t\r\n"'<>]+"#).expect("valid x_strip_url_re"))
}

fn x_strip_mention_or_tag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:^|[ \t\r\n(\[.,;:])[@#][A-Za-z0-9_]+")
            .expect("valid x_strip_mention_or_tag_re")
    })
}

fn x_rt_prefix_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^[ \t]*(?:RT[ \t]+(?:by[ \t]+)?|R[ \t]+to[ \t]+)@[A-Za-z0-9_]+:?[ \t]*")
            .expect("valid x_rt_prefix_re")
    })
}

fn x_labeled_code_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:(?:gift|redeem|redemption|promo|bonus|livestream|new|active)[ \t]+)?codes?[ \t]*[:\-–—=][ \t]*[`"']?([A-Za-z0-9]{4,32})[`"']?(?-u:\b)"#,
        )
        .expect("valid x_labeled_code_re")
    })
}

fn x_backtick_code_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"`([A-Z0-9]{4,32})`").expect("valid x_backtick_code_re"))
}

fn x_bullet_code_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?m)^[ \t]*(?:[-*•▪▸]|🔹|🎁|✅|🎟️?|(?:[0-9]+[.)]))[ \t]*[`"']?([A-Z0-9]{4,32})[`"']?(?:[ \t]*(?:[:\-–—→|]|->|=>)[ \t]*(.+))?$"#,
        )
        .expect("valid x_bullet_code_re")
    })
}

fn expiry_datetime_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(20[2-9][0-9])[/-]([01]?[0-9])[/-]([0-3]?[0-9])[ \t]+([0-2]?[0-9]):([0-5][0-9])(?:[ \t]*\(?(?:UTC|GMT)([+-][0-9]{1,2})?\)?)?",
        )
        .expect("valid expiry_datetime_re")
    })
}

fn expiry_ymd_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:until|expires?|valid[ \t]+until|ends?|deadline|before)[ \t:]*(20[2-9][0-9])[/-]([01]?[0-9])[/-]([0-3]?[0-9])(?-u:\b)",
        )
        .expect("valid expiry_ymd_re")
    })
}

fn expiry_mdy_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:until|expires?|valid[ \t]+until|ends?|deadline|before)[ \t:]*(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)[ \t]+([0-3]?[0-9])(?:st|nd|rd|th)?,?[ \t]+(20[2-9][0-9])(?-u:\b)",
        )
        .expect("valid expiry_mdy_re")
    })
}

fn expiry_dmy_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:until|expires?|valid[ \t]+until|ends?|deadline|before)[ \t:]*([0-3]?[0-9])(?:st|nd|rd|th)?[ \t]+(jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?),?[ \t]+(20[2-9][0-9])(?-u:\b)",
        )
        .expect("valid expiry_dmy_re")
    })
}

fn rss_item_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)<(?:item|entry)(?-u:\b)[^>]*>(.*?)</(?:item|entry)>")
            .expect("valid rss_item_re")
    })
}

fn rss_title_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<title(?-u:\b)[^>]*>(.*?)</title>").expect("valid rss_title_re"))
}

fn rss_desc_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)<(?:description|content|summary)(?-u:\b)[^>]*>(.*?)</(?:description|content|summary)>")
            .expect("valid rss_desc_re")
    })
}

fn rss_guid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?is)<(?:guid|id|link)(?-u:\b)[^>]*>(.*?)</(?:guid|id|link)>")
            .expect("valid rss_guid_re")
    })
}

// ---------------------------------------------------------------------------
// Validation & Lightweight Zero-DOM HTML Utilities
// ---------------------------------------------------------------------------

fn is_probable_scraped_code(raw: &str) -> bool {
    let Some(code) = normalize_gift_code(raw) else {
        return false;
    };
    if DENYLIST.binary_search(&code.as_str()).is_ok() {
        return false;
    }
    if code.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let first = code.as_bytes()[0];
    if code.bytes().all(|b| b == first) {
        return false;
    }
    let has_digit = code.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = code.bytes().any(|b| b.is_ascii_alphabetic());
    if !has_alpha {
        return false;
    }
    // 4-char free-form tokens require a digit; 5+ char uppercase tokens may be all-alpha (e.g. JPOOH, SILVERGIFT).
    has_digit || code.len() >= 5
}

fn is_tag_name_boundary(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/')
}

fn starts_with_tag_ci(bytes: &[u8], pos: usize, tag: &[u8]) -> bool {
    let end = pos + tag.len();
    if end > bytes.len() {
        return false;
    }
    if !bytes[pos..end].eq_ignore_ascii_case(tag) {
        return false;
    }
    end == bytes.len() || is_tag_name_boundary(bytes[end])
}

fn find_tag_close_gt(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    let mut quote: u8 = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if quote != 0 {
            if b == quote {
                quote = 0;
            }
        } else if b == b'"' || b == b'\'' {
            quote = b;
        } else if b == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn is_self_closing_tag(bytes: &[u8], gt_pos: usize) -> bool {
    let mut j = gt_pos;
    while j > 0 {
        j -= 1;
        let b = bytes[j];
        if b.is_ascii_whitespace() {
            continue;
        }
        return b == b'/';
    }
    false
}

/// Skip from the start of `<tag...>` past its matching `</tag>` (supporting nesting for `nestable`).
fn skip_html_block(bytes: &[u8], start: usize, tag: &[u8], nestable: bool) -> usize {
    let Some(open_gt) = find_tag_close_gt(bytes, start + 1 + tag.len()) else {
        return bytes.len();
    };
    if is_self_closing_tag(bytes, open_gt) {
        return open_gt + 1;
    }

    let mut i = open_gt + 1;
    let mut depth: usize = 1;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'/' && starts_with_tag_ci(bytes, i + 2, tag)
            {
                let close_gt = find_tag_close_gt(bytes, i + 2 + tag.len())
                    .map(|p| p + 1)
                    .unwrap_or(bytes.len());
                depth -= 1;
                if depth == 0 {
                    return close_gt;
                }
                i = close_gt;
                continue;
            }
            if nestable && i + 1 < bytes.len() && starts_with_tag_ci(bytes, i + 1, tag) {
                if let Some(gt) = find_tag_close_gt(bytes, i + 1 + tag.len()) {
                    if !is_self_closing_tag(bytes, gt) {
                        depth += 1;
                    }
                    i = gt + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    bytes.len()
}

/// Single-pass zero-DOM stripper removing comments, script, style, noscript, svg, nav, and footer.
fn strip_noise_blocks(html: &str) -> String {
    let bytes = html.as_bytes();
    let mut out = String::with_capacity((html.len() / 2).min(262_144));
    let mut i = 0;
    let mut chunk_start = 0;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }

        // HTML comment <!-- ... -->
        if bytes[i..].starts_with(b"<!--") {
            out.push_str(&html[chunk_start..i]);
            i += 4;
            if let Some(rel) = html[i..].find("-->") {
                i += rel + 3;
            } else {
                i = bytes.len();
            }
            chunk_start = i;
            continue;
        }

        let matched: Option<(&[u8], bool)> = if starts_with_tag_ci(bytes, i + 1, b"script") {
            Some((b"script", false))
        } else if starts_with_tag_ci(bytes, i + 1, b"style") {
            Some((b"style", false))
        } else if starts_with_tag_ci(bytes, i + 1, b"noscript") {
            Some((b"noscript", false))
        } else if starts_with_tag_ci(bytes, i + 1, b"svg") {
            Some((b"svg", true))
        } else if starts_with_tag_ci(bytes, i + 1, b"nav") {
            Some((b"nav", true))
        } else if starts_with_tag_ci(bytes, i + 1, b"footer") {
            Some((b"footer", true))
        } else {
            None
        };

        if let Some((tag, nestable)) = matched {
            out.push_str(&html[chunk_start..i]);
            i = skip_html_block(bytes, i, tag, nestable);
            chunk_start = i;
            continue;
        }

        i += 1;
    }

    if chunk_start < html.len() {
        out.push_str(&html[chunk_start..]);
    }
    out
}

fn decode_html_entities(input: &str) -> Cow<'_, str> {
    if !input.contains('&') {
        return Cow::Borrowed(input);
    }

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let mut chunk_start = 0;

    while i < bytes.len() {
        if bytes[i] != b'&' {
            i += 1;
            continue;
        }

        // Scan up to 12 bytes ahead for a terminating ';'
        let max_end = (i + 12).min(bytes.len());
        let mut semi = None;
        for (offset, &b) in bytes[i + 1..max_end].iter().enumerate() {
            if b == b';' {
                semi = Some(i + 1 + offset);
                break;
            }
            if b == b'&' || b == b'<' || b.is_ascii_whitespace() {
                break;
            }
        }

        let Some(semi_pos) = semi else {
            i += 1;
            continue;
        };

        let entity = &input[i + 1..semi_pos];
        let decoded: Option<char> = match entity {
            "amp" | "AMP" => Some('&'),
            "lt" | "LT" => Some('<'),
            "gt" | "GT" => Some('>'),
            "quot" | "QUOT" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            "ndash" => Some('–'),
            "mdash" => Some('—'),
            "times" => Some('×'),
            "lsquo" | "rsquo" => Some('\''),
            "ldquo" | "rdquo" => Some('"'),
            "bull" | "middot" => Some('·'),
            _ if entity.starts_with('#') => {
                let num_part = &entity[1..];
                let code_point = if let Some(hex_str) =
                    num_part.strip_prefix('x').or_else(|| num_part.strip_prefix('X'))
                {
                    u32::from_str_radix(hex_str, 16).ok()
                } else {
                    num_part.parse::<u32>().ok()
                };
                code_point
                    .filter(|&cp| cp != 0)
                    .and_then(char::from_u32)
            }
            _ => None,
        };

        if let Some(ch) = decoded {
            out.push_str(&input[chunk_start..i]);
            out.push(ch);
            i = semi_pos + 1;
            chunk_start = i;
        } else if entity == "hellip" {
            out.push_str(&input[chunk_start..i]);
            out.push_str("...");
            i = semi_pos + 1;
            chunk_start = i;
        } else {
            i += 1;
        }
    }

    if chunk_start == 0 {
        return Cow::Borrowed(input);
    }
    if chunk_start < input.len() {
        out.push_str(&input[chunk_start..]);
    }
    Cow::Owned(out)
}

fn unwrap_cdata(s: &str) -> &str {
    let trimmed = s.trim();
    trimmed
        .strip_prefix("<![CDATA[")
        .and_then(|rest| rest.strip_suffix("]]>"))
        .unwrap_or(trimmed)
}

/// Strip HTML tags (inserting spaces across tag boundaries), decode entities, and collapse whitespace.
fn strip_tags_to_text(fragment: &str) -> String {
    let mut raw = String::with_capacity(fragment.len().min(512));
    let mut in_tag = false;
    for ch in fragment.chars() {
        match ch {
            '<' => {
                in_tag = true;
                raw.push(' ');
            }
            '>' => {
                in_tag = false;
            }
            _ if !in_tag => raw.push(ch),
            _ => {}
        }
    }
    let decoded = decode_html_entities(&raw);
    let mut collapsed = String::with_capacity(decoded.len());
    let mut prev_space = true;
    for ch in decoded.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                collapsed.push(' ');
                prev_space = true;
            }
        } else {
            collapsed.push(ch);
            prev_space = false;
        }
    }
    if collapsed.ends_with(' ') {
        collapsed.pop();
    }
    collapsed
}

/// Strip HTML tags preserving line breaks (useful for RSS descriptions of multi-line tweets).
fn strip_tags_preserve_lines(fragment: &str) -> String {
    let unescaped = decode_html_entities(unwrap_cdata(fragment));
    let bytes = unescaped.as_bytes();
    let mut out = String::with_capacity(unescaped.len());
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            let is_break = starts_with_tag_ci(bytes, i + 1, b"br")
                || starts_with_tag_ci(bytes, i + 1, b"p")
                || starts_with_tag_ci(bytes, i + 1, b"div")
                || starts_with_tag_ci(bytes, i + 1, b"li")
                || (i + 2 < bytes.len()
                    && bytes[i + 1] == b'/'
                    && (starts_with_tag_ci(bytes, i + 2, b"p")
                        || starts_with_tag_ci(bytes, i + 2, b"div")
                        || starts_with_tag_ci(bytes, i + 2, b"li")));
            if let Some(gt) = find_tag_close_gt(bytes, i + 1) {
                if is_break && !out.ends_with('\n') {
                    out.push('\n');
                }
                i = gt + 1;
                continue;
            }
            break;
        }
        let text_start = i;
        while i < bytes.len() && bytes[i] != b'<' {
            i += 1;
        }
        out.push_str(&unescaped[text_start..i]);
    }
    decode_html_entities(&out).into_owned()
}

/// Strip HTML tags without inserting spaces (preserves inline-split code tokens like `<span>SP</span>1214`).
fn strip_tags_tight(fragment: &str) -> String {
    let mut raw = String::with_capacity(fragment.len().min(64));
    let mut in_tag = false;
    for ch in fragment.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => raw.push(ch),
            _ => {}
        }
    }
    decode_html_entities(&raw).trim().to_string()
}

fn extract_html_attr(attrs: &str, name: &str) -> Option<String> {
    for caps in html_attr_re().captures_iter(attrs) {
        if caps[1].eq_ignore_ascii_case(name) {
            let val = caps
                .get(2)
                .or_else(|| caps.get(3))
                .or_else(|| caps.get(4))
                .map(|m| m.as_str())
                .unwrap_or("");
            return Some(decode_html_entities(val).into_owned());
        }
    }
    None
}

fn has_css_class(attrs: &str, target_class: &str) -> bool {
    extract_html_attr(attrs, "class")
        .map(|cls| {
            cls.split_whitespace()
                .any(|c| c.eq_ignore_ascii_case(target_class))
        })
        .unwrap_or(false)
}

/// Find the balanced inner slice `html[open_end..close_start]` and `close_end` for an opened tag.
fn find_balanced_element_inner<'a>(
    html: &'a str,
    tag: &[u8],
    open_end: usize,
) -> Option<(&'a str, usize)> {
    let bytes = html.as_bytes();
    let mut i = open_end;
    let mut depth: usize = 1;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'/' && starts_with_tag_ci(bytes, i + 2, tag)
            {
                let close_gt = find_tag_close_gt(bytes, i + 2 + tag.len())
                    .map(|p| p + 1)
                    .unwrap_or(bytes.len());
                depth -= 1;
                if depth == 0 {
                    return Some((&html[open_end..i], close_gt));
                }
                i = close_gt;
                continue;
            }
            if i + 1 < bytes.len() && starts_with_tag_ci(bytes, i + 1, tag) {
                if let Some(gt) = find_tag_close_gt(bytes, i + 1 + tag.len()) {
                    if !is_self_closing_tag(bytes, gt) {
                        depth += 1;
                    }
                    i = gt + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    None
}

fn contains_opening_tag_ci(fragment: &str, tag: &[u8]) -> bool {
    let bytes = fragment.as_bytes();
    let mut i = 0;
    while i + 1 + tag.len() <= bytes.len() {
        if bytes[i] == b'<' && starts_with_tag_ci(bytes, i + 1, tag) {
            return true;
        }
        i += 1;
    }
    false
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    match s.char_indices().nth(max_chars) {
        Some((byte_idx, _)) => s[..byte_idx].trim_end().to_string(),
        None => s.to_string(),
    }
}

/// Zero-DOM streaming content hash immune to `<script>` nonces, `<style>`, `<svg>`, comments, `<nav>`, and `<footer>`.
fn stable_html_hash(html_str: &str) -> String {
    let mut hasher = Sha256::new();
    let bytes = html_str.as_bytes();
    let mut i = 0;
    let mut in_space = true;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            // Skip HTML comments
            if bytes[i..].starts_with(b"<!--") {
                i += 4;
                if let Some(rel) = html_str[i..].find("-->") {
                    i += rel + 3;
                } else {
                    break;
                }
                continue;
            }

            // Skip non-content blocks without copying
            let skip_target: Option<(&[u8], bool)> = if starts_with_tag_ci(bytes, i + 1, b"script")
            {
                Some((b"script", false))
            } else if starts_with_tag_ci(bytes, i + 1, b"style") {
                Some((b"style", false))
            } else if starts_with_tag_ci(bytes, i + 1, b"noscript") {
                Some((b"noscript", false))
            } else if starts_with_tag_ci(bytes, i + 1, b"svg") {
                Some((b"svg", true))
            } else if starts_with_tag_ci(bytes, i + 1, b"nav") {
                Some((b"nav", true))
            } else if starts_with_tag_ci(bytes, i + 1, b"footer") {
                Some((b"footer", true))
            } else {
                None
            };

            if let Some((tag, nestable)) = skip_target {
                i = skip_html_block(bytes, i, tag, nestable);
                continue;
            }

            // Preserve Prydwen & SilverPalaceTracker article.code-card attributes/classes inside hash
            if starts_with_tag_ci(bytes, i + 1, b"article") {
                if let Some(gt) = find_tag_close_gt(bytes, i + 8) {
                    let attrs = &html_str[i + 8..gt];
                    if has_css_class(attrs, "code-card") {
                        hasher.update(b"CARD:");
                        if has_css_class(attrs, "code-card--expired") {
                            hasher.update(b"EXP|");
                        }
                        if let Some(code) = extract_html_attr(attrs, "data-code") {
                            hasher.update(code.as_bytes());
                            hasher.update(b"|");
                            if let Some(state) = extract_html_attr(attrs, "data-state") {
                                hasher.update(state.as_bytes());
                            }
                            hasher.update(b"|");
                            if let Some(man_exp) =
                                extract_html_attr(attrs, "data-manually-expired")
                            {
                                hasher.update(man_exp.as_bytes());
                            }
                            hasher.update(b"|");
                            if let Some(exp) = extract_html_attr(attrs, "data-expires-at") {
                                hasher.update(exp.as_bytes());
                            }
                        }
                        hasher.update(b"\n");
                    }
                    i = gt + 1;
                    if !in_space {
                        hasher.update(b" ");
                        in_space = true;
                    }
                    continue;
                }
            }

            // Skip any other HTML tag and emit a single separator space if needed
            if let Some(gt) = find_tag_close_gt(bytes, i + 1) {
                i = gt + 1;
                if !in_space {
                    hasher.update(b" ");
                    in_space = true;
                }
                continue;
            }
            break;
        }

        // Stream text span up to next '<' directly into Sha256 with whitespace collapsing
        let text_start = i;
        while i < bytes.len() && bytes[i] != b'<' {
            i += 1;
        }
        let decoded = decode_html_entities(&html_str[text_start..i]);
        let mut buf = [0u8; 4];
        for ch in decoded.chars() {
            if ch.is_whitespace() {
                if !in_space {
                    hasher.update(b" ");
                    in_space = true;
                }
            } else {
                let encoded = ch.encode_utf8(&mut buf);
                hasher.update(encoded.as_bytes());
                in_space = false;
            }
        }
    }

    hex::encode(hasher.finalize())
}

fn strip_volatile_json_keys(val: &mut Value) {
    match val {
        Value::Object(map) => {
            map.remove("server_time");
            map.remove("serverTime");
            for v in map.values_mut() {
                strip_volatile_json_keys(v);
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_volatile_json_keys(item);
            }
        }
        _ => {}
    }
}

fn stable_json_hash(text: &str) -> String {
    let mut hasher = Sha256::new();
    if let Ok(mut val) = serde_json::from_str::<Value>(text) {
        strip_volatile_json_keys(&mut val);
        hasher.update(val.to_string().as_bytes());
    } else {
        hasher.update(text.as_bytes());
    }
    hex::encode(hasher.finalize())
}

fn host_source_label(url: &str) -> String {
    if let Ok(parsed) = Url::parse(url) {
        if let Some(host) = parsed.host_str() {
            let clean = host.trim_start_matches("www.").to_ascii_lowercase();
            return format!("web:{clean}");
        }
    }
    "web:unknown".to_string()
}

// ---------------------------------------------------------------------------
// HTML Parsers (Prydwen, SilverPalaceTracker, PocketGamer, RadioTimes, GamesRadar+)
// ---------------------------------------------------------------------------

fn extract_tracker_rewards(inner_body: &str) -> String {
    let Some(rc) = tracker_rewards_open_re().captures(inner_body) else {
        return String::new();
    };
    let tag = rc[1].as_bytes();
    let Some(m0) = rc.get(0) else {
        return String::new();
    };
    let open_end = m0.end();
    if open_end > 0 && is_self_closing_tag(inner_body.as_bytes(), open_end - 1) {
        return String::new();
    }
    let Some((rewards_inner, _)) = find_balanced_element_inner(inner_body, tag, open_end) else {
        return String::new();
    };

    // Join individual `<li>` reward rows cleanly with ", "
    let bytes = rewards_inner.as_bytes();
    let mut items = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' && starts_with_tag_ci(bytes, i + 1, b"li") {
            if let Some(gt) = find_tag_close_gt(bytes, i + 3) {
                if !is_self_closing_tag(bytes, gt) {
                    if let Some((li_inner, next_pos)) =
                        find_balanced_element_inner(rewards_inner, b"li", gt + 1)
                    {
                        let txt = strip_tags_to_text(li_inner);
                        if !txt.is_empty() {
                            items.push(txt);
                        }
                        i = next_pos;
                        continue;
                    }
                }
                i = gt + 1;
                continue;
            }
        }
        i += 1;
    }

    if items.is_empty() {
        strip_tags_to_text(rewards_inner)
    } else {
        items.join(", ")
    }
}

fn parse_structured_code_cards(cleaned: &str, source: &str) -> HashMap<String, GiftCode> {
    let mut found: HashMap<String, GiftCode> = HashMap::new();
    let now = Utc::now();

    for caps in article_card_re().captures_iter(cleaned) {
        let attrs = &caps[1];
        if !has_css_class(attrs, "code-card") {
            continue;
        }
        let inner_body = &caps[2];

        // Variant A: Prydwen `<article class="code-card" data-code="..." data-state="...">`
        if let Some(raw_code) = extract_html_attr(attrs, "data-code") {
            let Some(code) = normalize_gift_code(&raw_code) else {
                continue;
            };
            let state =
                extract_html_attr(attrs, "data-state").unwrap_or_else(|| "active".to_string());
            let manually_expired = extract_html_attr(attrs, "data-manually-expired")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            let expires_at = extract_html_attr(attrs, "data-expires-at")
                .filter(|d| !d.trim().is_empty())
                .and_then(|d| DateTime::parse_from_rfc3339(d.trim()).ok())
                .map(|d| d.with_timezone(&Utc));

            let mut is_active = !state.eq_ignore_ascii_case("expired") && !manually_expired;
            if expires_at.is_some_and(|exp| exp <= now) {
                is_active = false;
            }

            let rewards = code_rewards_open_re()
                .captures(inner_body)
                .and_then(|rc| {
                    let tag = rc[1].as_bytes();
                    let open_end = rc.get(0)?.end();
                    if open_end > 0 && is_self_closing_tag(inner_body.as_bytes(), open_end - 1) {
                        return None;
                    }
                    find_balanced_element_inner(inner_body, tag, open_end)
                        .map(|(inner, _)| strip_tags_to_text(inner))
                })
                .unwrap_or_default();

            found.insert(
                code.clone(),
                GiftCode {
                    code,
                    rewards: truncate_chars(&rewards, 240),
                    source: source.to_string(),
                    server_scope: "all".to_string(),
                    is_active,
                    discovered_at: now,
                    expires_at,
                    verified: !is_active,
                    ..GiftCode::default()
                },
            );
            continue;
        }

        // Variant B: SilverPalaceTracker `<article class="code-card [code-card--expired]">` + `.code-card__code`
        let raw_tracker_code = tracker_code_open_re().captures(inner_body).and_then(|rc| {
            let tag = rc[1].as_bytes();
            let open_end = rc.get(0)?.end();
            if open_end > 0 && is_self_closing_tag(inner_body.as_bytes(), open_end - 1) {
                return None;
            }
            find_balanced_element_inner(inner_body, tag, open_end)
                .map(|(inner, _)| strip_tags_tight(inner))
        });
        if let Some(raw_code) = raw_tracker_code {
            let Some(code) = normalize_gift_code(&raw_code) else {
                continue;
            };
            let is_expired = has_css_class(attrs, "code-card--expired")
                || inner_body
                    .to_ascii_lowercase()
                    .contains("code-card__status--expired");
            let is_active = !is_expired;
            let rewards = extract_tracker_rewards(inner_body);

            found.insert(
                code.clone(),
                GiftCode {
                    code,
                    rewards: truncate_chars(&rewards, 240),
                    source: source.to_string(),
                    server_scope: "all".to_string(),
                    is_active,
                    discovered_at: now,
                    expires_at: None,
                    verified: is_expired,
                    ..GiftCode::default()
                },
            );
        }
    }

    found
}

fn update_expired_section_from_heading(heading_raw: &str, in_expired_section: &mut bool) {
    let heading = heading_raw.to_ascii_lowercase();
    if heading.is_empty() || heading.len() > 100 {
        return;
    }
    let negated = [
        "no expired",
        "currently no expired",
        "not expired",
        "none expired",
        "zero expired",
    ]
    .iter()
    .any(|n| heading.contains(n));

    if !negated && (heading.contains("expired") || heading.contains("inactive")) {
        *in_expired_section = true;
    } else if heading.contains("active")
        || heading.contains("working")
        || heading.contains("available")
        || heading.contains("valid")
        || heading.contains("all silver palace codes")
    {
        *in_expired_section = false;
    }
}

fn strip_leading_separator(tail: &str) -> Option<&str> {
    let mut trimmed = tail.trim_start();
    // Skip short inline status badges like "(New!)" or "[NEW]" before the separator.
    if let Some(after_badge) = trimmed
        .strip_prefix('(')
        .and_then(|rest| {
            rest.find(')')
                .filter(|&idx| idx <= 24)
                .map(|idx| &rest[idx + 1..])
        })
        .or_else(|| {
            trimmed.strip_prefix('[').and_then(|rest| {
                rest.find(']')
                    .filter(|&idx| idx <= 24)
                    .map(|idx| &rest[idx + 1..])
            })
        })
    {
        trimmed = after_badge.trim_start();
    }

    if let Some(rest) = trimmed
        .strip_prefix("->")
        .or_else(|| trimmed.strip_prefix("=>"))
    {
        return Some(rest.trim());
    }
    let first = trimmed.chars().next()?;
    if matches!(first, ':' | '-' | '–' | '—') {
        Some(trimmed[first.len_utf8()..].trim())
    } else {
        None
    }
}

fn extract_code_from_li(
    inner: &str,
    in_expired_section: bool,
) -> Option<(String, String, bool)> {
    let full_text = strip_tags_to_text(inner);
    if full_text.is_empty() || full_text.len() > 420 {
        return None;
    }

    let mut candidate_code: Option<String> = None;
    let mut rewards = String::new();
    let mut struck_out = false;

    for caps in strong_tag_re().captures_iter(inner) {
        let tag_name = &caps[1];
        let tight = strip_tags_tight(&caps[2]);
        let token = tight.trim_end_matches([':', '-', '–', '—', ' ']).trim();
        if !is_probable_scraped_code(token) {
            continue;
        }
        let Some(norm) = normalize_gift_code(token) else {
            continue;
        };

        // Verify either a clear reward separator follows the token OR standalone digit-containing code.
        let mut accepted = false;
        if let Some(pos) = full_text.find(token) {
            let tail = &full_text[pos + token.len()..];
            if let Some(after_sep) = strip_leading_separator(tail) {
                accepted = true;
                if !after_sep.is_empty() {
                    rewards = truncate_chars(after_sep, 240);
                }
            } else if full_text.eq_ignore_ascii_case(token)
                && norm.bytes().any(|b| b.is_ascii_digit())
            {
                accepted = true;
            }
        }

        if accepted {
            candidate_code = Some(norm);
            struck_out =
                tag_name.eq_ignore_ascii_case("del") || tag_name.eq_ignore_ascii_case("s");
            break;
        }
    }

    if candidate_code.is_none() {
        if let Some(caps) = list_item_code_re().captures(&full_text) {
            let raw = caps[1].trim();
            if is_probable_scraped_code(raw) {
                candidate_code = normalize_gift_code(raw);
                rewards = truncate_chars(caps[2].trim(), 240);
                if contains_opening_tag_ci(inner, b"del") || contains_opening_tag_ci(inner, b"s") {
                    struck_out = true;
                }
            }
        }
    }

    candidate_code.map(|code| (code, rewards, !in_expired_section && !struck_out))
}

fn parse_heading_and_list_codes(cleaned: &str, source: &str) -> HashMap<String, GiftCode> {
    let mut found: HashMap<String, GiftCode> = HashMap::new();
    let bytes = cleaned.as_bytes();
    let mut i = 0;
    let mut in_expired_section = false;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }

        // Heading <h1>..<h4>
        let heading_tag: Option<&[u8]> = if starts_with_tag_ci(bytes, i + 1, b"h1") {
            Some(b"h1")
        } else if starts_with_tag_ci(bytes, i + 1, b"h2") {
            Some(b"h2")
        } else if starts_with_tag_ci(bytes, i + 1, b"h3") {
            Some(b"h3")
        } else if starts_with_tag_ci(bytes, i + 1, b"h4") {
            Some(b"h4")
        } else {
            None
        };

        if let Some(tag) = heading_tag {
            if let Some(gt) = find_tag_close_gt(bytes, i + 1 + tag.len()) {
                if !is_self_closing_tag(bytes, gt) {
                    if let Some((inner, next_pos)) =
                        find_balanced_element_inner(cleaned, tag, gt + 1)
                    {
                        let heading_text = strip_tags_to_text(inner);
                        update_expired_section_from_heading(
                            &heading_text,
                            &mut in_expired_section,
                        );
                        i = next_pos;
                        continue;
                    }
                }
                i = gt + 1;
                continue;
            }
        }

        // Short bold paragraph subheadings (e.g. Radio Times `<p><strong>Active codes</strong></p>`)
        if starts_with_tag_ci(bytes, i + 1, b"p") {
            if let Some(gt) = find_tag_close_gt(bytes, i + 2) {
                if !is_self_closing_tag(bytes, gt) {
                    if let Some((inner, next_pos)) =
                        find_balanced_element_inner(cleaned, b"p", gt + 1)
                    {
                        if inner.len() <= 220
                            && (contains_opening_tag_ci(inner, b"strong")
                                || contains_opening_tag_ci(inner, b"b"))
                        {
                            let heading_text = strip_tags_to_text(inner);
                            update_expired_section_from_heading(
                                &heading_text,
                                &mut in_expired_section,
                            );
                        }
                        i = next_pos;
                        continue;
                    }
                }
                i = gt + 1;
                continue;
            }
        }

        // List item <li>...</li>
        if starts_with_tag_ci(bytes, i + 1, b"li") {
            if let Some(gt) = find_tag_close_gt(bytes, i + 3) {
                if !is_self_closing_tag(bytes, gt) {
                    if let Some((inner, next_pos)) =
                        find_balanced_element_inner(cleaned, b"li", gt + 1)
                    {
                        // If this <li> wraps a nested <ul><li>...</li></ul>, step inside so leaf items are scanned.
                        if contains_opening_tag_ci(inner, b"li") {
                            i = gt + 1;
                            continue;
                        }
                        if let Some((code, rewards, is_active)) =
                            extract_code_from_li(inner, in_expired_section)
                        {
                            found
                                .entry(code.clone())
                                .and_modify(|e| {
                                    if rewards.len() > e.rewards.len() {
                                        e.rewards = rewards.clone();
                                    }
                                    if !is_active {
                                        e.is_active = false;
                                    }
                                })
                                .or_insert(GiftCode {
                                    code,
                                    rewards,
                                    source: source.to_string(),
                                    server_scope: "all".to_string(),
                                    is_active,
                                    discovered_at: Utc::now(),
                                    expires_at: None,
                                    verified: false,
                                    ..GiftCode::default()
                                });
                        }
                        i = next_pos;
                        continue;
                    }
                }
                i = gt + 1;
                continue;
            }
        }

        i += 1;
    }

    found
}

fn parse_table_codes(cleaned: &str, source: &str) -> HashMap<String, GiftCode> {
    let mut found: HashMap<String, GiftCode> = HashMap::new();
    for row_caps in table_row_re().captures_iter(cleaned) {
        let row_html = &row_caps[1];
        let mut cells = table_cell_re().captures_iter(row_html);
        let Some(first_cell) = cells.next() else {
            continue;
        };
        let Some(second_cell) = cells.next() else {
            continue;
        };
        let raw_code = strip_tags_tight(&first_cell[1]);
        if !is_probable_scraped_code(&raw_code) {
            continue;
        }
        let Some(code) = normalize_gift_code(&raw_code) else {
            continue;
        };
        let rewards = truncate_chars(&strip_tags_to_text(&second_cell[1]), 240);
        let row_lower = strip_tags_to_text(row_html).to_ascii_lowercase();
        let is_active = !row_lower.contains("expired");
        found.entry(code.clone()).or_insert(GiftCode {
            code,
            rewards,
            source: source.to_string(),
            server_scope: "all".to_string(),
            is_active,
            discovered_at: Utc::now(),
            expires_at: None,
            verified: false,
            ..GiftCode::default()
        });
    }
    found
}

pub fn parse_html_codes(html_str: &str, source_url: &str) -> Vec<GiftCode> {
    let source = host_source_label(source_url);
    let cleaned = strip_noise_blocks(html_str);

    // 1. Structured `<article class="code-card">` (Prydwen & SilverPalaceTracker)
    let cards = parse_structured_code_cards(&cleaned, &source);
    if !cards.is_empty() {
        return cards.into_values().collect();
    }

    // 2. General guide list parsing (Pocket Gamer, Radio Times, GamesRadar+, custom guides)
    let lists = parse_heading_and_list_codes(&cleaned, &source);
    if !lists.is_empty() {
        return lists.into_values().collect();
    }

    // 3. Fallback HTML table parsing for wiki/table-based custom sites
    parse_table_codes(&cleaned, &source).into_values().collect()
}

// ---------------------------------------------------------------------------
// X (Twitter) Tweet & RSS Parsing (Zero False Positives)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct XTweet {
    id: String,
    text: String,
    expanded_urls: Vec<String>,
    is_rt: bool,
    is_reply: bool,
}

fn normalize_x_handle(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if let Some(rest) = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
    {
        s = rest;
    }
    for prefix in ["www.x.com/", "x.com/", "www.twitter.com/", "twitter.com/"] {
        if s.len() > prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
            s = &s[prefix.len()..];
            break;
        }
    }
    let handle = s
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

fn parse_month_name(m: &str) -> Option<u32> {
    match m.to_ascii_lowercase().get(..3)? {
        "jan" => Some(1),
        "feb" => Some(2),
        "mar" => Some(3),
        "apr" => Some(4),
        "may" => Some(5),
        "jun" => Some(6),
        "jul" => Some(7),
        "aug" => Some(8),
        "sep" => Some(9),
        "oct" => Some(10),
        "nov" => Some(11),
        "dec" => Some(12),
        _ => None,
    }
}

fn extract_expiry_from_text(text: &str) -> Option<DateTime<Utc>> {
    // 1. Official Elementa datetime format: "2026/12/31 23:59 (UTC+8)" or "2026-12-21 15:59 UTC"
    if let Some(caps) = expiry_datetime_re().captures(text) {
        let year: i32 = caps[1].parse().ok()?;
        let month: u32 = caps[2].parse().ok()?;
        let day: u32 = caps[3].parse().ok()?;
        let hour: u32 = caps[4].parse().ok()?;
        let minute: u32 = caps[5].parse().ok()?;
        let offset_hours: i64 = caps
            .get(6)
            .and_then(|m| m.as_str().parse::<i64>().ok())
            .unwrap_or(0);
        if let Some(naive_dt) = NaiveDate::from_ymd_opt(year, month, day)
            .and_then(|d| d.and_hms_opt(hour, minute, 0))
        {
            let utc_dt = Utc.from_utc_datetime(&naive_dt)
                - chrono::Duration::hours(offset_hours.clamp(-12, 14));
            return Some(utc_dt);
        }
    }

    // 2. Date-only deadline: "until 2026-12-31" / "expires 2026/12/21"
    if let Some(caps) = expiry_ymd_re().captures(text) {
        let year: i32 = caps[1].parse().ok()?;
        let month: u32 = caps[2].parse().ok()?;
        let day: u32 = caps[3].parse().ok()?;
        if let Some(naive_dt) =
            NaiveDate::from_ymd_opt(year, month, day).and_then(|d| d.and_hms_opt(23, 59, 59))
        {
            return Some(Utc.from_utc_datetime(&naive_dt));
        }
    }

    // 3. "until Dec 21, 2026"
    if let Some(caps) = expiry_mdy_re().captures(text) {
        let month = parse_month_name(&caps[1])?;
        let day: u32 = caps[2].parse().ok()?;
        let year: i32 = caps[3].parse().ok()?;
        if let Some(naive_dt) =
            NaiveDate::from_ymd_opt(year, month, day).and_then(|d| d.and_hms_opt(23, 59, 59))
        {
            return Some(Utc.from_utc_datetime(&naive_dt));
        }
    }

    // 4. "until 21 Dec 2026"
    if let Some(caps) = expiry_dmy_re().captures(text) {
        let day: u32 = caps[1].parse().ok()?;
        let month = parse_month_name(&caps[2])?;
        let year: i32 = caps[3].parse().ok()?;
        if let Some(naive_dt) =
            NaiveDate::from_ymd_opt(year, month, day).and_then(|d| d.and_hms_opt(23, 59, 59))
        {
            return Some(Utc.from_utc_datetime(&naive_dt));
        }
    }

    None
}

fn text_indicates_expired(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let negated = [
        "no expired",
        "not expired",
        "before it expires",
        "before they expire",
        "until it expires",
    ]
    .iter()
    .any(|n| lower.contains(n));
    if negated {
        return false;
    }
    [
        "expired",
        "no longer work",
        "no longer valid",
        "invalid now",
        "hết hạn",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn has_code_announcement_context(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "code",
        "redeem",
        "gift",
        "crystal",
        "ounce",
        "bookmark",
        "reward",
        "livestream",
        "special/gift",
        "nhập code",
        "mã quà",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

/// For multi-game X handles (not branded as Silver Palace, e.g. @Scyrptor who covers WuWa/HSR/etc.),
/// require an explicit Silver Palace / Elementa mention so codes for other gacha games never leak in.
fn is_tweet_relevant_to_silver_palace(handle: &str, tweet: &XTweet) -> bool {
    if handle.to_ascii_lowercase().contains("silver") {
        return true;
    }
    let lower = tweet.text.to_ascii_lowercase();
    if lower.contains("silver palace")
        || lower.contains("silverpalace")
        || lower.contains("silvernia")
        || lower.contains("elementagames")
    {
        return true;
    }
    tweet.expanded_urls.iter().any(|u| {
        let lu = u.to_ascii_lowercase();
        lu.contains("silverpalace") || lu.contains("elementagames")
    })
}

fn parse_x_tweet_codes(tweet: &XTweet, handle: &str) -> Vec<GiftCode> {
    let now = Utc::now();
    let source = format!("x:@{}", handle.to_ascii_lowercase());
    let is_official_handle = handle.eq_ignore_ascii_case("SilverPalace_EN");
    let mut found: HashMap<String, GiftCode> = HashMap::new();

    // 1. Highest-precision: explicit official gift portal URLs (?code=XXXX) in expanded_urls & raw text
    let mut portal_sources = tweet.expanded_urls.clone();
    portal_sources.push(tweet.text.clone());

    let expires_at = extract_expiry_from_text(&tweet.text);
    let tweet_expired_flag = text_indicates_expired(&tweet.text)
        || expires_at.is_some_and(|exp| exp <= now);

    for src_str in &portal_sources {
        for caps in gift_portal_code_re().captures_iter(src_str) {
            if let Some(code) = normalize_gift_code(&caps[1]) {
                found.entry(code.clone()).or_insert(GiftCode {
                    code,
                    rewards: String::new(),
                    source: source.clone(),
                    server_scope: "all".to_string(),
                    is_active: !tweet_expired_flag,
                    discovered_at: now,
                    expires_at,
                    verified: is_official_handle || !tweet_expired_flag,
                    ..GiftCode::default()
                });
            }
        }
    }

    // For multi-game creators (e.g. @Scyrptor), skip body scanning unless tweet mentions Silver Palace.
    if !is_tweet_relevant_to_silver_palace(handle, tweet) {
        return found.into_values().collect();
    }

    // Skip ancient/noisy @replies unless they explicitly carried a gift-portal URL or labeled code
    if tweet.is_reply && found.is_empty() && !has_code_announcement_context(&tweet.text) {
        return Vec::new();
    }

    // 2. Strip RT prefix, URLs, @mentions, and #hashtags before body code scanning
    let no_rt = x_rt_prefix_re().replace(&tweet.text, "");
    let no_urls = x_strip_url_re().replace_all(&no_rt, " ");
    let cleaned = x_strip_mention_or_tag_re().replace_all(&no_urls, " ");

    // 3. Labeled code patterns: "Gift Code: SP1214" / "Redeem code - NEW2026"
    for caps in x_labeled_code_re().captures_iter(&cleaned) {
        let raw = &caps[1];
        // Guard against lowercase English prose words (e.g. "code: check" or "code: available")
        let looks_like_code_case = raw.bytes().any(|b| b.is_ascii_digit())
            || raw.bytes().all(|b| !b.is_ascii_lowercase());
        if !looks_like_code_case || !is_probable_scraped_code(raw) {
            continue;
        }
        if let Some(code) = normalize_gift_code(raw) {
            found.entry(code.clone()).or_insert(GiftCode {
                code,
                rewards: String::new(),
                source: source.clone(),
                server_scope: "all".to_string(),
                is_active: !tweet_expired_flag,
                discovered_at: now,
                expires_at,
                verified: is_official_handle,
                ..GiftCode::default()
            });
        }
    }

    // 4. Backtick & bullet-list codes (ONLY when tweet has code/reward context)
    if has_code_announcement_context(&cleaned) {
        for caps in x_backtick_code_re().captures_iter(&cleaned) {
            let raw = &caps[1];
            if !is_probable_scraped_code(raw) {
                continue;
            }
            if let Some(code) = normalize_gift_code(raw) {
                found.entry(code.clone()).or_insert(GiftCode {
                    code,
                    rewards: String::new(),
                    source: source.clone(),
                    server_scope: "all".to_string(),
                    is_active: !tweet_expired_flag,
                    discovered_at: now,
                    expires_at,
                    verified: is_official_handle,
                    ..GiftCode::default()
                });
            }
        }

        for caps in x_bullet_code_re().captures_iter(&cleaned) {
            let raw = &caps[1];
            if !is_probable_scraped_code(raw) {
                continue;
            }
            let Some(code) = normalize_gift_code(raw) else {
                continue;
            };
            let line_tail = caps.get(2).map(|m| m.as_str().trim()).unwrap_or("");
            let line_expired = tweet_expired_flag || text_indicates_expired(line_tail);
            let rewards = if line_expired {
                String::new()
            } else {
                truncate_chars(line_tail, 240)
            };
            found
                .entry(code.clone())
                .and_modify(|e| {
                    if rewards.len() > e.rewards.len() {
                        e.rewards = rewards.clone();
                    }
                    if line_expired {
                        e.is_active = false;
                    }
                })
                .or_insert(GiftCode {
                    code,
                    rewards,
                    source: source.clone(),
                    server_scope: "all".to_string(),
                    is_active: !line_expired,
                    discovered_at: now,
                    expires_at,
                    verified: is_official_handle,
                    ..GiftCode::default()
                });
        }
    }

    found.into_values().collect()
}

fn stable_tweets_hash(tweets: &[XTweet]) -> String {
    let mut keys: Vec<String> = tweets
        .iter()
        .map(|t| {
            let norm = t.text.split_whitespace().collect::<Vec<_>>().join(" ");
            format!("{}|{}", t.id, norm)
        })
        .collect();
    keys.sort();
    let mut hasher = Sha256::new();
    for k in keys {
        hasher.update(k.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

fn parse_x_rss_xml(xml: &str) -> Vec<XTweet> {
    let mut tweets = Vec::new();
    for (idx, item_caps) in rss_item_re().captures_iter(xml).enumerate() {
        let item_xml = &item_caps[1];
        let title_raw = rss_title_re()
            .captures(item_xml)
            .map(|c| strip_tags_preserve_lines(&c[1]))
            .unwrap_or_default();
        let desc_raw = rss_desc_re()
            .captures(item_xml)
            .map(|c| strip_tags_preserve_lines(&c[1]))
            .unwrap_or_default();
        let id = rss_guid_re()
            .captures(item_xml)
            .map(|c| strip_tags_tight(unwrap_cdata(&c[1])))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("rss-{idx}"));

        // Extract any explicit gift portal URLs preserved in href attributes before tags were stripped
        let mut expanded_urls = Vec::new();
        for caps in gift_portal_code_re().captures_iter(item_xml) {
            if let Some(m) = caps.get(0) {
                expanded_urls.push(format!("https://{}", m.as_str()));
            }
        }

        let trimmed_title = title_raw.trim();
        let is_rt = trimmed_title.starts_with("RT ") || trimmed_title.starts_with("RT by @");
        let is_reply = trimmed_title.starts_with("R to @") || trimmed_title.starts_with('@');

        let text = if desc_raw.trim().len() >= trimmed_title.len() {
            desc_raw.trim().to_string()
        } else {
            trimmed_title.to_string()
        };

        if !text.is_empty() {
            tweets.push(XTweet {
                id,
                text,
                expanded_urls,
                is_rt,
                is_reply,
            });
        }
    }
    tweets
}

/// Extract `props.pageProps.timeline.entries[].content.tweet` from syndication HTML without DOM parsing.
fn parse_syndication_html(html: &str) -> Result<(bool, Vec<XTweet>), String> {
    let marker = r#"<script id="__NEXT_DATA__" type="application/json">"#;
    let start_idx = html
        .find(marker)
        .map(|p| p + marker.len())
        .or_else(|| {
            // Fallback if attributes are reordered
            let id_pos = html.find("__NEXT_DATA__")?;
            let gt = html[id_pos..].find('>')?;
            Some(id_pos + gt + 1)
        })
        .ok_or_else(|| "Missing __NEXT_DATA__ script in syndication HTML".to_string())?;

    let end_rel = html[start_idx..]
        .find("</script>")
        .ok_or_else(|| "Unterminated __NEXT_DATA__ script block".to_string())?;
    let json_slice = &html[start_idx..start_idx + end_rel];
    let val: Value = serde_json::from_str(json_slice)
        .map_err(|e| format!("Invalid __NEXT_DATA__ JSON: {e}"))?;

    let page_props = val.get("props").and_then(|p| p.get("pageProps"));
    let has_results = page_props
        .and_then(|p| p.get("contextProvider"))
        .and_then(|c| c.get("hasResults"))
        .and_then(|b| b.as_bool())
        .unwrap_or(true);

    let entries = page_props
        .and_then(|p| p.get("timeline"))
        .and_then(|t| t.get("entries"))
        .and_then(|e| e.as_array())
        .cloned()
        .unwrap_or_default();

    let mut tweets = Vec::new();
    for entry in entries {
        let Some(tw) = entry.get("content").and_then(|c| c.get("tweet")) else {
            continue;
        };
        let id = tw
            .get("id_str")
            .and_then(|v| v.as_str())
            .or_else(|| tw.get("id").and_then(|v| v.as_str()))
            .unwrap_or("")
            .to_string();
        let text = tw
            .get("full_text")
            .and_then(|v| v.as_str())
            .or_else(|| tw.get("text").and_then(|v| v.as_str()))
            .unwrap_or("")
            .to_string();
        if id.is_empty() || text.is_empty() {
            continue;
        }
        let mut expanded_urls = Vec::new();
        if let Some(urls) = tw
            .get("entities")
            .and_then(|e| e.get("urls"))
            .and_then(|u| u.as_array())
        {
            for u in urls {
                if let Some(exp) = u.get("expanded_url").and_then(|s| s.as_str()) {
                    expanded_urls.push(exp.to_string());
                }
            }
        }
        let is_rt = tw.get("retweeted").and_then(|b| b.as_bool()).unwrap_or(false)
            || text.starts_with("RT @");
        let is_reply = text.trim_start().starts_with('@');

        tweets.push(XTweet {
            id,
            text,
            expanded_urls,
            is_rt,
            is_reply,
        });
    }

    Ok((has_results, tweets))
}

fn should_expand_long_tweet(tweet: &XTweet) -> bool {
    if tweet.is_rt || tweet.is_reply || tweet.id.is_empty() {
        return false;
    }
    let looks_truncated = tweet.text.len() >= 230
        && (tweet.text.contains("https://t.co/") || tweet.text.trim_end().ends_with('…'));
    looks_truncated && has_code_announcement_context(&tweet.text)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpiryDecision {
    KeepActive,
    SuspectExpired,
    PruneImmediately,
}

fn is_official_expiry_source(src_lower: &str) -> bool {
    src_lower.starts_with("official:")
        || src_lower == "x:@silverpalace_en"
        || src_lower.starts_with("seed:")
}

/// Evaluate whether a code flagged expired should be pruned immediately or queued for active Elementa verification.
///
/// - Hard `expires_at <= now` or official sources (`official:*`, `x:@silverpalace_en`, `seed:*`) prune immediately.
/// - Already-active codes in the store are NEVER dropped on a single blog/tracker claim:
///   they require `exp_cnt >= 2 && act_cnt == 0` for immediate pruning; otherwise they are queued
///   as `SuspectExpired` so `BotEngine` probes Elementa `/gift/exchange` before removing them.
/// - Brand-new dead codes (not currently active in store) are stored inactive when `exp_cnt >= 1 && act_cnt == 0`
///   so expired sections on blogs never import dead codes as active.
fn evaluate_expiry_policy(
    currently_active_in_store: bool,
    active_count: usize,
    expired_count: usize,
    authoritative_expired: bool,
) -> ExpiryDecision {
    if authoritative_expired {
        return ExpiryDecision::PruneImmediately;
    }
    if currently_active_in_store {
        if expired_count >= 2 && active_count == 0 {
            ExpiryDecision::PruneImmediately
        } else if expired_count >= 1 {
            ExpiryDecision::SuspectExpired
        } else {
            ExpiryDecision::KeepActive
        }
    } else if (expired_count >= 1 && active_count == 0)
        || (expired_count >= 2 && active_count < 2)
    {
        ExpiryDecision::PruneImmediately
    } else {
        ExpiryDecision::KeepActive
    }
}

/// Read an HTTP response body incrementally up to `max_bytes` so malformed huge pages cannot spike RAM.
async fn read_response_text_limited(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<String, String> {
    if let Some(content_len) = resp.content_length() {
        if content_len > max_bytes as u64 {
            return Err(format!(
                "Response body exceeds limit ({content_len} > {max_bytes} bytes)"
            ));
        }
    }
    let initial_cap = resp
        .content_length()
        .map(|n| (n as usize).min(max_bytes).min(262_144))
        .unwrap_or(16_384);
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Failed reading response chunk: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("Response body exceeded limit ({max_bytes} bytes)"));
        }
        buf.extend_from_slice(&chunk);
    }
    match String::from_utf8(buf) {
        Ok(s) => Ok(s),
        Err(e) => Ok(String::from_utf8_lossy(e.as_bytes()).into_owned()),
    }
}

// ---------------------------------------------------------------------------
// Seed Codes, Quorum & Collector
// ---------------------------------------------------------------------------

fn default_seed_codes() -> Vec<GiftCode> {
    let now = Utc::now();
    let exp_launch = Utc.with_ymd_and_hms(2026, 12, 21, 15, 59, 0).single();
    let std_rewards =
        "Ounces x20,000, The Science of All Things: Volume III x2, Gold Bookmark of Simulation x2";
    vec![
        GiftCode {
            code: "SP1214".to_string(),
            rewards: std_rewards.to_string(),
            source: "seed:community".to_string(),
            server_scope: "all".to_string(),
            is_active: true,
            discovered_at: now,
            expires_at: None,
            verified: true,
            ..GiftCode::default()
        },
        GiftCode {
            code: "SP777".to_string(),
            rewards: std_rewards.to_string(),
            source: "seed:community".to_string(),
            server_scope: "all".to_string(),
            is_active: true,
            discovered_at: now,
            expires_at: None,
            verified: true,
            ..GiftCode::default()
        },
        GiftCode {
            code: "SP888".to_string(),
            rewards: std_rewards.to_string(),
            source: "seed:community".to_string(),
            server_scope: "all".to_string(),
            is_active: true,
            discovered_at: now,
            expires_at: None,
            verified: true,
            ..GiftCode::default()
        },
        GiftCode {
            code: "SILVERGIFT".to_string(),
            rewards: std_rewards.to_string(),
            source: "seed:community".to_string(),
            server_scope: "all".to_string(),
            is_active: true,
            discovered_at: now,
            expires_at: None,
            verified: true,
            ..GiftCode::default()
        },
        GiftCode {
            code: "JPOOH".to_string(),
            rewards: std_rewards.to_string(),
            source: "seed:community".to_string(),
            server_scope: "all".to_string(),
            is_active: true,
            discovered_at: now,
            expires_at: None,
            verified: true,
            ..GiftCode::default()
        },
        GiftCode {
            code: "SILVERPALACE1214".to_string(),
            rewards: "Reactor Crystal x1,600, Ounces x30,000, Everburning Chainsword x1"
                .to_string(),
            source: "seed:community".to_string(),
            server_scope: "all".to_string(),
            is_active: false,
            discovered_at: now,
            expires_at: exp_launch,
            verified: true,
            expired_reason: Some("Past expires_at deadline".to_string()),
            ..GiftCode::default()
        },
    ]
}

fn is_directly_trusted(item: &GiftCode) -> bool {
    if item.verified {
        return true;
    }
    let src = item.source.to_ascii_lowercase();
    src.starts_with("official:")
        || src.starts_with("seed:")
        || src == "x:@silverpalace_en"
        || src == "manual"
        || src == "discord-admin"
}

struct QuorumState {
    candidate_sources: HashMap<String, HashSet<String>>,
    candidate_codes: HashMap<String, GiftCode>,
    suspect_expired_codes: HashSet<String>,
    last_poll_at: Option<DateTime<Utc>>,
    x_user_ids: HashMap<String, String>,
    syndication_cooldown_until: Option<DateTime<Utc>>,
}

impl QuorumState {
    fn prune_candidates(&mut self, now: DateTime<Utc>) {
        let cutoff = now - chrono::Duration::hours(QUORUM_CANDIDATE_MAX_AGE_HOURS);

        let stale_keys: Vec<String> = self
            .candidate_codes
            .iter()
            .filter(|(_, code)| code.discovered_at < cutoff)
            .map(|(k, _)| k.clone())
            .collect();
        for k in stale_keys {
            self.candidate_codes.remove(&k);
            self.candidate_sources.remove(&k);
        }
        self.candidate_sources
            .retain(|k, _| self.candidate_codes.contains_key(k));

        if self.candidate_codes.len() > MAX_QUORUM_CANDIDATES {
            let mut by_age: Vec<(String, DateTime<Utc>)> = self
                .candidate_codes
                .iter()
                .map(|(k, c)| (k.clone(), c.discovered_at))
                .collect();
            by_age.sort_by_key(|(_, ts)| *ts);
            let excess = by_age.len() - MAX_QUORUM_CANDIDATES;
            for (k, _) in by_age.into_iter().take(excess) {
                self.candidate_codes.remove(&k);
                self.candidate_sources.remove(&k);
            }
        }
    }

    fn record_suspect_expired(&mut self, code: String) {
        if self.suspect_expired_codes.len() < MAX_SUSPECT_EXPIRED_CODES {
            self.suspect_expired_codes.insert(code);
        }
    }
}

#[derive(Clone)]
pub struct CodeCollector {
    store: Store,
    http: reqwest::Client,
    feed_urls: Vec<String>,
    x_watch: XWatchConfig,
    min_confirmations: usize,
    discord_alert_webhook_url: Option<String>,
    codes_api_key: String,
    state: Arc<Mutex<QuorumState>>,
}

impl CodeCollector {
    pub fn new(
        store: Store,
        http: reqwest::Client,
        feed_urls: Vec<String>,
        x_watch: XWatchConfig,
        min_confirmations: usize,
        discord_alert_webhook_url: Option<String>,
        codes_api_key: String,
    ) -> Self {
        Self {
            store,
            http,
            feed_urls,
            x_watch,
            min_confirmations: min_confirmations.max(1),
            discord_alert_webhook_url,
            codes_api_key,
            state: Arc::new(Mutex::new(QuorumState {
                candidate_sources: HashMap::new(),
                candidate_codes: HashMap::new(),
                suspect_expired_codes: HashSet::new(),
                last_poll_at: None,
                x_user_ids: HashMap::new(),
                syndication_cooldown_until: None,
            })),
        }
    }

    pub async fn last_poll_at(&self) -> Option<DateTime<Utc>> {
        self.state.lock().await.last_poll_at
    }

    /// Drain active codes flagged as potentially expired by non-official sources so
    /// `BotEngine` can actively probe Elementa `/gift/exchange` before pruning them.
    pub async fn take_suspect_expired_codes(&self) -> Vec<String> {
        let mut guard = self.state.lock().await;
        let mut codes: Vec<String> = guard.suspect_expired_codes.drain().collect();
        codes.sort();
        codes
    }

    async fn fetch_watched(&self, url: &str, is_json: bool) -> (Option<String>, Option<SourceWatchState>) {
        let prev = self.store.get_source_watch_state(url).await;
        let mut req = self
            .http
            .get(url)
            .header(USER_AGENT, SCRAPER_UA)
            .timeout(Duration::from_secs(15));
        if let Some(ref p) = prev {
            if let Some(ref etag) = p.etag {
                req = req.header(IF_NONE_MATCH, etag);
            }
            if let Some(ref lm) = p.last_modified {
                req = req.header(IF_MODIFIED_SINCE, lm);
            }
        }

        let now = Utc::now();
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                let err = e.to_string();
                return (
                    None,
                    Some(SourceWatchState {
                        url: url.to_string(),
                        etag: None,
                        last_modified: None,
                        content_hash: None,
                        last_status: None,
                        last_checked_at: Some(now),
                        last_changed_at: None,
                        last_error: Some(err),
                    }),
                );
            }
        };

        let status = resp.status().as_u16();
        let etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let last_mod = resp
            .headers()
            .get(LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .map(String::from);

        if status == 304 {
            return (
                None,
                Some(SourceWatchState {
                    url: url.to_string(),
                    etag,
                    last_modified: last_mod,
                    content_hash: None,
                    last_status: Some(304),
                    last_checked_at: Some(now),
                    last_changed_at: None,
                    last_error: None,
                }),
            );
        }

        if status >= 400 {
            let err = format!("HTTP {status}");
            if prev.as_ref().and_then(|p| p.last_status) != Some(status) {
                tracing::warn!("Watched source returned {err} for {url}; skipping.");
            }
            return (
                None,
                Some(SourceWatchState {
                    url: url.to_string(),
                    etag: None,
                    last_modified: None,
                    content_hash: None,
                    last_status: Some(status),
                    last_checked_at: Some(now),
                    last_changed_at: None,
                    last_error: Some(err),
                }),
            );
        }

        let text = match read_response_text_limited(resp, MAX_SCRAPE_BODY_BYTES).await {
            Ok(t) => t,
            Err(err) => {
                tracing::warn!("Watched source body error for {url}: {err}");
                return (
                    None,
                    Some(SourceWatchState {
                        url: url.to_string(),
                        etag: None,
                        last_modified: None,
                        content_hash: None,
                        last_status: Some(status),
                        last_checked_at: Some(now),
                        last_changed_at: None,
                        last_error: Some(err),
                    }),
                );
            }
        };

        let hash = if is_json {
            stable_json_hash(&text)
        } else {
            stable_html_hash(&text)
        };
        let changed = prev
            .as_ref()
            .and_then(|p| p.content_hash.as_deref())
            .map(|old| old != hash)
            .unwrap_or(true);

        let watch_state = SourceWatchState {
            url: url.to_string(),
            etag,
            last_modified: last_mod,
            content_hash: Some(hash),
            last_status: Some(status),
            last_checked_at: Some(now),
            last_changed_at: if changed { Some(now) } else { None },
            last_error: None,
        };

        if changed {
            (Some(text), Some(watch_state))
        } else {
            drop(text);
            (None, Some(watch_state))
        }
    }

    async fn fetch_official_news(&self) -> (Vec<GiftCode>, Option<SourceWatchState>) {
        let url = format!("{OFFICIAL_NEWS_LIST_URL}?lang=en-us&page=1&size=10");
        let (maybe_text, watch_state) = self.fetch_watched(&url, true).await;
        let Some(text) = maybe_text else {
            return (Vec::new(), watch_state);
        };
        let val = serde_json::from_str::<Value>(&text);
        drop(text);
        let Ok(val) = val else {
            return (Vec::new(), watch_state);
        };
        let Some(items) = val
            .get("data")
            .and_then(|d| d.get("list"))
            .and_then(|l| l.as_array())
        else {
            return (Vec::new(), watch_state);
        };

        let ctx_re = contextual_code_re();
        let code_re = code_tag_re();
        let mut found: HashMap<String, GiftCode> = HashMap::new();

        for item in items.iter().take(5) {
            let id = item
                .get("id")
                .map(|v| v.to_string().trim_matches('"').to_string())
                .unwrap_or_default();
            let title_raw = item.get("title").and_then(|v| v.as_str()).unwrap_or("");
            let title_lower = title_raw.to_ascii_lowercase();
            if id.is_empty()
                || ![
                    "code",
                    "gift",
                    "redeem",
                    "livestream",
                    "program",
                    "launch",
                    "celebration",
                    "letter",
                ]
                .iter()
                .any(|k| title_lower.contains(k))
            {
                continue;
            }
            if let Ok(resp) = self
                .http
                .get(format!("{OFFICIAL_NEWS_DETAIL_URL}?id={id}"))
                .header(USER_AGENT, SCRAPER_UA)
                .timeout(Duration::from_secs(12))
                .send()
                .await
            {
                if let Ok(detail) = resp.json::<Value>().await {
                    let content = detail
                        .get("data")
                        .and_then(|d| d.get("content"))
                        .and_then(|c| c.as_str())
                        .unwrap_or("");
                    let plain = strip_tags_to_text(content);
                    for caps in ctx_re.captures_iter(&plain) {
                        let raw = &caps[1];
                        if is_probable_scraped_code(raw) {
                            if let Some(code) = normalize_gift_code(raw) {
                                found.entry(code.clone()).or_insert(GiftCode {
                                    code,
                                    rewards: String::new(),
                                    source: "official:elementa-news".to_string(),
                                    server_scope: "all".to_string(),
                                    is_active: true,
                                    discovered_at: Utc::now(),
                                    expires_at: None,
                                    verified: true,
                                    ..GiftCode::default()
                                });
                            }
                        }
                    }
                    for caps in code_re.captures_iter(content) {
                        let raw = strip_tags_tight(&caps[1]);
                        if is_probable_scraped_code(&raw) {
                            if let Some(code) = normalize_gift_code(&raw) {
                                found.entry(code.clone()).or_insert(GiftCode {
                                    code,
                                    rewards: String::new(),
                                    source: "official:elementa-news".to_string(),
                                    server_scope: "all".to_string(),
                                    is_active: true,
                                    discovered_at: Utc::now(),
                                    expires_at: None,
                                    verified: true,
                                    ..GiftCode::default()
                                });
                            }
                        }
                    }
                }
            }
        }
        (found.into_values().collect(), watch_state)
    }

    async fn fetch_json_feed(&self, url: &str) -> (Vec<GiftCode>, Option<SourceWatchState>) {
        let (maybe_text, watch_state) = self.fetch_watched(url, true).await;
        let Some(text) = maybe_text else {
            return (Vec::new(), watch_state);
        };
        let val = serde_json::from_str::<Value>(&text);
        drop(text);
        let Ok(val) = val else {
            return (Vec::new(), watch_state);
        };
        let arr = val
            .as_array()
            .cloned()
            .or_else(|| val.get("codes").and_then(|c| c.as_array()).cloned())
            .unwrap_or_default();
        let src = host_source_label(url);
        let mut out = Vec::new();
        for entry in arr {
            if let Some(s) = entry.as_str() {
                if let Some(code) = normalize_gift_code(s) {
                    out.push(GiftCode {
                        code,
                        rewards: String::new(),
                        source: src.clone(),
                        server_scope: "all".to_string(),
                        is_active: true,
                        discovered_at: Utc::now(),
                        expires_at: None,
                        verified: false,
                        ..GiftCode::default()
                    });
                }
            } else if let Some(obj) = entry.as_object() {
                if let Some(raw) = obj.get("code").and_then(|c| c.as_str()) {
                    if let Some(code) = normalize_gift_code(raw) {
                        out.push(GiftCode {
                            code,
                            rewards: obj
                                .get("rewards")
                                .and_then(|r| r.as_str())
                                .unwrap_or("")
                                .to_string(),
                            source: src.clone(),
                            server_scope: obj
                                .get("server_scope")
                                .and_then(|s| s.as_str())
                                .unwrap_or("all")
                                .to_string(),
                            is_active: obj
                                .get("is_active")
                                .and_then(|b| b.as_bool())
                                .unwrap_or(true),
                            discovered_at: Utc::now(),
                            expires_at: None,
                            verified: obj
                                .get("verified")
                                .and_then(|b| b.as_bool())
                                .unwrap_or(false),
                            ..GiftCode::default()
                        });
                    }
                }
            }
        }
        (out, watch_state)
    }

    // --- X (Twitter) 3-Tier Read-Only Fetcher ---

    async fn fetch_x_via_api_v2(&self, handle: &str, token: &str) -> Result<Vec<XTweet>, String> {
        let key = handle.to_ascii_lowercase();
        let cached_id = self.state.lock().await.x_user_ids.get(&key).cloned();
        let user_id = match cached_id {
            Some(id) => id,
            None => {
                let lookup_url = format!("{X_API_BASE_URL}/users/by/username/{handle}");
                let resp = self
                    .http
                    .get(&lookup_url)
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .header(USER_AGENT, SCRAPER_UA)
                    .timeout(Duration::from_secs(12))
                    .send()
                    .await
                    .map_err(|e| format!("X API user lookup failed: {e}"))?;
                let status = resp.status().as_u16();
                if status >= 400 {
                    return Err(format!("X API user lookup HTTP {status}"));
                }
                let val: Value = resp
                    .json()
                    .await
                    .map_err(|e| format!("X API user JSON error: {e}"))?;
                let id = val
                    .get("data")
                    .and_then(|d| d.get("id"))
                    .and_then(|s| s.as_str())
                    .ok_or_else(|| "X API user not found".to_string())?
                    .to_string();
                let mut guard = self.state.lock().await;
                if guard.x_user_ids.len() >= MAX_X_USER_ID_CACHE {
                    guard.x_user_ids.clear();
                }
                guard.x_user_ids.insert(key, id.clone());
                id
            }
        };

        let tweets_url = format!(
            "{X_API_BASE_URL}/users/{user_id}/tweets?max_results=10&exclude=replies,retweets&tweet.fields=created_at,entities,note_tweet"
        );
        let resp = self
            .http
            .get(&tweets_url)
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header(USER_AGENT, SCRAPER_UA)
            .timeout(Duration::from_secs(12))
            .send()
            .await
            .map_err(|e| format!("X API timeline failed: {e}"))?;
        let status = resp.status().as_u16();
        if status >= 400 {
            return Err(format!("X API timeline HTTP {status}"));
        }
        let val: Value = resp
            .json()
            .await
            .map_err(|e| format!("X API timeline JSON error: {e}"))?;

        let mut tweets = Vec::new();
        if let Some(arr) = val.get("data").and_then(|d| d.as_array()) {
            for item in arr {
                let id = item
                    .get("id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let text = item
                    .get("note_tweet")
                    .and_then(|n| n.get("text"))
                    .and_then(|v| v.as_str())
                    .or_else(|| item.get("text").and_then(|v| v.as_str()))
                    .unwrap_or("")
                    .to_string();
                if id.is_empty() || text.is_empty() {
                    continue;
                }
                let mut expanded_urls = Vec::new();
                if let Some(urls) = item
                    .get("entities")
                    .and_then(|e| e.get("urls"))
                    .and_then(|u| u.as_array())
                {
                    for u in urls {
                        if let Some(exp) = u.get("expanded_url").and_then(|s| s.as_str()) {
                            expanded_urls.push(exp.to_string());
                        }
                    }
                }
                tweets.push(XTweet {
                    id,
                    text,
                    expanded_urls,
                    is_rt: false,
                    is_reply: false,
                });
            }
        }
        Ok(tweets)
    }

    async fn fetch_x_via_rss_mirrors(
        &self,
        handle: &str,
        watch_url: &str,
        prev: Option<&SourceWatchState>,
    ) -> Option<Result<(Option<Vec<XTweet>>, Option<SourceWatchState>), String>> {
        if self.x_watch.rss_mirrors.is_empty() {
            return None;
        }
        let now = Utc::now();
        let mut last_err = String::new();

        for mirror in &self.x_watch.rss_mirrors {
            let trimmed = mirror.trim();
            if trimmed.is_empty() {
                continue;
            }
            let rss_url = if trimmed.contains("{handle}") {
                trimmed.replace("{handle}", handle)
            } else {
                format!("{}/{}/rss", trimmed.trim_end_matches('/'), handle)
            };

            let mut req = self
                .http
                .get(&rss_url)
                .header(USER_AGENT, SCRAPER_UA)
                .timeout(Duration::from_secs(12));
            if let Some(p) = prev {
                if let Some(ref etag) = p.etag {
                    req = req.header(IF_NONE_MATCH, etag);
                }
                if let Some(ref lm) = p.last_modified {
                    req = req.header(IF_MODIFIED_SINCE, lm);
                }
            }

            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    last_err = format!("RSS mirror error: {e}");
                    continue;
                }
            };
            let status = resp.status().as_u16();
            let etag = resp
                .headers()
                .get(ETAG)
                .and_then(|v| v.to_str().ok())
                .map(String::from);
            let last_mod = resp
                .headers()
                .get(LAST_MODIFIED)
                .and_then(|v| v.to_str().ok())
                .map(String::from);

            if status == 304 {
                return Some(Ok((
                    None,
                    Some(SourceWatchState {
                        url: watch_url.to_string(),
                        etag,
                        last_modified: last_mod,
                        content_hash: None,
                        last_status: Some(304),
                        last_checked_at: Some(now),
                        last_changed_at: None,
                        last_error: None,
                    }),
                )));
            }

            if status >= 400 {
                last_err = format!("RSS mirror HTTP {status}");
                continue;
            }

            let body = match read_response_text_limited(resp, MAX_SCRAPE_BODY_BYTES).await {
                Ok(b) => b,
                Err(e) => {
                    last_err = format!("RSS mirror read error: {e}");
                    continue;
                }
            };

            // Strict anti-bot trap guard: reject HTML PoW / Cloudflare challenge pages.
            let lower_head = body[..body.len().min(4096)].to_ascii_lowercase();
            let looks_xml = lower_head.contains("<rss")
                || lower_head.contains("<feed")
                || body.contains("<item")
                || body.contains("<entry");
            let looks_trap = lower_head.contains("/.gandalf/")
                || lower_head.contains("just a moment")
                || lower_head.contains("cf-mitigated");
            if !looks_xml || looks_trap {
                last_err = "RSS mirror returned non-RSS/anti-bot HTML".to_string();
                continue;
            }

            let tweets = parse_x_rss_xml(&body);
            drop(body);
            let hash = stable_tweets_hash(&tweets);
            let changed = prev
                .and_then(|p| p.content_hash.as_deref())
                .map(|old| old != hash)
                .unwrap_or(true);
            let watch_state = SourceWatchState {
                url: watch_url.to_string(),
                etag,
                last_modified: last_mod,
                content_hash: Some(hash),
                last_status: Some(status),
                last_checked_at: Some(now),
                last_changed_at: if changed { Some(now) } else { None },
                last_error: None,
            };
            return Some(Ok((if changed { Some(tweets) } else { None }, Some(watch_state))));
        }

        Some(Err(if last_err.is_empty() {
            "All X RSS mirrors failed".to_string()
        } else {
            last_err
        }))
    }

    async fn expand_long_tweet_fxtwitter(&self, handle: &str, tweet: &mut XTweet) {
        let url = format!("{FXTWITTER_API_BASE_URL}/{handle}/status/{}", tweet.id);
        let Ok(resp) = self
            .http
            .get(&url)
            .header(USER_AGENT, SCRAPER_UA)
            .timeout(Duration::from_secs(10))
            .send()
            .await
        else {
            return;
        };
        if !resp.status().is_success() {
            return;
        }
        let Ok(val) = resp.json::<Value>().await else {
            return;
        };
        let Some(tw) = val.get("tweet") else {
            return;
        };
        if let Some(full) = tw.get("text").and_then(|v| v.as_str()) {
            if full.len() > tweet.text.len() {
                tweet.text = full.to_string();
            }
        }
        if let Some(facets) = tw
            .get("raw_text")
            .and_then(|r| r.get("facets"))
            .and_then(|f| f.as_array())
        {
            for facet in facets {
                if let Some(rep) = facet.get("replacement").and_then(|s| s.as_str()) {
                    if rep.starts_with("http") && !tweet.expanded_urls.iter().any(|u| u == rep) {
                        tweet.expanded_urls.push(rep.to_string());
                    }
                }
            }
        }
    }

    async fn fetch_x_via_syndication(
        &self,
        handle: &str,
        watch_url: &str,
        prev: Option<&SourceWatchState>,
    ) -> Result<
        (Option<Vec<XTweet>>, Option<SourceWatchState>),
        Box<(String, Option<SourceWatchState>)>,
    > {
        let now = Utc::now();
        {
            let guard = self.state.lock().await;
            if let Some(until) = guard.syndication_cooldown_until {
                if now < until {
                    let secs = (until - now).num_seconds().max(1);
                    return Err(Box::new((
                        format!("X syndication rate-limit cooldown ({secs}s left)"),
                        None,
                    )));
                }
            }
        }

        let syn_url = format!("{X_SYNDICATION_BASE_URL}/{handle}");
        let resp = self
            .http
            .get(&syn_url)
            .header(USER_AGENT, SCRAPER_UA)
            .header(ACCEPT, "text/html,application/xhtml+xml,*/*;q=0.8")
            .timeout(Duration::from_secs(15))
            .send()
            .await
            .map_err(|e| Box::new((format!("X syndication request failed: {e}"), None)))?;

        let status = resp.status().as_u16();
        let rl_remaining = resp
            .headers()
            .get("x-rate-limit-remaining")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u32>().ok());
        let rl_reset = resp
            .headers()
            .get("x-rate-limit-reset")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<i64>().ok())
            .and_then(|ts| Utc.timestamp_opt(ts, 0).single());

        if status == 429 || rl_remaining == Some(0) {
            let fallback_until = now + chrono::Duration::seconds(120);
            let until = rl_reset
                .map(|r| {
                    r.clamp(
                        now + chrono::Duration::seconds(60),
                        now + chrono::Duration::seconds(900),
                    )
                })
                .unwrap_or(fallback_until);
            self.state.lock().await.syndication_cooldown_until = Some(until);
            if status == 429 {
                let err = "HTTP 429 (X syndication rate limit)".to_string();
                let ws = SourceWatchState {
                    url: watch_url.to_string(),
                    etag: None,
                    last_modified: None,
                    content_hash: None,
                    last_status: Some(429),
                    last_checked_at: Some(now),
                    last_changed_at: None,
                    last_error: Some(err.clone()),
                };
                return Err(Box::new((err, Some(ws))));
            }
        }

        if status >= 400 {
            let err = format!("HTTP {status}");
            let ws = SourceWatchState {
                url: watch_url.to_string(),
                etag: None,
                last_modified: None,
                content_hash: None,
                last_status: Some(status),
                last_checked_at: Some(now),
                last_changed_at: None,
                last_error: Some(err.clone()),
            };
            return Err(Box::new((err, Some(ws))));
        }

        let html = read_response_text_limited(resp, MAX_SCRAPE_BODY_BYTES)
            .await
            .map_err(|e| {
                let err = format!("X syndication body read failed: {e}");
                let ws = SourceWatchState {
                    url: watch_url.to_string(),
                    etag: None,
                    last_modified: None,
                    content_hash: None,
                    last_status: Some(status),
                    last_checked_at: Some(now),
                    last_changed_at: None,
                    last_error: Some(err.clone()),
                };
                Box::new((err, Some(ws)))
            })?;
        let parsed = parse_syndication_html(&html);
        drop(html);
        let (has_results, mut tweets) = parsed.map_err(|e| Box::new((e, None)))?;

        if !has_results || tweets.is_empty() {
            let note = "No public timeline entries (handle missing, private, or empty)".to_string();
            let ws = SourceWatchState {
                url: watch_url.to_string(),
                etag: None,
                last_modified: None,
                content_hash: None,
                last_status: Some(status),
                last_checked_at: Some(now),
                last_changed_at: None,
                last_error: Some(note),
            };
            return Ok((None, Some(ws)));
        }

        // Tier 3b: expand up to 3 truncated code/gift Note Tweets via api.fxtwitter.com
        let mut expanded_count = 0usize;
        for tw in &mut tweets {
            if expanded_count >= 3 {
                break;
            }
            if should_expand_long_tweet(tw) {
                self.expand_long_tweet_fxtwitter(handle, tw).await;
                expanded_count += 1;
            }
        }

        let hash = stable_tweets_hash(&tweets);
        let changed = prev
            .and_then(|p| p.content_hash.as_deref())
            .map(|old| old != hash)
            .unwrap_or(true);
        let ws = SourceWatchState {
            url: watch_url.to_string(),
            etag: None,
            last_modified: None,
            content_hash: Some(hash),
            last_status: Some(status),
            last_checked_at: Some(now),
            last_changed_at: if changed { Some(now) } else { None },
            last_error: None,
        };

        Ok((if changed { Some(tweets) } else { None }, Some(ws)))
    }

    async fn fetch_x_handle(&self, handle: &str) -> (Vec<GiftCode>, Option<SourceWatchState>) {
        let watch_url = format!("https://x.com/{handle}");
        let prev = self.store.get_source_watch_state(&watch_url).await;
        let now = Utc::now();

        // Tier 1: Official X API v2 (when X_BEARER_TOKEN is configured)
        if let Some(ref token) = self.x_watch.bearer_token {
            match self.fetch_x_via_api_v2(handle, token).await {
                Ok(tweets) => {
                    let hash = stable_tweets_hash(&tweets);
                    let changed = prev
                        .as_ref()
                        .and_then(|p| p.content_hash.as_deref())
                        .map(|old| old != hash)
                        .unwrap_or(true);
                    let ws = SourceWatchState {
                        url: watch_url.clone(),
                        etag: None,
                        last_modified: None,
                        content_hash: Some(hash),
                        last_status: Some(200),
                        last_checked_at: Some(now),
                        last_changed_at: if changed { Some(now) } else { None },
                        last_error: None,
                    };
                    if !changed {
                        return (Vec::new(), Some(ws));
                    }
                    let codes = tweets
                        .iter()
                        .flat_map(|t| parse_x_tweet_codes(t, handle))
                        .collect();
                    return (codes, Some(ws));
                }
                Err(err) => {
                    tracing::warn!("X API v2 failed for @{handle} ({err}); trying fallback.");
                }
            }
        }

        // Tier 2: Custom user-configured RSS mirrors (when X_RSS_MIRRORS is configured)
        if let Some(rss_outcome) = self
            .fetch_x_via_rss_mirrors(handle, &watch_url, prev.as_ref())
            .await
        {
            match rss_outcome {
                Ok((Some(tweets), ws)) => {
                    let codes = tweets
                        .iter()
                        .flat_map(|t| parse_x_tweet_codes(t, handle))
                        .collect();
                    return (codes, ws);
                }
                Ok((None, ws)) => return (Vec::new(), ws),
                Err(err) => {
                    tracing::warn!(
                        "X RSS mirror fallback failed for @{handle} ({err}); trying syndication."
                    );
                }
            }
        }

        // Tier 3: Default zero-config unauthenticated X syndication + FxTwitter long-tweet expander
        match self
            .fetch_x_via_syndication(handle, &watch_url, prev.as_ref())
            .await
        {
            Ok((Some(tweets), ws)) => {
                let codes = tweets
                    .iter()
                    .flat_map(|t| parse_x_tweet_codes(t, handle))
                    .collect();
                (codes, ws)
            }
            Ok((None, ws)) => (Vec::new(), ws),
            Err(boxed) => {
                let (err, maybe_ws) = *boxed;
                if prev.as_ref().and_then(|p| p.last_error.as_deref()) != Some(err.as_str()) {
                    tracing::warn!("X source @{handle} skipped: {err}");
                }
                let ws = maybe_ws.unwrap_or(SourceWatchState {
                    url: watch_url,
                    etag: None,
                    last_modified: None,
                    content_hash: None,
                    last_status: None,
                    last_checked_at: Some(now),
                    last_changed_at: None,
                    last_error: Some(err),
                });
                (Vec::new(), Some(ws))
            }
        }
    }

    async fn apply_collected_items(&self, raw_items: Vec<GiftCode>) -> Vec<GiftCode> {
        let now = Utc::now();
        let mut merged: HashMap<String, GiftCode> = HashMap::new();
        let mut active_sources: HashMap<String, HashSet<String>> = HashMap::new();
        let mut expired_sources: HashMap<String, HashSet<String>> = HashMap::new();
        let mut authoritative_expired: HashSet<String> = HashSet::new();
        let mut cycle_trusted: HashSet<String> = HashSet::new();

        for mut item in raw_items {
            let Some(code) = normalize_gift_code(&item.code) else {
                continue;
            };
            item.code = code.clone();

            // Hard time deadline is always immediately authoritative.
            if item.expires_at.is_some_and(|exp| exp <= now) {
                item.is_active = false;
                authoritative_expired.insert(code.clone());
            }

            let src_key = item.source.to_ascii_lowercase();
            if is_directly_trusted(&item) {
                cycle_trusted.insert(code.clone());
            }
            if !item.is_active && is_official_expiry_source(&src_key) {
                authoritative_expired.insert(code.clone());
            }

            if item.is_active {
                active_sources
                    .entry(code.clone())
                    .or_default()
                    .insert(src_key);
            } else {
                expired_sources
                    .entry(code.clone())
                    .or_default()
                    .insert(src_key);
            }

            merged
                .entry(code)
                .and_modify(|e| {
                    if item.rewards.len() > e.rewards.len() {
                        e.rewards = item.rewards.clone();
                    }
                    if (!item.is_active && is_official_expiry_source(&item.source.to_ascii_lowercase()))
                        || (!e.is_active && is_official_expiry_source(&e.source.to_ascii_lowercase()))
                    {
                        e.is_active = false;
                    }
                    if item.verified {
                        e.verified = true;
                    }
                    if e.expires_at.is_none() {
                        e.expires_at = item.expires_at;
                    }
                    if e.expired_reason.is_none() && item.expired_reason.is_some() {
                        e.expired_reason = item.expired_reason.clone();
                    }
                })
                .or_insert(item);
        }

        let mut newly_discovered = Vec::new();
        let mut qstate = self.state.lock().await;

        for (code_key, mut candidate) in merged {
            let existing = self.store.get_code(&code_key).await;
            let currently_active = existing.as_ref().is_some_and(|e| e.is_active);
            let act_cnt = active_sources.get(&code_key).map_or(0, HashSet::len);
            let exp_cnt = expired_sources.get(&code_key).map_or(0, HashSet::len);
            let auth_exp = authoritative_expired.contains(&code_key);

            match evaluate_expiry_policy(currently_active, act_cnt, exp_cnt, auth_exp) {
                ExpiryDecision::PruneImmediately => {
                    candidate.is_active = false;
                    qstate.candidate_sources.remove(&code_key);
                    qstate.candidate_codes.remove(&code_key);
                    qstate.suspect_expired_codes.remove(&code_key);

                    let reason = candidate.expired_reason.clone().unwrap_or_else(|| {
                        if candidate.expires_at.is_some_and(|exp| exp <= now) {
                            "Past expires_at deadline".to_string()
                        } else if exp_cnt >= 2 {
                            "Marked expired by 2+ watched sources".to_string()
                        } else {
                            "Marked expired by watched source".to_string()
                        }
                    });
                    if currently_active {
                        let _ = self
                            .store
                            .mark_code_expired_with_reason(&code_key, &reason)
                            .await;
                        tracing::info!("Auto-pruned expired code '{code_key}': {reason}");
                    } else if existing.is_none() {
                        candidate.expired_reason = Some(reason);
                        let _ = self.store.upsert_code(candidate, false).await;
                    }
                    continue;
                }
                ExpiryDecision::SuspectExpired => {
                    // Do NOT drop an already-active code on a single non-official blog claim.
                    // Queue it so BotEngine probes Elementa /gift/exchange before removing it.
                    qstate.record_suspect_expired(code_key.clone());
                    tracing::info!(
                        "Flagged active code '{}' as suspect-expired (exp_sources={}, act_sources={}); awaiting Elementa verification.",
                        code_key,
                        exp_cnt,
                        act_cnt
                    );
                    continue;
                }
                ExpiryDecision::KeepActive => {
                    candidate.is_active = true;
                }
            }

            if !cycle_trusted.contains(&code_key) && self.min_confirmations > 1 {
                let q = &mut *qstate;
                let seen = q.candidate_sources.entry(code_key.clone()).or_default();
                if let Some(srcs) = active_sources.get(&code_key) {
                    seen.extend(srcs.iter().cloned());
                }
                if let Some(prev_cand) = q.candidate_codes.get(&code_key) {
                    if prev_cand.rewards.len() > candidate.rewards.len() {
                        candidate.rewards = prev_cand.rewards.clone();
                    }
                    // Preserve original discovery time so perpetually unconfirmed noise ages out at 48h.
                    if prev_cand.discovered_at < candidate.discovered_at {
                        candidate.discovered_at = prev_cand.discovered_at;
                    }
                }
                q.candidate_codes
                    .insert(code_key.clone(), candidate.clone());

                if seen.len() < self.min_confirmations {
                    tracing::info!(
                        "Holding unconfirmed code '{}' ({}/{} sources).",
                        code_key,
                        seen.len(),
                        self.min_confirmations
                    );
                    continue;
                }
                let mut hosts: Vec<String> = seen
                    .iter()
                    .map(|s| s.trim_start_matches("web:").to_string())
                    .collect();
                hosts.sort();
                hosts.truncate(3);
                candidate.verified = true;
                candidate.source = format!("multi:{}", hosts.join("+"));
                q.candidate_sources.remove(&code_key);
                q.candidate_codes.remove(&code_key);
            }

            // Never reactivate an already-expired code from a stale blog (reactivate = false).
            if let Ok((persisted, created)) =
                self.store.upsert_code(candidate.clone(), false).await
            {
                let not_expired = persisted.expires_at.map(|e| e > now).unwrap_or(true);
                if created && persisted.is_active && not_expired {
                    newly_discovered.push(persisted);
                }
            }
        }

        qstate.prune_candidates(now);
        qstate.last_poll_at = Some(Utc::now());
        drop(qstate);
        newly_discovered
    }

    pub async fn collect(&self) -> Vec<GiftCode> {
        // 1. Prune any active codes past their expires_at deadline before scraping.
        if let Ok(pruned) = self.store.prune_time_expired_codes().await {
            if !pruned.is_empty() {
                tracing::info!(
                    "Auto-pruned {} time-expired gift code(s): {}",
                    pruned.len(),
                    pruned.join(", ")
                );
            }
        }

        let mut raw_items = default_seed_codes();

        let custom = self.store.list_custom_sources(true).await;
        let mut web_urls: Vec<String> = DEFAULT_SCRAPER_URLS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let mut json_urls: Vec<String> = self.feed_urls.clone();
        let mut x_handles: Vec<String> = Vec::new();
        let mut seen_x: HashSet<String> = HashSet::new();

        for h in &self.x_watch.handles {
            if let Some(norm) = normalize_x_handle(h) {
                if seen_x.insert(norm.to_ascii_lowercase()) {
                    x_handles.push(norm);
                }
            }
        }

        for c in custom {
            if c.kind.eq_ignore_ascii_case("json") {
                if !json_urls.contains(&c.url) {
                    json_urls.push(c.url);
                }
            } else if c.kind.eq_ignore_ascii_case("x") {
                if let Some(norm) = normalize_x_handle(&c.url) {
                    if seen_x.insert(norm.to_ascii_lowercase()) {
                        x_handles.push(norm);
                    }
                }
            } else if !web_urls.contains(&c.url) {
                web_urls.push(c.url);
            }
        }

        // Fetch official news, web trackers, JSON feeds, and X handles concurrently.
        let news_fut = self.fetch_official_news();
        let web_futs = web_urls.iter().map(|u| async move {
            let (maybe_html, ws) = self.fetch_watched(u, false).await;
            let codes = match maybe_html {
                Some(html) => {
                    let parsed = parse_html_codes(&html, u);
                    drop(html);
                    parsed
                }
                None => Vec::new(),
            };
            (codes, ws)
        });
        let json_futs = json_urls.iter().map(|u| self.fetch_json_feed(u));
        let x_futs = x_handles.iter().map(|h| self.fetch_x_handle(h));

        let ((news_codes, news_ws), web_res, json_res, x_res) = futures_util::future::join4(
            news_fut,
            futures_util::future::join_all(web_futs),
            futures_util::future::join_all(json_futs),
            futures_util::future::join_all(x_futs),
        )
        .await;

        let mut watch_batch: Vec<SourceWatchState> = Vec::new();
        raw_items.extend(news_codes);
        if let Some(ws) = news_ws {
            watch_batch.push(ws);
        }
        for (codes, ws) in web_res {
            raw_items.extend(codes);
            if let Some(s) = ws {
                watch_batch.push(s);
            }
        }
        for (codes, ws) in json_res {
            raw_items.extend(codes);
            if let Some(s) = ws {
                watch_batch.push(s);
            }
        }
        for (codes, ws) in x_res {
            raw_items.extend(codes);
            if let Some(s) = ws {
                watch_batch.push(s);
            }
        }

        // Persist all watched source states in ONE atomic disk write per poll cycle.
        if !watch_batch.is_empty() {
            let _ = self.store.upsert_source_watch_states_batch(watch_batch).await;
        }

        let newly_discovered = self.apply_collected_items(raw_items).await;
        if !newly_discovered.is_empty() {
            self.dispatch_webhooks(&newly_discovered).await;
        }
        newly_discovered
    }

    pub async fn dispatch_webhooks(&self, codes: &[GiftCode]) {
        if codes.is_empty() {
            return;
        }
        let mut subs = self.store.list_webhooks(true).await;
        if let Some(ref url) = self.discord_alert_webhook_url {
            if !subs.iter().any(|s| s.url == *url) {
                subs.push(crate::models::WebhookSubscription {
                    id: 0,
                    url: url.clone(),
                    secret: None,
                    kind: "discord".to_string(),
                    enabled: true,
                    created_at: Utc::now(),
                });
            }
        }
        for sub in subs {
            if sub.kind == "discord" {
                let desc = codes
                    .iter()
                    .map(|c| {
                        format!(
                            "🎁 **`{}`** — {} ([Redeem]({}?code={}))",
                            c.code,
                            if c.rewards.is_empty() {
                                "In-game rewards"
                            } else {
                                &c.rewards
                            },
                            GIFT_PORTAL_URL,
                            c.code
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");
                let payload = json!({
                    "embeds": [{
                        "title": "New Silver Palace Gift Code(s)!",
                        "description": desc,
                        "color": 0x7C93C3,
                        "timestamp": Utc::now().to_rfc3339(),
                    }]
                });
                let _ = self
                    .http
                    .post(&sub.url)
                    .json(&payload)
                    .timeout(Duration::from_secs(10))
                    .send()
                    .await;
            } else {
                let body = serde_json::to_vec(&json!({
                    "event": "codes.discovered",
                    "portal_url": GIFT_PORTAL_URL,
                    "codes": codes,
                }))
                .unwrap_or_default();
                let mut req = self
                    .http
                    .post(&sub.url)
                    .header("Content-Type", "application/json")
                    .header("X-SP-Event", "codes.discovered")
                    .body(body.clone())
                    .timeout(Duration::from_secs(10));
                let secret = sub
                    .secret
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        (!self.codes_api_key.is_empty()).then_some(self.codes_api_key.as_str())
                    });
                if let Some(sec) = secret {
                    req = req.header("X-SP-Signature", compute_hmac_signature(&body, sec));
                }
                let _ = req.send().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Locale;

    #[test]
    fn denylist_is_sorted_for_binary_search() {
        for pair in DENYLIST.windows(2) {
            assert!(
                pair[0] < pair[1],
                "DENYLIST not strictly sorted: {} >= {}",
                pair[0],
                pair[1]
            );
        }
    }

    #[test]
    fn parse_prydwen_code_cards() {
        let html = r#"
        <html><body>
          <script>var nonce = "abc123";</script>
          <article class="code-card featured" data-code="sp1214" data-state="active" data-expires-at="">
            <div class="code-rewards">Ounces &times; 20,000 &amp; Gold Bookmark &times; 2</div>
          </article>
          <article class="code-card" data-code="SILVERPALACE1214" data-state="expired" data-expires-at="2026-12-21T15:59:00Z">
            <p class="code-rewards">Reactor Crystal &times; 1,600</p>
          </article>
          <article class="code-card" data-code="MANUALEXP9" data-state="active" data-manually-expired="true">
            <p class="code-rewards">Expired manually</p>
          </article>
        </body></html>
        "#;

        let codes = parse_html_codes(html, "https://www.prydwen.gg/silver-palace/codes");
        assert_eq!(codes.len(), 3);
        let map: HashMap<_, _> = codes.into_iter().map(|c| (c.code.clone(), c)).collect();

        let active = &map["SP1214"];
        assert!(active.is_active);
        assert_eq!(active.source, "web:prydwen.gg");
        assert_eq!(active.rewards, "Ounces × 20,000 & Gold Bookmark × 2");

        let expired = &map["SILVERPALACE1214"];
        assert!(!expired.is_active);
        assert!(expired.verified);
        assert!(expired.expires_at.is_some());
        assert_eq!(expired.rewards, "Reactor Crystal × 1,600");

        let manual_exp = &map["MANUALEXP9"];
        assert!(!manual_exp.is_active);
    }

    #[test]
    fn parse_silverpalacetracker_cards() {
        let html = r#"
        <html><body>
          <article class="code-card">
            <p class="code-card__code">SP1214</p>
            <span class="code-card__status code-card__status--active">Active</span>
            <ul class="code-card__rewards">
              <li class="code-reward"><span>Ounces</span><span>&times;20,000</span></li>
              <li class="code-reward"><span>Gold Bookmark</span><span>&times;2</span></li>
            </ul>
          </article>
          <article class="code-card code-card--expired">
            <p class="code-card__code">SILVERPALACE1214</p>
            <span class="code-card__status code-card__status--expired">Expired</span>
          </article>
        </body></html>
        "#;

        let codes = parse_html_codes(html, SILVERPALACETRACKER_CODES_URL);
        let map: HashMap<_, _> = codes.into_iter().map(|c| (c.code.clone(), c)).collect();
        assert_eq!(map.len(), 2);
        assert!(map["SP1214"].is_active);
        assert_eq!(map["SP1214"].rewards, "Ounces ×20,000, Gold Bookmark ×2");
        assert!(!map["SILVERPALACE1214"].is_active);
        assert!(map["SILVERPALACE1214"].verified);
    }

    #[test]
    fn parse_pocketgamer_radiotimes_and_gamesradar_headings() {
        let html = r#"
        <html><body>
          <nav><ul><li><strong>REVIEWS</strong></li><li><strong>DISCORD</strong></li></ul></nav>
          <h1>Silver Palace codes</h1>
          <h2>All Silver Palace codes</h2>
          <p><strong>Currently no expired codes!</strong></p>
          <ul>
            <li><strong>SP1214</strong> (New!) &ndash; 20,000 Ounce &amp; 2 Gold Bookmark</li>
            <li><strong>SILVERGIFT</strong> - 20,000 Ounce</li>
            <li><strong>DISCORD</strong> - denylisted word</li>
            <li><strong>123456</strong> - digits only</li>
            <li><strong>AAAA</strong> - repeated chars</li>
          </ul>
          <h3>Expired Silver Palace codes</h3>
          <ul>
            <li><del>JPOOH</del><strong> </strong>&ndash; 20,000 Ounce</li>
            <li><strong>OLDLAUNCH1</strong> &mdash; Old launch gift</li>
          </ul>
          <footer><ul><li><strong>PRIVACY</strong> - Footer link</li></ul></footer>
        </body></html>
        "#;

        let codes = parse_html_codes(html, GAMESRADAR_CODES_URL);
        let map: HashMap<_, _> = codes.into_iter().map(|c| (c.code.clone(), c)).collect();

        assert_eq!(
            map.len(),
            4,
            "unexpected parsed set: {:?}",
            map.keys().collect::<Vec<_>>()
        );
        assert!(map["SP1214"].is_active);
        assert_eq!(map["SP1214"].rewards, "20,000 Ounce & 2 Gold Bookmark");
        assert!(map["SILVERGIFT"].is_active);
        assert!(!map["JPOOH"].is_active);
        assert!(!map["OLDLAUNCH1"].is_active);
        assert!(!map.contains_key("DISCORD"));
        assert!(!map.contains_key("REVIEWS"));
        assert!(!map.contains_key("PRIVACY"));
    }

    #[test]
    fn false_positive_denylist_filters_noise() {
        assert!(!is_probable_scraped_code("DISCORD"));
        assert!(!is_probable_scraped_code("REDEEM"));
        assert!(!is_probable_scraped_code("SILVER"));
        assert!(!is_probable_scraped_code("SILVERNIA"));
        assert!(!is_probable_scraped_code("GIVEAWAY"));
        assert!(!is_probable_scraped_code("20261225"));
        assert!(!is_probable_scraped_code("XXXX"));
        assert!(!is_probable_scraped_code("TEST"));
        assert!(!is_probable_scraped_code("ABCD"));
        assert!(is_probable_scraped_code("SP1214"));
        assert!(is_probable_scraped_code("SP777"));
        assert!(is_probable_scraped_code("JPOOH"));
        assert!(is_probable_scraped_code("SILVERGIFT"));
        assert!(is_probable_scraped_code("5A5VAMGNBAV3"));
    }

    #[test]
    fn stable_html_hash_ignores_script_nonces_and_detects_changes() {
        let v1 = r#"
        <html>
          <head><style>.a { color: red; }</style></head>
          <body>
            <!-- render-id: 11111 -->
            <script>window.__NONCE = "aaa-111";</script>
            <svg viewBox="0 0 10 10"><path d="M0 0"/></svg>
            <nav><a>Home 111</a></nav>
            <main><ul><li><strong>SP1214</strong> &ndash; 20,000 Ounce</li></ul></main>
            <footer>Copyright 2026-01</footer>
          </body>
        </html>
        "#;
        let v1_new_nonce = r#"
        <html>
          <head><style>.a { color: blue; }</style></head>
          <body>
            <!-- render-id: 99999 -->
            <script>window.__NONCE = "zzz-999";</script>
            <svg viewBox="0 0 24 24"><circle r="5"/></svg>
            <nav><a>Home 999</a></nav>
            <main><ul><li><strong>SP1214</strong> – 20,000 Ounce</li></ul></main>
            <footer>Copyright 2026-12</footer>
          </body>
        </html>
        "#;
        let v2_new_code = r#"
        <html>
          <body>
            <main>
              <ul>
                <li><strong>SP1214</strong> – 20,000 Ounce</li>
                <li><strong>NEWCODE2026</strong> – 300 Crystals</li>
              </ul>
            </main>
          </body>
        </html>
        "#;

        assert_eq!(stable_html_hash(v1), stable_html_hash(v1_new_nonce));
        assert_ne!(stable_html_hash(v1), stable_html_hash(v2_new_code));

        let card_active =
            r#"<article class="code-card" data-code="SP1214" data-state="active"><p>Same</p></article>"#;
        let card_expired =
            r#"<article class="code-card" data-code="SP1214" data-state="expired"><p>Same</p></article>"#;
        assert_ne!(
            stable_html_hash(card_active),
            stable_html_hash(card_expired)
        );
    }

    #[test]
    fn stable_json_hash_ignores_nested_server_time() {
        let j1 = r#"{"code":0,"data":{"list":[{"id":"1"}],"server_time":1798198843}}"#;
        let j2 = r#"{"code":0,"data":{"list":[{"id":"1"}],"server_time":1798199999}}"#;
        let j3 = r#"{"code":0,"data":{"list":[{"id":"2"}],"server_time":1798199999}}"#;
        assert_eq!(stable_json_hash(j1), stable_json_hash(j2));
        assert_ne!(stable_json_hash(j1), stable_json_hash(j3));
    }

    #[test]
    fn x_tweet_and_rss_parsing_extracts_codes_urls_and_expiry_without_false_positives() {
        let rss_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
        <rss version="2.0"><channel>
          <item>
            <guid>2136310980712014013</guid>
            <title>New Silver Palace Livestream Codes!</title>
            <description><![CDATA[
              @SilverPalace_EN #SilverPalace #XmasInSilvernia
              <p>Redeem directly: https://silverpalace.elementagames.com/special/gift/?code=STREAM999</p>
              <p>Gift code: SPNEW2027</p>
              <p>- LIVECRYSTAL1 - 300 Reactor Crystals</p>
              <p>Valid from now until 2027/01/15 23:59 (UTC+8) https://t.co/AbCdEf999</p>
            ]]></description>
          </item>
          <item>
            <guid>2136310980712014099</guid>
            <title>Winner Announcement #SilverPalaceLaunch</title>
            <description><![CDATA[
              Congratulations to our @Detective winners in Silvernia! Check your inbox for prizes.
              Code: check our website soon https://t.co/FakeToken99
            ]]></description>
          </item>
        </channel></rss>"#;

        let tweets = parse_x_rss_xml(rss_xml);
        assert_eq!(tweets.len(), 2);

        let mut all_codes: HashMap<String, GiftCode> = HashMap::new();
        for tw in &tweets {
            for c in parse_x_tweet_codes(tw, "silverpalaceEN") {
                all_codes.insert(c.code.clone(), c);
            }
        }

        assert_eq!(
            all_codes.len(),
            3,
            "unexpected X codes: {:?}",
            all_codes.keys().collect::<Vec<_>>()
        );
        assert!(all_codes.contains_key("STREAM999"));
        assert!(all_codes.contains_key("SPNEW2027"));
        assert!(all_codes.contains_key("LIVECRYSTAL1"));
        assert_eq!(all_codes["LIVECRYSTAL1"].rewards, "300 Reactor Crystals");
        assert!(!all_codes.contains_key("XMASINSILVERNIA"));
        assert!(!all_codes.contains_key("ABCDEF999"));
        assert!(!all_codes.contains_key("FAKETOKEN99"));
        assert!(!all_codes.contains_key("CHECK"));

        // Verify UTC+8 -> UTC conversion: 2027/01/15 23:59 (UTC+8) == 2027-01-15T15:59:00Z
        let expected_exp = Utc.with_ymd_and_hms(2027, 1, 15, 15, 59, 0).single();
        assert_eq!(all_codes["STREAM999"].expires_at, expected_exp);

        // Multi-game creator (@Scyrptor): WuWa code ignored, Silver Palace code extracted!
        let wuwa_tw = XTweet {
            id: "1".to_string(),
            text: "WuWa Livestream Gift Code: WUTHERING999 - 100 Astrite".to_string(),
            expanded_urls: Vec::new(),
            is_reply: false,
            is_rt: false,
        };
        assert!(parse_x_tweet_codes(&wuwa_tw, "Scyrptor").is_empty());

        let sp_tw = XTweet {
            id: "2".to_string(),
            text: "New #SilverPalace Gift Code: SPWIN2027".to_string(),
            expanded_urls: Vec::new(),
            is_reply: false,
            is_rt: false,
        };
        let sp_codes = parse_x_tweet_codes(&sp_tw, "Scyrptor");
        assert_eq!(sp_codes.len(), 1);
        assert_eq!(sp_codes[0].code, "SPWIN2027");
    }

    #[test]
    fn expired_code_verified_policy_protects_active_codes_and_blocks_dead_imports() {
        // Pure policy matrix
        assert_eq!(
            evaluate_expiry_policy(true, 1, 1, true),
            ExpiryDecision::PruneImmediately
        );
        assert_eq!(
            evaluate_expiry_policy(true, 0, 2, false),
            ExpiryDecision::PruneImmediately
        );
        assert_eq!(
            evaluate_expiry_policy(true, 0, 1, false),
            ExpiryDecision::SuspectExpired
        );
        assert_eq!(
            evaluate_expiry_policy(true, 1, 1, false),
            ExpiryDecision::SuspectExpired
        );
        assert_eq!(
            evaluate_expiry_policy(true, 1, 2, false),
            ExpiryDecision::SuspectExpired
        );
        // Brand-new dead code from a single blog's Expired section never imports as active
        assert_eq!(
            evaluate_expiry_policy(false, 0, 1, false),
            ExpiryDecision::PruneImmediately
        );

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let tmp_path = std::env::temp_dir().join(format!(
                "sp_collector_exp_test_{}.json",
                crate::crypto::generate_session_token()
            ));
            let store = Store::open(&tmp_path, Locale::Vi).await.unwrap();

            // Seed two initially active codes in store.
            for code_name in ["ACTIVEONEBLOG", "ACTIVETWOBLOG", "DEADLINEPAST1"] {
                store
                    .upsert_code(
                        GiftCode {
                            code: code_name.to_string(),
                            rewards: "Ounces x20,000".to_string(),
                            source: "multi:a+b".to_string(),
                            is_active: true,
                            verified: true,
                            ..GiftCode::default()
                        },
                        true,
                    )
                    .await
                    .unwrap();
            }

            let _ = rustls::crypto::CryptoProvider::install_default(rustls_rustcrypto::provider());
            let http = reqwest::Client::builder().build().unwrap();
            let collector = CodeCollector::new(
                store.clone(),
                http,
                Vec::new(),
                XWatchConfig {
                    handles: Vec::new(),
                    rss_mirrors: Vec::new(),
                    bearer_token: None,
                },
                2,
                None,
                String::new(),
            );

            // Cycle 1:
            // - ACTIVEONEBLOG flagged expired by ONLY 1 blog -> stays active & queued in suspect_expired_codes
            // - ACTIVETWOBLOG flagged expired by 2 independent blogs (0 active) -> pruned immediately
            // - DEADLINEPAST1 has expires_at <= now -> pruned immediately
            // - BRANDNEWDEAD1 is NOT in store and listed under Expired on 1 blog -> stored inactive, never active
            let past_dt = Utc::now() - chrono::Duration::hours(2);
            let batch = vec![
                GiftCode {
                    code: "ACTIVEONEBLOG".to_string(),
                    source: "web:gamesradar.com".to_string(),
                    is_active: false,
                    ..GiftCode::default()
                },
                GiftCode {
                    code: "ACTIVETWOBLOG".to_string(),
                    source: "web:gamesradar.com".to_string(),
                    is_active: false,
                    ..GiftCode::default()
                },
                GiftCode {
                    code: "ACTIVETWOBLOG".to_string(),
                    source: "web:silverpalacetracker.com".to_string(),
                    is_active: false,
                    ..GiftCode::default()
                },
                GiftCode {
                    code: "DEADLINEPAST1".to_string(),
                    source: "web:pocketgamer.com".to_string(),
                    is_active: true,
                    expires_at: Some(past_dt),
                    ..GiftCode::default()
                },
                GiftCode {
                    code: "BRANDNEWDEAD1".to_string(),
                    source: "web:gamesradar.com".to_string(),
                    is_active: false,
                    ..GiftCode::default()
                },
            ];
            let newly = collector.apply_collected_items(batch).await;
            assert!(newly.is_empty());

            // 1 blog alone did NOT kill ACTIVEONEBLOG; it queued it for Elementa probing
            let one_blog = store.get_code("ACTIVEONEBLOG").await.unwrap();
            assert!(one_blog.is_active);
            let suspects = collector.take_suspect_expired_codes().await;
            assert_eq!(suspects, vec!["ACTIVEONEBLOG".to_string()]);
            // Drained on take
            assert!(collector.take_suspect_expired_codes().await.is_empty());

            // 2 blogs (0 active) pruned ACTIVETWOBLOG immediately
            let two_blog = store.get_code("ACTIVETWOBLOG").await.unwrap();
            assert!(!two_blog.is_active);
            assert_eq!(
                two_blog.expired_reason.as_deref(),
                Some("Marked expired by 2+ watched sources")
            );

            // Hard expires_at <= now pruned DEADLINEPAST1 immediately
            let past_row = store.get_code("DEADLINEPAST1").await.unwrap();
            assert!(!past_row.is_active);
            assert_eq!(
                past_row.expired_reason.as_deref(),
                Some("Past expires_at deadline")
            );

            // Brand-new dead code from 1 blog was persisted as inactive (never active)
            let new_dead = store.get_code("BRANDNEWDEAD1").await.unwrap();
            assert!(!new_dead.is_active);

            // Cycle 2: stale blog alone MUST NOT reactivate an already-expired code
            let stale_batch = vec![GiftCode {
                code: "ACTIVETWOBLOG".to_string(),
                source: "web:pocketgamer.com".to_string(),
                is_active: true,
                verified: true,
                ..GiftCode::default()
            }];
            let newly2 = collector.apply_collected_items(stale_batch).await;
            assert!(newly2.is_empty());
            let stored_after = store.get_code("ACTIVETWOBLOG").await.unwrap();
            assert!(!stored_after.is_active);

            let _ = tokio::fs::remove_file(&tmp_path).await;
        });
    }

    #[test]
    fn quorum_state_caps_candidates_at_256_and_evicts_stale_48h() {
        let now = Utc::now();
        let mut q = QuorumState {
            candidate_sources: HashMap::new(),
            candidate_codes: HashMap::new(),
            suspect_expired_codes: HashSet::new(),
            last_poll_at: None,
            x_user_ids: HashMap::new(),
            syndication_cooldown_until: None,
        };

        // Insert 1 stale entry older than 48h
        q.candidate_codes.insert(
            "STALE48H".to_string(),
            GiftCode {
                code: "STALE48H".to_string(),
                discovered_at: now - chrono::Duration::hours(49),
                ..GiftCode::default()
            },
        );
        q.candidate_sources
            .insert("STALE48H".to_string(), HashSet::from(["web:a".to_string()]));

        // Insert 270 fresh entries with monotonically increasing timestamps
        for idx in 0..270i64 {
            let code = format!("CAND{idx:04}");
            q.candidate_codes.insert(
                code.clone(),
                GiftCode {
                    code: code.clone(),
                    discovered_at: now - chrono::Duration::minutes(300 - idx),
                    ..GiftCode::default()
                },
            );
            q.candidate_sources
                .insert(code, HashSet::from(["web:a".to_string()]));
        }

        q.prune_candidates(now);
        assert!(!q.candidate_codes.contains_key("STALE48H"));
        assert!(!q.candidate_sources.contains_key("STALE48H"));
        assert_eq!(q.candidate_codes.len(), MAX_QUORUM_CANDIDATES);
        assert_eq!(q.candidate_sources.len(), MAX_QUORUM_CANDIDATES);
        // Oldest 14 fresh entries (0..14) evicted, newest retained
        assert!(!q.candidate_codes.contains_key("CAND0000"));
        assert!(!q.candidate_codes.contains_key("CAND0013"));
        assert!(q.candidate_codes.contains_key("CAND0014"));
        assert!(q.candidate_codes.contains_key("CAND0269"));
    }

    #[test]
    fn read_response_text_limited_enforces_byte_cap() {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            // Serve 3 responses: (1) 128-byte body, (2) 2048-byte chunked body, (3) huge Content-Length
            for idx in 0..3 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut req_buf = [0u8; 512];
                let _ = sock.read(&mut req_buf);
                let resp = match idx {
                    0 => {
                        let body = "A".repeat(128);
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    }
                    1 => {
                        let body = "B".repeat(2048);
                        format!(
                            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                            body.len(),
                            body
                        )
                    }
                    _ => {
                        let body = "C".repeat(1024);
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    }
                };
                let _ = sock.write_all(resp.as_bytes());
                let _ = sock.flush();
            }
        });

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let _ = rustls::crypto::CryptoProvider::install_default(rustls_rustcrypto::provider());
            let client = reqwest::Client::builder().build().unwrap();
            let url = format!("http://{addr}/");

            // 1. Under limit -> Ok
            let r1 = client.get(&url).send().await.unwrap();
            let text = read_response_text_limited(r1, 512).await.unwrap();
            assert_eq!(text.len(), 128);

            // 2. Chunked body over limit -> Err without buffering unboundedly
            let r2 = client.get(&url).send().await.unwrap();
            let err2 = read_response_text_limited(r2, 512).await.unwrap_err();
            assert!(err2.contains("exceeded limit"), "unexpected error: {err2}");

            // 3. Content-Length pre-check over limit -> Err immediately
            let r3 = client.get(&url).send().await.unwrap();
            let err3 = read_response_text_limited(r3, 512).await.unwrap_err();
            assert!(err3.contains("exceeds limit"), "unexpected error: {err3}");
        });
        let _ = server.join();
    }
}
