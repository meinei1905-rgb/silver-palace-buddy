<!-- docs/passport-login-spec.md -->
<!-- Pure-Rust implementation specification for Elementa Passport v3 authentication (Email OTP, Email+Password, CAPTCHA 1030 flow, ECDH P-256 + AES-256-GCM wire format, and Post-Login Role Query) statically extracted from official Silver Palace / Elementa Games production JS bundles. -->

# Elementa Passport v3 Login, CAPTCHA & Role-Query Technical Specification

**Reconnaissance Date:** 2026-12-26 (UTC)  
**Scope:** Strictly read-only static extraction from publicly served Elementa Games / Silver Palace production JavaScript bundles. Zero live credential probes; zero CAPTCHA or WAF bypasses.  
**Target Consumers:** Rust `src/passport.rs` (`@redeemer`), Rust `src/web.rs` (`@web-portal`)

---

## 1. Confidence Grading & Inspected Production Bundles

| Grade | Meaning |
| :--- | :--- |
| **Grade A** | Live-observed unauthenticated `HTTP 200` public asset fetch |
| **Grade B** | Verbatim static extraction from official Elementa Games / Silver Palace JS bundles |
| **Grade C** | Derived from Elementa SDK conventions / cross-bundle behavior |
| **Grade D** | Auth-gated runtime behavior not observable without live player login (annotated `# FILL:`) |

### Official Bundles Inspected (`HTTP 200` — Grade A)

| Bundle | Source URL | Role |
| :--- | :--- | :--- |
| `index.html` | `https://usercenter.elementagames.com/login-platform/index.html` | Hosted Elementa Passport login / role-selector SPA shell |
| `main-legacy-Dcsrgxpu.js` | `https://usercenter.elementagames.com/login-platform/assets/main-legacy-Dcsrgxpu.js` | Vue router (`/login`, `/phone-login`, `/register`, `/forgot-password`, `/role-selector`, `/oauth-select`) |
| `weixinFontSize-legacy-CTOCz9CW.js` | `https://usercenter.elementagames.com/login-platform/assets/weixinFontSize-legacy-CTOCz9CW.js` | Core HTTP client (`$p`, `Sy`), `/api/v3/webLogin`, `/api/v3/passport/role/query`, CAPTCHA `1030` interceptor (`_H`, `eV`, `hH`), error table (`Yy`), `langId` map (`Uy`), post-login `Hw`/`Bw` |
| `favicon-legacy-C4oENnjM.js` | `https://usercenter.elementagames.com/login-platform/assets/favicon-legacy-C4oENnjM.js` | P-256 ECDH (`elliptic` `p256`), SPKI prefix `yi`, AES-256-GCM (`mi`), hardcoded server public key `vi` |
| `LoginForm-legacy-zSE7vjGs.js` | `https://usercenter.elementagames.com/login-platform/assets/LoginForm-legacy-zSE7vjGs.js` | Email OTP & Email+Password login form (`Go`, `Do`, client-side regexes) |
| `mailCodeToast-legacy-D93xH9Ar.js` | `https://usercenter.elementagames.com/login-platform/assets/mailCodeToast-legacy-D93xH9Ar.js` | Email OTP send call `POST /api/v3/mailCode2` (`oe`) |
| `PhoneLoginForm-legacy-C8OavUOc.js` | `https://usercenter.elementagames.com/login-platform/assets/PhoneLoginForm-legacy-C8OavUOc.js` | SMS OTP send call `POST /api/v3/safeCode2` |
| `dist-WqIB8L4E.js` | `https://silverpalace.elementagames.com/special/gift/assets/dist-WqIB8L4E.js` | Elementa Login SDK `v1.6.1` (`createLoginSDK`, `/api/v3/fetchCurrentToken`, `/api/v3/passport/role/query`, `/api/v3/config`, `/api/v3/passport/logout`) |
| `index-ei96ffJD.js` | `https://silverpalace.elementagames.com/special/gift/assets/index-ei96ffJD.js` | Gift Portal SPA (`POST /server/index.php/gift/exchange`, `/gift/history`, `platform: "jssdk_passport_silverwebglobal"`, `appId: "silver"`, `roleQuery: { serverType: "FORMAL" }`) |

---

## 2. Base URLs, Platform Constants & Required Headers (Grade B)

### 2.1 Environment Base URLs (`ox` in `dist-WqIB8L4E.js`, `App` in `weixinFontSize-legacy-CTOCz9CW.js`)

| Environment / Region | Base URL | `serverNode` | `platform` | `Lys-DcAppId` |
| :--- | :--- | :--- | :--- | :--- |
| **Global Prod (`GLOBAL` / `sg`)** | `https://login.elementagames.com/v3` | `"SG"` | `"jssdk_passport_silverwebglobal"` | `"sdk_jssdken_prod"` |
| **CN Prod (`CN`)** | `https://loginapi.leyuansu.com/v3` | `"CN"` | `"jssdk_passport_silverwebdomestic"` | `"sdk_jssdkcn_prod"` |

- **`appId`:** `"silver"` (**Grade B**)
- **Gift Portal Origin / Referer (if checked by CDN):** `https://usercenter.elementagames.com` / `https://silverpalace.elementagames.com` (**Grade C**)

### 2.2 Required HTTP Headers on ALL Passport v3 Encrypted POST Requests (Grade B)

Extracted verbatim from `$p()` + `Kp().interceptors.request` in `weixinFontSize-legacy-CTOCz9CW.js` and `ph()` + `ensureHttpConfigured()` in `dist-WqIB8L4E.js`:

| Header Name | Value | Scope / Notes | Grade |
| :--- | :--- | :--- | :--- |
| `Accept` | `*/*` | Required on all `$p()` calls | **Grade B** |
| `Content-Type` | `application/json; charset=UTF-8` | **Important:** Wire body is raw Base64 ciphertext (see §3), NOT a JSON-quoted string! | **Grade B** |
| `Lys-Service` | `web` | Constant `"web"` (`Gp` / `lh`) | **Grade B** |
| `lys-request-base64encoded` | `true` | Lowercase header name (`dh`) | **Grade B** |
| `Lys-Client-Pub` | `<Base64 DER SPKI (91 bytes)>` | Fresh ephemeral P-256 public key per request (`Jp` / `uh`); **must regenerate on CAPTCHA retry!** | **Grade B** |
| `Lys-TraceId` | `<UUID v4>` | Fresh UUID v4 per HTTP request | **Grade B** |
| `Lys-SessionId` | `<UUID v4>` | Stable UUID v4 for one login flow (`mailCode2` -> `webLogin` -> `role/query`) | **Grade B** |
| `sdk-udid` | `<UUID v4>` | Device ID UUID v4; must match `udid` in JSON body and `he_passport_device_id` cookie | **Grade B** |
| `Lys-DcAppId` | `sdk_jssdken_prod` | Global (`sdk_jssdkcn_prod` for CN) | **Grade B** |
| `Lys-JshostType` | `silver_obtshare` | From gift portal `extraQuery.jshost` (`""` also accepted by UI) | **Grade B** |
| `Lys-PageSource` | `login_email_code` \| `login_email_password` \| `login_mobile_code` | Sent on `POST /api/v3/webLogin` only (`xF()` in `weixinFontSize-legacy-CTOCz9CW.js`) | **Grade B** |
| `Cookie` | `he_passport_device_id=<udid>; <Set-Cookie pairs from /api/v3/webLogin>` | **CRITICAL for `/api/v3/passport/role/query` and `/api/v3/fetchCurrentToken`!** See §7. | **Grade B** |

---

## 3. Wire Encryption Specification: ECDH P-256 + SHA-256 + AES-256-GCM (Grade B)

Extracted verbatim from `dist-WqIB8L4E.js` (`Bo`, `Ro`, `Uo`, `Wo`, `bo`, `Go`, `Ko`, `Jo`, `$o`, `Xo`) and verified 100% identical in `favicon-legacy-C4oENnjM.js` (`li`, `yi`, `mi`, `vi`):

### 3.1 Hardcoded Server Public Key (Grade B)

- **Format:** Standard X.509 DER `SubjectPublicKeyInfo` (91 bytes: 26-byte P-256 OID prefix `3059301306072a8648ce3d020106082a8648ce3d030107034200` + 65-byte uncompressed point `0x04 || X(32B) || Y(32B)`) encoded as Base64.
- **Exact Constant (`Xo` / `vi`):**
  ```text
  MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEXuQV2Y7pkxj3n/YklieUeUcXjDXMYTyRinUnn30TkS5n9Y3k6KYhBMlUSEeJCIPqgl4VHYLYjy+FTCA+xtThJw==
  ```

### 3.2 Request Encryption Steps (Pure Rust `p256` + `sha2` + `aes-gcm` + `base64`)

1. Parse server `p256::PublicKey` from Base64-decoded SPKI DER (`PublicKey::from_public_key_der`).
2. Generate a fresh ephemeral `p256::ecdh::EphemeralSecret` (`OsRng`).
3. Derive client public key DER SPKI (`PublicKey::from(&ephemeral_secret).to_public_key_der()`, 91 bytes) and Base64-encode (`STANDARD`) -> set as `Lys-Client-Pub` header.
4. Perform ECDH (`ephemeral_secret.diffie_hellman(&server_pubkey)`) -> 32-byte big-endian X-coordinate `raw_secret_bytes()`.
5. Derive 32-byte AES-256-GCM key: `shared_key = SHA-256(raw_secret_bytes)` (`Wo()` -> `bo()`).
6. Serialize plaintext request struct to compact UTF-8 JSON bytes (`serde_json::to_vec`).
7. Generate 12-byte cryptographic random nonce (`nonce`).
8. Encrypt with `Aes256Gcm::new(&shared_key).encrypt(&nonce, plaintext_bytes)` -> produces `ciphertext || tag(16 bytes)` (no AAD).
9. Concatenate `wire_bytes = nonce(12B) || ciphertext || tag(16B)` and Base64-encode (`STANDARD`) -> **`wire_b64`**.
10. Send `wire_b64` directly as the **raw UTF-8 HTTP request body** (NO surrounding JSON quotes — `$p()` passes `transformRequest: [e => e]` so Axios transmits the bare Base64 string even though `Content-Type` is `application/json; charset=UTF-8`).

### 3.3 Response Decryption Steps (`$p()` / `Qp()` / `_H()`)

The server responds with a **plaintext outer JSON envelope**:

```json
{
  "code": 0,
  "message": "ok",
  "data": "<optional Base64 AES-256-GCM string or plaintext JSON>",
  "ret": "<Base64 AES-256-GCM string OR plaintext JSON object (e.g. on code 1030)>"
}
```

1. Parse outer HTTP response body as JSON (`code: i64`, `message: Option<String>`, `data: Option<Value>`, `ret: Option<Value>`).
2. Prefer `ret` if present and non-null, otherwise fallback to `data` (mirrors `$p()`: `if (m.data && !m.ret) m.ret = m.data`).
3. If `ret` (or `data`) is a **non-empty JSON string**:
   - Strip whitespace, replace `-` -> `+`, `_` -> `/`, pad `=` to multiple of 4 (`pi()` in `favicon-legacy-C4oENnjM.js`), and Base64-decode.
   - If length >= 28 bytes (12-byte nonce + 16-byte GCM tag): split `nonce = raw[..12]`, `ct_tag = raw[12..]`, decrypt via `Aes256Gcm(shared_key, nonce)` (using the **same request's** `shared_key`), UTF-8 decode, and parse as JSON (falling back to plain string if not JSON).
4. If `ret` is **already a JSON object** (notably on `code == 1030`, where Axios's response interceptor reads `r.ret?.verifierType` before `$p()` decrypts!), use it directly as plaintext JSON!

---

## 4. Email OTP Send & Login Endpoints (Grade B)

### 4.1 Step 1 — Send Email Verification Code (`POST /api/v3/mailCode2`)

- **Full URL:** `https://login.elementagames.com/v3/api/v3/mailCode2` (**Grade B** — `oe()` in `mailCodeToast-legacy-D93xH9Ar.js`)
- **Method:** `POST` (ECDH + AES-256-GCM encrypted body via `Sy()` -> `$p()`)
- **Headers:** Standard Passport v3 headers (§2.2; `Lys-PageSource` is NOT set on `mailCode2`)
- **Plaintext JSON Payload (before encryption — Grade B):**

```json
{
  "source": "login",
  "channelName": "email",
  "appId": "silver",
  "serverNode": "SG",
  "langId": "en",
  "platform": "jssdk_passport_silverwebglobal",
  "mail": "user@example.com",
  "clientType": "js_sdk"
}
```

- **Field Rules (Grade B):**
  - `mail`: Must be lowercased (`vF(mail)` = `mail.toLowerCase()`). Regex: `/^[^\s@]+@[^\s@]+\.[^\s@]+$/`.
  - `source`: `"login"` for login OTP (`"register"` for sign-up, `"reset_password"` for password reset).
  - `langId`: Mapped from locale via `Uy` in `weixinFontSize-legacy-CTOCz9CW.js`:
    - `en_US` -> `"en"` (default fallback for unsupported locales including `vi`!)
    - `zh_CN` -> `"zh_hans"`, `zh_TW` -> `"zh_hant"`, `ja_JP` -> `"ja"`, `ko_KR` -> `"ko"`, `de_DE` -> `"de"`, `fr_FR` -> `"fr"`, `ru_RU` -> `"ru"`, `esla_ES` -> `"esla"`, `pt_BR` -> `"pt_br"`, `th_TH` -> `"th"`, `id_ID` -> `"id"`.
  - On CAPTCHA retry, merge `verifierType` + `captchaToken` at top level of this JSON object (see §6).
- **Response (`code`):**
  - `0`: 6-digit numeric OTP sent to email (UI enforces 60s resend cooldown; input regex `/\D/g` stripped, `maxlength=6`).
  - `1030`: `NEED_CAPTCHA` — return CAPTCHA challenge info to browser UI (see §6).
  - `40`: Account not registered (`账号不存在`).
  - `41` / `50`: Invalid email format.
  - `10` / `42` / `2001` / `2008`: Rate-limited / sent too frequently.
  - `44`: Email send failed.

### 4.2 Step 2 — Login with Email + 6-Digit OTP (`POST /api/v3/webLogin`)

- **Full URL:** `https://login.elementagames.com/v3/api/v3/webLogin` (**Grade B** — `EF()` -> `AF()` -> `SF()` in `weixinFontSize-legacy-CTOCz9CW.js`)
- **Method:** `POST` (ECDH + AES-256-GCM encrypted body)
- **Headers:** Standard Passport v3 headers (§2.2) **PLUS** `Lys-PageSource: login_email_code` (**Grade B**)
- **Plaintext JSON Payload (before encryption — Grade B):**

```json
{
  "platform": "jssdk_passport_silverwebglobal",
  "appId": "silver",
  "serverNode": "SG",
  "channelAppId": "",
  "channelUid": "",
  "channelToken": "",
  "channelName": "email",
  "subChannelName": "onekey",
  "deviceModel": "Chrome",
  "deviceBrand": "Windows",
  "udid": "<UUID v4 matching sdk-udid header>",
  "extraParams": "{\"account\":\"user@example.com\",\"code\":\"123456\",\"sub_channel\":\"web2\",\"jssdkPlatform\":\"jssdk_passport_silverwebglobal\"}"
}
```

- **CRITICAL SERIALIZATION DETAIL (Grade B):** `extraParams` is a **JSON-encoded string** (`JSON.stringify(...)`), NOT a nested JSON object! Inside `extraParams`:
  - `account`: lowercased email (`mail.toLowerCase()`).
  - `code`: 6-digit verification code string.
  - `sub_channel`: `"web2"`.
  - `jssdkPlatform`: `"jssdk_passport_silverwebglobal"`.
- **CAPTCHA Retry:** Merge `verifierType` + `captchaToken` at the **top level** of the outer payload (sibling to `extraParams`), re-encrypt with a fresh ephemeral P-256 keypair, and resend with new `Lys-Client-Pub` + `Lys-TraceId`.

---

## 5. Email + Password Login Endpoint (Grade B)

- **Full URL:** `https://login.elementagames.com/v3/api/v3/webLogin` (**Grade B** — `CF()` -> `AF()` -> `SF()` in `weixinFontSize-legacy-CTOCz9CW.js`)
- **Method:** `POST` (ECDH + AES-256-GCM encrypted body)
- **Headers:** Standard Passport v3 headers (§2.2) **PLUS** `Lys-PageSource: login_email_password` (**Grade B**)
- **Password Encoding (VERIFIED VERBATIM — Grade B):**
  - **RAW PLAINTEXT inside `extraParams.password` — NO MD5, NO SHA-256, NO client-side hashing!**
  - Verified in `LoginForm-legacy-zSE7vjGs.js` (`Do()` case 7) -> `CF()` (`weixinFontSize-legacy-CTOCz9CW.js`): `Bn.value` is placed directly into `extraParams = JSON.stringify({ account: mail.toLowerCase(), password: t.password, sub_channel: "web2", jssdkPlatform })` and protected in transit by the ECDH P-256 + AES-256-GCM request envelope.
  - *(Note: The MD5 helper `oV` present in `weixinFontSize-legacy-CTOCz9CW.js` is used solely by `@happy/logger` `PV()` to hash error stack traces for telemetry deduplication.)*
  - Client-side validation rule (`wo()` in `LoginForm-legacy-zSE7vjGs.js`): `8–16` ASCII alphanumeric chars containing at least 1 letter and 1 digit (`/^[A-Za-z0-9]{8,16}$/` + `/[A-Za-z]/` + `/[0-9]/`).
- **Plaintext JSON Payload (before encryption — Grade B):**

```json
{
  "platform": "jssdk_passport_silverwebglobal",
  "appId": "silver",
  "serverNode": "SG",
  "channelAppId": "",
  "channelUid": "",
  "channelToken": "",
  "channelName": "email",
  "subChannelName": "onekey",
  "deviceModel": "Chrome",
  "deviceBrand": "Windows",
  "udid": "<UUID v4 matching sdk-udid header>",
  "extraParams": "{\"account\":\"user@example.com\",\"password\":\"RawPassword123\",\"sub_channel\":\"web2\",\"jssdkPlatform\":\"jssdk_passport_silverwebglobal\"}"
}
```

### 5.1 `webLogin` Decrypted `ret` Response Schema (Grade B)

Extracted verbatim from `Bw()` and `xF()` in `weixinFontSize-legacy-CTOCz9CW.js`:

```json
{
  "channelToken": "<string: REQUIRED for /server/index.php/gift/exchange & /gift/history>",
  "heiToken": "<string: REQUIRED for /server/index.php/gift/exchange & /gift/history>",
  "passportId": "<string or number: stringify -> passportId for /gift/*>",
  "sdkUid": "<string>",
  "unionid": "<string>",
  "channelUid": "<string>",
  "expireTime": 1798800000,
  "type": "<optional string>",
  "status": 1,
  "cancellingExpireAt": null,
  "firstLoginToApp": false
}
```

- **Important Edge Cases:**
  - `passportId` may be returned as either a JSON number or string (or fallback field `passport`); always coerce via string conversion.
  - `channelName` for email OTP / email+password login is `"email"` (the request's `channelName`).
  - `status == 2` indicates the account is currently in Elementa's 14-day deletion cooldown (`cancellingExpireAt` set); surface a clear error telling the user to cancel deletion on `usercenter.elementagames.com` first.
  - **CRITICAL:** Capture ALL `Set-Cookie` HTTP response headers from `POST /api/v3/webLogin`! See §7.

### 5.2 Passport v3 Error Codes (`Yy` in `weixinFontSize-legacy-CTOCz9CW.js` — Grade B)

| `code` | Meaning | Handling |
| :--- | :--- | :--- |
| `0` | Success | Proceed to capture `Set-Cookie` + parse `ret` |
| `1` | System error | Retryable / generic failure |
| `2` | Channel signature / decryption failure | Verify ECDH/SPKI/header format |
| `10`, `42`, `2001`, `2008` | Rate limited / sent too frequently | Wait before retrying |
| `29`, `48` | OTP expired or does not exist | Ask user to request a new OTP |
| `31`, `49` | OTP invalid / already used | Ask user to request a new OTP |
| `32` | Incorrect OTP | Prompt user to re-enter 6-digit code |
| `38` | OTP source mismatch (`source` field) | Ensure `source: "login"` |
| `40` | Account does not exist | Inform user email is not registered |
| `41`, `50` | Invalid email format | Validate email syntax |
| `44` | Email delivery failed | Retry |
| `45` | Wrong account or password | Inform user |
| `46` | Password format invalid (must be 8–16 alphanumeric) | Inform user |
| `1015`, `1062`, `1063` | Account security risk / login restricted | Tell user to check Elementa account support |
| `1016`, `2003`, `2009` | Too many wrong attempts (e.g. 10 min lockout on `2009`) | Inform user of temporary cooldown |
| **`1030`** | **`NEED_CAPTCHA`** | Return CAPTCHA challenge descriptor to browser UI (§6) |
| `1033` | Session expired (`登录过期，请重新登录`) | Re-authenticate |
| `1045` | Account status changed | Re-login required |

---

## 6. CAPTCHA (`code: 1030` / `NEED_CAPTCHA`) Human-Solved Flow (Grade B)

Extracted verbatim from `eV()`, `Hq`, `Jq`, `Xq`, `Zq`, `uH()`, `hH()`, and `_H()` in `weixinFontSize-legacy-CTOCz9CW.js`.

**Design Principle:** The Rust backend NEVER solves or bypasses CAPTCHAs. When `POST /api/v3/mailCode2` or `POST /api/v3/webLogin` returns `code: 1030`, the Rust server returns the challenge parameters to the browser `/connect` page, which loads the **official Tencent Captcha Global or Google reCAPTCHA widget** so the **human user** solves it natively, and submits the resulting ticket/token back to Rust to retry the exact Passport v3 request once.

### 6.1 Server `code: 1030` Response Shape

```json
{
  "code": 1030,
  "message": "...",
  "ret": {
    "verifierType": "tianyuIntl"
  }
}
```

- `ret.verifierType` mapping (`uH()` in `weixinFontSize-legacy-CTOCz9CW.js` — **Grade B**):
  - `"tianyuIntl"` -> **Tencent Global Captcha** (also the default fallback for `GLOBAL`/`SG` if `verifierType` is absent or `"geetest"`!)
  - `"tianyu"` -> **Tencent CN Captcha** (default fallback for `CN`)
  - `"google"` -> **Google reCAPTCHA v2 Checkbox**

### 6.2 Official Widget Scripts & Hardcoded App IDs / Site Key (Grade B)

| `verifierType` | Official Widget Script URL | Official App ID / Site Key | Callback Output Fields |
| :--- | :--- | :--- | :--- |
| `"tianyuIntl"` *(Global default)* | `https://ca.turing.captcha.qcloud.com/TJNCaptcha-global.js` | `appId = "189907502"` | `new window.TencentCaptcha(containerEl, "189907502", cb, { userLanguage: "en" })` -> `{ ret: 0, ticket, randstr }` (`ret === 2` = user cancelled) |
| `"tianyu"` *(CN)* | `https://turing.captcha.qcloud.com/TJCaptcha.js` | `appId = "192591142"` | `new window.TencentCaptcha("192591142", cb, { userLanguage: "zh-cn" })` -> `{ ret: 0, ticket, randstr }` |
| `"google"` | `https://www.google.com/recaptcha/api.js?render=explicit` | `siteKey = "6Ld7uvQsAAAAAMxy-km8n9AM96gYmOTBjA65T31V"` | `grecaptcha.render(containerEl, { sitekey, size: "normal", callback })` -> `token` string |

> **Browser Domain Caveat for Google reCAPTCHA vs Tencent Global (Grade C):**
> - **Tencent Global (`189907502`)** is the primary `GLOBAL` default and renders inside any host container via `TJNCaptcha-global.js` (verify on deployed domain whether Tencent enforces a referer/domain allowlist: `# FILL: TENCENT_CAPTCHA_DOMAIN_ALLOWLIST — Trigger code 1030 from /connect on deployed host and verify whether TJNCaptcha-global.js renders and returns ret=0 ticket+randstr without domain rejection (Grade D)`).
> - **Google reCAPTCHA (`6Ld7uvQsAAAAAMxy-km8n9AM96gYmOTBjA65T31V`)** enforces Google's configured domain whitelist (`usercenter.elementagames.com`), so if Elementa ever returns `verifierType: "google"` on a third-party domain, `grecaptcha` may show *"Invalid domain for site key"* — in that case, the `/connect` UI should gracefully instruct the user to fall back to the **Bookmarklet / Paste DevTools Capture** tab!

### 6.3 Exact Retry Payload Fields (`hH()` in `weixinFontSize-legacy-CTOCz9CW.js` — Grade B)

Merge these top-level fields into the original plaintext JSON payload (`mailCode2` or `webLogin`), **re-encrypt with a brand-new ephemeral P-256 keypair** (updating `Lys-Client-Pub` and `Lys-TraceId`), and re-POST:

- **For `"tianyuIntl"` (or `"tianyu"`):**
  ```json
  {
    "verifierType": "tianyuIntl",
    "captchaToken": {
      "ticket": "<e.ticket>",
      "randStr": "<e.randstr>"
    }
  }
  ```
  *(Watch the exact camelCase: `randStr` has a capital `S` inside `captchaToken`, whereas Tencent's JS callback provides lowercase `e.randstr`!)*
- **For `"google"`:**
  ```json
  {
    "verifierType": "google",
    "captchaToken": {
      "token": "<grecaptcha response token>"
    }
  }
  ```

---

## 7. Post-Login Role Query (`/api/v3/passport/role/query`) & Session Cookie Requirement (CRITICAL — Grade B)

### 7.1 Endpoint & Payload (`Ey()` in `weixinFontSize-legacy-CTOCz9CW.js` & `queryRoles()` in `dist-WqIB8L4E.js`)

- **Full URL:** `https://login.elementagames.com/v3/api/v3/passport/role/query` (**Grade B**)
- **Method:** `POST` (ECDH + AES-256-GCM encrypted body)
- **Plaintext JSON Payload (before encryption — Grade B):**

```json
{
  "roleQueryScope": "ALL",
  "serverType": "FORMAL"
}
```

### 7.2 CRITICAL AUTHENTICATION FINDING: `Set-Cookie` -> `Cookie` Forwarding (Grade B)

Static verification of BOTH `weixinFontSize-legacy-CTOCz9CW.js` (`Ey()` / `Ww()` case 10) and `dist-WqIB8L4E.js` (`queryRoles()`) proves:
1. `/api/v3/passport/role/query` sends **ZERO** auth tokens in its JSON body (no `channelToken`, no `heiToken`, no `passportId`).
2. `/api/v3/passport/role/query` sends **ZERO** `Authorization` header (the only endpoint in the entire codebase using `Authorization: Bearer` is `/api/passport/revoke-delete-passport` via `/api/v3/passport/access-token`).
3. Both HTTP clients explicitly set `withCredentials: true` on `https://login.elementagames.com/v3`.
4. **Conclusion (Grade B):** `/api/v3/passport/role/query` authenticates **exclusively via the `HttpOnly` session cookie(s) emitted in `Set-Cookie` headers by `POST /api/v3/webLogin`**, paired with the same `sdk-udid` (`he_passport_device_id` cookie) and `Lys-SessionId`!

**Required Rust Server-Side Implementation Pattern (`src/passport.rs` without `reqwest/cookies`):**
- Because `Cargo.toml` intentionally omits `reqwest`'s `"cookies"` crate to keep the musl binary minimal, `passport.rs` MUST manually harvest cookies from `webLogin`'s `reqwest::Response`:
  ```rust
  // Pseudocode for Set-Cookie harvesting (case-insensitive header lookup)
  // For every `set-cookie` header in `webLogin` response:
  //   take substring before first `;` (e.g. `session_id=abc123`), trim, store in Vec/BTreeMap.
  // Also include `he_passport_device_id=<udid>`.
  // On immediate follow-up POST /api/v3/passport/role/query:
  //   attach `Cookie: he_passport_device_id=<udid>; <k1>=<v1>; <k2>=<v2>` header,
  //   plus the SAME `sdk-udid` and `Lys-SessionId` headers and a fresh ephemeral `Lys-Client-Pub` + `Lys-TraceId`!
  ```
- `# FILL: WEBLOGIN_SET_COOKIE_NAMES — Observe live POST https://login.elementagames.com/v3/api/v3/webLogin response headers in DevTools (or Rust debug log of cookie names only, NEVER values) to record the exact Set-Cookie names emitted by login.elementagames.com (Grade D)`
- **Defensive Fallback if `role/query` Returns Empty or Fails:** Even if `role/query` fails or returns 0 roles, `webLogin` has ALREADY produced valid `channelToken`, `heiToken`, `passportId`, and `channelName: "email"`! Allow the `/connect` UI to still let the user manually pick/enter `roleId` (UID) + `worldId` (server) OR fall back to DevTools capture if needed (matching `Ww()` case 11 in `weixinFontSize-legacy-CTOCz9CW.js`: *"role query failure does not invalidate login"*).

### 7.3 Decrypted `role/query` Response Schema (`ret.list[]` — Grade B)

```json
{
  "list": [
    {
      "appId": "silver",
      "appName": "Silver Palace",
      "serverId": "<string -> worldId for /gift/exchange & /gift/history>",
      "serverName": "<string -> display server name, e.g. Asia / Americas / Europe / HK, MO, TW>",
      "roleUid": "<string -> roleId / UID for /gift/exchange & /gift/history>",
      "roleName": "<string -> character nickname>",
      "serverType": "FORMAL",
      "bindingType": "AUTO",
      "bindAt": 1791622295000,
      "channelName": "official",
      "roleStatus": 1,
      "updatedAt": 1791622295000,
      "extParams": ""
    }
  ]
}
```

### 7.4 Handoff from Passport v3 to Gift Portal (`/server/index.php/gift/*`)

Once `webLogin` + `role/query` succeed, assemble the exact canonical credential JSON expected by `src/elementa.rs` (`POST https://silverpalace.elementagames.com/server/index.php/gift/exchange` & `/gift/history`):

```json
{
  "channelToken": "<from webLogin.ret.channelToken>",
  "channelName": "email",
  "heiToken": "<from webLogin.ret.heiToken>",
  "passportId": "<String(webLogin.ret.passportId)>",
  "roleId": "<selected role.roleUid>",
  "worldId": "<selected role.serverId>"
}
```

> **Note on `channelName`:** In `index-ei96ffJD.js` (`Tm()` / `jm()`), the gift portal uses `login.channelName` (`"email"` for email OTP / password login, `"google"`/`"apple"`/etc. for OAuth) — NOT `role.channelName` (`"official"`). Always populate `channelName: "email"` from the Passport login channel!
> **Optional Session Refresh (`POST /api/v3/fetchCurrentToken`):** If we later want server-side refresh of expired `channelToken`/`heiToken`, storing the encrypted `Set-Cookie` cookie string + `udid` allows calling `POST https://login.elementagames.com/v3/api/v3/fetchCurrentToken` (`{ appId: "silver", channelToken, heiToken, udid }` with `Cookie` header) to obtain fresh tokens (**Grade B** from `dist-WqIB8L4E.js`, exact live cookie lifetime **Grade D**).

---

## 8. Companion Reference: Other Passport v3 Endpoints (Informational — Grade B)

| Endpoint | Chunk | Plaintext Payload | Notes |
| :--- | :--- | :--- | :--- |
| `POST /api/v3/safeCode2` | `PhoneLoginForm-legacy-C8OavUOc.js` | `{ appId: "silver", phone, channelName: "mobile", ... }` | CN/phone SMS OTP send (not primary for Global) |
| `POST /api/v3/config` | `dist-WqIB8L4E.js`, `weixinFontSize-legacy-CTOCz9CW.js` | `{ platform: "jssdk_passport_silverwebglobal" }` | Returns `online`, `loginCode`, `loginPassword`, `oauthProviders[]`, `region: "SG"` |
| `POST /api/v3/fetchCurrentToken` | `dist-WqIB8L4E.js` | `{ appId: "silver", channelToken?, heiToken?, udid }` | Requires `Cookie` from `webLogin`; returns refreshed `channelToken` + `heiToken` (`type: "cache"`) |
| `POST /api/v3/passport/logout` | `dist-WqIB8L4E.js` | `{ udid }` | Invalidates server session cookies |
| `POST /api/v3/passport/access-token` | `weixinFontSize-legacy-CTOCz9CW.js` | `{ channelToken, heiToken, udid }` | Returns `{ accessToken }` for `/api/passport/revoke-delete-passport` (`Authorization: Bearer`) |
