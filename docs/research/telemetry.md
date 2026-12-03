# Research: Privacy-Respecting Telemetry (Sentry & PostHog)

Primary-source findings verified on 2026-12-03 to ground privacy-respecting error reporting and product analytics in `offrig` (Rust CLI) and `site/` (static Astro 7 + Starlight docs).

## 1. Sentry HTTP Envelope API (Direct Submission)

- **Endpoint derived from DSN (`develop.sentry.dev/sdk/envelopes/`):**
  - DSN format: `https://<public_key>@<host>/<project_id>`
  - Envelope ingest endpoint (requires Sentry >= v20.6.0 / Relay):
    `POST https://<host>/api/<project_id>/envelope/`
- **Required & recommended HTTP headers:**
  - `Content-Type: application/x-sentry-envelope`
  - `X-Sentry-Auth: Sentry sentry_version=7, sentry_key=<public_key>, sentry_client=<sdk_name>/<version>` (note: `sentry_timestamp` in `X-Sentry-Auth` is deprecated; use `sent_at` in the envelope header instead).
  - `User-Agent: <sdk_name>/<version>` (recommended).
- **Envelope wire format (`develop.sentry.dev/sdk/envelopes/`):**
  - Strictly UNIX newlines (`\n`, ASCII 10; `\r` may cause rejection).
  - Three newline-delimited parts for a single-event envelope:
    1. **Envelope header** (compact single-line UTF-8 JSON): `{"event_id":"<32-hex-uuid-v4>","sent_at":"<RFC3339-UTC>","dsn":"<optional-dsn>"}`. Setting `dsn` makes the envelope self-authenticated; `sent_at` should be generated once at actual send time in UTC RFC 3339.
    2. **Item header** (compact single-line UTF-8 JSON): `{"type":"event","length":<payload_byte_len>}` (`type` is required; `length` is recommended byte length—if omitted, the payload runs to the next `\n`).
    3. **Item payload**: compact UTF-8 Event JSON, terminated by `\n` or EOF.
- **Minimal valid Event JSON for Rust (`develop.sentry.dev/sdk/event-payloads/`):**
  - `event_id`: 32-character lowercase hex UUID v4 without dashes.
  - `timestamp`: RFC 3339 UTC string or Unix epoch seconds (integer or float).
  - `platform`: `"rust"`.
  - `level`: `"fatal"`, `"error"`, `"warning"`, `"info"`, or `"debug"`.
  - `release` / `environment`: optional strings.
  - `exception` (`{"values":[{"type":"...","value":"...","mechanism":{"type":"...","handled":false},"stacktrace":{"frames":[...]}}]}`) or `message`.
  - `tags` / `extra`: optional JSON objects.
  - `user`: `{"id":"<anonymous-id>"}` only—omit `username`, `email`, and `ip_address`.
  - Omit `server_name` and `ip_address` from the payload to avoid leaking hostnames or IPs.
- **Rate-limit headers & `429` handling:**
  - Sentry/Relay responds with `HTTP 429 Too Many Requests`, `Retry-After` (seconds or HTTP-date), and `X-Sentry-Rate-Limits`:
    `<retry_after>:<categories>:<scope>:<reason_code>:<namespaces>` (comma-separated rules; multiple categories semicolon-separated, e.g., `60:error;transaction:organization:quota_exceeded:`).
  - Clients must drop matching categories locally until the `retry_after` window expires (defaulting to a 60s blanket backoff if `429` omits `X-Sentry-Rate-Limits`).
- **Server-side IP scrubbing (`docs.sentry.io`):**
  - Sending `ip_address: "{{auto}}"` (or `sendDefaultPii: true`) tells Sentry to infer the client IP from the connection / `X-Forwarded-For`. Omitting `ip_address` avoids requesting it, and enabling **Project Settings → Security & Privacy → "Prevent Storing of IP Addresses"** strips IP addresses server-side before storage.
  - **Caveat:** Geo-location may still be derived from the connection IP before scrubbing unless additional server-side scrubbing rules are configured. Sentry's schema also requires `user.ip_address` to be `null` or a valid IPv4/IPv6 address (masking/hashing rules in Advanced Data Scrubbing may move the transformed value into `user.id` if unset).

## 2. `sentry` Crate vs. Direct HTTP + `panic = "abort"` / `strip = "symbols"`

- **`sentry` crate (`0.49.6` on crates.io & `getsentry/sentry-rust`):**
  - **MSRV blocker:** `sentry 0.49.6` declares `rust-version = "1.89"`, which exceeds `offrig`'s workspace MSRV (`rust-version = "1.88"` in [Cargo.toml](file:///Users/ianpascoe/.worktrees/offrig/t3-26fb5e57-564370551acf27c6/Cargo.toml#L12)).
  - **Dependency footprint:** `default` features enable `backtrace`, `contexts`, `debug-images`, `logs`, `metrics`, `panic`, `transport` (`reqwest` + `native-tls`), and `release-health`. `sentry-rust 0.49.6` `Cargo.lock` also resolves `rustls` with `aws-lc-rs` / `aws-lc-sys` (`cc` C build dependency).
  - **Direct HTTP advantage:** [crates/offrig/Cargo.toml](file:///Users/ianpascoe/.worktrees/offrig/t3-26fb5e57-564370551acf27c6/crates/offrig/Cargo.toml) already depends on `reqwest` (`rustls-no-provider`, `json`, `stream`, `http2`), `rustls` (`ring`), `serde_json`, `time`, and `tokio`, so direct Envelope submission adds zero new TLS/HTTP/C dependencies.
- **`std::panic::set_hook` with `panic = "abort"` (`doc.rust-lang.org/std/panic/fn.set_hook.html`):**
  - [Cargo.toml](file:///Users/ianpascoe/.worktrees/offrig/t3-26fb5e57-564370551acf27c6/Cargo.toml#L59-L63) sets `opt-level = "z"`, `lto = "thin"`, `strip = "symbols"`, and `panic = "abort"` in `[profile.release]`.
  - Rust's `std::panic::set_hook` runs **before** the panic runtime (both unwinding and aborting), so a custom panic hook **does** execute under `panic = "abort"`.
- **Effect of `strip = "symbols"` + `opt-level = "z"`:**
  - **`std::backtrace::Backtrace`:** `std::backtrace` documents that filenames and line numbers on most platforms require debug info; with `strip = "symbols"`, `Backtrace` captures raw instruction pointers only and renders frames as `<unknown>` / raw addresses without symbol names, files, or lines.
  - **`PanicHookInfo::location()`:** Returns `Option<&Location>` (`file()`, `line()`, `column()`) from compiler-embedded panic location strings (`file!()`), which **remain available** even when `strip = "symbols"` is enabled.
- **Path sanitization (`--remap-path-prefix` vs. `trim-paths`):**
  - `rustc --remap-path-prefix FROM=TO` (and `--remap-path-scope`) rewrites build-machine home/workspace paths embedded via `file!()` and `PanicHookInfo::location()`.
  - Cargo's `trim-paths` profile option was stabilized in **Cargo 1.101** (not available on `offrig`'s `1.88` MSRV or the local `1.100.1` toolchain), so `--remap-path-prefix` via `RUSTFLAGS` / `.cargo/config.toml` is required.

## 3. PostHog HTTP Batch / Capture API

- **Endpoints (`posthog.com/docs/api/capture`):**
  - US Cloud: `https://us.i.posthog.com` | EU Cloud: `https://eu.i.posthog.com`
  - Single event (Capture v1): `POST /i/v0/e/`
  - Batch events: `POST /batch/`
  - `/capture/` is a legacy endpoint (still supported, slated for future retirement).
- **Batch JSON payload (`/batch/`):**
  ```json
  {
    "api_key": "<ph_project_token>",
    "historical_migration": false,
    "batch": [
      {
        "event": "command_run",
        "distinct_id": "<anonymous_id>",
        "timestamp": "2026-12-03T12:00:00Z",
        "properties": {
          "$process_person_profile": false,
          "$geoip_disable": true
        }
      }
    ]
  }
  ```
  - `distinct_id` is capped at **200 characters** (Capture v1 drops events exceeding 200 chars); it may be placed at the event top level or inside `properties` (top level wins).
- **Privacy & cost properties:**
  - **`$process_person_profile: false`:** Ingests the event as an **anonymous event** without creating/updating a Person profile or linking groups (note: if `distinct_id` already belongs to an existing person, it still links to that person).
  - **`$geoip_disable: true`:** Skips GeoIP enrichment for that event.
  - **`$ip` & "Discard client IP data":** If `$ip` is omitted (or set to `""`), PostHog normally infers client IP from connection/`X-Forwarded-For` headers. Enabling **Settings → Project → IP data capture configuration → "Discard client IP data"** (default on EU Cloud) drops `$ip` before storage while still allowing in-flight GeoIP/bot detection unless `$geoip_disable: true` is also set.
- **Batch & rate limits:**
  - No fixed limit on event count per `/batch/` request, but the total POST body must be **< 20 MB** by default.
  - Public ingestion endpoints (`/i/v0/e/`, `/batch/`) are **not** request-rate-limited (unlike private REST/query endpoints at 240/min); they rely on ingestion backpressure and project quotas.

## 4. Console Do Not Track & Browser Privacy Signals

- **Console Do Not Track (`donottrack.sh`):**
  - **Domain note:** `consoledonottrack.com` is currently parked/hijacked by unrelated spam; the canonical specification is hosted at `donottrack.sh`.
  - **Exact rule:** *"If `DO_NOT_TRACK` is set to `1`, disable all tracking."*
  - **Values:** `"1"` disables all tracking. `"0"`, `"false"`, empty string `""`, or unset must **not** disable tracking (do not treat arbitrary non-empty strings as opt-out, or `DO_NOT_TRACK=0` / `DO_NOT_TRACK=false` would erroneously opt out).
- **Browser privacy signals:**
  - **W3C Global Privacy Control (GPC, `w3c.github.io/gpc`):** `navigator.globalPrivacyControl === true` (boolean; corresponds to HTTP `Sec-GPC: 1`). Legally enforceable under CA/CO/CT privacy laws.
  - **Do Not Track (DNT, legacy):** `navigator.doNotTrack === "1"` or `"yes"` (also `window.doNotTrack === "1"` in older Safari/WebKit and `navigator.msDoNotTrack === "1"` in legacy IE11/EdgeHTML). DNT is deprecated and voluntary, so check both GPC and DNT before initializing browser telemetry.

## 5. `posthog-js` & `@sentry/browser` on Static Astro 7 + Starlight (`site/`)

- **Navigation model in `site/`:**
  - [site/package.json](file:///Users/ianpascoe/.worktrees/offrig/t3-26fb5e57-564370551acf27c6/site/package.json) uses `astro ^7.4.14` and `@astrojs/starlight ^0.43.2`; [site/astro.config.mjs](file:///Users/ianpascoe/.worktrees/offrig/t3-26fb5e57-564370551acf27c6/site/astro.config.mjs) sets `output: "static"` with **no** `<ClientRouter />` or `ViewTransitions` anywhere in `site/src/`.
  - Therefore `site/` uses standard MPA full-page loads—pageview capture on initial load works cleanly without SPA route-change listeners.
- **`posthog-js` cookieless / minimal-privacy configuration (`posthog.com/docs/libraries/js/config`):**
  - `persistence: 'memory'` — keeps state strictly in page RAM for the current page load (no cookies, `localStorage`, or `sessionStorage`).
  - `cookieless_mode: 'always'` — never writes cookies or web storage (uses server-side privacy hash; requires enabling cookieless tracking in PostHog project settings).
  - `person_profiles: 'never'` — turns `posthog.identify()` into a no-op and prevents person profile creation.
  - `autocapture: false`, `disable_session_recording: true`, `disable_surveys: true`.
  - `respect_dnt: true` — **Gotcha:** `posthog-js` `respect_dnt` checks DNT only, not `navigator.globalPrivacyControl`, so check `navigator.globalPrivacyControl === true` (and DNT) in the wrapper script before calling `posthog.init()`.
  - **Gotcha on `ip`:** `ip: false` is **not** a supported `posthog-js` option, and `property_denylist: ['$ip']` does not strip server-inferred `$ip` from HTTP headers. Rely on PostHog project setting **"Discard client IP data"**.
- **`@sentry/browser` minimal privacy configuration (`docs.sentry.io`):**
  - `sendDefaultPii: false` (default; avoids capturing IP/user headers).
  - Omit `browserTracingIntegration()` and `replayIntegration()` to avoid tracing/session-replay overhead and DOM capture.
  - Use `beforeSend(event)` to scrub any sensitive fields (or return `null` if GPC/DNT is active).
  - **Bundle size:** Base error-only CDN bundle (`bundle.min.js`) is ~21–28 KB gzipped (~70–90 KB minified); installing `@sentry/browser` via npm with Vite/Rollup tree-shaking strips unused integrations further.

## Sources

- Sentry Envelopes & Event Payloads: `develop.sentry.dev/sdk/envelopes/`, `develop.sentry.dev/sdk/event-payloads/`
- Sentry Privacy & Rate Limits: `docs.sentry.io` ("Prevent Storing of IP Addresses", Advanced Data Scrubbing, `X-Sentry-Rate-Limits`)
- `sentry` crate & `sentry-rust`: `crates.io/api/v1/crates/sentry` (`0.49.6`), `raw.githubusercontent.com/getsentry/sentry-rust/0.49.6/sentry/Cargo.toml`, `Cargo.lock`
- Rust stdlib & Cargo: `doc.rust-lang.org/std/panic/fn.set_hook.html`, `doc.rust-lang.org/std/backtrace/`, `doc.rust-lang.org/cargo/reference/unstable.html` (`--remap-path-prefix`, `trim-paths` stabilized in Cargo 1.101)
- PostHog Capture API & `posthog-js`: `posthog.com/docs/api/capture`, `posthog.com/docs/api/overview`, `posthog.com/docs/libraries/js/config`
- Console Do Not Track & W3C GPC: `donottrack.sh`, `w3c.github.io/gpc/`
- Local workspace files: [Cargo.toml](file:///Users/ianpascoe/.worktrees/offrig/t3-26fb5e57-564370551acf27c6/Cargo.toml), [crates/offrig/Cargo.toml](file:///Users/ianpascoe/.worktrees/offrig/t3-26fb5e57-564370551acf27c6/crates/offrig/Cargo.toml), [site/astro.config.mjs](file:///Users/ianpascoe/.worktrees/offrig/t3-26fb5e57-564370551acf27c6/site/astro.config.mjs), [site/package.json](file:///Users/ianpascoe/.worktrees/offrig/t3-26fb5e57-564370551acf27c6/site/package.json)
