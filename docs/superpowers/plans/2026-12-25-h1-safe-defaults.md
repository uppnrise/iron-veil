# H1 Safe Defaults (v0.1.5) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the H1 items of the hardening spec: safe management-API defaults, constant-time key check, no real values in logs, a usable default pool size, and patched dependencies.

**Architecture:** Small, independent changes in `src/api.rs`, `src/config.rs`, `src/interceptor.rs`, `src/main.rs`, `proxy.yaml`, compose/Docker files. Pure helper functions carry the logic so each is unit-testable without sockets.

**Tech Stack:** Rust 2024, axum 0.8, tower-http 0.7 (cors), `subtle` 2.6, Next.js (web).

**Spec:** `docs/superpowers/specs/2026-12-25-00-hardening-prerequisites-design.md` (H1 items 1-5)

## Global Constraints
- Existing `proxy.yaml` files without the new keys must keep parsing (all new keys optional with defaults).
- `cargo fmt --check` and `cargo clippy --all-targets --all-features -- -D warnings` must pass (CI).
- No commit before the subagent review gate (final task).
- Out of scope (own plan, H1b): web CSP/security headers, `NEXT_PUBLIC_` key removal, Node pinning, H2/H3 items.

## Review Focus
- `::1`, `127.0.0.1` are loopback; `0.0.0.0`, `::`, LAN addresses and IPv4-mapped non-loopback are not.
- An empty-string `api_key` or `jwt_secret` counts as NOT configured.
- Keys of different length or non-ASCII compare false, never panic.
- CORS: `*`, empty string, trailing-slash and malformed origins in config are rejected at startup with a clear error.
- SQL redaction: escaped quotes (`'it''s'`), unterminated string, comments, multibyte text, dollar quoting never panic and never leave a literal in the output.
- `include_original: true` still truncates to 50 chars.

---

### Task 1: Constant-time key comparison
**Files:** Modify `Cargo.toml`, `src/api.rs`
**Interfaces:** Produces `fn keys_equal(provided: &str, expected: &str) -> bool` (private, in `api.rs`).
- [ ] **Step 1: Failing tests** in `api.rs` `mod tests`: `keys_equal_matches_identical`, `keys_equal_rejects_different_same_length`, `keys_equal_rejects_different_length`, `keys_equal_rejects_prefix`, `keys_equal_handles_non_ascii` (assert `keys_equal("ключ","ключ")`, not equal to `"kluch"`).
- [ ] **Step 2:** `cargo test keys_equal` → FAIL (not defined).
- [ ] **Step 3:** Add `subtle = "2.6"`; implement `keys_equal` with `subtle::ConstantTimeEq` on bytes (`ct_eq(...).into()`); replace `provided_key == expected_key` (`api.rs:68`).
- [ ] **Step 4:** `cargo test keys_equal` → PASS.

### Task 2: Loopback-by-default API bind with auth guard
**Files:** Modify `src/main.rs` (Args, startup), `src/api.rs`, `docker-compose.yml`, `Dockerfile`, `README.md`
**Interfaces:** Produces `pub fn validate_api_bind(bind: IpAddr, auth_configured: bool, allow_unauthenticated: bool) -> Result<(), String>` and `pub fn auth_configured(api: Option<&ApiConfig>) -> bool` in `api.rs`; `start_api_server(bind: IpAddr, port: u16, state: AppState)`.
- [ ] **Step 1: Failing tests** (`api.rs`): loopback v4/v6 + no auth → Ok; `0.0.0.0` + no auth → Err containing `--allow-unauthenticated-api`; `0.0.0.0` + auth → Ok; `0.0.0.0` + no auth + allow flag → Ok; `::` + no auth → Err; `auth_configured` is false for `None`, for empty-string key, for empty-string jwt secret; true for a non-empty key or secret.
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3:** Implement both fns. Add CLI args `--api-bind <IP>` (default `127.0.0.1`) and `--allow-unauthenticated-api` (bool flag). In `main()` call `validate_api_bind` before spawning the API task; on `Err` print the message and exit non-zero. When bind is non-loopback and the flag is used, `warn!` loudly. Change `SocketAddr::from(([0,0,0,0], port))` to use `bind`. Pass `--api-bind 0.0.0.0` in the `Dockerfile` CMD; in `docker-compose.yml` add `--api-bind 0.0.0.0 --allow-unauthenticated-api` with a comment "development only". README: document both flags and that containers must set `api.api_key`.
- [ ] **Step 4:** `cargo test api::` → PASS; manual: `cargo run -- --api-bind 0.0.0.0` with `api: null` exits non-zero with the message.

### Task 3: CORS allow-list
**Files:** Modify `src/config.rs` (`ApiConfig.cors_allowed_origins: Vec<String>`, `#[serde(default)]`), `src/api.rs`
**Interfaces:** Produces `fn build_cors_layer(origins: &[String]) -> Result<CorsLayer, String>` in `api.rs`. Default when list empty: `http://localhost:3000`, `http://127.0.0.1:3000`.
- [ ] **Step 1: Failing tests:** empty list → Ok (defaults); `["https://ui.example.com"]` → Ok; `["*"]`, `[""]`, `["https://ui.example.com/"]`, `["not a url"]` → Err.
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3:** Implement with `AllowOrigin::list`, methods GET/POST/OPTIONS, headers `content-type`, `authorization`, `x-api-key`. Replace `CorsLayer::permissive()` (`api.rs:210`); read origins from config at startup; error aborts startup. Restart needed to change (document in README).
- [ ] **Step 4:** tests PASS.

### Task 4: Redact real values in logs
**Files:** Modify `src/config.rs` (`LoggingConfig { include_original: bool }`, `AppConfig.logging: Option<LoggingConfig>`), `src/interceptor.rs`, `src/main.rs`
**Interfaces:** Produces in `interceptor.rs`: `pub fn original_preview(val: &[u8], include: bool) -> String` (`"[redacted]"` when `!include`, else lossy text truncated to 50 chars + `...`), and in a new `src/redact.rs`: `pub fn redact_sql(sql: &str, include_full: bool) -> String` (when `!include_full`: replace single-quoted strings and numeric literals with `?`, strip `--` and `/* */` comments, cap at 200 chars + `...`; never panics on any `&str`).
- [ ] **Step 1: Failing tests:** `original_preview` redacted/included/truncated/invalid-UTF-8; `redact_sql`: `"SELECT * FROM u WHERE email='a@b.com' AND id=42"` → `"SELECT * FROM u WHERE email=? AND id=?"`; `'it''s'` → `?`; unterminated `'abc` → ends with `?`; comment with a quote is stripped; multibyte text preserved outside literals; identifiers like `col1` untouched; 1000-char query capped; `include_full=true` returns input unchanged except length cap 4096.
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3:** Implement both. Replace the four `"original": original_val_preview` sites and `original_val_preview` computations in `interceptor.rs` (PG ~258-385, MySQL ~490-568) with `original_preview(val, include)` where `include` comes from `config.logging.include_original` read once per message. Apply `redact_sql` to every `LogEntry.content` that carries SQL (`main.rs` PG `Query` ~L979, PG `Parse`, MySQL query) using the same flag. Default is `false`.
- [ ] **Step 4:** `cargo test` for the new modules PASS; add an interceptor-level test asserting the log `details` JSON contains no raw value by default and contains it when `include_original: true`.

### Task 5: Usable default pool size
**Files:** Modify `proxy.yaml`, `src/config.rs`, `src/main.rs`
**Interfaces:** Produces `LimitsConfig::pool_size_warning(&self) -> Option<&'static str>` (Some when `upstream_pool_size == Some(n)` with `n < 2`).
- [ ] **Step 1: Failing tests:** `pool_size_warning` Some for `Some(1)` and `Some(0)`, None for `None` and `Some(2)`; `shipped_proxy_yaml_allows_concurrency`: `include_str!("../proxy.yaml")` parses as `AppConfig` and its `upstream_pool_size` is `None` or ≥ 2.
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3:** Set `upstream_pool_size: 100`, `upstream_pool_wait_timeout_secs: 5` in `proxy.yaml`; call `pool_size_warning` at startup and `warn!` its message.
- [ ] **Step 4:** tests PASS.

### Task 6: Dependency updates
**Files:** Modify `Cargo.toml`, `Cargo.lock`, `web/package.json`, `web/package-lock.json`, `RELEASE_NOTES_v0.1.5.md` (new)
- [ ] **Step 1:** `cargo update -p rustls -p tokio`; raise floors to `rustls = "0.23.49"`, `tokio = "1.55"`; add `rust-version = "1.88"` under `[package]`. Do NOT bump jsonwebtoken/notify/metrics majors here.
- [ ] **Step 2:** In `web/`: `npm install next@16.5.3 eslint-config-next@latest --save-exact=false`; then `npm audit --omit=dev` must report 0 and `npm test` must pass; if dev-only advisories remain, leave them and list them in the release notes.
- [ ] **Step 3:** Write `RELEASE_NOTES_v0.1.5.md` listing behavior changes: API bind default, CORS allow-list, redacted logs, new pool default, dependency bumps, and the new flags/keys.
- [ ] **Step 4:** `cargo build`, `cargo test --lib` and `npm test` PASS.

### Task 7: Verification and review gate
- [ ] **Step 1:** `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --lib`, `cd web && npm test && npm run build` all pass. (Integration tests need the docker stack; run them if Docker is available, otherwise state that they were not run.)
- [ ] **Step 2:** Dispatch a fresh review subagent on `git diff` (code only, no author conclusions) with the Review Focus list; fix confirmed findings; re-run Step 1.
- [ ] **Step 3:** Only then commit, as separate commits per task where files do not overlap, otherwise one commit per logical group. No attribution lines.
