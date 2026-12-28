# H2b Scanner Hardening and Fail-Closed Masking Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix hardening-spec H2 items 11 and 12: make `db_scanner` safe against injection/resource abuse, and add an opt-in fail-closed policy for masking failures.

**Architecture:** Scanner builds its connection with `tokio_postgres::Config` (no string formatting), quotes identifiers, bounds work (sample size, timeout, concurrency) and fixes a multibyte panic. Interceptors consult a new `masking.on_error` policy when an explicit `json` rule cannot be applied.

**Tech Stack:** Rust 2024, tokio, tokio-postgres, axum, serde.

**Spec:** `docs/superpowers/specs/2026-12-25-00-hardening-prerequisites-design.md` (H2 items 11, 12).

## Global Constraints
- New `proxy.yaml` keys are optional; default `masking.on_error: passthrough` keeps today's behavior.
- `ScanConfig` JSON shape stays compatible; `sample_size` above the cap is clamped, not rejected.
- `cargo fmt --check` and `cargo clippy --all-targets --all-features -- -D warnings` pass; no commit before the subagent review gate; no attribution lines in commits/PR.

## Review Focus
- `database`/`username`/`password` containing spaces, `host=`, `port=`, quotes, backslashes must reach the server verbatim and never add a second host.
- Schema/table names containing `"`, `;`, NUL, unicode must not break out of the quoted identifier; NUL is rejected.
- `sample_size` 0, `usize::MAX` → 1 and 1000 rows.
- Multibyte sample values (emoji, CJK, combining chars) never panic in `mask_sample`.
- A third concurrent scan returns 429 (`scan_busy`); a hung scan returns 504 (`scan_timeout`) and releases its permit.
- `on_error: drop_connection` closes the connection on non-UTF-8 / non-JSON values in a `json` column (PG and MySQL) and logs no original values; `passthrough` still forwards.
- Unknown `on_error` value fails config load/reload.

---

### Task 1: Scanner injection and panic fixes
**Files:** Modify `src/db_scanner.rs`
**Interfaces:** Produces `fn build_pg_config(host: &str, port: u16, cfg: &ScanConfig) -> tokio_postgres::Config`; `fn quote_ident(s: &str) -> Result<String, ScanError>`; `const MAX_SAMPLE_SIZE: usize = 1000`; `fn effective_sample_size(n: usize) -> usize`; `ScanError::InvalidRequest(String)`.
- [ ] Failing tests: `config_builder_keeps_injected_fields_verbatim` (database `"db host=evil.example port=1"`, user `"a password=b"`, password `"p w'd\\"` → exactly one host, port unchanged, fields equal the raw input); `quote_ident_escapes_quotes` (`a"b` → `"a""b"`), `quote_ident_rejects_nul`, `sample_size_is_clamped` (0→1, 5000→1000), `mask_sample_handles_multibyte` (`"é😀日本語テスト"`, `"日本"`, 9-char CJK) no panic and char-based.
- [ ] Implement; sample query selects only scannable columns (quoted), `LIMIT` from `effective_sample_size`.
- [ ] `cargo test --bin iron-veil db_scanner` passes.

### Task 2: Scanner timeout and concurrency limit
**Files:** Modify `src/db_scanner.rs`, `src/api.rs`
**Interfaces:** Produces `ScanError::Busy` (HTTP 429, code `scan_busy`), `ScanError::Timeout` (HTTP 504, code `scan_timeout`); `const MAX_CONCURRENT_SCANS: usize = 2`, `const SCAN_TIMEOUT: Duration = 120 s`, session `statement_timeout = 30s` and `default_transaction_read_only = on` set after connect.
- [ ] Failing tests: `scan_permits_are_limited` (acquire helper returns `Busy` for the third holder, frees on drop), `with_scan_limits_times_out` (generic helper wraps a future with a short timeout → `Timeout` and permit released), api tests `scan_error_response` maps Busy→429 / Timeout→504 / InvalidRequest→400.
- [ ] Implement; wrap `scan` and `get_schema` bodies.

### Task 3: `masking.on_error` fail-closed policy
**Files:** Modify `src/config.rs`, `src/interceptor.rs`, `src/main.rs` (warning), all `AppConfig { .. }` literals (`masking: None`)
**Interfaces:** Produces `MaskingConfig { on_error: MaskingOnError }`, `enum MaskingOnError { Passthrough (default), DropConnection }` (serde snake_case), `AppConfig.masking: Option<MaskingConfig>`.
- [ ] Failing tests: config parse (`masking: {on_error: drop_connection}`, default, unknown value errors); Anonymizer and MySqlAnonymizer with an explicit `json` rule: non-JSON and non-UTF-8 values → `Err` under `drop_connection` with no value in logs, `Ok` and unchanged under `passthrough`.
- [ ] Implement helper `fn on_masking_failure(policy, column_idx, reason) -> Result<()>` (records metric, adds a `MaskingError` log entry without values, returns `Err` only for `DropConnection`); use at the three failure sites per interceptor.

### Task 4: Docs and verification
**Files:** Modify `README.md`, `proxy.yaml` (commented example), hardening spec status
- [ ] Document `masking.on_error`, scanner limits and the 429/504/400 responses.
- [ ] Run fmt, clippy, unit + docker integration tests; manual API checks (injection payload returns an auth/connect error without contacting another host; 3 concurrent scans → 429).
- [ ] Independent subagent review, fix findings, commit, push, open PR (do not merge).
