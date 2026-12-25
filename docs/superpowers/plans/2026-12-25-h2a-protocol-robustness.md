# H2a Protocol Robustness (v0.1.6) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix hardening-spec H2 items 6, 8, 9, 10: PostgreSQL extended-protocol decoding, CancelRequest/GSSENCRequest, pre-auth resource bounds, and a transient-`accept()` crash.

**Architecture:** Make `PostgresCodec` direction-aware, replace panicking reads with checked reads and length validation, add two startup-phase message variants, and harden the connection preamble in `src/main.rs`.

**Tech Stack:** Rust 2024, tokio, tokio-util codec, bytes.

**Spec:** `docs/superpowers/specs/2026-12-25-00-hardening-prerequisites-design.md` (H2 items 6, 8, 9, 10). Items 7, 11, 12 are the follow-up plan H2b.

## Global Constraints
- `PostgresCodec::new()` stays the client-facing codec (starts in startup mode); `PostgresCodec::new_upstream()` stays the server-facing codec.
- PostgreSQL startup packets: length 8..=10_000 (the server's own limit); regular messages: length ≥ 4 and ≤ 1 GiB.
- Existing behavior for valid traffic must not change; `cargo fmt --check` and `cargo clippy --all-targets --all-features -- -D warnings` pass.
- No commit before the subagent review gate.

## Review Focus
- Client `Describe` (`'D'`, payload `S`/`P` + name + NUL), `Close`, `Bind`, `Execute`, `Sync`, `CopyData` round-trip unchanged through the client codec.
- Truncated payloads for `T`, `D`, `P`, startup parameters return `Err`, never panic, including `num_fields`/`num_cols` larger than the payload.
- A frame header claiming 4 GiB makes the decoder return `Ok(None)` or `Err` without reserving more than 1 MiB up front.
- `length < 4` regular frames (e.g. `0`) return `Err` (today `advance(5)` panics).
- CancelRequest after the SSL negotiation and on a plain connection reaches the upstream unchanged and the connection then closes; GSSENCRequest is answered `N` and the next message is still read.
- A client that connects and sends nothing is dropped after the startup timeout and releases its connection slot.

---

### Task 1: Direction-aware, panic-free PostgreSQL codec
**Files:** Modify `src/protocol/postgres.rs`
**Interfaces:** Produces `PostgresCodec { is_startup: bool, from_server: bool }` (`new()` → `from_server: false`, `new_upstream()` → `from_server: true`); consts `MAX_STARTUP_LEN: usize = 10_000`, `MAX_MESSAGE_LEN: usize = 1 << 30`, `MAX_PREALLOC: usize = 1 << 20`.
- [ ] **Step 1: Failing tests** (`postgres.rs` tests): `client_describe_is_regular_message` (client codec, bytes `D, 0,0,0,6, b'S', 0` → `PgMessage::Regular` with `message_type == b'D'`, payload `[b'S', 0]`); `server_data_row_still_decodes` (upstream codec); `client_codec_ignores_t_semantics` not needed. `truncated_row_description_errors` (num_fields=1 with empty rest), `truncated_data_row_errors`, `truncated_parse_errors`, `regular_length_below_four_errors` (`b'Q', 0,0,0,0`), `oversized_frame_does_not_preallocate` (header `b'Q', 0xFF,0xFF,0xFF,0xFF`: result is `Err`, and `src.capacity()` afterwards ≤ `MAX_PREALLOC` + input len), `startup_length_bounds` (length 7 and 10_001 → `Err`).
- [ ] **Step 2:** `cargo test --bin iron-veil protocol::postgres` → FAIL.
- [ ] **Step 3:** Add `from_server`; decode `b'T'` and `b'D'` only when `from_server`, otherwise fall through to `Regular`. Add a `fn need(data: &impl Buf, n: usize, what: &str) -> Result<()>` helper and use it before every fixed-size read in `T`, `P`, `read_cstring*` callers. Validate lengths as listed in Global Constraints; reserve at most `MAX_PREALLOC` per call.
- [ ] **Step 4:** tests PASS; all pre-existing codec tests still pass.

### Task 2: CancelRequest and GSSENCRequest
**Files:** Modify `src/protocol/postgres.rs`, `src/main.rs`
**Interfaces:** Produces `PgMessage::CancelRequest { process_id: u32, secret_key: u32 }` (code 80877102, length 16) and `PgMessage::GssEncRequest` (code 80877104, length 8), both decoded only in startup mode (the codec stays in startup mode after `GssEncRequest`), both encodable.
- [ ] **Step 1: Failing tests:** decode/encode round trip for both; `cancel_request_does_not_leave_startup_mode_incorrectly` (after `CancelRequest` the codec returns `None` for empty input and does not parse the next bytes as a regular frame); in `main.rs` tests nothing socket-based.
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3:** Implement variants and codec branches before the generic startup parse. In `handle_postgres_protocol_inner` client→upstream loop add an arm for `PgMessage::GssEncRequest` that writes `N` to the client (same as the existing `SSLRequest` arm); `CancelRequest` falls into the forwarding arm unchanged (the cancel key is the upstream's own, passed through in `BackendKeyData`).
- [ ] **Step 4:** tests PASS.

### Task 3: Startup timeout, accept loop, connection cap default
**Files:** Modify `src/main.rs`, `src/config.rs`
**Interfaces:** Produces `async fn peek_startup(socket: &TcpStream, buf: &mut [u8; 8], timeout: Duration) -> Result<usize>`; `fn resolve_max_connections(limits: Option<&LimitsConfig>) -> usize` (`DEFAULT_MAX_CONNECTIONS = 10_000` when unset); const `CLIENT_STARTUP_TIMEOUT: Duration = 30 s`.
- [ ] **Step 1: Failing tests:** `peek_startup_times_out_on_silent_client` (real loopback `TcpListener`, client connects and sends nothing, timeout 50 ms → `Err`); `peek_startup_returns_bytes` ; `resolve_max_connections` default / explicit / zero-is-treated-as-default-not-unlimited.
- [ ] **Step 2:** run → FAIL.
- [ ] **Step 3:** Use `peek_startup` in the PostgreSQL preamble (and the MySQL path if it peeks; otherwise leave). Replace `accept_result?` (`main.rs:~608`) with a match: on `Err`, `warn!`, `tokio::time::sleep(100 ms)`, `continue`. Use `resolve_max_connections` where `max_connections` is read (`main.rs:~576`).
- [ ] **Step 4:** tests PASS; `RELEASE_NOTES_v0.1.6.md` lists the new default cap and timeout.

### Task 4: Verification and review gate
- [ ] **Step 1:** `cargo fmt --check`, clippy `-D warnings`, `cargo test --bin iron-veil`; start the compose stack and run `IRONVEIL_REQUIRE_SERVICES=1 cargo test --all-features`; with `psql`, run an extended-protocol query through the proxy (`\bind` / `\parse`+`\bindx` or `psql -c` with `PQexecParams` via a prepared statement) and a `Ctrl-C` style cancel (`SELECT pg_sleep(30)` then `pg_cancel_backend` from another session is acceptable). Tear the stack down afterwards.
- [ ] **Step 2:** Dispatch a fresh read-only review subagent on `git diff` with the Review Focus list; fix confirmed findings; re-run Step 1.
- [ ] **Step 3:** Commit (no attribution lines), push, open a PR against `main`.
