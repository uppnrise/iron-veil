# Hardening and Shared Prerequisites (R0) — Design

Status: FINAL DRAFT for owner approval. Nothing is implemented. Do this BEFORE the other three specs.
Findings come from a read-only review on 2026-12-25; items marked (V) were verified by reading the code, (S) are suspected and need a reproducing test first.

## Intent
The three planned features (guardrails, routing, pooling) build on code paths that currently have security and correctness gaps. Building a policy feature on top of a proxy whose masking and management plane can be bypassed would give false assurance. Fix the defaults and shared foundations first.

## Goals
Phase H1 — safe defaults (small, ship first):
1. Management API: when `api` is null, bind `127.0.0.1` only (currently `0.0.0.0`, `src/api.rs:213`) and log a loud warning; require an `api_key` or `jwt_secret` whenever the bind address is non-loopback. Replace `CorsLayer::permissive()` (`api.rs:210`) with an explicit allow-list (default: same origin / the bundled web UI origin). (V)
2. Constant-time API-key comparison (`api.rs:68`, `subtle`). (V)
3. Stop logging real values: `interceptor.rs` writes `"original"` (first 50 chars of the unmasked value) into logs served by `GET /logs`. Default to redacted; allow `logging.include_original: true` only for local debugging. Same for full SQL text (`main.rs:979-988`): default to a normalized/truncated form. (V)
4. Shipped `proxy.yaml`: `limits.upstream_pool_size: 1` with a 2 s wait lets exactly one client connection through (the lease is held for the whole connection). Change the shipped value to unlimited/sensible (e.g. 100), and add a startup warning when `upstream_pool_size < 2`. (V)
5. Dependency updates (see table below).

Phase H2 — correctness of what is already claimed:
6. PostgreSQL codec must be direction-aware: a client `Describe` message (`'D'`) is currently decoded as a server `DataRow` (`protocol/postgres.rs:184`), breaking extended-protocol clients (JDBC, pgx, psycopg3, asyncpg). Add a failing test first. (V by reading; reproduce before fixing)
7. Reset/derive `target_cols` per statement so Execute-without-Describe does not reuse stale columns. (S)
8. Handle PG `CancelRequest` (80877102) and `GSSENCRequest` explicitly; today they are parsed as Startup. (V)
9. Bound allocations: cap PG/MySQL message length before `reserve` (`postgres.rs:95-98,150-153`), add a startup-read timeout, and a sane default `max_connections`. (V)
10. `accept()?` at `main.rs:575` ends the whole proxy on transient errors (e.g. EMFILE): log and continue. (V)
11. (DONE in H2b) `db_scanner`: escape/parameterize connection-string fields (`db_scanner.rs:292`, credential/host injection → SSRF), escape identifiers (`:441`), cap `sample_size`, add timeout and concurrency limit, fix multibyte slicing panic in `mask_sample` (`:610`). (V)
12. (DONE in H2b) Fail-closed option for masking failures: `masking.on_error: passthrough | drop_connection` (today the `json` strategy forwards the raw value on parse failure, `interceptor.rs:293`). (V)

Phase H3 — foundations the feature specs depend on:
13. `SessionCtx { user, database, protocol, client_addr }` captured per connection from the PG StartupMessage and MySQL HandshakeResponse (currently forwarded/dropped without being kept: `main.rs:1028`, `1204`).
14. Move `UpstreamSlotManager` out of `main.rs` into its own module, and make PG read the client StartupMessage BEFORE connecting upstream and acquiring a slot (today it connects first, `main.rs:857-891`).
15. Non-fatal protocol error builders (PG ErrorResponse + ReadyForQuery, with skip-until-Sync in extended protocol; MySQL ERR with correct sequence id). Existing `build_*_error_packet` helpers are FATAL/pre-auth style.

## Known gaps recorded, not fixed here (own specs)
- MySQL prepared statements (COM_STMT_PREPARE/EXECUTE, binary rows) are neither decoded nor masked. This is a masking bypass today (V). Tracked in the guardrails spec phase G3 and needs its own masking spec.
- PG: rules match result-column names only (aliases/expressions evade), COPY data and ErrorResponse text unmasked, binary-format columns ignored, table-OID map loaded once per connection. MySQL: exact-case name matching, >16 MB rows, CLIENT_SSL not handled. README must state these limits until fixed.
- Upstream TLS: PG falls back to cleartext if upstream answers `N`; no custom CA option; MySQL has no TLS at all.

## Non-goals
New features; changing masking strategies; MySQL TLS.

## Anti-goals
Breaking existing `proxy.yaml` files: new keys optional; behavior changes (bind address, pool size, original-value logging) are listed in release notes as intentional.

## Approaches
Single "hardening" release split in H1/H2/H3 (recommended: H1 is a quick 0.1.5 patch, H2 and H3 follow) versus folding each fix into whichever feature touches it. Rejected the latter: it hides security fixes inside feature PRs and delays the default-config fixes.

## Dependency actions (verified against crates.io/npm and RustSec on 2026-12-25)
| Item | State | Action |
|---|---|---|
| rustls 0.23.45 | 4 RustSec advisories (-0346 secret exposure via Debug, medium), fixed in ≥0.23.46; latest 0.23.49 | `cargo update -p rustls`, raise floor |
| tokio 1.53.1 | RUSTSEC-2026-0386 (informational), fixed ≥1.53.3; avoid exactly 1.54.0 | update to 1.55 |
| jsonwebtoken 11.1→12.0, notify 8.2→9.0, metrics 0.24→0.25, metrics-exporter-prometheus 0.18→0.19 | one major behind | upgrade one at a time; test hot reload and metrics names |
| serde_yaml_ng 0.10 | no release since 2024-05 | watch, no action |
| Cargo.toml | no `rust-version`; code needs ≥1.88 (let-chains, edition 2024) | add `rust-version` |
| subtle 2.6 (already transitive) | not a direct dep | add for constant-time compare |
| secrecy / zeroize | secrets are plain `String` in `AppConfig`, rewritten to disk by `save_config` | `SecretString` for `api_key`/`jwt_secret` |
| sqlparser | absent | add in guardrails G1 (also replaces `split_whitespace` query-type sniffing at `main.rs` ~991/1013/1268) |
| web: next 16.4.5 | latest 16.5.3 | update |
| web: eslint-config-next / typescript-eslint | pulls vulnerable `minimatch`/`glob` (dev only) | update; use `overrides` if still flagged |
| web: parse5 (via jsdom) | high DoS, dev/test only; `npm audit --omit=dev` = 0 | `overrides` or wait for jsdom |
| web: framer-motion 13→15, @testing-library/jest-dom 7→8, eslint 9→10, typescript 6→7 | majors behind | bump framer-motion/jest-dom; hold eslint/typescript |
| web: API key/JWT in `localStorage`; `NEXT_PUBLIC_IRONVEIL_API_KEY` inlined into the client bundle; no CSP/security headers; `http://` base URL allowed | exposure | add CSP and headers in `next.config.ts`, warn/remove the `NEXT_PUBLIC_` key, prefer a server-side route handler (BFF) holding the key |
| web: Node version unpinned (no `engines`, `.nvmrc`, CI Node step) | Next 16 needs ≥20.9 | pin in `engines` and CI |

## Testing
Each fix lands with a failing test first: API default bind and auth matrix, log redaction, Describe/Execute round trip with a real driver, CancelRequest, oversized length rejection, scanner injection payloads, pool default under 2 concurrent clients.

## Open questions (owner)
1. Is it acceptable to change the default API bind to loopback (breaks the compose setup unless an API key and explicit bind are set)? Recommended: yes, and update compose.
2. Should `include_original` exist at all, or be removed?
3. Ship H1 as v0.1.5 immediately?
