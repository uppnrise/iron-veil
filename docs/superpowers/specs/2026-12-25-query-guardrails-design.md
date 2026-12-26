# Query Guardrails (ROADMAP #18 + #31) — Design

Status: FINAL DRAFT for owner approval. Nothing is implemented. Depends on R0 (hardening) items 13 and 15.

## Intent
IronVeil sees every client statement. Operators want to block dangerous statements (`DROP`, `TRUNCATE`, `DELETE`/`UPDATE` without `WHERE`), roll rules out safely, and audit every block or override.

## Goals
- Built-in and custom deny rules, optional allow rules, per protocol (PostgreSQL first).
- Modes per rule: `off`, `dry_run` (log + metric only), `enforce` (reject with a protocol-correct, non-fatal error; connection stays usable).
- Per-user/database exceptions, config-defined, audited.
- Metrics and audit events for every decision; hot reload via the existing config watcher.

## Non-goals
Query rewriting/sanitization; row-level or role-aware policy (#22); runtime-created exceptions through the API (that is #27); `/guard/test` endpoint and web UI in the first phases.

## Anti-goals
Silent false positives (new rules default to `dry_run`); a MySQL guard that looks protective but is bypassed by prepared statements; latency on the masking hot path.

## Verified constraints
- Real hook points are the client→upstream arms in `src/main.rs`: PG `PgMessage::Query`/`Parse` (~L982-1026) and MySQL `handle_mysql_protocol` (~L1262). The codecs in `src/protocol/*` only decode; they are not the hook.
- PG decodes `Q` and `P`; MySQL decodes only `COM_QUERY`. A `COM_STMT_PREPARE` response begins with `0x00` and is currently mis-parsed as an OK packet (`mysql.rs` ~L296), so adding PREPARE needs response-side state too.
- User and database are not available at the hook today: PG Startup is forwarded blindly (`main.rs:1028`), MySQL handshake user/db is read and dropped (`:1204`). Needs `SessionCtx` (R0 #13).
- A PG block must send ErrorResponse + ReadyForQuery, and in the extended protocol skip messages until Sync, or the connection desyncs. MySQL ERR needs the right sequence id. Needs non-fatal error builders (R0 #15).
- Internal queries (PG OID bootstrap, `main.rs:~1087`) must bypass the guard.
- Audit event types exist in three places that must stay in sync: `config::AuditEventType`, `audit::AuditEventType`, and the manual match in `state.rs` (~L184-215). Audit memory cap is 1000 entries (`audit.rs:21`), so dry-run decisions must be sampled/aggregated to avoid flooding it.
- `save_config` (`state.rs:~268`) rewrites the whole YAML: `query_guard` must be `Serialize`. `AppConfig` has no `deny_unknown_fields`, so a typo like `mod: enforce` silently disables a security rule: validate the `query_guard` section strictly and reject a reload that fails.

## Approaches
1. Regex/token heuristics — cheap, wrong on comments, CTEs, quoting.
2. `sqlparser` crate with a statement cache — accurate `WHERE` detection; new dependency; second code path needed for parse failures.
3. Policy engine (OPA/CEL) — that is #22.

**Chosen (pending approval): 2**, with `on_parse_error: allow | block` (default `allow`, always counted and logged) instead of a separate regex fallback, to avoid maintaining two engines.

## Design
- `src/guard.rs`: `evaluate(sql, &SessionCtx) -> GuardDecision { Allow, Block{rule}, DryRunBlock{rule} }`.
- Config:
  ```yaml
  query_guard:
    mode: dry_run            # off | dry_run | enforce
    on_parse_error: allow    # allow | block
    mysql_prepared_statements: deny   # inspect | deny | passthrough (passthrough = unprotected, warns at startup)
    builtin: [drop, truncate, delete_without_where, update_without_where]
    deny: [{ pattern: "...", mode: enforce }]
    exceptions: [{ user: migrator, database: app, rules: [drop], expires: "2027-01-31T00:00:00Z" }]   # RFC 3339, UTC
  ```
- Audit events `query_blocked`, `query_guard_dry_run`, `query_guard_exception_used`; metrics `ironveil_queries_blocked_total{rule,mode,protocol}`, `ironveil_guard_parse_errors_total`.
- API (later phase): `GET /guard/rules` in the protected group (`api.rs:~191-203`); `/guard/test` deferred because query text already reaches `/logs`.

## Phases (each with a testable milestone)
- **G1 (PG, dry_run):** sqlparser guard on `Q`/`Parse`. Test: `DELETE FROM t` is logged, forwarded, and the metric increments; `DELETE FROM t WHERE id=1` is not flagged.
- **G2 (PG, enforce):** non-fatal error + ReadyForQuery, skip-to-Sync. Test: blocked statement errors, next statement on the same connection works; exceptions and expiry.
- **G3 (MySQL):** `COM_QUERY` guard, plus `COM_STMT_PREPARE` decoding with response state (or `deny` mode). Test: a driver using prepared statements cannot bypass `enforce`.

## Open questions (owner)
1. `sqlparser` as a new dependency: OK? (recommended yes)
2. `on_parse_error` default allow (recommended) or block?
3. MySQL prepared statements default `deny` (recommended; breaks drivers that rely on them until G3) or `passthrough`?
