# Reusable Upstream Session Pooling (ROADMAP #15 remainder) — Design

Status: FINAL DRAFT for owner approval; LAST in the order (R0 → guardrails → routing → pooling). Nothing is implemented.

## Intent
Current "pooling" is only a concurrency cap (`UpstreamSlotManager`, a semaphore sized by `upstream_pool_size`); every client connection still opens a fresh upstream TCP + auth session. Goal: reuse upstream sessions to cut connect latency and upstream load, without ever leaking state or identity between clients.

## Prerequisite finding (V)
The committed and Docker-baked `proxy.yaml` has `upstream_pool_size: 1`, wait 2 s, and the lease is held for the whole client connection (`main.rs:858-886`, MySQL `633-688`): the default deployment serves ONE client at a time and rejects the second with FATAL 53300 after 2 s. Fixed in R0 #4; do not build on the pool before that.

## Correction to the first draft
"Warm standby" (pre-authenticated sessions per `{user, database}`) is NOT free of a security-model change: handing a pre-authenticated session to any client that merely claims that user lets it in without a password unless the proxy authenticates the client itself. It is approach 2 in disguise.

## Goals
- Session-level reuse only when provably clean, keyed by `(upstream, user, database, tls)`.
- Reset between borrowers; discard on any doubt (open transaction, `SET`, `LISTEN`, advisory locks, temp objects, prepared statements).
- Eviction by idle TTL and max lifetime; metrics for hits, misses, discards by reason.

## Non-goals
Transaction/statement multiplexing (PgBouncer style); MySQL pooling in the first phase; pooling before routing exists.

## Anti-goals
Any cross-client visibility of session state; reuse across credentials; storing service credentials in plaintext `proxy.yaml` (it is exposed by `/config` and export).

## Verified/open constraints
- A pooled PG session must replay `BackendKeyData` and `ParameterStatus` so a late client gets the right cancel key and settings, and the per-session table-OID bootstrap runs once per session. MySQL needs connection id, greeting and capability replay.
- Do idle sessions count against `upstream_pool_size`? With a cap of 1, `min_idle > 0` would starve clients: idle sessions must have their own bound.
- `UpstreamSlotManager` must first move out of `main.rs` (R0 #14) and become per-upstream (routing spec); the new type lives in `src/pool.rs`.

## Approaches
1. **Passthrough-auth reuse** — only reuse when the client's auth exchange is replay-valid; SCRAM/caching_sha2 challenges differ per connection, so hit rate ≈ 0. Rejected.
2. **Proxy authenticates clients, pool holds service credentials** — real reuse; changes the security model: needs client authentication at the proxy and a secrets mechanism (#26). Separate, security-reviewed project.
3. **Warm standby** — same security issue as 2 (see correction); only viable together with proxy-side client auth.

**Recommendation:** do not implement pooling now. Ship R0 (fix the default pool size, document that `upstream_pool_size` is a concurrency cap, rename it in docs), and run a PG-only spike (P1) to measure connect latency share and potential hit rate before committing to approach 2.

## Phases
- **P0:** R0 fixes only (default size, startup warning, docs).
- **P1 (spike, throwaway):** PG-only, measure connect+auth latency per connection and simulated hit rate; report. Test: documented numbers, no product code kept.
- **P2 (only if approved after P1):** approach 2 for PG with client authentication at the proxy, reset via `DISCARD ALL`, discard when in transaction; state-leak tests (temp table, `SET`, prepared statement, `LISTEN`).

## Open questions (owner)
1. Is a security-model change (proxy-side client auth) in scope at all? If no, #15 should be closed as "concurrency cap only".
2. Where would service credentials live (env, Vault via #26)?
