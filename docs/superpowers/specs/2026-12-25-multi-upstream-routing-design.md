# Multi-Upstream Routing (ROADMAP #17 + #30 routing half) — Design

Status: FINAL DRAFT for owner approval. Nothing is implemented. Depends on R0 items 13-14.

## Intent
Today one process serves one upstream (CLI `--upstream-host/--upstream-port`) and one protocol (`--protocol`, `main.rs:~536`). Teams with several databases need one proxy per database. Goal: one proxy, many upstreams, selected per connection, with per-upstream limits, health and rules.

## Goals
- Upstream registry in `proxy.yaml`; routes by PG database/user or by listener.
- Per-upstream health, limits and optional rules; `/scan` and `/schema` take an `upstream` parameter.
- Existing CLI args and single-upstream configs keep working unchanged (they define an implicit upstream named `default`).

## Non-goals
Session reuse (pooling spec); failover, read/write split, sharding; MySQL database/user routing; tenant routing.

## Anti-goals
Breaking existing metric names or probes; unbounded buffering of the startup exchange.

## Verified constraints (corrections to the first draft)
- `UpstreamSlotManager` is a private struct in `main.rs:187` created once in `main()` (~L550); it is NOT in `AppState` and not hot-reloadable. Rules are read directly from config by `interceptor.rs` (~L220/247/461).
- PG currently connects upstream and acquires the slot BEFORE reading the client Startup (`main.rs:857-891`, Framed built in `_inner` ~L960). Routing by database therefore requires reordering (R0 #14), not a hook.
- One listener and one process-wide protocol: `listen_port`/per-route `protocol` need a multi-listener config (new `listeners:` section).
- MySQL: the greeting nonce/capabilities come from the real upstream (`main.rs:~1179`), so a "proxy-faked greeting" cannot work with passthrough auth. MySQL routes by listener port only. `COM_CHANGE_USER` and `USE db` change the database after routing and are out of scope.
- `state.upstream_host/upstream_port/db_protocol` are used by `api.rs:238, 606, 679` (health, scan, schema). The health task (`main.rs:~108`), `upstream_healthy` and `health_status` become per-upstream.
- PG CancelRequest (80877102) carries no database: it must be routed by backend PID/secret key (a small map) or by listener. Needs R0 #8.

## Approaches
1. Listener-per-upstream only — simplest, protocol-agnostic, no database routing.
2. Database/user routing from the PG Startup — what the roadmap wants; PG only.
3. Hybrid (chosen, pending approval): listener routing for both protocols first, then PG database/user routing.

## Design
```yaml
upstreams:
  - { name: orders, host: db1.internal, port: 5432, protocol: postgres, tls: true,
      limits: { upstream_pool_size: 50 }, health_check: { interval_secs: 10 } }
listeners:
  - { port: 6543, protocol: postgres, default_upstream: orders }
  - { port: 3307, protocol: mysql, upstream: legacy_mysql }
routes:            # PG only, evaluated after Startup
  - { match: { database: "orders_*" }, upstream: orders }
```
- Precedence: per-upstream value overrides the global one; per-upstream `rules` REPLACE global rules for that upstream (no merge) — stated explicitly to avoid surprises; masking rules still need an interceptor change to take a rule set instead of reading global config.
- `src/router.rs`: `resolve(listener, SessionCtx) -> UpstreamRef`; unmatched → protocol error + `ironveil_connections_rejected_total{reason="no_route"}`.
- Metrics: add an `upstream` label only to NEW series; existing series gain `upstream="default"` only in a documented minor release (anti-goal: don't break dashboards silently).
- `/health` keeps returning 200/503 based on the DEFAULT upstream only so Docker/K8s probes do not change; `/upstreams` lists per-upstream state.
- Audit `route_decision`; Web UI: upstream selector (later).

## Phases
- **M1 (PG):** reorder startup, `SessionCtx`, database route, unmatched-route reject. Test: two PG upstreams; one down must not 503 the other; legacy config unchanged.
- **M2:** multiple listeners, MySQL port routing, per-upstream health and limits.
- **M3:** per-upstream rules, `upstream` param on `/scan` and `/schema`, metrics label.

## Open questions (owner)
1. Per-upstream rules replace (recommended) or merge with global?
2. Is MySQL port-only routing acceptable long term?
3. `/health` based on default upstream only (recommended)?
