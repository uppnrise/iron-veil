# IronVeil v0.1.6

Released 2026-12-26. This release also contains the hardening changes that were drafted as v0.1.5 (v0.1.5 was never published).

## Behavior changes (intentional, security hardening)

- The management API binds to `127.0.0.1` by default. Use `--api-bind <IP>`; a non-loopback bind requires `api.api_key` or `api.jwt_secret`, or the development-only `--allow-unauthenticated-api`. The Docker image passes `--api-bind 0.0.0.0`, so containers need an API key (the shipped `proxy.yaml` has `api: null`, so the image refuses to start until one is set); `docker-compose.yml` opts out for local development and publishes the API on `127.0.0.1` only.
- A config reload (file watcher or `POST /config/reload`) is rejected if it would remove `api_key`/`jwt_secret` while the API is reachable beyond loopback.
- CORS no longer allows every origin. Default: `http://localhost:3000` and `http://127.0.0.1:3000`; configure `api.cors_allowed_origins` (restart required).
- API keys are compared in constant time; an empty `api_key` or `jwt_secret` counts as not configured.
- `GET /logs` no longer exposes original values or SQL literals by default (`logging.include_original: true` restores them for debugging).
- Shipped `proxy.yaml`: `upstream_pool_size` 1 -> 100 and wait 2 s -> 5 s. Previously only one client connection could be active at a time. A startup warning is logged for pool sizes below 2.
- `limits.max_connections` now defaults to 10,000 when unset (or 0) instead of unlimited.
- A PostgreSQL client that does not deliver a complete first packet (8 bytes) within 30 seconds is disconnected. Encryption negotiation (GSSENC/SSL) is limited to 3 requests per connection and the TLS handshake has the same 30 second limit.
- PostgreSQL startup packets are limited to 10,000 bytes and regular messages to 1 GiB; large frames are no longer reserved in memory before their body arrives.
- An `accept()` error (for example running out of file descriptors) no longer stops the proxy; it is retried with a capped backoff (100 ms up to 1 s) and logged sparingly. A client that connects and closes without sending anything is no longer logged as an error.

## Fixes

- PostgreSQL extended protocol: the codec is now direction-aware. A client `Describe` message (type `D`) was decoded as a server `DataRow` and dropped the connection for drivers that describe statements (JDBC, pgx, psycopg3, asyncpg).
- PostgreSQL `CancelRequest` is forwarded to the upstream (query cancellation through the proxy), and `GSSENCRequest` is answered `N` instead of being parsed as a startup message.
- Malformed or truncated PostgreSQL messages return an error instead of panicking the connection task.

## Dependencies

- rustls 0.23.49 and tokio 1.55 (published RustSec advisories); `rust-version = 1.88` is declared.
- Next.js and `eslint-config-next` 16.5.3 in `web/`.

## Known limitations

- A PostgreSQL `CancelRequest` still takes an upstream pool slot and a `max_connections` permit like any connection, so when the pool is saturated a cancel can be rejected after `upstream_pool_wait_timeout_secs`.
- PostgreSQL protocol 3.2 variable-length cancel keys (opt-in in PostgreSQL 18+ clients) are not supported; such cancel requests are rejected.
- Masking gaps that remain: MySQL prepared statements, PostgreSQL aliased or computed columns, COPY data and error text, binary-format columns. See `docs/superpowers/specs/2026-12-25-00-hardening-prerequisites-design.md` ("Known gaps").
