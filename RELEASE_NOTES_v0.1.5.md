# IronVeil v0.1.5 (draft)

## Behavior changes (intentional, security hardening)

- The management API binds to `127.0.0.1` by default. Use `--api-bind <IP>`; a non-loopback bind requires `api.api_key` or `api.jwt_secret`, or the development-only `--allow-unauthenticated-api`. The Docker image now passes `--api-bind 0.0.0.0`, so containers need an API key; `docker-compose.yml` opts out for local development.
- CORS no longer allows every origin. Default: `http://localhost:3000` and `http://127.0.0.1:3000`; configure `api.cors_allowed_origins`.
- API keys are compared in constant time; an empty `api_key` or `jwt_secret` counts as not configured.
- A config reload (file watcher or `POST /config/reload`) is rejected if it would remove `api_key`/`jwt_secret` while the API is reachable beyond loopback.
- `docker-compose.yml` publishes the API on `127.0.0.1:3001` only.
- `GET /logs` no longer exposes original values or SQL literals by default (`logging.include_original`).
- Shipped `proxy.yaml`: `upstream_pool_size` 1 → 100 and wait 2 s → 5 s. Previously only one client connection could be active at a time. A startup warning is logged for pool sizes below 2.

## Dependencies

- rustls and tokio updated for published RustSec advisories; `rust-version = 1.88` declared.
- Next.js and `eslint-config-next` updated in `web/`.

## Known gaps (unchanged)

See `docs/superpowers/specs/2026-12-25-00-hardening-prerequisites-design.md` ("Known gaps").
