# IronVeil v0.1.6 (draft)

## Fixes

- PostgreSQL extended protocol: the codec is now direction-aware. A client `Describe` message (type `D`) was decoded as a server `DataRow` and dropped the connection for drivers that describe statements (JDBC, pgx, psycopg3, asyncpg).
- PostgreSQL `CancelRequest` is forwarded to the upstream (query cancellation through the proxy), and `GSSENCRequest` is answered `N` instead of being parsed as a startup message.
- Malformed or truncated PostgreSQL messages now return an error instead of panicking the connection task.

## Known limitations

- A PostgreSQL `CancelRequest` still takes an upstream pool slot and a `max_connections` permit like any connection, so when the pool is saturated a cancel can be rejected after `upstream_pool_wait_timeout_secs`. This is fixed together with reading the startup packet before acquiring a slot (hardening spec H3).
- PostgreSQL protocol 3.2 variable-length cancel keys (opt-in in PostgreSQL 18+ clients) are not supported; such cancel requests are rejected.

## Behavior changes

- `limits.max_connections` now defaults to 10,000 when unset (or 0) instead of unlimited.
- A client that does not deliver a complete first packet (8 bytes) within 30 seconds is disconnected (PostgreSQL listener). `GSSENCRequest` followed by `SSLRequest` now negotiates TLS correctly.
- PostgreSQL startup packets are limited to 10,000 bytes and regular messages to 1 GiB; large frames are no longer reserved in memory before their body arrives.
- An `accept()` error (for example running out of file descriptors) no longer stops the proxy; it is retried with a capped backoff (100 ms up to 1 s) and logged sparingly.
- A client that connects and closes without sending anything is no longer logged as an error. Encryption negotiation (GSSENC/SSL) is limited to 3 requests per connection and the TLS handshake has the same 30 second limit.
