# IronVeil v0.1.4

Released 2026-12-22.

## Security updates

- Refresh transitive semver dependencies to 7.8.6 and 6.3.2, resolving the regular-expression denial-of-service advisory.
- Include Next.js 16.4.5 and the dependency updates merged since v0.1.3.
- Include the settings export DOM XSS fix and Rust/frontend dependency upgrades merged since v0.1.3.

## Verification

Authenticated Snyk web dependency scan reported zero vulnerabilities. All 20 frontend tests passed.

The release script also passed Rust formatting, Clippy, tests and the production frontend build. The packaged binary is for macOS arm64; the included web build can be started with `npm ci` and `npm start` in its `web` directory.
