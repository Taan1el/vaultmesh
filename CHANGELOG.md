# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [1.3.0] - 2026-12-18

### Added
- `/livez` (no dependencies) and `/readyz` (checks the database, answers 503 once shutdown has begun) next to the existing `/health`.
- On SIGTERM and SIGINT the server fails readiness, closes idle connections, waits for in-flight requests, closes the database and exits, or exits after 10 seconds. The container healthcheck now uses `/livez` and CI checks that `docker stop` ends with exit code 0.
- Every response carries `X-Request-Id`. A valid incoming id is kept; otherwise one is generated.
- JSON logs on stdout with pino (`LOG_LEVEL`), covering startup, shutdown, unseal progress and failures, seal, key rotation, denied reads and rejected requests. Bodies, query strings, headers, shares, approval codes and secret values are never logged.
- Secret reads send a strong `ETag`, and `DELETE` honors an optional `If-Match` with 412 on a mismatch.
- Per-address rate limits on unseal and unseal reset, on seal, key rotation, re-wrap, audit verification and secret reads, and on every API route, with a 429 and `Retry-After`. They are set with `VAULTMESH_RATE_LIMIT_*`; `VAULTMESH_TRUST_PROXY` takes a proxy hop count.
- An authorization test table that runs every route with the vault sealed and unsealed and with made-up credentials, plus the read policy and lease states.
- Form errors in the browser now appear as a "There is a problem" summary that takes focus, links to the field and prefixes the page title with "Error: ". The same text shows beside the field. This covers create and unlock vault, recovery, add secret, rotate passphrase, re-key, import, create secret and custodian share.
- After the first successful save the workspace asks the browser to keep its storage and says whether it agreed.

### Changed
- Error responses are `application/problem+json` with `type`, `title`, `status`, `detail` and `instance`. The `error` field is unchanged. The dashboard reads either field and says how long to wait after a 429.
- Every route allows only the body fields and query parameters it documents and answers 400 for others. Lease ids must be 1 to 64 letters, digits, `_` or `-`. Shares are limited to 256 characters.
- JSON bodies are limited to 128 KiB.
- The database sets `busy_timeout` and `synchronous=NORMAL` on every connection and is versioned with `PRAGMA user_version`. A database from a newer release is refused. A connection is closed if opening it fails.
- Fonts and images are no longer inlined into the dashboard build, so the served page needs no `data:` source in its policy.
- The Docker context leaves out tests, test output and database files.

### Fixed
- A full browser storage now says that the change was not saved, that the open vault and typed values are unchanged, and to export a backup and free space. The sample console says when it keeps changes in memory only.
- After deleting a secret or the saved vault, focus moves to the list heading or the create form instead of the page body.

### Security
- Security headers on every response: strict transport security, `nosniff`, `strict-origin-when-cross-origin`, a permissions policy denying camera, microphone and geolocation, same-origin opener and resource policies, no `X-Powered-By`, and `Cache-Control: no-store` on API responses including errors. The served dashboard gets the same content security policy as the static demo, plus `object-src 'none'` and `frame-ancestors 'none'`.
- The server answers unknown paths with a problem response instead of the framework's HTML page, and API responses no longer get Express's automatic weak ETags.

## [1.2.0] - 2026-12-12

### Added
- Import vault can open a file with three recovery shares from one set instead of its passphrase. You choose a new passphrase for it in the same dialog; the file is saved re-wrapped for that passphrase, its encrypted contents and vault ID stay the same, and the same shares keep recovering it. Share errors name the line, and nothing is replaced until the shares open the file and you confirm.

## [1.1.1] - 2026-11-14

### Fixed
- A pending clipboard clear is no longer cancelled when the vault locks, including the lock that happens when the tab is hidden. If the page is hidden or unfocused when the clear is due it waits and retries when you return, and a notice appears only if a visible page cannot clear the clipboard.
- Import now asks for the file's passphrase and opens the file once before it replaces the saved vault, and the confirmation says how many entries are replaced by how many.
- Added Re-key vault, which makes a new data key, re-encrypts every entry and saves it in one revision-checked write, and says that recovery shares and backup files made earlier will not open the vault as it is from then on.
- New recovery shares carry a set ID and a checksum, and recovery names the line of a mistyped share or a share from another set or vault. Shares issued earlier are still accepted.
- New passphrases are rejected when they are one repeated character, have fewer than 5 different characters or are a simple sequence, with a specific message. The 12 character minimum is unchanged and existing vaults still unlock.
- The lock message and the Lock settings text now say what is cleared and that a copied value stays on the clipboard until its 30 second clear.
- Removed the leftover Key version column, the fixed Keys count and the Leases section from the local workspace, and Edit now moves focus to the secret form.
- The app page is fetched from the network first with the cached copy as the offline fallback, new workers precache with cache reload requests, and a quiet "A new version is ready." notice with a Reload button appears when an update is waiting.
- Downloaded files keep their object URL for 10 seconds instead of revoking it immediately.

## [1.1.0] - 2026-10-31

### Added
- A test that checks every sideways-scrolling table and the drawer value are labeled regions reachable with the keyboard.
- Automated accessibility tests that run axe-core against the Status, Secrets, Keys, Leases and Audit sections and the open secret drawer, using the WCAG 2 A and AA rules. They found no violations, so no interface changes were needed. Color contrast is not covered because jsdom cannot compute colors.

### Changed
- Gave the dashboard its own look: a sage-stone page with a dark navigation rail on the left (Status, Secrets, Keys, Leases, Audit, each with a live count) and one section on screen at a time. Secrets are an indexed ledger with a key-version column, key versions show a meter of how many secrets use the active key, and leases and audit entries are tables with their hashes in monospace. Headings use Fraunces, body text Public Sans and hashes Source Code Pro, all self-hosted. Panels carry a heavy top rule instead of shadows, corners are nearly square, and every button, input and checkbox keeps the 44px minimum size.

### Fixed
- The Secrets, Key usage, Leases and Audit ledger tables can now be focused and scrolled with the keyboard on narrow screens, with a visible focus outline.
- The decrypted value in the secret drawer can now be focused and scrolled with the keyboard.

## [1.0.0] - 2026-09-15

### Added
- Express API for a local secrets vault: 3-of-5 Shamir threshold unseal, AES-256-GCM envelope encryption (a single-use data-encryption key per secret, wrapped by a rotatable key-encryption key), KEK rotation with re-wrap of existing secrets, dynamic leases with a renewal cap, and a SHA-256 hash-chained audit log.
- Node's native SQLite (`node:sqlite`, WAL mode) as storage, seeded with a small set of sample secrets on first start.
- React 19 dashboard: a custodian unseal flow with sample shares, a secret inventory with a decrypt-and-inspect drawer, key version history, dynamic lease countdowns with renew and revoke, and an audit ledger with chain verification.
- In-browser demo mode for GitHub Pages: the same shared validation, Shamir, lease, audit and seed modules run against the Web Crypto API and localStorage instead of the API, with a "Reset demo data" control.
- Docker image (multi-stage build, runs as a non-root user, health check) and a Compose file for local use.
- CI workflow (lint, test, build, Docker build on Node 22 and 24) and a GitHub Pages deployment workflow.

### Fixed
- A forged, truncated or re-cased custodian share was counted as progress, and once reconstruction failed every later share failed too until the reset endpoint was called. Shares are now validated and tracked by index, KEKs are verified before the vault unseals, and a failed attempt clears progress so custodians can submit three fresh shares.
- The server rebuilt the root key from the stored demo shares on every start, so restarting silently unsealed a sealed vault. Seal state is now stored and respected at startup.
- `maxTtlSeconds` was stored but never checked, an expired lease could still be renewed before the reaper ran, and a dynamic secret had no way to get a new lease once the first one ended. Renewals are now capped, expired leases are rejected, and reading a dynamic secret issues a fresh lease when none is active.
- The API had no authentication but sent `Access-Control-Allow-Origin: *` and listened on every interface, so any site or device on the network could read decrypted secrets or seal the vault. CORS is removed, API POSTs must be JSON, responses are not cacheable, and the server binds to `127.0.0.1` unless `HOST` is set.
- Error responses could leak internal detail (SQL and crypto library messages, HTML stack trace pages for malformed JSON); errors now carry their own HTTP status, unknown API routes return JSON 404s, and unexpected failures return a generic 500.
- The compiled server was emitted to `dist/server/src` because the build includes the shared folder, so `npm start` and the Docker image pointed at a file that never existed.
- The container ran an entry point the build never produced and stored the database outside the mounted volume.
- `npm run dev` joined the server and client commands with `&`, which runs them one after the other on Windows instead of together, so the dashboard never started.
- Sample seed data used live-style payment and cloud credential formats that secret scanners flag; they are now obvious placeholders.
- "Load sample" always loaded the first custodian share instead of the next unused one, so the vault could not be fully unsealed from the dashboard; lease state also went stale until a manual refresh, and sealed-only actions stayed clickable only to fail.
- Several counts in the dashboard (secrets, key versions, audit entries, remaining shares) were always shown as plural, so a count of one read as "1 entries" or "1 versions".
