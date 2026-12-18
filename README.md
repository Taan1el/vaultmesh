# VaultMesh

VaultMesh keeps an encrypted notebook of secrets in your browser. Create a passphrase-protected workspace, save secret paths and values locally, and take encrypted backups with you. A separate sample console and optional Express API cover custodian unseal, dynamic leases and a hash-chained audit ledger.

[![CI](https://github.com/Taan1el/vaultmesh/actions/workflows/ci.yml/badge.svg)](https://github.com/Taan1el/vaultmesh/actions/workflows/ci.yml)
[![Pages](https://github.com/Taan1el/vaultmesh/actions/workflows/pages.yml/badge.svg)](https://github.com/Taan1el/vaultmesh/actions/workflows/pages.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Live demo:** https://taan1el.github.io/vaultmesh/

The Pages app runs entirely in your browser, with no account, API key or backend. Choose **Your workspace** for your encrypted notebook, or **Sample data** for the resettable console examples. Resetting sample data leaves the encrypted workspace untouched.

## Use it with your own data

Create a vault in **Your workspace** with a passphrase of at least 12 characters. Add, inspect, edit or delete secret paths and values in the indexed ledger. All contents, including secret names and timestamps, are encrypted before IndexedDB receives them. The passphrase, decrypted values, data key and recovery shares are held only in memory. Locking zeroes the data key and removes decrypted values, form fields, recovery shares and the session activity list from the page; text the browser already rendered can stay in memory until it is garbage collected. A new passphrase has 12 to 1024 characters and cannot be one repeated character, fewer than 5 different characters or a simple sequence such as abcdefghijkl. Existing vaults still unlock with the passphrase they were made with.

**Export vault** downloads one versioned JSON file containing KDF parameters, salt, nonces, wrapped data key and ciphertext. **Import vault** validates that format and opens the file once to prove it works before anything is replaced, either with the file's passphrase or with three recovery shares from one set. With shares you also choose a new passphrase, and the file is saved re-wrapped for it, so an export and its shares are enough to move a vault to a new browser when the passphrase is lost. When a vault is already saved it states how many entries are replaced by how many and asks for confirmation, and the imported vault stays locked. Keep exports outside this browser; clearing browser data removes its saved copy. **Delete vault** under Status removes the saved copy after confirmation and locks its decrypted contents. Vault contents are limited to 1 MiB and 500 entries, with imported files limited to 4 MiB.

The passphrase derives a wrapping key with PBKDF2-SHA-256 at 600,000 iterations and a random 16-byte salt. A random 256-bit data key encrypts the notebook with AES-GCM. A separate AES-GCM operation wraps that data key. Every encryption uses a new 12-byte nonce and a 128-bit authentication tag; vault identity and purpose are authenticated. Rotating the passphrase re-wraps the data key with a new salt while preserving the encrypted notebook. Older exports still use their older passphrases. **Re-key vault** under Keys goes further: it makes a new data key, re-encrypts every entry under it and saves the result in one revision-checked write. Recovery shares and exports made before a re-key no longer open the vault as it is, although they still open the contents they held.

Under **Keys**, create five recovery shares and keep them separately. Any three from the same set, together with an encrypted vault file, can recover the notebook and set a new passphrase. Shares use the existing Shamir implementation and are never saved in browser storage. Each set has a short set ID and each new share a checksum, so recovery reports a mistyped share or one from another set by line, and shares issued before set IDs still work. A share set keeps recovering the same data key after passphrase rotation, but not after a re-key. Losing both the passphrase and enough recovery shares makes recovery unavailable.

The page locks after five minutes of inactivity by default, with one- and fifteen-minute choices, and locks when the tab is hidden unless that option is turned off. These settings apply to the current open page. Copying a value schedules clipboard clearing after 30 seconds, and locking does not cancel it. Browsers refuse clipboard writes from a hidden or unfocused page, so a clear that comes due then waits and runs when you return to the tab; a clear that a visible page cannot make is reported. When clipboard reads are permitted, newer contents copied elsewhere are preserved.

Your data stays in this browser. The installed Pages app works offline after its first load, precaches its own assets under `/vaultmesh/`, loads the app page from the network first with the cached copy as the offline fallback, offers a Reload button when a new version is waiting, and restricts scripts and connections to its own host through Content Security Policy. No requests go to other hosts. Development mode retains the optional API and hot reload. This workspace is an encrypted notebook for secrets, not an audited password manager; its session activity list is temporary, and it issues no live credentials or leases.

## Screenshot

![Encrypted local notebook with the ink navigation rail and indexed secret ledger](docs/screenshots/01-dashboard.png)

More screenshots: [inspecting a local secret](docs/screenshots/02-inspect-secret.png), [locked encrypted vault](docs/screenshots/03-unseal-and-leases.png), [mobile layout](docs/screenshots/04-mobile.png), [temporary session activity](docs/screenshots/04-browser-workflow.png).

## Sample console and API features

- **Custodian unseal**: 3-of-5 Shamir secret sharing rebuilds the root key from any three of five shares. A forged, duplicate or malformed share is rejected, and a failed attempt clears progress instead of leaving the vault stuck.
- **Envelope encryption**: every secret gets a single-use AES-256-GCM data-encryption key (DEK), which is itself wrapped by the active key-encryption key (KEK).
- **Key rotation and re-wrap**: rotate to a new KEK, then re-wrap existing secrets' DEKs onto it without ever decrypting the stored payload.
- **Dynamic leases**: a dynamic secret issues a time-limited lease on read, renewable up to 5 times and capped by a max TTL. Expired leases are swept automatically, and reading again issues a fresh lease.
- **Read access review**: inspect actions can run through an approval-policy simulation. Sensitive sample paths require a purpose plus the demo approval code before plaintext is returned, and denied reads are written to the audit ledger.
- **Tamper-evident audit ledger**: every action is chained with a SHA-256 hash over the entry before it, and a verification endpoint reports exactly where a chain breaks.
- **React 19 dashboard**: an ink navigation rail (Status, Secrets, Keys, Leases, Audit) with live counts and one section on screen at a time. Secrets are an indexed ledger with a key-version column and a decrypt-and-inspect drawer; the other sections cover custodian unseal with a share checklist, key versions with a re-wrap meter, lease countdowns and the hash-chained audit ledger, polling every 5 seconds.
- **GitHub Pages demo mode**: no backend required; data is seeded and kept in your browser's localStorage, with a "Reset demo data" control.

## Getting started

### Prerequisites
- Node.js 22.5 or newer (built and tested on Node.js 24.14.1; `node:sqlite` needs 22.5+)
- npm 10 or newer (tested on npm 11.11.0)

### Install
```bash
git clone https://github.com/Taan1el/vaultmesh.git
cd vaultmesh
npm install
```

### Run
```bash
npm run dev
```
This starts the Express API on port 4005 and the Vite dashboard on port 3005 together, and stops both when either exits. Open **http://localhost:3005**.

### Environment variables
None of these are required to run the defaults shown above.

| Variable | Used by | Default | Purpose |
|---|---|---|---|
| `PORT` | server | `4005` | Port the Express API listens on. See `server/.env.example`. |
| `HOST` | server | `127.0.0.1` | Interface the API binds to. The API has no authentication, so this defaults to loopback only. |
| `VAULTMESH_DB_PATH` | server | `server/data/vaultmesh.db` | Where the SQLite database file is stored. |
| `LOG_LEVEL` | server | `info` (`silent` under test) | One of `fatal`, `error`, `warn`, `info`, `debug`, `trace`, `silent`. Logs are JSON lines on stdout. |
| `VAULTMESH_TRUST_PROXY` | server | off | Number of reverse-proxy hops to trust for the client address, such as `1`. Never `true`. Set it when the API runs behind a proxy, or every client shares the proxy's rate-limit counter. |
| `VAULTMESH_RATE_LIMIT_UNSEAL` | server | `20` | Requests per window, per client address, to `/api/vault/unseal` and `/api/vault/unseal/reset` combined. |
| `VAULTMESH_RATE_LIMIT_SENSITIVE` | server | `30` | Requests per window to seal, key rotation, re-wrap, audit verification and secret reads combined. |
| `VAULTMESH_RATE_LIMIT_GENERAL` | server | `600` | Requests per window to any `/api` route. |
| `VAULTMESH_RATE_LIMIT_WINDOW_SECONDS` | server | `60` | Length of the rate-limit window. |
| `VITE_API_TARGET` | client (dev only) | `http://127.0.0.1:4005` | Where the Vite dev server proxies `/api` requests, for when the server runs on a different port. See `client/.env.example`. |

## Scripts

Run from the repo root unless noted otherwise.

| Script | What it does |
|---|---|
| `npm run dev` | Runs the server (`tsx watch`) and client (Vite) together |
| `npm run build` | Builds the server, then the client, for production |
| `npm run build:pages` | Builds the client in demo mode (`client/dist-pages`), for GitHub Pages |
| `npm test` | Runs the server test suite, then the client test suite |
| `npm run test:e2e` | Runs the Playwright browser workflow against the real API and dashboard |
| `npm run screenshots:e2e` | Runs the Playwright workflow and refreshes the e2e dashboard screenshot |
| `npm run lint` | Typechecks the server, then the client (`tsc --noEmit`) |

## How it works

`shared/` holds the vault logic used by both the server and the browser demo: `validation.ts` (input rules), `shamir.ts` (secret splitting and reconstruction), `leases.ts` (renewal and revocation rules), `audit.ts` (the hash-chain format) and `seed.ts` (the sample secrets). Only storage and native crypto differ: the server persists to SQLite and encrypts with `node:crypto` (`server/src/crypto/envelope.ts`, `server/src/db/database.ts`), while the browser demo persists to `localStorage` and encrypts with the Web Crypto API (`client/src/services/demoApi.ts`, `demoCrypto.ts`), producing the same wrapped-key format (`iv:authTag:ciphertext` in hex) either way.

```mermaid
graph TD
    subgraph Shared["shared/ (plain TypeScript, no Node-only APIs)"]
        Validation["validation.ts"]
        ShamirLib["shamir.ts"]
        Leases["leases.ts"]
        Audit["audit.ts"]
        Seed["seed.ts"]
    end

    subgraph ServerBox["server/ (Express)"]
        Routes["routes + controller, /api/*"]
        VaultSvc["services/vault.service.ts"]
        Envelope["crypto/envelope.ts (node:crypto)"]
        SQLite["db/database.ts (node:sqlite, WAL)"]
    end

    subgraph ClientBox["client/ (React 19 + Vite)"]
        UI["App.tsx and components"]
        ApiSwitch["services/api.ts"]
        DemoApi["services/demoApi.ts"]
        DemoCrypto["services/demoCrypto.ts (Web Crypto)"]
    end

    Routes --> VaultSvc
    VaultSvc --> Envelope
    VaultSvc --> SQLite
    VaultSvc -.uses.-> Validation
    VaultSvc -.uses.-> ShamirLib
    VaultSvc -.uses.-> Leases
    VaultSvc -.uses.-> Audit
    VaultSvc -.uses.-> Seed

    UI --> ApiSwitch
    ApiSwitch -->|VITE_DEMO_MODE=false| Routes
    ApiSwitch -->|VITE_DEMO_MODE=true| DemoApi
    DemoApi --> DemoCrypto
    DemoApi -.uses.-> Validation
    DemoApi -.uses.-> ShamirLib
    DemoApi -.uses.-> Leases
    DemoApi -.uses.-> Audit
    DemoApi -.uses.-> Seed
```

### Project layout

```
vaultmesh/
  client/                    React 19 + Vite dashboard
    src/components/          AuditLedger, CreateSecretForm, DemoBanner, LeaseList, SecretDrawer, UnsealPanel
    src/services/            api.ts (real API, and the demo/real switch), demoApi.ts (in-browser vault), demoCrypto.ts (Web Crypto envelope encryption)
  server/                    Express API
    src/app.ts               Express app: security headers, body limits, rate limits, API mount, static client build, problem+json error handling, health checks
    src/http/                Problem responses, route allowlists, rate limits, request logging, ETags
    src/lifecycle.ts, src/logger.ts  Graceful shutdown and the pino logger
    src/services/            vault.service.ts: seal/unseal, KEK rotation, secrets, leases, audit
    src/crypto/              envelope.ts (AES-256-GCM), shamir.ts (Buffer wrapper over shared/shamir.ts)
    src/db/database.ts       SQLite connection settings, versioned schema (node:sqlite, WAL mode)
    src/routes/, src/controllers/  Route table and request handling
  shared/                    Validation, Shamir secret sharing, lease rules, audit hash chain and seed data used by both the server and the browser demo
  docs/screenshots/          README screenshots
```

## API reference

All routes are mounted under `/api` except the health checks. Responses are the JSON shapes below directly (no wrapper). Errors are `application/problem+json` ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457.html)) with `type`, `title`, `status`, `detail` and `instance` (the request id), and they still carry `"error"` with the same text as `detail`. Every response has an `X-Request-Id` header; send your own (letters, digits, `.`, `_`, `-`, up to 64 characters) to trace a call, or one is generated. Checked against `server/src/routes/api.routes.ts` and `server/src/controllers/vault.controller.ts`.

Every route accepts only the body fields and query parameters listed below. Unknown ones are rejected with a 400, not ignored. JSON bodies are limited to 128 KiB (413 above that), and POSTs must be `application/json` (415 otherwise). Unseal and unseal reset, seal, key rotation, re-wrap, audit verification and secret reads have their own per-address limits, and every `/api` route has a general one; past a limit the answer is a 429 with a `Retry-After` header. See the environment variables above.

GET a secret returns a strong `ETag` built from the stored record, never from the value. A DELETE may send `If-Match` with that tag (or `*`); if the secret changed since, it answers 412 and keeps the secret. `If-Match` is optional.

| Method | Path | Body / query | Response data | Errors |
|---|---|---|---|---|
| GET | `/livez` | - | `{ status }`; no dependencies, always 200 while the process runs | - |
| GET | `/readyz` | - | `{ status }` after a database check | 503 when the database does not answer or the server is shutting down |
| GET | `/health` | - | `{ status, service }` | - |
| GET | `/api/vault/status` | - | `VaultState` | - |
| GET | `/api/vault/demo-shares` | - | `{ shares: string[] }` | - |
| POST | `/api/vault/seal` | - | `{ message, state: VaultState }` | - |
| POST | `/api/vault/unseal` | `{ share }` | `UnsealProgress` | 400 missing/invalid share, 409 share already submitted, 429 rate limited |
| POST | `/api/vault/unseal/reset` | - | `{ message }` | - |
| GET | `/api/vault/keks` | - | `KekVersionInfo[]` | - |
| POST | `/api/vault/keks/rotate` | - | `KekVersionInfo` | 503 sealed |
| POST | `/api/vault/keks/rewrap` | - | `{ rewrappedCount, activeVersion }` | 503 sealed |
| GET | `/api/secrets` | - | `StoredSecret[]` | - |
| POST | `/api/secrets` | `CreateSecretDto` | `StoredSecret` (201) | 400 invalid field, 409 path exists, 503 sealed |
| GET | `/api/secrets/:path` | query `purpose?`, `approvalCode?` | `DecryptedSecret` with access decision | 403 approval required, 404 not found, 503 sealed |
| DELETE | `/api/secrets/:path` | header `If-Match?` | `{ message, path }` | 404 not found, 412 `If-Match` does not match, 503 sealed |
| GET | `/api/leases` | - | `SecretLease[]` | - |
| POST | `/api/leases/:id/renew` | `{ incrementSeconds? }` | `SecretLease` | 400 invalid increment, 404 not found, 409 cannot renew, 503 sealed |
| POST | `/api/leases/:id/revoke` | - | `SecretLease` | 404 not found, 409 cannot revoke, 503 sealed |
| GET | `/api/audit` | query `limit?` | `AuditEntry[]` | 400 invalid limit |
| GET | `/api/audit/verify` | - | `AuditVerificationResult` | - |

Shapes (`VaultState`, `StoredSecret`, `DecryptedSecret`, `SecretLease`, `KekVersionInfo`, `AuditEntry`, `AuditVerificationResult`) are defined in `shared/types.ts`.

## Testing

- **Vault core** (`server/test`): Shamir share validation and threshold reconstruction, envelope encryption round-trips, secret and lease and audit input validation, the audit hash chain and tamper detection, lease issue/renew/revoke/expiry limits, seal state across a restart, and the no-CORS/JSON-only/loopback hardening.
- **API** (`server/test`): `api-errors`, `api-validation`, `errors-and-limits` and `route-shapes` cover problem responses, unknown routes, malformed, oversized and wrongly typed bodies, unknown fields and parameterized SQL; `headers`, `rate-limits` and `concurrency` cover the response headers, CSP, limits, proxy trust and `If-Match`; `database` and `lifecycle` cover SQLite settings, schema upgrades, health checks and shutdown; `logging` checks that a request carrying a secret never reaches the logs.
- **Authorization** (`server/test/authorization-matrix.test.ts`): one table runs every route with the vault sealed and unsealed and with made-up credentials, then the read policy (no approval, wrong code, right code) and lease states (active, revoked, expired, missing).
- **Client** (`client/src/App.test.tsx`, React Testing Library): the unseal flow, secret inventory, read access review controls, inspect drawer, lease countdowns and actions, the audit ledger, and singular/plural count labels.
- **Demo adapter** (`client/src/services/demoApi.test.ts`, `demoCrypto.test.ts`, `api.test.ts`): the in-browser vault against the same `VaultApi` interface as the real API, Web Crypto envelope encryption round-trips, and the real-vs-demo switch.
- **Accessibility** (`client/src/App.a11y.test.tsx`, axe-core through vitest-axe): each of the five sections and the open secret drawer are checked against the WCAG 2 A and AA rules. jsdom cannot compute colors or layout, so color contrast is checked outside jsdom, from computed values in a real browser.
- **Browser workflow** (`tests/e2e/vault-workflow.spec.ts`, Playwright): the real dashboard plus API path for inspect, create dynamic secret, seal, failed read while sealed, three-share unseal, read after unseal, KEK rotate and re-wrap.

Run the unit and component suites with `npm test` (or `npm run test:server` / `npm run test:client` separately). Run the browser workflow with `npm run test:e2e`.

## Deployment

### Docker
```bash
docker compose up --build
```
Serves the built dashboard and API together at **http://localhost:4005**. Compose only publishes the port on `127.0.0.1` since the API has no authentication. The image runs as the unprivileged `node` user, stores the SQLite file in a named volume and checks `/livez` for its health. `docker stop` sends SIGTERM: the server fails `/readyz`, finishes in-flight requests, closes the database and exits, or exits after 10 seconds if connections do not drain.

### GitHub Pages
`.github/workflows/pages.yml` runs `npm run build:pages` and publishes `client/dist-pages` on every push to `main`. The deploy step is skipped while the repository is private and starts working once it is made public.

## Design notes and limitations

- There is no authentication on the API. Anyone who can reach it can read secrets, seal the vault, or rotate keys. It binds to `127.0.0.1` by default; do not expose it to the public internet as-is.
- Custodian shares are exposed through a demo endpoint and the dashboard's "Load next sample share" button so the unseal flow is easy to try locally. A production system would distribute shares out of band and never expose them through an API.
- Dynamic lease "credentials" are simulated placeholder values. Lease issuance, renewal limits and expiry are real; nothing mints actual cloud provider credentials.
- Storage is a single SQLite file (WAL mode): it is not shared across multiple server instances. The schema is versioned with `PRAGMA user_version`; a database from a newer release is refused rather than modified.
- Logs never contain secret values, shares, approval codes, request bodies, query strings or authorization headers. They record the request id, method, path, status and the event (unseal progress, seal, key rotation, denied reads).
- The server sends HSTS, `nosniff`, a strict-origin referrer policy, a permissions policy denying camera, microphone and geolocation, `same-origin` opener and resource policies, and the same content security policy as the static demo. There is no CORS.
- The GitHub Pages demo keeps its vault in the browser's localStorage: it is per-browser, not shared between visitors, and can be cleared at any time (private windows, storage limits, or the browser itself).
- This has not had a security review. Treat it as a demonstration of envelope encryption, threshold unseal and audit-chain techniques, not as a production key management system.

## Roadmap

- Role-based access controls around secret reads and key operations.
- A real cloud provider integration behind the dynamic-lease interface, instead of simulated values.
- Persistent approval requests with expiry and reviewer attribution.

## License

MIT, see [LICENSE](LICENSE).
