import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { createTestApp } from './helpers.js';

// VaultMesh has no accounts, tokens or login: the API is meant for one machine
// and listens on loopback. What gates a request is (1) whether the vault is
// sealed, (2) the read policy on sensitive secret paths, and (3) the state of a
// lease. This table covers every route in each of those states, and checks that
// credentials a caller makes up (a bearer token, an X-Actor label) change nothing.

type T = ReturnType<typeof createTestApp>;
type Call = { url: string; body?: unknown };
interface Row {
  name: string;
  method: 'get' | 'post' | 'delete';
  /** Builds the request while the vault is still unsealed. */
  build: (t: T) => Call | Promise<Call>;
  sealed: number;
  unsealed: number;
}

const fixed = (url: string, body?: unknown) => () => ({ url, body });
const SECRET = '/api/secrets/secret/payments/gateway';

async function activeLeaseId(t: T): Promise<string> {
  const read = await t.request.get('/api/secrets/secret/cloud/deploy-credential');
  return read.body.lease.id as string;
}

const ROUTES: Row[] = [
  { name: 'GET /api/vault/status', method: 'get', build: fixed('/api/vault/status'), sealed: 200, unsealed: 200 },
  { name: 'GET /api/vault/demo-shares', method: 'get', build: fixed('/api/vault/demo-shares'), sealed: 200, unsealed: 200 },
  { name: 'POST /api/vault/seal', method: 'post', build: fixed('/api/vault/seal'), sealed: 200, unsealed: 200 },
  {
    name: 'POST /api/vault/unseal',
    method: 'post',
    build: async (t) => ({ url: '/api/vault/unseal', body: { share: (await t.request.get('/api/vault/demo-shares')).body.shares[0] } }),
    sealed: 200,
    unsealed: 200,
  },
  { name: 'POST /api/vault/unseal/reset', method: 'post', build: fixed('/api/vault/unseal/reset'), sealed: 200, unsealed: 200 },
  { name: 'GET /api/vault/keks', method: 'get', build: fixed('/api/vault/keks'), sealed: 200, unsealed: 200 },
  { name: 'POST /api/vault/keks/rotate', method: 'post', build: fixed('/api/vault/keks/rotate'), sealed: 503, unsealed: 200 },
  { name: 'POST /api/vault/keks/rewrap', method: 'post', build: fixed('/api/vault/keks/rewrap'), sealed: 503, unsealed: 200 },
  { name: 'GET /api/secrets', method: 'get', build: fixed('/api/secrets'), sealed: 200, unsealed: 200 },
  {
    name: 'POST /api/secrets',
    method: 'post',
    build: fixed('/api/secrets', { path: 'secret/matrix', name: 'Matrix', plaintext: 'x' }),
    sealed: 503,
    unsealed: 201,
  },
  { name: 'GET /api/secrets/*', method: 'get', build: fixed(SECRET), sealed: 503, unsealed: 200 },
  { name: 'DELETE /api/secrets/*', method: 'delete', build: fixed(SECRET), sealed: 503, unsealed: 200 },
  { name: 'GET /api/leases', method: 'get', build: fixed('/api/leases'), sealed: 200, unsealed: 200 },
  {
    name: 'POST /api/leases/:id/renew',
    method: 'post',
    build: async (t) => ({ url: `/api/leases/${await activeLeaseId(t)}/renew`, body: { incrementSeconds: 30 } }),
    sealed: 503,
    unsealed: 200,
  },
  {
    name: 'POST /api/leases/:id/revoke',
    method: 'post',
    build: async (t) => ({ url: `/api/leases/${await activeLeaseId(t)}/revoke` }),
    sealed: 503,
    unsealed: 200,
  },
  { name: 'GET /api/audit', method: 'get', build: fixed('/api/audit'), sealed: 200, unsealed: 200 },
  { name: 'GET /api/audit/verify', method: 'get', build: fixed('/api/audit/verify'), sealed: 200, unsealed: 200 },
];

// Credentials a caller can invent. None of them may change what a route answers.
const CALLERS: Array<[string, Record<string, string>]> = [
  ['no credentials', {}],
  ['a made-up bearer token', { Authorization: 'Bearer not-a-real-token' }],
  ['a revoked-looking token and cookie', { Authorization: 'Bearer revoked.expired.token', Cookie: 'session=expired' }],
  ['an admin-looking X-Actor label', { 'X-Actor': 'root' }],
];

describe('authorization matrix', () => {
  let t: T;

  beforeEach(() => {
    t = createTestApp();
  });

  afterEach(() => {
    t.close();
  });

  async function send(row: Row, headers: Record<string, string>, sealed: boolean) {
    const call = await row.build(t);
    if (sealed) await t.request.post('/api/vault/seal').expect(200);
    let req = t.request[row.method](call.url);
    for (const [name, value] of Object.entries(headers)) req = req.set(name, value);
    return call.body === undefined ? req : req.send(call.body as object);
  }

  it('lists every route the router registers', () => {
    const source = fs.readFileSync(path.resolve(__dirname, '../src/routes/api.routes.ts'), 'utf8');
    const registered = [...source.matchAll(/router\.(get|post|delete)\(\s*'([^']+)'/g)].map(
      ([, method, route]) => `${method.toUpperCase()} /api${route}`
    );
    expect(registered.length).toBe(17);
    expect(ROUTES.map((row) => row.name).sort()).toEqual(registered.sort());
  });

  const cases = ROUTES.flatMap((row) =>
    CALLERS.flatMap(([caller, headers]) => [
      { row, caller, headers, sealed: true },
      { row, caller, headers, sealed: false },
    ])
  );

  it.each(cases)('$row.name while $sealed with $caller', async ({ row, headers, sealed }) => {
    const res = await send(row, headers, sealed);
    expect(res.status).toBe(sealed ? row.sealed : row.unsealed);
    if (res.status === 503) expect(res.body.type).toBe('urn:vaultmesh:problem:vault-sealed');
  });

  it('records the caller label as a name only: X-Actor cannot widen access', async () => {
    await t.request.get(SECRET).set('X-Actor', 'root').expect(200);
    const denied = await t.request.get('/api/secrets/secret/production/database?purpose=Check').set('X-Actor', 'root');
    expect(denied.status).toBe(403);
  });
});

describe('secret read policy', () => {
  let t: T;

  beforeEach(() => {
    t = createTestApp();
  });

  afterEach(() => {
    t.close();
  });

  const sensitive = '/api/secrets/secret/production/database';
  const rows: Array<[string, string, number]> = [
    ['sensitive path, no purpose', sensitive, 200],
    ['sensitive path, purpose but no approval code', `${sensitive}?purpose=Check`, 403],
    ['sensitive path, purpose and a wrong approval code', `${sensitive}?purpose=Check&approvalCode=WRONG`, 403],
    ['sensitive path, purpose and an empty approval code', `${sensitive}?purpose=Check&approvalCode=`, 403],
    ['sensitive path, purpose and the right code', `${sensitive}?purpose=Check&approvalCode=VM-APPROVED`, 200],
    ['other sensitive prefix, purpose without code', '/api/secrets/secret/cloud/deploy-credential?purpose=Check', 403],
    ['payments path, purpose without code', '/api/secrets/secret/payments/gateway?purpose=Check', 403],
  ];

  it.each(rows)('%s -> %i', async (_label, url, status) => {
    const res = await t.request.get(url);
    expect(res.status).toBe(status);
    if (status === 403) {
      expect(res.body.status).toBe(403);
      expect(res.body.plaintext).toBeUndefined();
    }
  });

  it('answers a path outside every sensitive prefix without a gate', async () => {
    await t.request.post('/api/secrets').send({ path: 'secret/team/notes', name: 'Notes', plaintext: 'open' }).expect(201);
    const res = await t.request.get('/api/secrets/secret/team/notes?purpose=Check');
    expect(res.status).toBe(200);
    expect(res.body.plaintext).toBe('open');
  });

  it('records a denied read in the audit ledger without the value', async () => {
    await t.request.get(`${sensitive}?purpose=Check`).expect(403);
    const audit = await t.request.get('/api/audit?limit=5');
    const denied = audit.body.find((entry: { status: string }) => entry.status === 'DENIED');
    expect(denied).toMatchObject({ action: 'SECRET_READ', secretPath: 'secret/production/database' });
    expect(JSON.stringify(audit.body)).not.toContain('postgres://');
  });
});

describe('lease state', () => {
  let t: T;

  beforeEach(() => {
    t = createTestApp();
  });

  afterEach(() => {
    t.close();
  });

  async function lease(): Promise<string> {
    return activeLeaseId(t);
  }

  const setLease = (id: string, status: string, expiresAt?: string) =>
    t.db
      .getDb()
      .prepare('UPDATE leases SET status = ?, expires_at = COALESCE(?, expires_at) WHERE id = ?')
      .run(status, expiresAt ?? null, id);

  it('renews and revokes an active lease', async () => {
    const id = await lease();
    expect((await t.request.post(`/api/leases/${id}/renew`).send({ incrementSeconds: 30 })).status).toBe(200);
    expect((await t.request.post(`/api/leases/${id}/revoke`)).status).toBe(200);
  });

  it('refuses to renew or revoke a revoked lease', async () => {
    const id = await lease();
    await t.request.post(`/api/leases/${id}/revoke`).expect(200);
    expect((await t.request.post(`/api/leases/${id}/renew`).send({ incrementSeconds: 30 })).status).toBe(409);
    expect((await t.request.post(`/api/leases/${id}/revoke`)).status).toBe(409);
  });

  it('refuses to renew an expired lease, swept or not yet swept', async () => {
    const id = await lease();
    const past = new Date(Date.now() - 60_000).toISOString();
    setLease(id, 'ACTIVE', past);
    const pending = await t.request.post(`/api/leases/${id}/renew`).send({ incrementSeconds: 30 });
    expect(pending.status).toBe(409);
    expect(pending.body.error).toMatch(/expired/);

    t.service.sweepExpiredLeases();
    const swept = await t.request.post(`/api/leases/${id}/renew`).send({ incrementSeconds: 30 });
    expect(swept.status).toBe(409);
    expect((await t.request.post(`/api/leases/${id}/revoke`)).status).toBe(409);
  });

  it('answers 404 for a lease that does not exist and 400 for a malformed id', async () => {
    expect((await t.request.post('/api/leases/lease_0000/renew').send({ incrementSeconds: 30 })).status).toBe(404);
    expect((await t.request.post('/api/leases/lease_0000/revoke')).status).toBe(404);
    expect((await t.request.post('/api/leases/bad%20id/revoke')).status).toBe(400);
  });
});
