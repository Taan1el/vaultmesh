import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { createTestApp } from './helpers.js';

describe('route shapes are allowlisted', () => {
  let t: ReturnType<typeof createTestApp>;
  const sharesOf = async () => (await t.request.get('/api/vault/demo-shares')).body.shares as string[];

  beforeEach(() => {
    t = createTestApp();
  });

  afterEach(() => {
    t.close();
  });

  it('rejects an unknown field when creating a secret, and stores nothing', async () => {
    const res = await t.request.post('/api/secrets').send({ path: 'secret/extra', name: 'Extra', plaintext: 'x', admin: true });
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/Unknown field "admin"/);
    expect((await t.request.get('/api/secrets/secret/extra')).status).toBe(404);
  });

  it('rejects unknown fields on every other POST', async () => {
    await t.request.post('/api/vault/seal').expect(200);
    const [share] = await sharesOf();
    const calls = [
      ['/api/vault/unseal', { share, extra: 1 }],
      ['/api/vault/unseal/reset', { extra: 1 }],
      ['/api/vault/seal', { extra: 1 }],
      ['/api/vault/keks/rotate', { extra: 1 }],
      ['/api/vault/keks/rewrap', { extra: 1 }],
      ['/api/leases/lease_a/renew', { incrementSeconds: 30, extra: 1 }],
      ['/api/leases/lease_a/revoke', { extra: 1 }],
    ] as const;
    for (const [url, body] of calls) {
      const res = await t.request.post(url).send(body);
      expect(res.status, url).toBe(400);
      expect(res.body.error, url).toMatch(/Unknown field "extra"/);
    }
    // Nothing above reached the vault: it is still sealed with no share counted.
    expect((await t.request.get('/api/vault/status')).body.status).toBe('SEALED');
  });

  it('rejects a body that is not a JSON object', async () => {
    const res = await t.request.post('/api/secrets').send('[1,2,3]');
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/JSON object/);
  });

  it('rejects unknown query parameters and repeated values', async () => {
    const unknown = await t.request.get('/api/secrets?debug=1');
    expect(unknown.status).toBe(400);
    expect(unknown.body.error).toMatch(/Unknown query parameter "debug"/);

    const audit = await t.request.get('/api/audit?limit=5&verbose=1');
    expect(audit.status).toBe(400);

    const repeated = await t.request.get('/api/secrets/secret/payments/gateway?purpose=a&purpose=b');
    expect(repeated.status).toBe(400);
    expect(repeated.body.error).toMatch(/purpose must be a string/);

    const nested = await t.request.get('/api/audit?limit[a]=1');
    expect(nested.status).toBe(400);

    expect((await t.request.get('/api/audit?limit=5')).status).toBe(200);
  });

  it('limits the share length and the lease id format', async () => {
    await t.request.post('/api/vault/seal').expect(200);
    const long = await t.request.post('/api/vault/unseal').send({ share: `vmshare-1-${'a'.repeat(1000)}` });
    expect(long.status).toBe(400);
    expect(long.body.error).toMatch(/at most 256/);

    for (const id of ['x'.repeat(65), 'lease%20one', 'a.b']) {
      const res = await t.request.post(`/api/leases/${id}/revoke`);
      expect(res.status, id).toBe(400);
      expect(res.body.error).toMatch(/Lease id/);
    }
    expect((await t.request.post('/api/leases/lease_missing/revoke')).status).toBe(503);
  });

  it('echoes only a short, printable form of an unknown name', async () => {
    const res = await t.request.get(`/api/secrets?${'z'.repeat(500)}=1`);
    expect(res.status).toBe(400);
    expect(res.body.error.length).toBeLessThan(120);
  });
});

describe('SQL stays parameterized', () => {
  it('has no interpolated values inside prepare or exec calls in server source', () => {
    const files: string[] = [];
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.name.endsWith('.ts')) files.push(full);
      }
    };
    walk(path.resolve(__dirname, '../src'));

    const offenders: string[] = [];
    // A call is prepare( or exec( followed by a template literal that contains ${ before it closes.
    const call = /\.(?:prepare|exec)\(\s*`([^`]*)`/g;
    for (const file of files) {
      const source = fs.readFileSync(file, 'utf8');
      for (const match of source.matchAll(call)) {
        if (match[1].includes('${')) offenders.push(`${path.basename(file)}: ${match[1].slice(0, 60)}`);
      }
    }
    expect(offenders).toEqual([]);
  });
});
