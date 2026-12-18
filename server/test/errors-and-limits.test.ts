import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import supertest from 'supertest';
import { createTestApp } from './helpers.js';
import { JSON_BODY_LIMIT } from '../src/app.js';

describe('problem+json errors', () => {
  let t: ReturnType<typeof createTestApp>;

  beforeEach(() => {
    t = createTestApp();
  });

  afterEach(() => {
    vi.restoreAllMocks();
    t.close();
  });

  const problem = /application\/problem\+json/;

  it('describes a validation failure with every RFC 9457 member and the old error field', async () => {
    const res = await t.request.post('/api/secrets').set('X-Request-Id', 'req-abc-123').send({ path: '///', name: 'x', plaintext: 'y' });
    expect(res.status).toBe(400);
    expect(res.headers['content-type']).toMatch(problem);
    expect(res.headers['x-request-id']).toBe('req-abc-123');
    expect(res.body).toMatchObject({
      type: 'about:blank',
      title: 'Bad Request',
      status: 400,
      instance: 'urn:vaultmesh:request:req-abc-123',
    });
    expect(typeof res.body.detail).toBe('string');
    expect(res.body.error).toBe(res.body.detail);
  });

  it.each([
    ['not found', () => t.request.get('/api/secrets/secret/missing'), 404],
    ['wrong content type', () => supertest(t.app).post('/api/vault/seal').set('Content-Type', 'text/plain').send('x'), 415],
    ['unknown route', () => t.request.get('/api/nope'), 404],
    ['unknown page', () => supertest(t.app).get('/nope'), 404],
  ])('answers %s with problem+json', async (_label, call, status) => {
    const res = await call();
    expect(res.status).toBe(status);
    expect(res.headers['content-type']).toMatch(problem);
    expect(res.body.status).toBe(status);
    expect(res.body.title).toBeTruthy();
    expect(res.body.instance).toMatch(/^urn:vaultmesh:request:/);
  });

  it('names the sealed state with its own problem type', async () => {
    await t.request.post('/api/vault/seal').expect(200);
    const res = await t.request.post('/api/vault/keks/rotate');
    expect(res.status).toBe(503);
    expect(res.body.type).toBe('urn:vaultmesh:problem:vault-sealed');
    expect(res.body.error).toMatch(/sealed/i);
  });

  it('returns a generic body for a forced 500 with no stack, SQL or path', async () => {
    vi.spyOn(t.service, 'listSecrets').mockImplementation(() => {
      throw new Error('SQLITE_CORRUPT: SELECT * FROM secrets at C:\\app\\server\\src\\services\\vault.service.ts:42');
    });
    const res = await t.request.get('/api/secrets');
    expect(res.status).toBe(500);
    expect(res.headers['content-type']).toMatch(problem);
    expect(res.body).toMatchObject({ status: 500, detail: 'Internal server error', error: 'Internal server error' });
    expect(res.text).not.toMatch(/SQLITE|SELECT|vault\.service|\.ts|node_modules|\bat\s/);
  });
});

describe('body size and content type', () => {
  let t: ReturnType<typeof createTestApp>;

  beforeEach(() => {
    t = createTestApp();
  });

  afterEach(() => {
    t.close();
  });

  it('sets an explicit JSON limit', () => {
    expect(JSON_BODY_LIMIT).toBe('128kb');
  });

  it('accepts the largest legitimate secret, even when JSON escaping doubles its size', async () => {
    // 32 KiB of quotes and newlines becomes about 64 KiB once escaped.
    const plaintext = '"\n'.repeat(16 * 1024);
    expect(new TextEncoder().encode(plaintext).length).toBe(32 * 1024);
    const res = await t.request.post('/api/secrets').send({ path: 'secret/largest', name: 'Largest', plaintext });
    expect(res.status).toBe(201);
  });

  it('rejects a body over the limit with a 413 problem and stores nothing', async () => {
    const res = await t.request.post('/api/secrets').send({ path: 'secret/huge', name: 'Huge', plaintext: 'x'.repeat(300 * 1024) });
    expect(res.status).toBe(413);
    expect(res.headers['content-type']).toMatch(/problem\+json/);
    expect(res.body).toMatchObject({ status: 413, error: 'Request body is too large' });
    expect((await t.request.get('/api/secrets/secret/huge')).status).toBe(404);
  });

  it.each([
    ['text/plain', 'plaintext=1'],
    ['application/x-www-form-urlencoded', 'plaintext=1'],
    ['application/xml', '<a/>'],
  ])('rejects a %s body on a JSON route with a 415 problem', async (contentType, body) => {
    const res = await supertest(t.app).post('/api/secrets').set('Content-Type', contentType).send(body);
    expect(res.status).toBe(415);
    expect(res.headers['content-type']).toMatch(/problem\+json/);
    expect(res.body.status).toBe(415);
    expect((await t.request.get('/api/secrets')).body.some((s: { path: string }) => s.path === 'plaintext')).toBe(false);
  });
});
