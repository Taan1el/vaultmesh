import { afterEach, describe, expect, it, vi } from 'vitest';
import supertest from 'supertest';
import { createTestApp } from './helpers.js';
import { rateLimitsFromEnv, trustProxyFromEnv } from '../src/http/rateLimit.js';

const open: Array<ReturnType<typeof createTestApp>> = [];
function start(...args: Parameters<typeof createTestApp>) {
  const t = createTestApp(...args);
  open.push(t);
  return t;
}

afterEach(() => {
  vi.restoreAllMocks();
  for (const t of open.splice(0)) t.close();
});

describe('rate limits', () => {
  it('turns away unseal attempts past the limit with a 429 problem and Retry-After', async () => {
    const t = start(':memory:', { rateLimits: { unseal: 3 } });
    await t.request.post('/api/vault/seal').expect(200);

    for (let i = 0; i < 3; i += 1) {
      const res = await t.request.post('/api/vault/unseal').send({ share: 'not-a-share' });
      expect(res.status).toBe(400);
    }
    const limited = await t.request.post('/api/vault/unseal').send({ share: 'not-a-share' });
    expect(limited.status).toBe(429);
    expect(limited.headers['content-type']).toMatch(/application\/problem\+json/);
    expect(Number(limited.headers['retry-after'])).toBeGreaterThanOrEqual(1);
    expect(limited.body).toMatchObject({ status: 429, type: 'urn:vaultmesh:problem:rate-limited' });
    expect(limited.body.error).toMatch(/too many/i);
    expect(limited.headers['cache-control']).toBe('no-store');
  });

  it('counts unseal reset against the same limit, so shares cannot be retried by resetting', async () => {
    const t = start(':memory:', { rateLimits: { unseal: 2 } });
    await t.request.post('/api/vault/unseal/reset').expect(200);
    await t.request.post('/api/vault/unseal').send({ share: 'x' }).expect(400);
    await t.request.post('/api/vault/unseal/reset').expect(429);
  });

  it('limits seal, key rotation, re-wrap, audit verification and secret reads together', async () => {
    const t = start(':memory:', { rateLimits: { sensitive: 4 } });
    await t.request.post('/api/vault/keks/rotate').expect(200);
    await t.request.post('/api/vault/keks/rewrap').expect(200);
    await t.request.get('/api/audit/verify').expect(200);
    await t.request.get('/api/secrets/secret/payments/gateway').expect(200);
    const limited = await t.request.get('/api/audit/verify');
    expect(limited.status).toBe(429);
    expect(limited.headers['retry-after']).toBeDefined();
    // Cheap routes keep working.
    await t.request.get('/api/vault/status').expect(200);
  });

  it('applies a general limit to every API route but not to the health endpoints', async () => {
    const t = start(':memory:', { rateLimits: { general: 3 } });
    for (let i = 0; i < 3; i += 1) await t.request.get('/api/vault/status').expect(200);
    await t.request.get('/api/vault/status').expect(429);
    await t.request.get('/api/does-not-exist').expect(429);
    for (const url of ['/livez', '/readyz', '/health']) {
      await supertest(t.app).get(url).expect(200);
    }
  });

  it('ships defaults that leave the dashboard room to work', async () => {
    const t = start();
    for (let i = 0; i < 40; i += 1) await t.request.get('/api/vault/status').expect(200);
  });

  it('reads limits from the environment and ignores bad values', () => {
    expect(rateLimitsFromEnv({ VAULTMESH_RATE_LIMIT_UNSEAL: '5', VAULTMESH_RATE_LIMIT_WINDOW_SECONDS: '30' })).toMatchObject({
      unseal: 5,
      windowMs: 30_000,
    });
    expect(rateLimitsFromEnv({ VAULTMESH_RATE_LIMIT_UNSEAL: '0', VAULTMESH_RATE_LIMIT_GENERAL: 'lots' })).toMatchObject({
      unseal: 20,
      general: 600,
    });
  });
});

describe('proxy trust', () => {
  it('is off by default and refuses "true"', () => {
    expect(trustProxyFromEnv({})).toBe(false);
    expect(trustProxyFromEnv({ VAULTMESH_TRUST_PROXY: '0' })).toBe(false);
    expect(trustProxyFromEnv({ VAULTMESH_TRUST_PROXY: '2' })).toBe(2);
    expect(() => trustProxyFromEnv({ VAULTMESH_TRUST_PROXY: 'true' })).toThrow(/number of proxy hops/);
    expect(() => trustProxyFromEnv({ VAULTMESH_TRUST_PROXY: '-1' })).toThrow();
  });

  it('ignores X-Forwarded-For unless a hop count is set', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const off = start(':memory:', { rateLimits: { general: 2 } });
    for (const forwarded of ['203.0.113.1', '203.0.113.2']) {
      await off.request.get('/api/vault/status').set('X-Forwarded-For', forwarded).expect(200);
    }
    // Spoofed addresses did not buy a fresh allowance.
    await off.request.get('/api/vault/status').set('X-Forwarded-For', '203.0.113.3').expect(429);

    const on = start(':memory:', { rateLimits: { general: 1 }, trustProxy: 1 });
    await on.request.get('/api/vault/status').set('X-Forwarded-For', '203.0.113.1').expect(200);
    await on.request.get('/api/vault/status').set('X-Forwarded-For', '203.0.113.1').expect(429);
    await on.request.get('/api/vault/status').set('X-Forwarded-For', '203.0.113.2').expect(200);
  });
});

describe('CORS', () => {
  it('is off: no allow-origin header for a foreign or null origin, and no preflight answer', async () => {
    const t = start();
    for (const origin of ['https://attacker.example', 'null']) {
      const res = await supertest(t.app).get('/api/vault/status').set('Origin', origin);
      expect(res.headers['access-control-allow-origin'], origin).toBeUndefined();
      expect(res.headers['access-control-allow-credentials'], origin).toBeUndefined();
    }
    const preflight = await supertest(t.app)
      .options('/api/secrets')
      .set('Origin', 'null')
      .set('Access-Control-Request-Method', 'POST');
    expect(preflight.headers['access-control-allow-origin']).toBeUndefined();
  });
});
