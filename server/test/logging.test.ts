import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import supertest from 'supertest';
import { createTestApp } from './helpers.js';
import { createLogger, resolveLogLevel } from '../src/logger.js';
import { loggablePath, requestIdFor } from '../src/http/requestLog.js';

function capture(level = 'debug') {
  const chunks: string[] = [];
  const logger = createLogger({ level, destination: { write: (line: string) => void chunks.push(line) } });
  return {
    logger,
    text: () => chunks.join(''),
    lines: () => chunks.join('').split('\n').filter(Boolean).map((line) => JSON.parse(line) as Record<string, unknown>),
  };
}

describe('structured logs', () => {
  let out: ReturnType<typeof capture>;
  let t: ReturnType<typeof createTestApp>;

  beforeEach(() => {
    out = capture();
    t = createTestApp(':memory:', { logger: out.logger });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    t.close();
  });

  it('writes one JSON object per line with a level label, time and request id', async () => {
    await t.request.get('/api/vault/status').expect(200);
    const line = out.lines().find((entry) => String(entry.msg).startsWith('GET /api/vault/status'));
    expect(line).toMatchObject({ level: 'info', service: 'vaultmesh', req: { method: 'GET', url: '/api/vault/status' }, res: { statusCode: 200 } });
    expect(typeof line?.time).toBe('string');
    expect(typeof (line?.req as { id: string }).id).toBe('string');
  });

  it('never writes a request that carries a secret into the logs', async () => {
    const plaintext = 'PLAINTEXT-SENTINEL-4f1c';
    const approval = 'APPROVAL-SENTINEL-9b7e';
    const bearer = 'Bearer TOKEN-SENTINEL-2d8a';
    const cookie = 'session=COOKIE-SENTINEL-77aa';

    await t.request
      .post('/api/secrets')
      .set('Authorization', bearer)
      .set('Cookie', cookie)
      .send({ path: 'secret/payments/logged', name: 'Logged', plaintext })
      .expect(201);
    // A denied read, with an approval code in the query string.
    await t.request
      .get(`/api/secrets/secret/payments/logged?purpose=Audit%20follow-up&approvalCode=${approval}`)
      .set('Authorization', bearer)
      .expect(403);
    // A share submitted while sealed, accepted and then rejected as invalid.
    const shares: string[] = (await t.request.get('/api/vault/demo-shares')).body.shares;
    await t.request.post('/api/vault/seal').expect(200);
    await t.request.post('/api/vault/unseal').send({ share: shares[0] }).expect(200);
    await t.request.post('/api/vault/unseal').send({ share: 'vmshare-9-SHARE-SENTINEL-c0de' }).expect(400);
    // An invalid body that echoes the secret in a bad field.
    await t.request.post('/api/secrets').send({ path: '///', name: 'x', plaintext, extra: plaintext }).expect(400);

    const logged = out.text();
    expect(logged.length).toBeGreaterThan(0);
    for (const sentinel of [plaintext, approval, bearer, 'TOKEN-SENTINEL', cookie, 'COOKIE-SENTINEL', 'SHARE-SENTINEL', shares[0], ...shares.map((s) => s.slice(-24))]) {
      expect(logged, sentinel).not.toContain(sentinel);
    }
    // The query string is dropped from request lines.
    expect(logged).not.toContain('approvalCode');
    expect(logged).not.toContain('purpose=');
  });

  it('redacts credential fields if one is ever attached to a log call', () => {
    const logger = out.logger;
    logger.info({ req: { headers: { authorization: 'Bearer ABC', cookie: 'a=b' } }, password: 'p', user: { token: 't', plaintext: 'v', share: 's' }, body: { approvalCode: 'c' } }, 'probe');
    const text = out.text();
    for (const leaked of ['Bearer ABC', 'a=b', '"p"', '"t"', '"v"', '"s"', '"c"']) expect(text, leaked).not.toContain(leaked);
    expect(text).toContain('[Redacted]');
  });

  it('records seal, unseal, denial and rejection events with the request id and actor', async () => {
    const shares: string[] = (await t.request.get('/api/vault/demo-shares')).body.shares;
    await t.request.post('/api/vault/seal').set('X-Actor', 'alice').set('X-Request-Id', 'trace-seal-1').expect(200);
    await t.request.post('/api/vault/unseal').send({ share: 'not-a-share' }).expect(400);
    for (const share of shares.slice(0, 3)) await t.request.post('/api/vault/unseal').set('X-Actor', 'bob').send({ share }).expect(200);
    await t.request.get('/api/secrets/secret/production/database?purpose=Check').expect(403);
    await t.request.post('/api/vault/seal').expect(200);
    await t.request.post('/api/vault/keks/rotate').expect(503);

    const events = out.lines().filter((entry) => entry.event);
    const names = events.map((entry) => entry.event);
    for (const expected of ['vault.sealed', 'vault.unseal.failed', 'vault.unseal.progress', 'vault.unsealed', 'access.denied', 'request.invalid']) {
      expect(names, expected).toContain(expected);
    }
    const sealed = events.find((entry) => entry.event === 'vault.sealed');
    expect(sealed).toMatchObject({ actor: 'alice' });
    const sealLine = out.lines().find((entry) => (entry.req as { id?: string } | undefined)?.id === 'trace-seal-1');
    expect(sealLine).toBeDefined();
    const denied = events.filter((entry) => entry.event === 'access.denied');
    expect(denied.map((entry) => entry.status).sort()).toEqual([403, 503]);
    // Denial lines do not repeat the policy text, which names the approval code.
    expect(JSON.stringify(denied)).not.toContain('VM-APPROVED');
    // Request lines for failures use warn.
    expect(out.lines().some((entry) => entry.level === 'warn' && (entry.res as { statusCode?: number } | undefined)?.statusCode === 403)).toBe(true);
  });

  it('logs an unexpected error once as an error with a stack, and the client sees nothing of it', async () => {
    vi.spyOn(t.service, 'listSecrets').mockImplementation(() => {
      throw new Error('boom internal');
    });
    const res = await t.request.get('/api/secrets');
    expect(res.status).toBe(500);
    expect(res.text).not.toContain('boom');
    const failure = out.lines().find((entry) => entry.event === 'request.failed');
    expect(failure).toMatchObject({ level: 'error', err: { type: 'Error' } });
    expect(String((failure?.err as { stack: string }).stack)).toContain('boom internal');
  });

  it('keeps health checks out of the request log', async () => {
    await supertest(t.app).get('/livez').expect(200);
    await supertest(t.app).get('/readyz').expect(200);
    await supertest(t.app).get('/health').expect(200);
    expect(out.lines().filter((entry) => entry.req)).toEqual([]);
  });
});

describe('request ids', () => {
  it('echoes a valid incoming id and replaces an invalid one', async () => {
    const t = createTestApp();
    try {
      const kept = await supertest(t.app).get('/livez').set('X-Request-Id', 'abc-123_XYZ.9');
      expect(kept.headers['x-request-id']).toBe('abc-123_XYZ.9');

      for (const bad of ['has space', 'x'.repeat(65), 'semi;colon', '<script>']) {
        const res = await supertest(t.app).get('/livez').set('X-Request-Id', bad);
        expect(res.headers['x-request-id'], bad).not.toBe(bad);
        expect(res.headers['x-request-id'], bad).toMatch(/^[0-9a-f-]{36}$/);
      }
      const generated = await supertest(t.app).get('/livez');
      expect(generated.headers['x-request-id']).toMatch(/^[0-9a-f-]{36}$/);
    } finally {
      t.close();
    }
  });

  it('only accepts short plain ids and logs only the path, capped and printable', () => {
    expect(requestIdFor(undefined)).toMatch(/^[0-9a-f-]{36}$/);
    expect(requestIdFor('ok-1')).toBe('ok-1');
    expect(requestIdFor(['a', 'b'])).not.toBe('a');
    expect(loggablePath('/api/secrets/a?approvalCode=zzz')).toBe('/api/secrets/a');
    expect(loggablePath(`/api/${'a'.repeat(500)}`).length).toBeLessThan(210);
    expect(loggablePath('/api/\u0001\u202e')).toBe('/api/??');
  });
});

describe('log level and source', () => {
  it('is silent under test unless LOG_LEVEL says otherwise, and ignores unknown levels', () => {
    expect(resolveLogLevel({ VITEST: 'true' })).toBe('silent');
    expect(resolveLogLevel({ NODE_ENV: 'test' })).toBe('silent');
    expect(resolveLogLevel({})).toBe('info');
    expect(resolveLogLevel({ LOG_LEVEL: 'DEBUG' })).toBe('debug');
    expect(resolveLogLevel({ LOG_LEVEL: 'loud' })).toBe('info');
  });

  it('keeps console calls out of server source', () => {
    const offenders: string[] = [];
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.name.endsWith('.ts') && /\bconsole\./.test(fs.readFileSync(full, 'utf8'))) offenders.push(entry.name);
      }
    };
    walk(path.resolve(__dirname, '../src'));
    expect(offenders).toEqual([]);
  });
});
