import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import supertest from 'supertest';
import { createTestApp } from './helpers.js';

describe('security headers', () => {
  let t: ReturnType<typeof createTestApp>;

  beforeEach(() => {
    t = createTestApp();
  });

  afterEach(() => {
    t.close();
  });

  it('sends the full header set on API responses', async () => {
    const res = await t.request.get('/api/vault/status');
    expect(res.headers['strict-transport-security']).toMatch(/max-age=31536000/);
    expect(res.headers['x-content-type-options']).toBe('nosniff');
    expect(res.headers['referrer-policy']).toBe('strict-origin-when-cross-origin');
    expect(res.headers['permissions-policy']).toBe('camera=(), microphone=(), geolocation=()');
    expect(res.headers['cross-origin-opener-policy']).toBe('same-origin');
    expect(res.headers['x-powered-by']).toBeUndefined();
    expect(res.headers['cache-control']).toBe('no-store');
    expect(res.headers['etag']).toBeUndefined();
  });

  it('keeps no-store on API errors, including ones raised before routing', async () => {
    const malformed = await t.request.post('/api/secrets').send('{"path":');
    expect(malformed.status).toBe(400);
    expect(malformed.headers['cache-control']).toBe('no-store');

    const tooLarge = await t.request.post('/api/secrets').send({ plaintext: 'x'.repeat(200 * 1024) });
    expect(tooLarge.status).toBe(413);
    expect(tooLarge.headers['cache-control']).toBe('no-store');

    const wrongType = await supertest(t.app).post('/api/vault/seal').set('Content-Type', 'text/plain').send('x');
    expect(wrongType.status).toBe(415);
    expect(wrongType.headers['cache-control']).toBe('no-store');

    const missing = await t.request.get('/api/nope');
    expect(missing.headers['cache-control']).toBe('no-store');
  });

  it('sends the same headers on the health endpoints and on unknown paths', async () => {
    for (const url of ['/livez', '/readyz', '/health', '/no-such-page']) {
      const res = await supertest(t.app).get(url);
      expect(res.headers['x-content-type-options'], url).toBe('nosniff');
      expect(res.headers['x-powered-by'], url).toBeUndefined();
      expect(res.headers['content-security-policy'], url).toBeDefined();
    }
  });
});

describe('content security policy for the served dashboard', () => {
  let dir: string;
  let t: ReturnType<typeof createTestApp>;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vaultmesh-client-'));
    fs.writeFileSync(path.join(dir, 'index.html'), '<!doctype html><div id="root"></div>');
    t = createTestApp(':memory:', {}, dir);
  });

  afterEach(() => {
    t.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it('serves the page with a CSP that matches the Pages build policy', async () => {
    const res = await supertest(t.app).get('/');
    expect(res.status).toBe(200);
    expect(res.text).toContain('<div id="root"></div>');

    const header = String(res.headers['content-security-policy']);
    const localBuild = fs.readFileSync(path.resolve(__dirname, '../../client/localBuild.ts'), 'utf8');
    const pagesPolicy = /LOCAL_CSP = "([^"]+)"/.exec(localBuild)?.[1];
    expect(pagesPolicy).toBeTruthy();
    const served = header.split(';').map((directive) => directive.trim());
    for (const directive of pagesPolicy!.split(';').map((d) => d.trim())) {
      expect(served, directive).toContain(directive);
    }
    expect(header).toContain("object-src 'none'");
    expect(header).toContain("frame-ancestors 'none'");
    expect(header).not.toMatch(/unsafe-eval|upgrade-insecure-requests/);
  });
});
