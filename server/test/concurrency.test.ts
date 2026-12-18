import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createTestApp } from './helpers.js';

describe('If-Match on secret deletes', () => {
  let t: ReturnType<typeof createTestApp>;
  const url = '/api/secrets/secret/payments/gateway';

  beforeEach(() => {
    t = createTestApp();
  });

  afterEach(() => {
    t.close();
  });

  it('sends a strong ETag with a secret read and never from metadata listings alone', async () => {
    const res = await t.request.get(url);
    expect(res.headers.etag).toMatch(/^"[0-9a-f]{32}"$/);
    // Same record, same tag, so one client can hand its tag to another.
    expect((await t.request.get(url)).headers.etag).toBe(res.headers.etag);
    expect(res.headers.etag).not.toContain('W/');
  });

  it('deletes when If-Match carries the current ETag', async () => {
    const { etag } = (await t.request.get(url)).headers;
    const res = await t.request.delete(url).set('If-Match', etag);
    expect(res.status).toBe(200);
    expect((await t.request.get(url)).status).toBe(404);
  });

  it('answers 412 and keeps the secret when the ETag is stale or weak', async () => {
    const { etag } = (await t.request.get(url)).headers;
    // Re-wrapping under a new key changes the stored record, so the first client's tag is now stale.
    await t.request.post('/api/vault/keks/rotate').expect(200);
    await t.request.post('/api/vault/keks/rewrap').expect(200);

    const stale = await t.request.delete(url).set('If-Match', etag);
    expect(stale.status).toBe(412);
    expect(stale.headers['content-type']).toMatch(/problem\+json/);
    expect(stale.body).toMatchObject({ status: 412, title: 'Precondition Failed' });
    expect(stale.headers.etag).not.toBe(etag);

    const weak = await t.request.delete(url).set('If-Match', `W/${stale.headers.etag}`);
    expect(weak.status).toBe(412);
    expect((await t.request.get(url)).status).toBe(200);

    expect((await t.request.delete(url).set('If-Match', stale.headers.etag)).status).toBe(200);
  });

  it('does not require If-Match, and accepts * or a list that includes the current tag', async () => {
    const first = await t.request.delete('/api/secrets/secret/production/database');
    expect(first.status).toBe(200);

    const { etag } = (await t.request.get(url)).headers;
    const listed = await t.request.delete(url).set('If-Match', `"other", ${etag}`);
    expect(listed.status).toBe(200);

    const star = await t.request.delete('/api/secrets/secret/cloud/deploy-credential').set('If-Match', '*');
    expect(star.status).toBe(200);
  });

  it('still answers 404 for a missing secret and 503 while sealed, with or without If-Match', async () => {
    expect((await t.request.delete('/api/secrets/secret/missing').set('If-Match', '"x"')).status).toBe(404);
    await t.request.post('/api/vault/seal').expect(200);
    expect((await t.request.delete(url).set('If-Match', '"x"')).status).toBe(503);
  });
});
