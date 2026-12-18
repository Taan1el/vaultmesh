import http from 'node:http';
import { afterEach, describe, expect, it, vi } from 'vitest';
import supertest from 'supertest';
import { createTestApp } from './helpers.js';
import { createShutdownHandler } from '../src/lifecycle.js';
import { createLogger } from '../src/logger.js';

describe('health endpoints', () => {
  let t: ReturnType<typeof createTestApp>;

  afterEach(() => {
    t.close();
  });

  it('answers /livez and /health without touching the database', async () => {
    t = createTestApp();
    t.db.close();
    expect((await supertest(t.app).get('/livez')).body).toEqual({ status: 'ok' });
    expect((await supertest(t.app).get('/health')).body).toEqual({ status: 'ok', service: 'vaultmesh' });
    t = createTestApp();
  });

  it('answers /readyz 200 when the database responds, even while the vault is sealed', async () => {
    t = createTestApp();
    await t.request.post('/api/vault/seal').expect(200);
    const res = await supertest(t.app).get('/readyz');
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ status: 'ok' });
    expect(res.headers['cache-control']).toBe('no-store');
  });

  it('answers /readyz 503 when the database is gone', async () => {
    t = createTestApp();
    t.db.close();
    const res = await supertest(t.app).get('/readyz');
    expect(res.status).toBe(503);
    expect(res.headers['content-type']).toMatch(/problem\+json/);
    expect(res.text).not.toMatch(/sqlite|database is not open/i);
    t = createTestApp();
  });

  it('answers /readyz 503 once shutdown has begun, while /livez stays 200', async () => {
    t = createTestApp();
    expect((await supertest(t.app).get('/readyz')).status).toBe(200);
    t.beginShutdown();
    expect(t.isShuttingDown()).toBe(true);
    const res = await supertest(t.app).get('/readyz');
    expect(res.status).toBe(503);
    expect(res.body.status).toBe(503);
    expect((await supertest(t.app).get('/livez')).status).toBe(200);
  });
});

describe('shutdown handler', () => {
  const quiet = createLogger({ level: 'silent' });

  function fakeServer() {
    const state: { onClose?: (error?: Error) => void } = {};
    return {
      state,
      server: {
        close: vi.fn((callback?: (error?: Error) => void) => {
          state.onClose = callback;
          return undefined as unknown as http.Server;
        }),
        closeIdleConnections: vi.fn(),
        closeAllConnections: vi.fn(),
      },
    };
  }

  afterEach(() => {
    vi.useRealTimers();
  });

  it('fails readiness, closes the server and idle sockets, then closes resources and exits 0', () => {
    const { server, state } = fakeServer();
    const order: string[] = [];
    const exit = vi.fn();
    const handler = createShutdownHandler({
      server,
      beginShutdown: () => order.push('not-ready'),
      closeResources: () => order.push('resources-closed'),
      log: quiet,
      exit,
    });

    handler('SIGTERM');
    expect(order).toEqual(['not-ready']);
    expect(server.close).toHaveBeenCalledTimes(1);
    expect(server.closeIdleConnections).toHaveBeenCalledTimes(1);
    expect(exit).not.toHaveBeenCalled();

    state.onClose?.();
    expect(order).toEqual(['not-ready', 'resources-closed']);
    expect(exit).toHaveBeenCalledWith(0);
  });

  it('runs once even when the signal arrives twice', () => {
    const { server } = fakeServer();
    const beginShutdown = vi.fn();
    const handler = createShutdownHandler({ server, beginShutdown, closeResources: vi.fn(), log: quiet, exit: vi.fn() });
    handler('SIGINT');
    handler('SIGTERM');
    expect(beginShutdown).toHaveBeenCalledTimes(1);
    expect(server.close).toHaveBeenCalledTimes(1);
  });

  it('forces an exit with code 1 after the timeout when connections never drain', () => {
    vi.useFakeTimers();
    const { server } = fakeServer();
    const closeResources = vi.fn();
    const exit = vi.fn();
    const handler = createShutdownHandler({ server, beginShutdown: vi.fn(), closeResources, log: quiet, exit, timeoutMs: 10_000 });

    handler('SIGTERM');
    vi.advanceTimersByTime(9_999);
    expect(exit).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(server.closeAllConnections).toHaveBeenCalledTimes(1);
    expect(closeResources).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledWith(1);
  });

  it('exits 1 when closing the database fails, and does not also force-exit later', () => {
    vi.useFakeTimers();
    const { server, state } = fakeServer();
    const exit = vi.fn();
    const handler = createShutdownHandler({
      server,
      beginShutdown: vi.fn(),
      closeResources: () => {
        throw new Error('disk error');
      },
      log: quiet,
      exit,
    });
    handler('SIGTERM');
    state.onClose?.();
    expect(exit).toHaveBeenCalledTimes(1);
    expect(exit).toHaveBeenCalledWith(1);
    vi.advanceTimersByTime(20_000);
    expect(exit).toHaveBeenCalledTimes(1);
  });

  it('drains a real server that holds an idle keep-alive connection', async () => {
    const t = createTestApp();
    const server = t.app.listen(0, '127.0.0.1');
    await new Promise<void>((resolve) => server.once('listening', resolve));
    const { port } = server.address() as { port: number };
    const agent = new http.Agent({ keepAlive: true });
    await new Promise<void>((resolve, reject) => {
      http
        .get({ host: '127.0.0.1', port, path: '/livez', agent }, (res) => {
          res.resume();
          res.on('end', resolve);
        })
        .on('error', reject);
    });

    const exited = new Promise<number>((resolve) => {
      const handler = createShutdownHandler({
        server,
        beginShutdown: t.beginShutdown,
        closeResources: () => {
          t.service.destroy();
          t.db.close();
        },
        log: quiet,
        exit: resolve,
        timeoutMs: 5_000,
      });
      handler('SIGTERM');
    });
    expect(await exited).toBe(0);
    expect(t.isShuttingDown()).toBe(true);
    agent.destroy();
    expect(server.listening).toBe(false);
  });
});
