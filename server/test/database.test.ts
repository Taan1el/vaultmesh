import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { SCHEMA_VERSION, VaultDatabase } from '../src/db/database.js';
import { createTestApp } from './helpers.js';

describe('SQLite connection and schema', () => {
  let dir: string;
  let dbPath: string;
  const open: Array<{ close: () => void }> = [];

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vaultmesh-db-'));
    dbPath = path.join(dir, 'vault.db');
  });

  afterEach(() => {
    for (const handle of open.splice(0)) handle.close();
    fs.rmSync(dir, { recursive: true, force: true });
  });

  const pragma = (db: VaultDatabase, name: string) =>
    Object.values(db.getDb().prepare(`PRAGMA ${name}`).get() as Record<string, unknown>)[0];

  it('sets WAL, synchronous NORMAL, a busy timeout and foreign keys on the connection', () => {
    const db = new VaultDatabase(dbPath);
    open.push(db);
    expect(pragma(db, 'journal_mode')).toBe('wal');
    expect(pragma(db, 'synchronous')).toBe(1);
    expect(pragma(db, 'busy_timeout')).toBe(5000);
    expect(pragma(db, 'foreign_keys')).toBe(1);
  });

  it('sets the per-connection options again on every new connection', () => {
    const first = new VaultDatabase(dbPath);
    first.close();
    const second = new VaultDatabase(dbPath);
    open.push(second);
    expect(pragma(second, 'busy_timeout')).toBe(5000);
    expect(pragma(second, 'foreign_keys')).toBe(1);
    expect(pragma(second, 'synchronous')).toBe(1);
  });

  it('rejects a lease whose secret does not exist', () => {
    const db = new VaultDatabase(dbPath);
    open.push(db);
    expect(() =>
      db
        .getDb()
        .prepare(
          "INSERT INTO leases (id, secret_id, secret_path, issued_at, expires_at, ttl_seconds) VALUES ('l1', 'no-such-secret', 'p', 'a', 'b', 1)"
        )
        .run()
    ).toThrow(/FOREIGN KEY/);
  });

  it('stamps a new database with the current schema version', () => {
    const db = new VaultDatabase(dbPath);
    open.push(db);
    expect(SCHEMA_VERSION).toBe(1);
    expect(pragma(db, 'user_version')).toBe(SCHEMA_VERSION);
  });

  it('upgrades a database made before versioning and keeps its vault', async () => {
    // A vault from an earlier release has the tables but user_version 0.
    const first = createTestApp(dbPath);
    const shares: string[] = (await first.request.get('/api/vault/demo-shares')).body.shares;
    await first.request.post('/api/secrets').send({ path: 'secret/legacy', name: 'Legacy', plaintext: 'kept-value' }).expect(201);
    await first.request.post('/api/vault/seal').expect(200);
    first.close();

    const raw = new DatabaseSync(dbPath);
    raw.exec('PRAGMA user_version = 0;');
    raw.close();

    const second = createTestApp(dbPath);
    open.push({ close: () => second.close() });
    expect(pragma(second.db, 'user_version')).toBe(SCHEMA_VERSION);
    for (const share of shares.slice(0, 3)) await second.request.post('/api/vault/unseal').send({ share });
    const read = await second.request.get('/api/secrets/secret/legacy');
    expect(read.status).toBe(200);
    expect(read.body.plaintext).toBe('kept-value');
  });

  it('refuses a database from a newer version instead of changing it', () => {
    const raw = new DatabaseSync(dbPath);
    raw.exec(`PRAGMA user_version = ${SCHEMA_VERSION + 1};`);
    raw.close();
    expect(() => new VaultDatabase(dbPath)).toThrow(/newer than this server supports/);
    const check = new DatabaseSync(dbPath);
    expect((check.prepare('PRAGMA user_version').get() as { user_version: number }).user_version).toBe(SCHEMA_VERSION + 1);
    check.close();
  });
});
