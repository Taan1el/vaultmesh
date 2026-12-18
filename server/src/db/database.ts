import { DatabaseSync } from 'node:sqlite';
import path from 'node:path';
import fs from 'node:fs';
import { defaultDbPath } from '../config.js';

// Version 1 is the schema every earlier release created. Databases made before
// versioning carry user_version 0, so they run step 1 (every statement is
// idempotent) and are stamped, with their rows untouched.
const BASE_SCHEMA = `
  CREATE TABLE IF NOT EXISTS vault_metadata (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS kek_store (
    version INTEGER PRIMARY KEY,
    encrypted_kek TEXT NOT NULL,
    created_at TEXT NOT NULL,
    is_active INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS secrets (
    id TEXT PRIMARY KEY,
    path TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL,
    description TEXT,
    kek_version INTEGER NOT NULL,
    encrypted_dek TEXT NOT NULL,
    iv TEXT NOT NULL,
    auth_tag TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    is_dynamic INTEGER NOT NULL DEFAULT 0,
    ttl_seconds INTEGER NOT NULL DEFAULT 0,
    max_ttl_seconds INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS leases (
    id TEXT PRIMARY KEY,
    secret_id TEXT NOT NULL,
    secret_path TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    ttl_seconds INTEGER NOT NULL,
    renew_count INTEGER NOT NULL DEFAULT 0,
    max_renewals INTEGER NOT NULL DEFAULT 5,
    status TEXT NOT NULL DEFAULT 'ACTIVE',
    revoked_at TEXT,
    FOREIGN KEY (secret_id) REFERENCES secrets(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS audit_log (
    id TEXT PRIMARY KEY,
    timestamp TEXT NOT NULL,
    action TEXT NOT NULL,
    secret_path TEXT,
    actor TEXT NOT NULL,
    ip TEXT NOT NULL,
    status TEXT NOT NULL,
    details TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_secrets_path ON secrets(path);
  CREATE INDEX IF NOT EXISTS idx_leases_status ON leases(status);
  CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_log(timestamp);
`;

/** One entry per schema version, applied once and in order. Add the next version at the end. */
export const MIGRATIONS: ReadonlyArray<(db: DatabaseSync) => void> = [
  (db) => {
    db.exec(BASE_SCHEMA);
  },
];

export const SCHEMA_VERSION = MIGRATIONS.length;

export class VaultDatabase {
  private db: DatabaseSync;

  constructor(dbPath?: string) {
    const resolvedPath = dbPath || defaultDbPath;
    const dir = path.dirname(resolvedPath);
    if (!fs.existsSync(dir)) {
      fs.mkdirSync(dir, { recursive: true });
    }

    this.db = new DatabaseSync(resolvedPath);
    try {
      this.configureConnection();
      this.migrate();
    } catch (err) {
      // Do not leave the file open when it cannot be used.
      this.db.close();
      throw err;
    }
  }

  // Applied on every connection: these settings are not stored in the file
  // (except journal_mode), and foreign keys are off unless asked for.
  private configureConnection(): void {
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA synchronous = NORMAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
  }

  private migrate(): void {
    const row = this.db.prepare('PRAGMA user_version').get() as { user_version: number };
    const current = row.user_version;
    if (current > SCHEMA_VERSION) {
      throw new Error(
        `Database schema version ${current} is newer than this server supports (${SCHEMA_VERSION}). Upgrade VaultMesh before opening it.`
      );
    }
    for (let version = current + 1; version <= SCHEMA_VERSION; version += 1) {
      this.db.exec('BEGIN IMMEDIATE;');
      try {
        MIGRATIONS[version - 1](this.db);
        // PRAGMA does not take bound parameters; version is a loop counter over MIGRATIONS, never input.
        this.db.exec('PRAGMA user_version = ' + String(version) + ';');
        this.db.exec('COMMIT;');
      } catch (err) {
        this.db.exec('ROLLBACK;');
        throw err;
      }
    }
  }

  getDb(): DatabaseSync {
    return this.db;
  }

  close(): void {
    this.db.close();
  }
}
