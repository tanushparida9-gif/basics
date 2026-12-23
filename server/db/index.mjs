import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MIGRATIONS_DIR = path.join(__dirname, 'migrations');

export function openDatabase(databasePath) {
  if (databasePath !== ':memory:') {
    const dir = path.dirname(databasePath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const db = new DatabaseSync(databasePath);

  // Harden SQLite connection
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA busy_timeout = 5000;');
  db.exec('PRAGMA trusted_schema = OFF;');
  if (databasePath !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL;');
    db.exec('PRAGMA synchronous = NORMAL;');
  }

  runMigrations(db);
  return db;
}

export function runMigrations(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      id TEXT PRIMARY KEY,
      applied_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
  `);

  const applied = new Set(db.prepare('SELECT id FROM schema_migrations').all().map((row) => row.id));
  const files = fs
    .readdirSync(MIGRATIONS_DIR)
    .filter((f) => f.endsWith('.sql'))
    .sort();

  for (const file of files) {
    if (applied.has(file)) continue;
    const sql = fs.readFileSync(path.join(MIGRATIONS_DIR, file), 'utf8');
    db.exec('BEGIN IMMEDIATE;');
    try {
      db.exec(sql);
      db.prepare('INSERT INTO schema_migrations (id) VALUES (?)').run(file);
      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }
  }
}

export function createDatabaseBackup(db, backupDir) {
  const resolvedDir = path.resolve(backupDir);
  fs.mkdirSync(resolvedDir, { recursive: true, mode: 0o700 });
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const filename = `daybook-backup-${stamp}.db`;
  const targetPath = path.resolve(resolvedDir, filename);
  if (!targetPath.startsWith(resolvedDir + path.sep)) {
    throw new Error('Invalid backup destination path');
  }
  // Safe SQLite snapshot without shell commands
  db.prepare('VACUUM INTO ?').run(targetPath);
  try {
    fs.chmodSync(targetPath, 0o600);
  } catch {
    // chmod is best-effort on Windows
  }
  return { filename, path: targetPath, createdAt: new Date().toISOString() };
}
