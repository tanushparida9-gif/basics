import { createConfig } from '../server/config.mjs';
import { createDatabaseBackup, openDatabase } from '../server/db/index.mjs';

const config = createConfig();
const db = openDatabase(config.databasePath);
try {
  const result = createDatabaseBackup(db, config.backupDir);
  console.log(`Backup written: ${result.filename}`);
} finally {
  db.close();
}
