import { readFile } from 'node:fs/promises';
import { createPool } from '../src/database.js';

const db = createPool();
try {
  const schema = await readFile(new URL('../db/schema.sql', import.meta.url), 'utf8');
  await db.query(schema);
  console.log('Authentication tables are ready.');
} catch (error) {
  console.error('Database setup failed:', error.code ?? error.name);
  process.exitCode = 1;
} finally {
  await db.end();
}
