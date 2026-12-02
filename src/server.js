import { createApp } from './app.js';
import { createPool } from './database.js';

const { JWT_ACCESS_SECRET: accessSecret, JWT_REFRESH_SECRET: refreshSecret } = process.env;
if (!accessSecret || !refreshSecret || Buffer.byteLength(accessSecret) < 32
    || Buffer.byteLength(refreshSecret) < 32 || accessSecret === refreshSecret) {
  throw new Error('Set two different JWT secrets of at least 32 bytes in .env');
}

const port = Number(process.env.PORT ?? 3000);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error('PORT must be an integer between 1 and 65535');
}

const db = createPool();
try {
  await db.query('SELECT id, email, password_hash, role FROM auth_users LIMIT 0');
  await db.query('SELECT token_hash, user_id, expires_at FROM auth_refresh_sessions LIMIT 0');
  const server = createApp({ db, accessSecret, refreshSecret }).listen(port, () => {
    console.log('Authentication API listening on port ' + port);
  });
  server.on('error', async (error) => {
    console.error('Could not start HTTP server:', error.code ?? error.name);
    await db.end();
    process.exitCode = 1;
  });
} catch (error) {
  const message = error.code === '42P01'
    ? 'Authentication tables are missing. Run npm run db:setup.'
    : 'Database startup check failed (' + (error.code ?? error.name) + ').';
  console.error(message);
  await db.end();
  process.exitCode = 1;
}
