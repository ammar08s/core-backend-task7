import { randomUUID } from 'node:crypto';
import express from 'express';
import { authenticate, authorize } from './auth-middleware.js';
import { checkPassword, hashPassword } from './passwords.js';
import { createTokens, hashToken } from './tokens.js';

function readCredentials(body) {
  const email = typeof body?.email === 'string' ? body.email.trim().toLowerCase() : '';
  const password = body?.password;
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
      || typeof password !== 'string' || password.length < 8 || password.length > 128) {
    return null;
  }
  return { email, password };
}

export function createApp({ db, accessSecret, refreshSecret }) {
  const app = express();
  const tokens = createTokens(accessSecret, refreshSecret);
  const requireAuth = authenticate(db, tokens);

  app.disable('x-powered-by');
  app.use(express.json({ limit: '8kb' }));

  app.post('/auth/register', async (req, res) => {
    const credentials = readCredentials(req.body);
    if (!credentials) {
      return res.status(400).json({ error: 'Provide a valid email and an 8–128 character password' });
    }

    const passwordHash = await hashPassword(credentials.password);
    const { rows: [user] } = await db.query(
      `INSERT INTO auth_users (id, email, password_hash)
       VALUES ($1, $2, $3)
       ON CONFLICT (email) DO NOTHING
       RETURNING id, email, role`,
      [randomUUID(), credentials.email, passwordHash],
    );
    if (!user) return res.status(409).json({ error: 'Email is already registered' });
    return res.status(201).json(user);
  });

  app.post('/auth/login', async (req, res) => {
    const credentials = readCredentials(req.body);
    if (!credentials) {
      return res.status(400).json({ error: 'Provide a valid email and an 8–128 character password' });
    }

    const { rows: [user] } = await db.query(
      'SELECT id, password_hash FROM auth_users WHERE email = $1',
      [credentials.email],
    );
    if (!await checkPassword(credentials.password, user?.password_hash)) {
      return res.status(401).json({ error: 'Invalid email or password' });
    }

    const { pair, refreshExpiresAt } = tokens.issue(user.id);
    await db.query(
      'INSERT INTO auth_refresh_sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)',
      [hashToken(pair.refreshToken), user.id, refreshExpiresAt],
    );
    return res.set('Cache-Control', 'no-store').json(pair);
  });

  app.post('/auth/refresh', async (req, res) => {
    const oldToken = req.body?.refreshToken;
    const userId = tokens.verify(oldToken, 'refresh');
    if (!userId) return res.status(401).json({ error: 'Invalid refresh token' });

    const { pair, refreshExpiresAt } = tokens.issue(userId);
    const { rows: [session] } = await db.query(
      `UPDATE auth_refresh_sessions
       SET token_hash = $1, expires_at = $2
       WHERE token_hash = $3 AND user_id = $4 AND expires_at > CURRENT_TIMESTAMP
       RETURNING user_id`,
      [hashToken(pair.refreshToken), refreshExpiresAt, hashToken(oldToken), userId],
    );
    if (!session) return res.status(401).json({ error: 'Invalid refresh token' });
    return res.set('Cache-Control', 'no-store').json(pair);
  });

  app.get('/me', requireAuth, authorize('USER', 'ADMIN'), (req, res) => res.json(req.user));
  app.get('/admin', requireAuth, authorize('ADMIN'), (req, res) => res.json(req.user));
  app.use((_req, res) => res.status(404).json({ error: 'Endpoint not found' }));
  app.use((error, _req, res, next) => {
    if (res.headersSent) return next(error);
    if (error.type === 'entity.parse.failed') {
      return res.status(400).json({ error: 'Invalid JSON body' });
    }
    if (error.type === 'entity.too.large') {
      return res.status(413).json({ error: 'Request body too large' });
    }
    console.error('Request failed:', error.code ?? error.name);
    return res.status(500).json({ error: 'Internal server error' });
  });

  return app;
}
