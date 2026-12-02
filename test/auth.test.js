import assert from 'node:assert/strict';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { PGlite } from '@electric-sql/pglite';
import jwt from 'jsonwebtoken';

const accessSecret = 'test-only-access-secret-with-more-than-32-bytes';
const refreshSecret = 'test-only-refresh-secret-with-more-than-32-bytes';
const credentials = { email: 'student@example.com', password: 'a strong test password' };

test('authentication and authorization API', async (t) => {
  const { createApp } = await import('../src/app.js');
  const db = new PGlite();
  t.after(() => db.close());
  await db.exec(await readFile(new URL('../db/schema.sql', import.meta.url), 'utf8'));
  const server = createApp({ db, accessSecret, refreshSecret }).listen(0, '127.0.0.1');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  await once(server, 'listening');
  const baseUrl = 'http://127.0.0.1:' + server.address().port;

  async function request(path, { body, token } = {}) {
    const response = await fetch(baseUrl + path, {
      method: body === undefined ? 'GET' : 'POST',
      headers: {
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        ...(token ? { Authorization: 'Bearer ' + token } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, data: await response.json() };
  }

  await t.test('registration validates input, forces USER, and stores salted hashes', async () => {
    assert.equal((await request('/auth/register', { body: { email: 'bad', password: 'short' } })).status, 400);
    const registered = await request('/auth/register', {
      body: { ...credentials, email: ' STUDENT@example.com ', role: 'ADMIN' },
    });
    assert.equal(registered.status, 201);
    assert.deepEqual(registered.data, {
      id: registered.data.id, email: credentials.email, role: 'USER',
    });
    assert.equal((await request('/auth/register', { body: credentials })).status, 409);
    assert.equal((await request('/auth/register', {
      body: { ...credentials, email: 'second@example.com' },
    })).status, 201);
    const { rows } = await db.query('SELECT password_hash FROM auth_users ORDER BY email');
    assert.equal(rows.length, 2);
    assert.match(rows[0].password_hash, /^scrypt\$/);
    assert.notEqual(rows[0].password_hash, rows[1].password_hash);
    assert.ok(rows.every(({ password_hash }) => !password_hash.includes(credentials.password)));
  });

  let tokens;
  await t.test('login checks credentials and returns separate signed JWTs', async () => {
    const wrong = await request('/auth/login', { body: { ...credentials, password: 'wrong password' } });
    const unknown = await request('/auth/login', { body: { ...credentials, email: 'missing@example.com' } });
    assert.equal(wrong.status, 401);
    assert.deepEqual(wrong, unknown);
    const login = await request('/auth/login', { body: credentials });
    assert.equal(login.status, 200);
    tokens = login.data;
    assert.equal(jwt.verify(tokens.accessToken, accessSecret).type, 'access');
    assert.equal(jwt.verify(tokens.refreshToken, refreshSecret).type, 'refresh');
  });

  await t.test('middleware requires a valid access token and enforces ADMIN', async () => {
    assert.equal((await request('/me')).status, 401);
    assert.equal((await request('/me', { token: 'malformed' })).status, 401);
    assert.equal((await request('/me', { token: tokens.refreshToken })).status, 401);
    const profile = await request('/me', { token: tokens.accessToken });
    assert.equal(profile.status, 200);
    assert.equal(profile.data.role, 'USER');
    assert.equal((await request('/admin', { token: tokens.accessToken })).status, 403);
    const expired = jwt.sign({ type: 'access' }, accessSecret, {
      subject: profile.data.id, issuer: 'task7-auth', expiresIn: -1,
    });
    assert.equal((await request('/me', { token: expired })).status, 401);
    await db.query("UPDATE auth_users SET role = 'ADMIN' WHERE email = $1", [credentials.email]);
    assert.equal((await request('/admin', { token: tokens.accessToken })).status, 200);
    await db.query("UPDATE auth_users SET role = 'USER' WHERE email = $1", [credentials.email]);
    assert.equal((await request('/admin', { token: tokens.accessToken })).status, 403);
  });

  await t.test('refresh rotates once, including when two requests arrive together', async () => {
    assert.equal((await request('/auth/refresh', { body: { refreshToken: tokens.accessToken } })).status, 401);
    const oldToken = tokens.refreshToken;
    const results = await Promise.all([
      request('/auth/refresh', { body: { refreshToken: oldToken } }),
      request('/auth/refresh', { body: { refreshToken: oldToken } }),
    ]);
    assert.deepEqual(results.map(({ status }) => status).sort(), [200, 401]);
    const { data } = results.find(({ status }) => status === 200);
    assert.notEqual(data.refreshToken, oldToken);
    assert.equal((await request('/me', { token: data.accessToken })).status, 200);
    assert.equal((await request('/auth/refresh', { body: { refreshToken: oldToken } })).status, 401);
    assert.equal((await request('/auth/refresh', { body: { refreshToken: data.refreshToken } })).status, 200);
  });
});
