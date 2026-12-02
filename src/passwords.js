import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';

const deriveKey = promisify(scrypt);
const options = { N: 2 ** 17, r: 8, p: 1, maxmem: 160 * 1024 * 1024 };
const keyLength = 64;
const dummySalt = randomBytes(16);
const dummyKey = Buffer.alloc(keyLength);

export async function hashPassword(password) {
  const salt = randomBytes(16);
  const key = await deriveKey(password, salt, keyLength, options);
  return ['scrypt', salt.toString('hex'), key.toString('hex')].join('$');
}

export async function checkPassword(password, storedHash) {
  const match = /^scrypt\$([a-f0-9]{32})\$([a-f0-9]{128})$/.exec(storedHash ?? '');
  const salt = match ? Buffer.from(match[1], 'hex') : dummySalt;
  const expectedKey = match ? Buffer.from(match[2], 'hex') : dummyKey;
  const key = await deriveKey(password, salt, keyLength, options);
  return timingSafeEqual(key, expectedKey) && match !== null;
}
