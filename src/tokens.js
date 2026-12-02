import { createHash, randomUUID } from 'node:crypto';
import jwt from 'jsonwebtoken';

const issuer = 'task7-auth';
const algorithm = 'HS256';
const accessLifetime = 15 * 60;
const refreshLifetime = 7 * 24 * 60 * 60;
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function hashToken(token) {
  return createHash('sha256').update(token).digest('hex');
}

export function createTokens(accessSecret, refreshSecret) {
  const secrets = { access: accessSecret, refresh: refreshSecret };

  function sign(type, userId, expiresIn, issuedAt) {
    return jwt.sign({ type, iat: issuedAt }, secrets[type], {
      algorithm, issuer, subject: userId, expiresIn, jwtid: randomUUID(),
    });
  }

  return {
    issue(userId) {
      const issuedAt = Math.floor(Date.now() / 1000);
      return {
        pair: {
          accessToken: sign('access', userId, accessLifetime, issuedAt),
          refreshToken: sign('refresh', userId, refreshLifetime, issuedAt),
        },
        refreshExpiresAt: new Date((issuedAt + refreshLifetime) * 1000).toISOString(),
      };
    },

    verify(token, type) {
      if (typeof token !== 'string') return null;
      try {
        const claims = jwt.verify(token, secrets[type], { algorithms: [algorithm], issuer });
        if (claims.type === type && Number.isInteger(claims.exp)
            && typeof claims.sub === 'string' && uuidPattern.test(claims.sub)) {
          return claims.sub;
        }
      } catch (error) {
        if (!(error instanceof jwt.JsonWebTokenError)) throw error;
      }
      return null;
    },
  };
}
