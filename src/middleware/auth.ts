import { createMiddleware } from 'hono/factory';
import type { Env, JwtPayload } from '../types';
import { verifyJwt } from '../utils/jwt';
import { sha256String } from '../utils/crypto';

type AuthEnv = {
  Bindings: Env;
  Variables: {
    userId: string;
    sessionId: string;
    jwtPayload: JwtPayload;
  };
};

export const authMiddleware = createMiddleware<AuthEnv>(async (c, next) => {
  const authHeader = c.req.header('Authorization');
  if (!authHeader?.startsWith('Bearer ')) {
    return c.json({ error: { code: 'UNAUTHORIZED', message: '缺少认证令牌' } }, 401);
  }

  const token = authHeader.slice(7);
  const payload = await verifyJwt(token, c.env.JWT_SECRET);
  if (!payload) {
    return c.json({ error: { code: 'TOKEN_INVALID', message: '令牌无效或已过期' } }, 401);
  }

  const tokenHash = await sha256String(token);
  const session = await c.env.DB.prepare(
    'SELECT id FROM sessions WHERE id = ? AND token_hash = ? AND expires_at > ?'
  )
    .bind(payload.sid, tokenHash, Date.now())
    .first();

  if (!session) {
    return c.json({ error: { code: 'SESSION_REVOKED', message: '会话已失效' } }, 401);
  }

  c.set('userId', payload.sub);
  c.set('sessionId', payload.sid);
  c.set('jwtPayload', payload);
  await next();
});
