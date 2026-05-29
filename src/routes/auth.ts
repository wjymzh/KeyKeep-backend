import { Hono } from 'hono';
import { zValidator } from '@hono/zod-validator';
import { z } from 'zod';
import type { Env, UserRow } from '../types';
import { generateId } from '../utils/id';
import { timingSafeEqual, sha256String } from '../utils/crypto';
import { signJwt } from '../utils/jwt';
import { authMiddleware } from '../middleware/auth';

const auth = new Hono<{ Bindings: Env }>();

const registerSchema = z.object({
  email: z.string().email().max(255),
  salt: z.string().min(16).max(64),
  verifier: z.string().min(32).max(128),
});

const saltSchema = z.object({
  email: z.string().email().max(255),
});

const loginSchema = z.object({
  email: z.string().email().max(255),
  verifier: z.string().min(32).max(128),
});

async function createSession(
  db: D1Database,
  userId: string,
  email: string,
  jwtSecret: string,
  deviceName: string = ''
): Promise<{ token: string; sessionId: string }> {
  const sessionId = generateId();
  const token = await signJwt({ sub: userId, email, sid: sessionId }, jwtSecret);
  const tokenHash = await sha256String(token);
  const now = Date.now();
  const expiresAt = now + 30 * 24 * 60 * 60 * 1000;

  await db
    .prepare('INSERT INTO sessions (id, user_id, token_hash, device_name, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)')
    .bind(sessionId, userId, tokenHash, deviceName, now, expiresAt)
    .run();

  return { token, sessionId };
}

// POST /api/auth/register
auth.post('/register', zValidator('json', registerSchema), async (c) => {
  const { email, salt, verifier } = c.req.valid('json');

  const existing = await c.env.DB.prepare('SELECT id FROM users WHERE email = ?')
    .bind(email.toLowerCase())
    .first();

  if (existing) {
    return c.json({ error: { code: 'EMAIL_EXISTS', message: '该邮箱已注册' } }, 409);
  }

  const userId = generateId();
  const now = Date.now();

  await c.env.DB.prepare(
    'INSERT INTO users (id, email, salt, verifier, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)'
  )
    .bind(userId, email.toLowerCase(), salt, verifier, now, now)
    .run();

  const { token } = await createSession(c.env.DB, userId, email.toLowerCase(), c.env.JWT_SECRET);

  return c.json(
    {
      user: { id: userId, email: email.toLowerCase() },
      token,
    },
    201
  );
});

// POST /api/auth/login/salt
auth.post('/login/salt', zValidator('json', saltSchema), async (c) => {
  const { email } = c.req.valid('json');

  const user = await c.env.DB.prepare('SELECT salt FROM users WHERE email = ?')
    .bind(email.toLowerCase())
    .first<Pick<UserRow, 'salt'>>();

  if (!user) {
    return c.json({ error: { code: 'USER_NOT_FOUND', message: '用户不存在' } }, 404);
  }

  return c.json({ salt: user.salt });
});

// POST /api/auth/login/verify
auth.post('/login/verify', zValidator('json', loginSchema), async (c) => {
  const { email, verifier } = c.req.valid('json');

  const user = await c.env.DB.prepare('SELECT id, email, verifier FROM users WHERE email = ?')
    .bind(email.toLowerCase())
    .first<Pick<UserRow, 'id' | 'email' | 'verifier'>>();

  if (!user) {
    return c.json({ error: { code: 'INVALID_CREDENTIALS', message: '邮箱或密码错误' } }, 401);
  }

  if (!timingSafeEqual(user.verifier, verifier)) {
    return c.json({ error: { code: 'INVALID_CREDENTIALS', message: '邮箱或密码错误' } }, 401);
  }

  const { token } = await createSession(c.env.DB, user.id, user.email, c.env.JWT_SECRET);

  return c.json({
    user: { id: user.id, email: user.email },
    token,
  });
});

// POST /api/auth/logout (需要认证)
auth.post('/logout', authMiddleware, async (c) => {
  const sessionId = c.get('sessionId');
  await c.env.DB.prepare('DELETE FROM sessions WHERE id = ?').bind(sessionId).run();
  return c.json({ message: '已登出' });
});

// GET /api/auth/me (需要认证)
auth.get('/me', authMiddleware, async (c) => {
  const userId = c.get('userId');
  const user = await c.env.DB.prepare('SELECT id, email, created_at FROM users WHERE id = ?')
    .bind(userId)
    .first<Pick<UserRow, 'id' | 'email' | 'created_at'>>();

  if (!user) {
    return c.json({ error: { code: 'USER_NOT_FOUND', message: '用户不存在' } }, 404);
  }

  return c.json({ user });
});

// PUT /api/auth/password (需要认证)
const changePasswordSchema = z.object({
  old_verifier: z.string().min(32).max(128),
  new_salt: z.string().min(16).max(64),
  new_verifier: z.string().min(32).max(128),
  new_encrypted_data: z.string().optional(),
  new_iv: z.string().optional(),
});

auth.put('/password', authMiddleware, zValidator('json', changePasswordSchema), async (c) => {
  const userId = c.get('userId');
  const { old_verifier, new_salt, new_verifier, new_encrypted_data, new_iv } = c.req.valid('json');

  const user = await c.env.DB.prepare('SELECT verifier FROM users WHERE id = ?')
    .bind(userId)
    .first<Pick<UserRow, 'verifier'>>();

  if (!user || !timingSafeEqual(user.verifier, old_verifier)) {
    return c.json({ error: { code: 'INVALID_CREDENTIALS', message: '原密码验证失败' } }, 401);
  }

  const now = Date.now();
  const statements: D1PreparedStatement[] = [
    c.env.DB.prepare('UPDATE users SET salt = ?, verifier = ?, updated_at = ? WHERE id = ?')
      .bind(new_salt, new_verifier, now, userId),
  ];

  if (new_encrypted_data && new_iv) {
    statements.push(
      c.env.DB.prepare(
        'UPDATE vaults SET encrypted_data = ?, iv = ?, version = version + 1, updated_at = ? WHERE user_id = ?'
      ).bind(new_encrypted_data, new_iv, now, userId)
    );
  }

  // 撤销除当前会话外的所有会话
  const currentSessionId = c.get('sessionId');
  statements.push(
    c.env.DB.prepare('DELETE FROM sessions WHERE user_id = ? AND id != ?')
      .bind(userId, currentSessionId)
  );

  await c.env.DB.batch(statements);

  return c.json({ message: '密码已更新' });
});

export default auth;
