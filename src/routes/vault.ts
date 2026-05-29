import { Hono } from 'hono';
import { zValidator } from '@hono/zod-validator';
import { z } from 'zod';
import type { Env, VaultRow } from '../types';
import { generateId } from '../utils/id';
import { authMiddleware } from '../middleware/auth';

type VaultEnv = {
  Bindings: Env;
  Variables: {
    userId: string;
    sessionId: string;
  };
};

const vault = new Hono<VaultEnv>();

vault.use('*', authMiddleware);

const putVaultSchema = z.object({
  encrypted_data: z.string().min(1),
  iv: z.string().min(12).max(64),
  expected_version: z.number().int().min(0),
});

// GET /api/vault
vault.get('/', async (c) => {
  const userId = c.get('userId');

  const row = await c.env.DB.prepare(
    'SELECT encrypted_data, iv, version, updated_at FROM vaults WHERE user_id = ?'
  )
    .bind(userId)
    .first<Pick<VaultRow, 'encrypted_data' | 'iv' | 'version' | 'updated_at'>>();

  if (!row) {
    return c.json({ error: { code: 'VAULT_NOT_FOUND', message: '保险库尚未创建' } }, 404);
  }

  return c.json({
    vault: {
      encrypted_data: row.encrypted_data,
      iv: row.iv,
      version: row.version,
      updated_at: row.updated_at,
    },
  });
});

// PUT /api/vault
vault.put('/', zValidator('json', putVaultSchema), async (c) => {
  const userId = c.get('userId');
  const { encrypted_data, iv, expected_version } = c.req.valid('json');
  const now = Date.now();

  if (expected_version === 0) {
    const existing = await c.env.DB.prepare('SELECT id FROM vaults WHERE user_id = ?')
      .bind(userId)
      .first();

    if (existing) {
      return c.json(
        { error: { code: 'VAULT_EXISTS', message: '保险库已存在，请使用正确的版本号更新' } },
        409
      );
    }

    const vaultId = generateId();
    await c.env.DB.prepare(
      'INSERT INTO vaults (id, user_id, encrypted_data, iv, version, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?)'
    )
      .bind(vaultId, userId, encrypted_data, iv, now, now)
      .run();

    return c.json({ vault: { version: 1, updated_at: now } }, 201);
  }

  const result = await c.env.DB.prepare(
    'UPDATE vaults SET encrypted_data = ?, iv = ?, version = version + 1, updated_at = ? WHERE user_id = ? AND version = ?'
  )
    .bind(encrypted_data, iv, now, userId, expected_version)
    .run();

  if (!result.meta.changes || result.meta.changes === 0) {
    const current = await c.env.DB.prepare('SELECT version FROM vaults WHERE user_id = ?')
      .bind(userId)
      .first<Pick<VaultRow, 'version'>>();

    if (!current) {
      return c.json({ error: { code: 'VAULT_NOT_FOUND', message: '保险库不存在' } }, 404);
    }

    return c.json(
      {
        error: {
          code: 'VERSION_CONFLICT',
          message: '保险库已被其他设备更新',
          server_version: current.version,
        },
      },
      409
    );
  }

  return c.json({ vault: { version: expected_version + 1, updated_at: now } });
});

// DELETE /api/vault
vault.delete('/', async (c) => {
  const userId = c.get('userId');

  await c.env.DB.prepare('DELETE FROM vaults WHERE user_id = ?').bind(userId).run();

  return c.json({ message: '保险库已删除' });
});

// GET /api/vault/meta
vault.get('/meta', async (c) => {
  const userId = c.get('userId');

  const row = await c.env.DB.prepare(
    'SELECT version, updated_at FROM vaults WHERE user_id = ?'
  )
    .bind(userId)
    .first<Pick<VaultRow, 'version' | 'updated_at'>>();

  if (!row) {
    return c.json({ error: { code: 'VAULT_NOT_FOUND', message: '保险库尚未创建' } }, 404);
  }

  return c.json({ version: row.version, updated_at: row.updated_at });
});

export default vault;
