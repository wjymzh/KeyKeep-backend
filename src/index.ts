import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { secureHeaders } from 'hono/secure-headers';
import type { Env } from './types';
import authRoutes from './routes/auth';
import vaultRoutes from './routes/vault';

const app = new Hono<{ Bindings: Env }>();

app.use('*', secureHeaders());

app.use(
  '*',
  cors({
    origin: (origin, c) => {
      const allowed = c.env.CORS_ORIGIN;
      if (!allowed) return '*';
      const origins = allowed.split(',').map((s: string) => s.trim());
      if (origins.includes(origin)) return origin;
      if (origins.includes('*')) return origin;
      return '';
    },
    allowMethods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowHeaders: ['Content-Type', 'Authorization'],
    exposeHeaders: ['Content-Length'],
    maxAge: 86400,
    credentials: true,
  })
);

app.use('*', async (c, next) => {
  const start = Date.now();
  await next();
  const ms = Date.now() - start;
  c.res.headers.set('X-Response-Time', `${ms}ms`);
});

app.route('/api/auth', authRoutes);
app.route('/api/vault', vaultRoutes);

app.get('/api/health', (c) => {
  return c.json({ status: 'ok', timestamp: Date.now() });
});

app.notFound((c) => {
  return c.json({ error: { code: 'NOT_FOUND', message: '接口不存在' } }, 404);
});

app.onError((err, c) => {
  console.error(`[ERROR] ${c.req.method} ${c.req.url}:`, err);
  return c.json(
    { error: { code: 'INTERNAL_ERROR', message: err.message || '服务器内部错误' } },
    500
  );
});

export default app;
