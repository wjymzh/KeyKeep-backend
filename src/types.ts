export interface Env {
  DB: D1Database;
  JWT_SECRET: string;
  CORS_ORIGIN: string;
}

export interface UserRow {
  id: string;
  email: string;
  salt: string;
  verifier: string;
  created_at: number;
  updated_at: number;
}

export interface VaultRow {
  id: string;
  user_id: string;
  encrypted_data: string;
  iv: string;
  version: number;
  created_at: number;
  updated_at: number;
}

export interface SessionRow {
  id: string;
  user_id: string;
  token_hash: string;
  device_name: string;
  created_at: number;
  expires_at: number;
}

export interface JwtPayload {
  sub: string;
  email: string;
  sid: string;
  iat: number;
  exp: number;
}
