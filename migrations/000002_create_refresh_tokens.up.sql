-- 002_create_refresh_tokens.up.sql
-- Creates the refresh_tokens table for database-backed refresh token management.
--
-- SECURITY DECISIONS:
-- 1. token_hash stores SHA-256 hash only — raw tokens are NEVER persisted.
--    If the database is compromised, tokens cannot be replayed.
-- 2. The 'revoked' flag supports token rotation and reuse detection.
-- 3. expires_at enables sliding expiration (30 days from last refresh).

CREATE TABLE IF NOT EXISTS refresh_tokens (
    id         UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id    UUID         NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash VARCHAR(64)  NOT NULL,  -- SHA-256 hex digest is always 64 chars
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    revoked    BOOLEAN      NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

-- Index on token_hash for fast lookup during refresh.
-- UNIQUE constraint prevents hash collisions from causing ambiguous lookups.
CREATE UNIQUE INDEX IF NOT EXISTS idx_refresh_tokens_hash ON refresh_tokens(token_hash);

-- Index on user_id for fast revocation of all user tokens.
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_id ON refresh_tokens(user_id);

-- Index on expires_at for efficient cleanup of expired tokens.
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires_at ON refresh_tokens(expires_at)
    WHERE revoked = true;
