-- 001_create_users.up.sql
-- Creates the users table for storing user credentials.
-- SECURITY: password_hash stores bcrypt hashes only — never plaintext passwords.

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

CREATE TABLE IF NOT EXISTS users (
    id            UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    username      VARCHAR(255) NOT NULL UNIQUE,
    password_hash TEXT         NOT NULL,
    created_at    TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW()
);

-- Index on username for fast login lookup
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
