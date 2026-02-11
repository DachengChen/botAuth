-- 001_create_users.down.sql
-- Rolls back the users table creation.

DROP INDEX IF EXISTS idx_users_username;
DROP TABLE IF EXISTS users;
