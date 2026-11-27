-- Looma Auth Migration 0003: Strict 3-App Role Architecture (user, developer, admin, super_admin)
-- Normalizes legacy role values and updates the role constraint and default.

UPDATE users SET role = 'user' WHERE role = 'member';
UPDATE users SET role = 'admin' WHERE role = 'security_admin';

ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users
  ADD CONSTRAINT users_role_check
  CHECK (role IN ('user', 'developer', 'admin', 'super_admin'));

ALTER TABLE users ALTER COLUMN role SET DEFAULT 'user';
