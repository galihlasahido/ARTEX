-- Authorization role on the user account (fork feature, layered on upstream's
-- users table from 0029). A 'user' role reaches only the operator-allowlisted
-- routes and the data it owns or shares; an 'admin' sees everything. This was
-- originally carried on the fork's own 0029 users table; upstream's richer
-- users/user_identities/user_sessions schema (0029) has no role, so the column
-- is added here as a fix-forward ALTER rather than by editing a published
-- migration. active/pwd_version from the fork's old model are intentionally
-- dropped: deactivation uses users.disabled_at and revocation uses
-- user_sessions (both from upstream 0029).
ALTER TABLE users ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'user'
    CONSTRAINT users_role_check CHECK (role IN ('admin', 'user'));

-- The bootstrap break-glass account (seeded by 0029) is the super-admin.
UPDATE users SET role = 'admin' WHERE lower(username) = 'artex';
