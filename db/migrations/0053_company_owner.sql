-- Company & conversation ownership for per-user data isolation.
--
-- Each company is owned by the user that created it; a 'user' role sees only the
-- companies it owns or shares through a task group, and the assets / traffic /
-- tasks hanging off them. 'admin' and the ARTEX bootstrap see everything. Sharing
-- reuses task_groups (0018). Existing rows backfill to the bootstrap admin so a
-- fresh deploy keeps all current data under 'ARTEX' until it is transferred.
--
-- nkey moves from globally unique to unique per owner, so two users may keep
-- same-named clients without colliding or revealing each other's client names.
ALTER TABLE companies ADD COLUMN IF NOT EXISTS owner TEXT NOT NULL DEFAULT '';
ALTER TABLE companies ADD COLUMN IF NOT EXISTS group_id BIGINT REFERENCES task_groups(id) ON DELETE SET NULL;
UPDATE companies SET owner = 'ARTEX' WHERE owner = '';
ALTER TABLE companies DROP CONSTRAINT IF EXISTS companies_nkey_key;
CREATE UNIQUE INDEX IF NOT EXISTS uq_companies_owner_nkey ON companies (owner, nkey);
CREATE INDEX IF NOT EXISTS companies_owner_idx ON companies (owner);
CREATE INDEX IF NOT EXISTS companies_group_idx ON companies (group_id);

-- Conversations (chat) are private to their creator so a user's chat and its
-- tool/LLM traffic stay their own.
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS owner TEXT NOT NULL DEFAULT '';
UPDATE conversations SET owner = 'ARTEX' WHERE owner = '';
CREATE INDEX IF NOT EXISTS conversations_owner_idx ON conversations (owner);
