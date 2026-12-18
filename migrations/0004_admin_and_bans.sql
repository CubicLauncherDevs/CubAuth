-- Shared schema for CubAuth and the private admin backend.
-- Additive migration: older Workers keep working while it is deployed first.

-- Account bans. `disabled` stays the source of truth for access checks.
ALTER TABLE accounts ADD COLUMN ban_reason TEXT;
ALTER TABLE accounts ADD COLUMN banned_at INTEGER;
ALTER TABLE accounts ADD COLUMN banned_by TEXT;

CREATE INDEX accounts_disabled ON accounts(disabled);

-- Opaque identifiers let the admin UI refer to credentials without handling hashes.
ALTER TABLE sessions ADD COLUMN id TEXT;
UPDATE sessions SET id = lower(hex(randomblob(16))) WHERE id IS NULL;
CREATE UNIQUE INDEX sessions_id ON sessions(id);
CREATE INDEX sessions_discord_kind ON sessions(discord_id, kind, expires_at);

ALTER TABLE launcher_tokens ADD COLUMN id TEXT;
ALTER TABLE launcher_tokens ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0;
ALTER TABLE launcher_tokens ADD COLUMN issued_by TEXT;
UPDATE launcher_tokens SET id = lower(hex(randomblob(16))) WHERE id IS NULL;
UPDATE launcher_tokens SET created_at = expires_at - 3600 WHERE created_at = 0;
CREATE UNIQUE INDEX launcher_tokens_id ON launcher_tokens(id);
CREATE INDEX launcher_tokens_discord ON launcher_tokens(discord_id);

-- Administrators are seeded with the two allowed Discord accounts.
-- Both start as owners; an owner can change roles from the panel.
CREATE TABLE admin_users (
  discord_id TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK (role IN ('owner', 'mod')),
  discord_username TEXT,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  updated_at INTEGER NOT NULL DEFAULT (unixepoch()),
  created_by TEXT,
  updated_by TEXT
);

INSERT INTO admin_users(discord_id, role, created_at, updated_at) VALUES
  ('1224181541127717034', 'owner', unixepoch(), unixepoch()),
  ('962589013921918996', 'owner', unixepoch(), unixepoch());

CREATE TABLE admin_sessions (
  token_hash TEXT PRIMARY KEY,
  discord_id TEXT NOT NULL REFERENCES admin_users(discord_id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  user_agent TEXT
);
CREATE INDEX admin_sessions_discord ON admin_sessions(discord_id);
CREATE INDEX admin_sessions_expiration ON admin_sessions(expires_at);

-- Non-allowlisted Discord logins are recorded with the Cloudflare client IP.
CREATE TABLE admin_login_failures (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  discord_id TEXT NOT NULL,
  discord_username TEXT,
  ip TEXT NOT NULL,
  user_agent TEXT,
  reason TEXT NOT NULL,
  attempted_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX admin_login_failures_time ON admin_login_failures(attempted_at DESC);
CREATE INDEX admin_login_failures_discord ON admin_login_failures(discord_id, attempted_at DESC);
CREATE INDEX admin_login_failures_ip ON admin_login_failures(ip, attempted_at DESC);

-- No foreign keys: the log must survive account and administrator deletions.
CREATE TABLE admin_audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_discord_id TEXT NOT NULL,
  action TEXT NOT NULL,
  target_discord_id TEXT,
  target_profile_id TEXT,
  target_name TEXT,
  metadata TEXT,
  created_at INTEGER NOT NULL DEFAULT (unixepoch())
);
CREATE INDEX admin_audit_created ON admin_audit_log(created_at DESC);
CREATE INDEX admin_audit_target ON admin_audit_log(target_discord_id, created_at DESC);

-- Per-operation guard rows used inside transactional batches. A row is inserted
-- only when the guarded mutation changed something, so cleanup and the audit
-- entry stay atomic without relying on changes() across unrelated statements.
CREATE TABLE admin_action_guards (
  id TEXT PRIMARY KEY
);

-- Admin-only rate limiting, separate from CubAuth's launcher/OAuth counters.
CREATE TABLE admin_rate_limits (
  key TEXT PRIMARY KEY,
  hits INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX admin_rate_limits_expiration ON admin_rate_limits(expires_at);
