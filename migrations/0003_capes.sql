-- Custom capes live in the same content-addressed R2 bucket as skins.
ALTER TABLE profiles ADD COLUMN cape_hash TEXT;

CREATE TABLE capes (
  id TEXT PRIMARY KEY,
  profile_id TEXT NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
  hash TEXT NOT NULL,
  created_at INTEGER NOT NULL DEFAULT (unixepoch()),
  UNIQUE (profile_id, hash)
);
CREATE INDEX capes_profile ON capes(profile_id, created_at DESC);
