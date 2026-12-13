-- Accounts use an emailed one-time code, so no passwords are stored.
-- Letters are encrypted. Once sent or deleted, the address, subject and body
-- are erased and only timestamps and the status remain.

CREATE TABLE IF NOT EXISTS users (
  id            TEXT PRIMARY KEY,
  email         TEXT NOT NULL UNIQUE,
  name          TEXT NOT NULL,
  created_at    INTEGER NOT NULL,
  last_login_at INTEGER,
  checkin_months INTEGER NOT NULL DEFAULT 0, -- 0 = off; 6 or 12 = how often we ask "are you still there?"
  checkin_due    INTEGER,
  checkin_sent   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS login_codes (
  id         TEXT PRIMARY KEY,
  email      TEXT NOT NULL,
  name       TEXT,                -- only set when the code is for a new account
  code_hash  TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  attempts   INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_codes_email ON login_codes (email, created_at);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id    TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id);

CREATE TABLE IF NOT EXISTS rate_limits (
  k TEXT NOT NULL,
  w INTEGER NOT NULL,
  n INTEGER NOT NULL,
  PRIMARY KEY (k, w)
);

CREATE TABLE IF NOT EXISTS letters (
  id          TEXT PRIMARY KEY,
  user_id     TEXT NOT NULL,
  email       TEXT,
  subject_enc TEXT,
  body_enc    TEXT,
  deliver_at  INTEGER NOT NULL,
  tz_offset   INTEGER NOT NULL,
  created_at  INTEGER NOT NULL,
  status      TEXT NOT NULL CHECK (status IN ('scheduled','sending','sent','failed','deleted')),
  attempts    INTEGER NOT NULL DEFAULT 0,
  claimed_at  INTEGER,
  sent_at     INTEGER,
  trigger_type TEXT NOT NULL DEFAULT 'date', -- 'date' or 'checkin' (legacy letter: sent only if the writer stops checking in)
  repeats_left INTEGER NOT NULL DEFAULT 0 -- extra yearly repeats still to come (0 = a one-time letter)
);
CREATE INDEX IF NOT EXISTS idx_due  ON letters (status, deliver_at);
CREATE INDEX IF NOT EXISTS idx_user ON letters (user_id, status);

-- People who asked not to receive letters from other users (stored as a keyed hash, never the address).
CREATE TABLE IF NOT EXISTS stops (
  h          TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL
);
