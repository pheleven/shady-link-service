PRAGMA foreign_keys = ON;

CREATE TABLE links (
  code TEXT PRIMARY KEY,
  destination TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'revoked', 'expired', 'blocked_reputation')),
  lifetime_days INTEGER NOT NULL CHECK (lifetime_days IN (1, 7, 30, 90, 180)),
  access_class TEXT NOT NULL CHECK (access_class IN ('public', 'invite')),
  management_token_hash TEXT NOT NULL,
  reputation_provider TEXT NOT NULL DEFAULT 'google-web-risk',
  reputation_status TEXT NOT NULL CHECK (reputation_status IN ('pending', 'no_match', 'matched', 'lookup_error', 'stale')),
  reputation_threat_types TEXT NOT NULL DEFAULT '[]',
  reputation_checked_at TEXT,
  reputation_valid_until TEXT,
  next_reputation_check_at TEXT,
  billing_class TEXT NOT NULL DEFAULT 'free' CHECK (billing_class IN ('free', 'durable')),
  account_id TEXT,
  payment_reference TEXT
);

CREATE INDEX links_due_reputation ON links(next_reputation_check_at, status);
CREATE INDEX links_expiration ON links(expires_at, status);

CREATE TABLE invites (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code_hash TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL,
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  remaining_uses INTEGER NOT NULL CHECK (remaining_uses >= 0),
  allow_90 INTEGER NOT NULL DEFAULT 1 CHECK (allow_90 IN (0, 1)),
  allow_180 INTEGER NOT NULL DEFAULT 1 CHECK (allow_180 IN (0, 1)),
  revoked_at TEXT
);

CREATE TABLE creation_quotas (
  fingerprint TEXT NOT NULL,
  day TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (fingerprint, day)
);

CREATE TABLE reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT NOT NULL,
  reason TEXT NOT NULL,
  details TEXT,
  created_at TEXT NOT NULL,
  reporter_fingerprint TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'reviewing', 'closed'))
);

CREATE INDEX reports_status ON reports(status, created_at);

CREATE TABLE reputation_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT,
  destination_hash TEXT NOT NULL,
  result TEXT NOT NULL,
  threat_types TEXT NOT NULL DEFAULT '[]',
  checked_at TEXT NOT NULL
);
