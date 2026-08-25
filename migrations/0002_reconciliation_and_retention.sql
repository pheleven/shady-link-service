ALTER TABLE links ADD COLUMN max_lifetime_days INTEGER NOT NULL DEFAULT 30
  CHECK (max_lifetime_days IN (1, 7, 30, 90, 180));
ALTER TABLE links ADD COLUMN status_changed_at TEXT;
ALTER TABLE links ADD COLUMN delete_after TEXT;

UPDATE links
SET max_lifetime_days = lifetime_days,
    status_changed_at = created_at,
    delete_after = strftime('%Y-%m-%dT%H:%M:%fZ', expires_at, '+30 days');

CREATE TABLE redirect_outbox (
  code TEXT PRIMARY KEY,
  desired_record TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT NOT NULL,
  last_error_category TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  FOREIGN KEY (code) REFERENCES links(code) ON DELETE CASCADE
);

CREATE INDEX redirect_outbox_due ON redirect_outbox(next_attempt_at, updated_at);

CREATE TABLE service_errors (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  component TEXT NOT NULL,
  operation TEXT NOT NULL,
  category TEXT NOT NULL,
  occurred_at TEXT NOT NULL
);

CREATE INDEX service_errors_time ON service_errors(occurred_at);
