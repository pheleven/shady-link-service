DELETE FROM reports
WHERE id NOT IN (
  SELECT MIN(id) FROM reports GROUP BY code, reporter_fingerprint
);

CREATE UNIQUE INDEX reports_daily_reporter_code
  ON reports(code, reporter_fingerprint);
CREATE INDEX reports_created_at ON reports(created_at);

CREATE TABLE admin_audit (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_hash TEXT NOT NULL,
  operation TEXT NOT NULL,
  occurred_at TEXT NOT NULL
);

CREATE INDEX admin_audit_time ON admin_audit(occurred_at);
