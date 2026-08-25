ALTER TABLE links ADD COLUMN state_version INTEGER NOT NULL DEFAULT 1
  CHECK (state_version >= 1);
ALTER TABLE links ADD COLUMN desired_redirect_record TEXT NOT NULL DEFAULT '{}';

UPDATE links
SET desired_redirect_record = CASE
  WHEN status = 'active' THEN json_object(
    'destination', destination,
    'expiresAt', expires_at,
    'status', 'active'
  )
  WHEN status = 'blocked_reputation' THEN json_object(
    'expiresAt', expires_at,
    'status', 'blocked_reputation',
    'threatTypes', json(reputation_threat_types),
    'reputationValidUntil', reputation_valid_until
  )
  ELSE json_object(
    'expiresAt', CASE WHEN status = 'pending' THEN COALESCE(status_changed_at, created_at) ELSE expires_at END,
    'status', 'revoked'
  )
END;

ALTER TABLE redirect_outbox ADD COLUMN state_version INTEGER NOT NULL DEFAULT 1
  CHECK (state_version >= 1);

UPDATE redirect_outbox
SET state_version = COALESCE(
  (SELECT links.state_version FROM links WHERE links.code = redirect_outbox.code),
  1
);

CREATE INDEX reports_open_cursor ON reports(id) WHERE status != 'closed';
