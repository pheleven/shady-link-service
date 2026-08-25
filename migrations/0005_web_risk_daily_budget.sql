CREATE TABLE web_risk_daily_usage (
  day TEXT PRIMARY KEY,
  count INTEGER NOT NULL CHECK (count >= 0 AND count <= 2800)
);
