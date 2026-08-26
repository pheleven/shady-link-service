import type { CreatorEnv } from "./types";
import { commitRedirectTransition } from "./operations";
import type { RedirectRecord } from "@shady/shared";

const DAY_MS = 86_400_000;

export const RETENTION_DAYS = {
  quotaUtcDates: 2,
  reputationEvent: 7,
  serviceError: 7,
  report: 30,
  invite: 30,
  adminAudit: 30,
} as const;

export async function applyRetention(env: CreatorEnv, now = new Date()): Promise<void> {
  const before = (days: number) => new Date(now.getTime() - days * DAY_MS).toISOString();
  const oldestQuotaDay = before(RETENTION_DAYS.quotaUtcDates - 1).slice(0, 10);
  const expired = await env.DB.prepare("SELECT code, expires_at, state_version FROM links WHERE status = 'active' AND expires_at <= ?1 ORDER BY expires_at LIMIT 100")
    .bind(now.toISOString()).all<{ code: string; expires_at: string; state_version: number }>();
  for (const row of expired.results) {
    const record = { expiresAt: row.expires_at, status: "revoked" } satisfies RedirectRecord;
    const nextVersion = row.state_version + 1;
    await commitRedirectTransition(env, row.code, record, nextVersion,
      env.DB.prepare("UPDATE links SET status = 'expired', status_changed_at = ?2, next_reputation_check_at = NULL, state_version = ?3, desired_redirect_record = ?4 WHERE code = ?1 AND status = 'active' AND state_version = ?5")
        .bind(row.code, now.toISOString(), nextVersion, JSON.stringify(record), row.state_version), now);
  }
  await env.DB.batch([
    env.DB.prepare("DELETE FROM creation_quotas WHERE day < ?1").bind(oldestQuotaDay),
    env.DB.prepare("DELETE FROM web_risk_daily_usage WHERE day < ?1").bind(oldestQuotaDay),
    env.DB.prepare("DELETE FROM reputation_events WHERE checked_at < ?1").bind(before(RETENTION_DAYS.reputationEvent)),
    env.DB.prepare("DELETE FROM service_errors WHERE occurred_at < ?1").bind(before(RETENTION_DAYS.serviceError)),
    env.DB.prepare("DELETE FROM reports WHERE created_at < ?1").bind(before(RETENTION_DAYS.report)),
    env.DB.prepare("DELETE FROM admin_audit WHERE occurred_at < ?1").bind(before(RETENTION_DAYS.adminAudit)),
    env.DB.prepare(`DELETE FROM invites WHERE
      (expires_at < ?1 OR (revoked_at IS NOT NULL AND revoked_at < ?1))`).bind(before(RETENTION_DAYS.invite)),
    env.DB.prepare(`DELETE FROM links WHERE delete_after <= ?1
      AND NOT EXISTS (SELECT 1 FROM redirect_outbox WHERE redirect_outbox.code = links.code)`).bind(now.toISOString()),
  ]);
}
