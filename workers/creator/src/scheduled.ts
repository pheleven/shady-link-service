import { json, nextReputationCheck, retentionDeadline, type RedirectRecord } from "@shady/shared";
import { blockForReputation, recordReputationEvent } from "./links";
import type { CreatorEnv, LinkRow } from "./types";
import { checkDestination, isWebRiskDailyLimitExceeded } from "./reputation";
import { commitRedirectTransition, reconcileRedirects, redirectSyncHealth, recordServiceError } from "./operations";
import { applyRetention } from "./retention";

const REPUTATION_STALE_AFTER_MS = 30 * 60_000;

export async function reputationBacklogHealth(env: CreatorEnv, now = new Date()): Promise<{ due: number; oldestDueAt: string | null; stale: boolean }> {
  const row = await env.DB.prepare(`SELECT COUNT(*) AS due, MIN(next_reputation_check_at) AS oldest_due_at FROM links
    WHERE next_reputation_check_at IS NOT NULL AND next_reputation_check_at <= ?1
      AND status IN ('active', 'blocked_reputation')`).bind(now.toISOString()).first<{ due: number; oldest_due_at: string | null }>();
  const oldest = row?.oldest_due_at ?? null;
  return {
    due: row?.due ?? 0,
    oldestDueAt: oldest,
    stale: oldest !== null && now.getTime() - new Date(oldest).getTime() > REPUTATION_STALE_AFTER_MS,
  };
}

export async function runReputationChecks(env: CreatorEnv, now = new Date(), maxRuntimeMs = 25_000): Promise<{ checked: number; blocked: number; restored: number; failed: number }> {
  const deadline = Date.now() + maxRuntimeMs;
  const due = await env.DB.prepare(`SELECT * FROM links
    WHERE next_reputation_check_at IS NOT NULL AND next_reputation_check_at <= ?1
      AND status IN ('active', 'blocked_reputation')
    ORDER BY next_reputation_check_at LIMIT 100`).bind(now.toISOString()).all<LinkRow>();
  const result = { checked: 0, blocked: 0, restored: 0, failed: 0 };
  for (const row of due.results) {
    if (Date.now() >= deadline) break;
    result.checked++;
    try {
      const reputation = await checkDestination(env, row.destination);
      await recordReputationEvent(env.DB, row.code, row.destination, reputation);
      if (reputation.status === "matched") {
        const transition = await blockForReputation(env, row, reputation);
        if (transition.committed) result.blocked++;
        continue;
      }
      const expired = new Date(row.expires_at) <= now;
      const status = expired ? "expired" : "active";
      const nextCheck = expired ? null : nextReputationCheck(row.lifetime_days, now);
      const redirect = expired
        ? { expiresAt: row.expires_at, status: "revoked" } satisfies RedirectRecord
        : { destination: row.destination, expiresAt: row.expires_at, status: "active" } satisfies RedirectRecord;
      const nextVersion = row.state_version + 1;
      const transition = await commitRedirectTransition(env, row.code, redirect, nextVersion,
        env.DB.prepare(`UPDATE links SET status = ?2, status_changed_at = ?3, reputation_status = 'no_match', reputation_threat_types = '[]', reputation_checked_at = ?4, reputation_valid_until = NULL, next_reputation_check_at = ?5, delete_after = ?6, state_version = ?7, desired_redirect_record = ?8 WHERE code = ?1 AND state_version = ?9 AND status IN ('active', 'blocked_reputation')`)
          .bind(row.code, status, now.toISOString(), reputation.checkedAt, nextCheck, expired ? retentionDeadline(new Date(row.expires_at)) : row.delete_after, nextVersion, JSON.stringify(redirect), row.state_version), now);
      if (transition.committed && !expired) {
        if (row.status === "blocked_reputation") result.restored++;
      }
    } catch (error) {
      result.failed++;
      await env.DB.prepare("UPDATE links SET reputation_status = 'stale', next_reputation_check_at = ?2 WHERE code = ?1 AND state_version = ?3 AND status IN ('active', 'blocked_reputation')").bind(row.code, new Date(now.getTime() + 3_600_000).toISOString(), row.state_version).run();
      const budgetExhausted = isWebRiskDailyLimitExceeded(error);
      await recordServiceError(env, "creator", "reputation_recheck", budgetExhausted ? "daily_budget_exhausted" : "check_or_state_update_failed", now);
      if (budgetExhausted) break;
    }
  }
  return result;
}

export async function adminRunChecks(request: Request, env: CreatorEnv): Promise<Response> {
  return json(await runReputationChecks(env));
}

export async function runScheduledMaintenance(env: CreatorEnv, now = new Date()): Promise<void> {
  await reconcileRedirects(env, now);
  if (now.getUTCMinutes() % 15 === 0) await runReputationChecks(env, now);
  if (now.getUTCMinutes() === 0) await applyRetention(env, now);
  const health = await redirectSyncHealth(env, now);
  const reputationHealth = await reputationBacklogHealth(env, now);
  if (health.stale) {
    console.error(JSON.stringify({ event: "redirect_sync_backlog_stale", pending: health.pending, maxAttempts: health.maxAttempts }));
    throw new Error("redirect_sync_backlog_stale");
  }
  if (reputationHealth.stale) {
    console.error(JSON.stringify({ event: "reputation_backlog_stale", due: reputationHealth.due }));
    throw new Error("reputation_backlog_stale");
  }
}
