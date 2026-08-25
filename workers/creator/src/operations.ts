import { kvRetentionSeconds, terminalDenyKey, type RedirectRecord } from "@shady/shared";
import type { CreatorEnv, RedirectSyncRow } from "./types";

const RETRY_BASE_SECONDS = 30;
const RETRY_MAX_SECONDS = 3_600;
const STALE_AFTER_MS = 2 * 60_000;

function queueVersionedRedirectStatement(
  env: CreatorEnv,
  code: string,
  desiredRecord: string,
  stateVersion: number,
  now = new Date(),
): D1PreparedStatement {
  const timestamp = now.toISOString();
  return env.DB.prepare(`INSERT INTO redirect_outbox (
      code, desired_record, version, state_version, attempts, next_attempt_at, last_error_category, created_at, updated_at
    )
    SELECT ?1, ?2, 1, ?3, 0, ?4, NULL, ?4, ?4
    FROM links
    WHERE code = ?1 AND state_version = ?3 AND desired_redirect_record = ?2
    ON CONFLICT(code) DO UPDATE SET
      desired_record = excluded.desired_record,
      version = redirect_outbox.version + 1,
      state_version = excluded.state_version,
      attempts = 0,
      next_attempt_at = excluded.next_attempt_at,
      last_error_category = NULL,
      updated_at = excluded.updated_at
    WHERE redirect_outbox.state_version <= excluded.state_version`)
    .bind(code, desiredRecord, stateVersion, timestamp);
}

export interface RedirectTransitionResult {
  committed: boolean;
  synced: boolean;
}

export async function commitRedirectTransition(
  env: CreatorEnv,
  code: string,
  record: RedirectRecord,
  stateVersion: number,
  statement: D1PreparedStatement,
  now = new Date(),
): Promise<RedirectTransitionResult> {
  const desiredRecord = JSON.stringify(record);
  const results = await env.DB.batch([
    statement,
    queueVersionedRedirectStatement(env, code, desiredRecord, stateVersion, now),
  ]);
  if ((results[0]?.meta.changes ?? 0) !== 1) return { committed: false, synced: false };
  if ((results[1]?.meta.changes ?? 0) !== 1) throw new Error("redirect_outbox_not_queued");
  return { committed: true, synced: await applyRedirectSync(env, code, now) };
}

export async function applyRedirectSync(env: CreatorEnv, code: string, now = new Date()): Promise<boolean> {
  for (let pass = 0; pass < 5; pass++) {
    const row = await env.DB.prepare("SELECT * FROM redirect_outbox WHERE code = ?1").bind(code).first<RedirectSyncRow>();
    if (!row) return true;
    const authority = await redirectAuthority(env, code);
    if (!authority) return false;
    if (authority.state_version !== row.state_version || authority.desired_redirect_record !== row.desired_record) {
      await queueVersionedRedirectStatement(env, code, authority.desired_redirect_record, authority.state_version, now).run();
      continue;
    }

    try {
      const record = JSON.parse(row.desired_record) as RedirectRecord;
      const expirationTtl = kvRetentionSeconds(record.expiresAt, now);
      if (record.status === "revoked") {
        await env.LINKS.put(terminalDenyKey(code), "revoked", { expirationTtl });
      }
      await env.LINKS.put(`link:${code}`, row.desired_record, { expirationTtl });
      const after = await redirectAuthority(env, code);
      if (!after) return false;
      if (after.state_version !== row.state_version || after.desired_redirect_record !== row.desired_record) {
        await queueVersionedRedirectStatement(env, code, after.desired_redirect_record, after.state_version, now).run();
        continue;
      }
      await env.DB.prepare("DELETE FROM redirect_outbox WHERE code = ?1 AND state_version = ?2").bind(code, row.state_version).run();
      return true;
    } catch {
      const attempts = row.attempts + 1;
      const retrySeconds = Math.min(RETRY_MAX_SECONDS, RETRY_BASE_SECONDS * 2 ** Math.min(attempts - 1, 7));
      const nextAttempt = new Date(now.getTime() + retrySeconds * 1_000).toISOString();
      try {
        await env.DB.batch([
          env.DB.prepare(`UPDATE redirect_outbox
            SET attempts = ?3, next_attempt_at = ?4, last_error_category = 'kv_write_failed', updated_at = ?5
            WHERE code = ?1 AND state_version = ?2`).bind(code, row.state_version, attempts, nextAttempt, now.toISOString()),
          serviceErrorStatement(env, "creator", "redirect_sync", "kv_write_failed", now),
        ]);
      } catch {
        console.error(JSON.stringify({ event: "service_error", component: "creator", operation: "redirect_sync_state", category: "d1_write_failed" }));
      }
      return false;
    }
  }
  return false;
}

async function redirectAuthority(env: CreatorEnv, code: string): Promise<{ state_version: number; desired_redirect_record: string } | null> {
  return env.DB.prepare("SELECT state_version, desired_redirect_record FROM links WHERE code = ?1")
    .bind(code).first<{ state_version: number; desired_redirect_record: string }>();
}

export async function ensureRedirectSync(env: CreatorEnv, code: string, now = new Date()): Promise<boolean> {
  const authority = await redirectAuthority(env, code);
  if (!authority) return false;
  const queued = await queueVersionedRedirectStatement(env, code, authority.desired_redirect_record, authority.state_version, now).run();
  if ((queued.meta.changes ?? 0) !== 1) return false;
  return applyRedirectSync(env, code, now);
}

export async function reconcileRedirects(env: CreatorEnv, now = new Date(), limit = 100): Promise<{ attempted: number; applied: number; failed: number }> {
  const due = await env.DB.prepare(`SELECT code FROM redirect_outbox
    WHERE next_attempt_at <= ?1 ORDER BY next_attempt_at LIMIT ?2`).bind(now.toISOString(), limit).all<{ code: string }>();
  const result = { attempted: due.results.length, applied: 0, failed: 0 };
  for (const row of due.results) {
    if (await applyRedirectSync(env, row.code, now)) result.applied++;
    else result.failed++;
  }
  return result;
}

export async function redirectSyncHealth(env: CreatorEnv, now = new Date()): Promise<{ pending: number; oldestPendingAt: string | null; maxAttempts: number; stale: boolean }> {
  const row = await env.DB.prepare(`SELECT COUNT(*) AS pending, MIN(created_at) AS oldest_pending_at, COALESCE(MAX(attempts), 0) AS max_attempts
    FROM redirect_outbox`).first<{ pending: number; oldest_pending_at: string | null; max_attempts: number }>();
  const oldest = row?.oldest_pending_at ?? null;
  return {
    pending: row?.pending ?? 0,
    oldestPendingAt: oldest,
    maxAttempts: row?.max_attempts ?? 0,
    stale: oldest !== null && now.getTime() - new Date(oldest).getTime() > STALE_AFTER_MS,
  };
}

export function serviceErrorStatement(env: CreatorEnv, component: string, operation: string, category: string, now = new Date()): D1PreparedStatement {
  return env.DB.prepare("INSERT INTO service_errors (component, operation, category, occurred_at) VALUES (?1, ?2, ?3, ?4)")
    .bind(component, operation, category, now.toISOString());
}

export async function recordServiceError(env: CreatorEnv, component: string, operation: string, category: string, now = new Date()): Promise<void> {
  try {
    await serviceErrorStatement(env, component, operation, category, now).run();
  } catch {
    console.error(JSON.stringify({ event: "service_error", component, operation: "error_recording", category: "d1_write_failed" }));
  }
}
