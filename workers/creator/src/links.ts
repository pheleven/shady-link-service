import {
  accessClassForLifetime,
  expiryFromOrigin,
  isLifetimeDays,
  json,
  kvRetentionSeconds,
  logicalExpiry,
  nextReputationCheck,
  randomBase62,
  randomToken,
  retentionDeadline,
  sha256,
  validateDestination,
  type CreateLinkInput,
  type LifetimeDays,
  type RedirectRecord,
  type ReputationResult,
} from "@shady/shared";
import { enforceDailyQuota, fingerprint, readJsonObject, verifyTurnstile } from "./security";
import { checkDestination, isWebRiskDailyLimitExceeded } from "./reputation";
import { commitRedirectTransition, ensureRedirectSync, recordServiceError, type RedirectTransitionResult } from "./operations";
import type { CreatorEnv, LinkRow } from "./types";

const CREATE_LIMIT_PER_DAY = 20;

export async function createLink(request: Request, env: CreatorEnv): Promise<Response> {
  const ipKey = request.headers.get("CF-Connecting-IP") ?? "local";
  if (!(await env.CREATE_RATE_LIMITER.limit({ key: ipKey })).success) return json({ error: "Too many creation attempts." }, 429);
  let input: CreateLinkInput;
  try { input = parseCreateInput(await readJsonObject(request, ["destination", "lifetimeDays", "inviteCode", "turnstileToken"])); }
  catch (error) { return json({ error: error instanceof Error ? error.message : "Invalid request." }, 400); }
  if (!isLifetimeDays(input.lifetimeDays)) return json({ error: "Unsupported lifetime." }, 400);
  const destination = validateDestination(input.destination);
  if (!destination.ok) return json({ error: destination.error }, 400);
  const accessClass = accessClassForLifetime(input.lifetimeDays);
  if (accessClass === "invite" && !input.inviteCode) return json({ error: "An invite is required for 90- and 180-day links." }, 403);
  if (!(await verifyTurnstile(request, env, input.turnstileToken, "create_link"))) return json({ error: "Human verification failed." }, 403);
  const creatorFingerprint = await fingerprint(request, env);
  if (!(await enforceDailyQuota(env.DB, creatorFingerprint, CREATE_LIMIT_PER_DAY))) return json({ error: "Daily creation limit reached." }, 429);

  if (accessClass === "invite") {
    if (!(await validateInvite(env.DB, input.inviteCode!, input.lifetimeDays))) return json({ error: "The invite is invalid, expired, exhausted, or does not permit this lifetime." }, 403);
  }

  let reputation: ReputationResult;
  try { reputation = await checkDestination(env, destination.url, request); }
  catch (error) { await recordServiceError(env, "creator", "destination_reputation", isWebRiskDailyLimitExceeded(error) ? "daily_budget_exhausted" : "provider_unavailable"); return json({ error: "Destination reputation service is temporarily unavailable. No link was created." }, 503); }
  await recordReputationEvent(env.DB, null, destination.url, reputation);
  if (reputation.status === "matched") {
    return json({ error: "The destination was identified as potentially harmful. No link was created.", advisory: "https://cloud.google.com/web-risk/docs/advisory", provider: "Google" }, 422);
  }

  let invite: { id: number; maxLifetimeDays: LifetimeDays } | null = null;
  if (accessClass === "invite") {
    invite = await consumeInvite(env.DB, input.inviteCode!, input.lifetimeDays);
    if (invite === null) return json({ error: "The invite was consumed or revoked before link creation completed. Try another invite." }, 409);
  }

  const now = new Date();
  const expiresAt = logicalExpiry(input.lifetimeDays, now);
  const deleteAfter = retentionDeadline(new Date(expiresAt));
  const maxLifetimeDays: LifetimeDays = accessClass === "public" ? 30 : invite!.maxLifetimeDays;
  const managementToken = randomToken();
  const tokenHash = await sha256(managementToken);
  const nextCheckAt = nextReputationCheck(input.lifetimeDays, now);
  let code: string | null = null;
  for (let attempt = 0; attempt < 5 && !code; attempt++) {
    const candidate = randomBase62();
    try {
      await env.DB.prepare(`INSERT INTO links (
        code, destination, created_at, expires_at, status, lifetime_days, max_lifetime_days, access_class, management_token_hash,
        reputation_status, reputation_threat_types, reputation_checked_at, reputation_valid_until, next_reputation_check_at,
        status_changed_at, delete_after, desired_redirect_record
      ) VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?3, ?14, ?15)`)
        .bind(candidate, destination.url, now.toISOString(), expiresAt, input.lifetimeDays, maxLifetimeDays, accessClass, tokenHash, reputation.status, JSON.stringify(reputation.threatTypes), reputation.checkedAt, reputation.validUntil, nextCheckAt, deleteAfter, JSON.stringify({ expiresAt: now.toISOString(), status: "revoked" } satisfies RedirectRecord)).run();
      code = candidate;
    } catch (error) {
      if (!String(error).toLowerCase().includes("unique")) {
        if (invite !== null) await restoreInvite(env.DB, invite.id);
        return json({ error: "Could not persist the link. No active link was created." }, 503);
      }
    }
  }
  if (!code) { if (invite !== null) await restoreInvite(env.DB, invite.id); return json({ error: "Could not allocate a link identifier." }, 503); }

  const redirect: RedirectRecord = { destination: destination.url, expiresAt, status: "active" };
  try {
    await env.LINKS.put(`link:${code}`, JSON.stringify({ expiresAt: now.toISOString(), status: "revoked" } satisfies RedirectRecord), { expirationTtl: kvRetentionSeconds(now.toISOString(), now) });
  } catch {
    await revokeFailedActivation(env, code, now);
    if (invite !== null) await restoreInvite(env.DB, invite.id);
    return json({ error: "Link activation failed. No active link was created." }, 503);
  }

  let activated = { committed: false, synced: false };
  try {
    const desired = JSON.stringify(redirect);
    activated = await commitRedirectTransition(env, code, redirect, 2,
      env.DB.prepare("UPDATE links SET status = 'active', status_changed_at = ?2, state_version = 2, desired_redirect_record = ?3 WHERE code = ?1 AND status = 'pending' AND state_version = 1").bind(code, now.toISOString(), desired), now);
  } catch {
    activated = { committed: false, synced: false };
  }
  if (!activated.committed || !activated.synced) {
    await revokeFailedActivation(env, code, now);
    if (invite !== null) await restoreInvite(env.DB, invite.id);
    return json({ error: "Link activation failed. No active link was created." }, 503);
  }

  const shortBase = env.SHORT_BASE_URL ?? "https://shady.link";
  const creatorBase = env.CREATOR_BASE_URL ?? "https://make.shady.link";
  return json({ shortUrl: `${shortBase}/${code}`, expiresAt, managementUrl: `${creatorBase}/manage/${code}#token=${managementToken}`, reputation: { status: "no_match", checkedAt: reputation.checkedAt, notice: "No known threat was found at the time checked. Reputation services can produce false positives and false negatives." }, propagationNotice: "New links and later status changes can take 60 seconds or more to become visible in every region." }, 201);
}

function parseCreateInput(input: Record<string, unknown>): CreateLinkInput {
  if (typeof input.destination !== "string") throw new Error("Destination must be a string.");
  if (typeof input.lifetimeDays !== "number" || !Number.isInteger(input.lifetimeDays)) throw new Error("Lifetime must be an integer.");
  if (typeof input.turnstileToken !== "string" || input.turnstileToken.length > 2048) throw new Error("Human verification token is invalid.");
  if (input.inviteCode !== undefined && (typeof input.inviteCode !== "string" || input.inviteCode.length > 256)) throw new Error("Invite code is invalid.");
  return { destination: input.destination, lifetimeDays: input.lifetimeDays, turnstileToken: input.turnstileToken, ...(input.inviteCode ? { inviteCode: input.inviteCode } : {}) };
}

async function validateInvite(db: D1Database, inviteCode: string, days: LifetimeDays): Promise<boolean> {
  const hash = await sha256(inviteCode.trim());
  const permission = days === 90 ? "allow_90" : "allow_180";
  const row = await db.prepare(`SELECT id FROM invites
    WHERE code_hash = ?1 AND revoked_at IS NULL AND expires_at > ?2 AND remaining_uses > 0 AND ${permission} = 1`)
    .bind(hash, new Date().toISOString()).first<{ id: number }>();
  return !!row;
}

async function consumeInvite(db: D1Database, inviteCode: string, days: LifetimeDays): Promise<{ id: number; maxLifetimeDays: LifetimeDays } | null> {
  const hash = await sha256(inviteCode.trim());
  const permission = days === 90 ? "allow_90" : "allow_180";
  const row = await db.prepare(`UPDATE invites SET remaining_uses = remaining_uses - 1
    WHERE code_hash = ?1 AND revoked_at IS NULL AND expires_at > ?2 AND remaining_uses > 0 AND ${permission} = 1
    RETURNING id, allow_90, allow_180`).bind(hash, new Date().toISOString()).first<{ id: number; allow_90: number; allow_180: number }>();
  return row ? { id: row.id, maxLifetimeDays: row.allow_180 === 1 ? 180 : 90 } : null;
}

async function restoreInvite(db: D1Database, id: number): Promise<void> {
  await db.prepare("UPDATE invites SET remaining_uses = remaining_uses + 1 WHERE id = ?1").bind(id).run();
}

export async function authenticateManagement(request: Request, env: CreatorEnv, code: string): Promise<LinkRow | null> {
  const token = request.headers.get("authorization")?.replace(/^Bearer\s+/i, "");
  if (!token) return null;
  const hash = await sha256(token);
  return env.DB.prepare("SELECT * FROM links WHERE code = ?1 AND management_token_hash = ?2").bind(code, hash).first<LinkRow>();
}

export async function manageLink(request: Request, env: CreatorEnv, code: string): Promise<Response> {
  const row = await authenticateManagement(request, env, code);
  if (!row) return json({ error: "Not authorized." }, 401);
  if (request.method === "GET") return json({ code: row.code, shortUrl: shortUrl(env, row.code), destination: row.destination, createdAt: row.created_at, expiresAt: row.expires_at, status: row.status, lifetimeDays: row.lifetime_days, maxLifetimeDays: row.max_lifetime_days, accessClass: row.access_class, reputation: { status: row.reputation_status, checkedAt: row.reputation_checked_at } });
  if (request.method === "DELETE") {
    const applied = await revokeLink(env, row);
    return json({ revoked: true, propagationPending: !applied, notice: "Revocation can take 60 seconds or more to reach every region." }, 202);
  }
  if (request.method === "PATCH") return extendLink(request, env, row);
  return json({ error: "Method not allowed." }, 405, { allow: "GET, PATCH, DELETE" });
}

async function extendLink(request: Request, env: CreatorEnv, row: LinkRow): Promise<Response> {
  if (row.status !== "active" || new Date(row.expires_at) <= new Date()) return json({ error: "Expired, revoked, or blocked links cannot be extended." }, 409);
  let input: Record<string, unknown>;
  try { input = await readJsonObject(request, ["lifetimeDays"]); } catch (error) { return json({ error: error instanceof Error ? error.message : "Invalid JSON." }, 400); }
  if (typeof input.lifetimeDays !== "number" || !Number.isInteger(input.lifetimeDays) || !isLifetimeDays(input.lifetimeDays)) return json({ error: "Unsupported lifetime." }, 400);
  const permitted = input.lifetimeDays <= row.max_lifetime_days;
  if (!permitted) return json({ error: "This link is not authorized for that lifetime." }, 403);
  let reputation: ReputationResult;
  try { reputation = await checkDestination(env, row.destination, request); } catch (error) { await recordServiceError(env, "creator", "destination_reputation", isWebRiskDailyLimitExceeded(error) ? "daily_budget_exhausted" : "provider_unavailable"); return json({ error: "Reputation recheck is temporarily unavailable. The link was not extended." }, 503); }
  await recordReputationEvent(env.DB, row.code, row.destination, reputation);
  if (reputation.status === "matched") {
    const transition = await blockForReputation(env, row, reputation);
    if (!transition.committed) return json({ error: "The link changed while it was being checked. Reload and try again." }, 409);
    return json({ error: "The destination is now identified as potentially harmful. The link was disabled.", provider: "Google", advisory: "https://cloud.google.com/web-risk/docs/advisory", propagationPending: !transition.synced, notice: "Blocking can take 60 seconds or more to reach every region." }, 422);
  }
  const now = new Date();
  const expiresAt = expiryFromOrigin(input.lifetimeDays, row.created_at);
  if (new Date(expiresAt) <= new Date(row.expires_at)) return json({ error: "Choose a lifetime that extends beyond the current expiration." }, 409);
  const nextCheckAt = nextReputationCheck(input.lifetimeDays, now);
  const redirect = { destination: row.destination, expiresAt, status: "active" } satisfies RedirectRecord;
  const nextVersion = row.state_version + 1;
  const transition = await commitRedirectTransition(env, row.code, redirect, nextVersion,
    env.DB.prepare(`UPDATE links SET expires_at = ?2, lifetime_days = ?3, reputation_status = 'no_match', reputation_threat_types = '[]', reputation_checked_at = ?4, reputation_valid_until = NULL, next_reputation_check_at = ?5, delete_after = ?6, state_version = ?7, desired_redirect_record = ?8 WHERE code = ?1 AND status = 'active' AND state_version = ?9`)
      .bind(row.code, expiresAt, input.lifetimeDays, reputation.checkedAt, nextCheckAt, retentionDeadline(new Date(expiresAt)), nextVersion, JSON.stringify(redirect), row.state_version), now);
  if (!transition.committed) return json({ error: "The link changed while it was being checked. Reload and try again." }, 409);
  return json({ shortUrl: shortUrl(env, row.code), expiresAt, propagationPending: !transition.synced, notice: "Expiration changes can take 60 seconds or more to reach every region." });
}

function shortUrl(env: CreatorEnv, code: string): string {
  return `${(env.SHORT_BASE_URL ?? "https://shady.link").replace(/\/+$/, "")}/${code}`;
}

export async function blockForReputation(env: CreatorEnv, row: Pick<LinkRow, "code" | "destination" | "expires_at" | "state_version">, reputation: ReputationResult): Promise<RedirectTransitionResult> {
  const nextCheck = reputation.validUntil ?? new Date(Date.now() + 3_600_000).toISOString();
  const now = new Date();
  const redirect = { expiresAt: row.expires_at, status: "blocked_reputation", threatTypes: reputation.threatTypes, reputationValidUntil: reputation.validUntil } satisfies RedirectRecord;
  const nextVersion = row.state_version + 1;
  return commitRedirectTransition(env, row.code, redirect, nextVersion,
    env.DB.prepare(`UPDATE links SET status = 'blocked_reputation', status_changed_at = ?2, reputation_status = 'matched', reputation_threat_types = ?3, reputation_checked_at = ?4, reputation_valid_until = ?5, next_reputation_check_at = ?6, state_version = ?7, desired_redirect_record = ?8 WHERE code = ?1 AND state_version = ?9 AND status IN ('active', 'blocked_reputation')`)
      .bind(row.code, now.toISOString(), JSON.stringify(reputation.threatTypes), reputation.checkedAt, reputation.validUntil, nextCheck, nextVersion, JSON.stringify(redirect), row.state_version), now);
}

export async function revokeLink(env: CreatorEnv, row: Pick<LinkRow, "code">, now = new Date()): Promise<boolean> {
  for (let pass = 0; pass < 5; pass++) {
    const current = await env.DB.prepare("SELECT status, state_version FROM links WHERE code = ?1").bind(row.code).first<Pick<LinkRow, "status" | "state_version">>();
    if (!current) return false;
    if (current.status === "revoked" || current.status === "expired") {
      return ensureRedirectSync(env, row.code, now);
    }
    const expiresAt = now.toISOString();
    const redirect = { expiresAt, status: "revoked" } satisfies RedirectRecord;
    const nextVersion = current.state_version + 1;
    const transition = await commitRedirectTransition(env, row.code, redirect, nextVersion,
      env.DB.prepare("UPDATE links SET status = 'revoked', status_changed_at = ?2, next_reputation_check_at = NULL, delete_after = ?3, state_version = ?4, desired_redirect_record = ?5 WHERE code = ?1 AND state_version = ?6 AND status NOT IN ('revoked', 'expired')")
        .bind(row.code, expiresAt, retentionDeadline(now), nextVersion, JSON.stringify(redirect), current.state_version), now);
    if (transition.committed) return transition.synced;
  }
  return false;
}

export async function recordReputationEvent(db: D1Database, code: string | null, destination: string, result: ReputationResult): Promise<void> {
  await db.prepare("INSERT INTO reputation_events (code, destination_hash, result, threat_types, checked_at) VALUES (?1, ?2, ?3, ?4, ?5)").bind(code, await sha256(destination), result.status, JSON.stringify(result.threatTypes), result.checkedAt).run();
}

async function revokeFailedActivation(env: CreatorEnv, code: string, now: Date): Promise<void> {
  try {
    await revokeLink(env, { code }, now);
  } catch {
    // The durable outbox, when available, remains the retry source.
  }
}
