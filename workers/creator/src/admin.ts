import { json, randomToken, sha256 } from "@shady/shared";
import { readJsonObject } from "./security";
import type { CreatorEnv, LinkRow } from "./types";
import { revokeLink } from "./links";

export async function createInvite(request: Request, env: CreatorEnv): Promise<Response> {
  let input: Record<string, unknown>;
  try { input = await readJsonObject(request, ["label", "expiresAt", "uses", "allow90", "allow180"]); } catch (error) { return json({ error: error instanceof Error ? error.message : "Invalid JSON." }, 400); }
  const expiresAt = new Date(typeof input.expiresAt === "string" ? input.expiresAt : "");
  const uses = input.uses;
  if (typeof input.label !== "string" || !input.label.trim() || input.label.length > 100 || !Number.isFinite(expiresAt.getTime()) || expiresAt <= new Date() || typeof uses !== "number" || !Number.isInteger(uses) || uses < 1 || uses > 1000) return json({ error: "Provide a label, future expiresAt, and 1-1000 integer uses." }, 400);
  if (typeof input.allow90 !== "boolean" || typeof input.allow180 !== "boolean" || (!input.allow90 && !input.allow180)) return json({ error: "Permit at least one extended lifetime." }, 400);
  const code = randomToken(24);
  const result = await env.DB.prepare(`INSERT INTO invites (code_hash, label, created_at, expires_at, remaining_uses, allow_90, allow_180)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) RETURNING id`).bind(await sha256(code), input.label.trim(), new Date().toISOString(), expiresAt.toISOString(), uses, input.allow90 ? 1 : 0, input.allow180 ? 1 : 0).first<{ id: number }>();
  return json({ id: result?.id, inviteCode: code, notice: "This invite code is shown only once." }, 201);
}

export async function revokeLinkAdmin(env: CreatorEnv, code: string): Promise<Response> {
  const row = await env.DB.prepare("SELECT * FROM links WHERE code = ?1").bind(code).first<LinkRow>();
  if (!row) return json({ error: "Link not found." }, 404);
  const applied = await revokeLink(env, row);
  return json({ revoked: true, propagationPending: !applied, notice: "Revocation can take 60 seconds or more to reach every region." }, 202);
}

export async function listReports(request: Request, env: CreatorEnv): Promise<Response> {
  const url = new URL(request.url);
  const allowed = new Set(["cursor", "limit"]);
  if ([...url.searchParams.keys()].some((key) => !allowed.has(key))) return json({ error: "Unsupported query parameter." }, 400);
  if (url.searchParams.getAll("cursor").length > 1 || url.searchParams.getAll("limit").length > 1) return json({ error: "Cursor and limit may be specified only once." }, 400);
  const cursorRaw = url.searchParams.get("cursor") ?? "0";
  const limitRaw = url.searchParams.get("limit") ?? "50";
  if (!/^\d+$/.test(cursorRaw) || !/^\d+$/.test(limitRaw)) return json({ error: "Cursor and limit must be non-negative integers." }, 400);
  const cursor = Number(cursorRaw);
  const limit = Number(limitRaw);
  if (!Number.isSafeInteger(cursor) || !Number.isSafeInteger(limit) || limit < 1 || limit > 100) return json({ error: "Limit must be between 1 and 100." }, 400);
  const reports = await env.DB.prepare("SELECT id, code, reason, details, created_at, status FROM reports WHERE status != 'closed' AND id > ?1 ORDER BY id LIMIT ?2").bind(cursor, limit + 1).all<{ id: number }>();
  const hasMore = reports.results.length > limit;
  const page = reports.results.slice(0, limit);
  return json({ reports: page, nextCursor: hasMore ? String(page.at(-1)!.id) : null });
}

export async function updateReport(request: Request, env: CreatorEnv, id: number): Promise<Response> {
  let input: Record<string, unknown>;
  try { input = await readJsonObject(request, ["status"]); } catch (error) { return json({ error: error instanceof Error ? error.message : "Invalid JSON." }, 400); }
  if (input.status !== "reviewing" && input.status !== "closed") return json({ error: "Status must be reviewing or closed." }, 400);
  const report = await env.DB.prepare("UPDATE reports SET status = ?2 WHERE id = ?1 RETURNING id, status").bind(id, input.status).first<{ id: number; status: string }>();
  return report ? json({ report }) : json({ error: "Report not found." }, 404);
}
