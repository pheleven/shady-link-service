import { CODE_PATTERN, json, SECURITY_HEADERS } from "@shady/shared";
import { createInvite, listReports, revokeLinkAdmin, updateReport } from "./admin";
import { createLink, manageLink } from "./links";
import { fingerprint, readJsonObject, requireAdmin, verifyTurnstile } from "./security";
import { adminRunChecks, reputationBacklogHealth, runScheduledMaintenance } from "./scheduled";
import { redirectSyncHealth, recordServiceError } from "./operations";
import type { CreatorEnv } from "./types";

const REPORTS_PER_DAY = 1_000;

export async function handleCreator(request: Request, env: CreatorEnv): Promise<Response> {
  const url = new URL(request.url);
  try {
    if (!url.pathname.startsWith("/api/")) return await env.ASSETS.fetch(request);
    if (url.pathname === "/api/config") return await routeMethods(request, ["GET"], async () => json({ turnstileSiteKey: env.TURNSTILE_SITE_KEY || null, localBypass: env.ENVIRONMENT === "local" && env.LOCAL_TURNSTILE_BYPASS === "true" }));
    if (url.pathname === "/api/links") return await routeMethods(request, ["POST"], () => createLink(request, env));
    const manage = url.pathname.match(/^\/api\/links\/([0-9A-Za-z]{8})$/);
    if (manage && CODE_PATTERN.test(manage[1]!)) return await routeMethods(request, ["GET", "PATCH", "DELETE"], async () => {
      const key = request.headers.get("CF-Connecting-IP") ?? "local";
      const [perIp, service] = await Promise.all([
        env.MANAGEMENT_RATE_LIMITER.limit({ key }),
        env.MANAGEMENT_GLOBAL_RATE_LIMITER.limit({ key: "management" }),
      ]);
      if (!perIp.success || !service.success) return json({ error: "Too many management attempts." }, 429);
      return manageLink(request, env, manage[1]!);
    });
    if (url.pathname === "/api/reports") return await routeMethods(request, ["POST"], () => createReport(request, env));
    if (url.pathname.startsWith("/api/admin/")) {
      const authentication = await requireAdmin(request, env);
      if (!authentication.ok) return authentication.response;
      const admin = adminRoute(url.pathname);
      if (!admin) return json({ error: "Not found." }, 404);
      const methodResponse = methodGate(request, admin.methods);
      if (methodResponse) return methodResponse;
      await recordAdminAudit(env, authentication.identity.actorHash, admin.operation);
      if (url.pathname === "/api/admin/invites") return await createInvite(request, env);
      if (url.pathname === "/api/admin/reports") return await listReports(request, env);
      const report = url.pathname.match(/^\/api\/admin\/reports\/(\d+)$/);
      if (report) {
        const id = Number(report[1]);
        return Number.isSafeInteger(id) && id > 0 ? await updateReport(request, env, id) : json({ error: "Invalid report identifier." }, 400);
      }
      if (url.pathname === "/api/admin/reputation/run") return await adminRunChecks(request, env);
      if (url.pathname === "/api/admin/sync/status") return json(await redirectSyncHealth(env));
      if (url.pathname === "/api/admin/reputation/status") return json(await reputationBacklogHealth(env));
      const revoke = url.pathname.match(/^\/api\/admin\/links\/([0-9A-Za-z]{8})\/revoke$/);
      if (revoke) return await revokeLinkAdmin(env, revoke[1]!);
    }
    return json({ error: "Not found." }, 404);
  } catch {
    const operation = routeCategory(url.pathname);
    await recordServiceError(env, "creator", operation, "unhandled_request_error");
    console.error(JSON.stringify({ event: "service_error", component: "creator", operation, category: "unhandled_request_error" }));
    return json({ error: "Internal service error." }, 500);
  }
}

async function createReport(request: Request, env: CreatorEnv): Promise<Response> {
  let input: Record<string, unknown>;
  try { input = await readJsonObject(request, ["code", "reason", "details", "turnstileToken"], 4096); } catch (error) { return json({ error: error instanceof Error ? error.message : "Invalid JSON." }, 400); }
  if (typeof input.code !== "string" || !CODE_PATTERN.test(input.code) || typeof input.reason !== "string" || !["phishing", "malware", "spam", "other"].includes(input.reason)) return json({ error: "Provide a valid code and reason." }, 400);
  if (input.details !== undefined && (typeof input.details !== "string" || input.details.length > 1000)) return json({ error: "Report details are invalid or too long." }, 400);
  const key = request.headers.get("CF-Connecting-IP") ?? "local";
  if (!(await env.REPORT_RATE_LIMITER.limit({ key })).success) return json({ error: "Too many reports." }, 429);
  if (typeof input.turnstileToken !== "string" || !(await verifyTurnstile(request, env, input.turnstileToken, "report_link"))) return json({ error: "Human verification failed." }, 403);
  const exists = await env.DB.prepare("SELECT 1 AS present FROM links WHERE code = ?1").bind(input.code).first<{ present: number }>();
  if (!exists) return json({ error: "Link not found." }, 404);
  const reporter = await fingerprint(request, env);
  const createdAt = new Date().toISOString();
  const dayStart = `${createdAt.slice(0, 10)}T00:00:00.000Z`;
  const dayEnd = new Date(new Date(dayStart).getTime() + 86_400_000).toISOString();
  const inserted = await env.DB.prepare(`INSERT INTO reports (code, reason, details, created_at, reporter_fingerprint)
    SELECT ?1, ?2, ?3, ?4, ?5
    WHERE (SELECT COUNT(*) FROM reports WHERE created_at >= ?6 AND created_at < ?7) < ?8
    ON CONFLICT(code, reporter_fingerprint) DO NOTHING
    RETURNING id`).bind(input.code, input.reason, typeof input.details === "string" ? input.details.trim() || null : null, createdAt, reporter, dayStart, dayEnd, REPORTS_PER_DAY).first<{ id: number }>();
  if (!inserted) {
    const duplicate = await env.DB.prepare("SELECT 1 AS present FROM reports WHERE code = ?1 AND reporter_fingerprint = ?2").bind(input.code, reporter).first<{ present: number }>();
    return duplicate ? json({ error: "A report for this link was already accepted today." }, 409) : json({ error: "The daily report capacity has been reached." }, 429);
  }
  return json({ accepted: true }, 202);
}

async function routeMethods(request: Request, methods: string[], handler: () => Promise<Response>): Promise<Response> {
  const gate = methodGate(request, methods);
  return gate ?? await handler();
}

function methodGate(request: Request, methods: string[]): Response | null {
  const allow = [...methods, "OPTIONS"].join(", ");
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: { ...SECURITY_HEADERS, allow } });
  if (!methods.includes(request.method)) return json({ error: "Method not allowed." }, 405, { allow });
  return null;
}

function adminRoute(pathname: string): { methods: string[]; operation: string } | null {
  if (pathname === "/api/admin/invites") return { methods: ["POST"], operation: "invite_create" };
  if (pathname === "/api/admin/reports") return { methods: ["GET"], operation: "reports_list" };
  if (/^\/api\/admin\/reports\/\d+$/.test(pathname)) return { methods: ["PATCH"], operation: "report_update" };
  if (pathname === "/api/admin/reputation/run") return { methods: ["POST"], operation: "reputation_run" };
  if (pathname === "/api/admin/sync/status") return { methods: ["GET"], operation: "sync_status" };
  if (pathname === "/api/admin/reputation/status") return { methods: ["GET"], operation: "reputation_status" };
  if (/^\/api\/admin\/links\/[0-9A-Za-z]{8}\/revoke$/.test(pathname)) return { methods: ["POST"], operation: "link_revoke" };
  return null;
}

async function recordAdminAudit(env: CreatorEnv, actorHash: string, operation: string): Promise<void> {
  await env.DB.prepare("INSERT INTO admin_audit (actor_hash, operation, occurred_at) VALUES (?1, ?2, ?3)")
    .bind(actorHash, operation, new Date().toISOString()).run();
}

function routeCategory(pathname: string): string {
  if (pathname === "/api/links") return "link_creation";
  if (/^\/api\/links\/[0-9A-Za-z]{8}$/.test(pathname)) return "link_management";
  if (pathname === "/api/reports") return "abuse_report";
  if (pathname.startsWith("/api/admin/")) return "administration";
  if (pathname.startsWith("/api/")) return "api_unknown";
  return "asset_delivery";
}

export default {
  fetch: handleCreator,
  scheduled: (_controller, env, ctx) => ctx.waitUntil(runScheduledMaintenance(env)),
} satisfies ExportedHandler<CreatorEnv>;
