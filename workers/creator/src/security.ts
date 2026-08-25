import { hmacSha256, json, sha256 } from "@shady/shared";
import { createRemoteJWKSet, jwtVerify, type JWTPayload, type JWTVerifyGetKey } from "jose";
import type { CreatorEnv } from "./types";

export interface AdminIdentity { actorHash: string }
export type AdminAuthentication = { ok: true; identity: AdminIdentity } | { ok: false; response: Response };

export async function verifyTurnstile(
  request: Request,
  env: CreatorEnv,
  token: string,
  expectedAction: "create_link" | "report_link",
  fetcher: typeof fetch = fetch,
): Promise<boolean> {
  const hostname = new URL(request.url).hostname;
  if (env.ENVIRONMENT === "local" && env.LOCAL_TURNSTILE_BYPASS === "true" && (hostname === "localhost" || hostname === "127.0.0.1")) return true;
  const expectedHostname = env.TURNSTILE_EXPECTED_HOSTNAME?.trim();
  if (!env.TURNSTILE_SECRET || !expectedHostname || !token || token.length > 2048) return false;
  const body = new URLSearchParams({ secret: env.TURNSTILE_SECRET, response: token, idempotency_key: crypto.randomUUID() });
  const remoteIp = request.headers.get("CF-Connecting-IP");
  if (remoteIp) body.set("remoteip", remoteIp);
  try {
    const response = await fetcher("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body,
      signal: AbortSignal.timeout(10_000),
    });
    if (!response.ok) return false;
    const result = await response.json<{ success?: boolean; hostname?: string; action?: string }>();
    return result.success === true && result.hostname === expectedHostname && result.action === expectedAction;
  } catch {
    return false;
  }
}

export async function fingerprint(request: Request, env: CreatorEnv): Promise<string> {
  if (!env.ABUSE_HASH_SECRET) throw new Error("ABUSE_HASH_SECRET is not configured");
  const ip = request.headers.get("CF-Connecting-IP") ?? "local";
  const day = new Date().toISOString().slice(0, 10);
  return hmacSha256(env.ABUSE_HASH_SECRET, `${day}:${ip}`);
}

export async function enforceDailyQuota(db: D1Database, value: string, limit: number): Promise<boolean> {
  const day = new Date().toISOString().slice(0, 10);
  const result = await db.prepare(`
    INSERT INTO creation_quotas (fingerprint, day, count) VALUES (?1, ?2, 1)
    ON CONFLICT(fingerprint, day) DO UPDATE SET count = count + 1
    RETURNING count
  `).bind(value, day).first<{ count: number }>();
  return !!result && result.count <= limit;
}

export async function requireAdmin(
  request: Request,
  env: CreatorEnv,
  keyResolverFactory: (url: URL) => JWTVerifyGetKey = (url) => createRemoteJWKSet(url, { timeoutDuration: 5_000 }),
): Promise<AdminAuthentication> {
  const expected = env.ADMIN_API_TOKEN;
  const provided = request.headers.get("authorization")?.replace(/^Bearer\s+/i, "") ?? "";
  if (!expected || !provided || !(await constantTimeEqual(expected, provided))) return { ok: false, response: json({ error: "Not authorized." }, 401) };

  const hostname = new URL(request.url).hostname;
  if (env.ENVIRONMENT === "local" && env.LOCAL_ACCESS_BYPASS === "true" && (hostname === "localhost" || hostname === "127.0.0.1")) {
    return { ok: true, identity: { actorHash: await sha256("local-access-admin") } };
  }

  const token = request.headers.get("Cf-Access-Jwt-Assertion");
  const issuer = accessIssuer(env.ACCESS_TEAM_DOMAIN);
  const audience = env.ACCESS_AUD?.trim();
  if (!token || token.length > 16_384 || !issuer || !audience) return { ok: false, response: json({ error: "Not authorized." }, 401) };
  try {
    const { payload } = await jwtVerify(token, keyResolverFactory(new URL(`${issuer}/cdn-cgi/access/certs`)), {
      algorithms: ["RS256"],
      issuer,
      audience,
    });
    if (!payload.sub) return { ok: false, response: json({ error: "Not authorized." }, 401) };
    return { ok: true, identity: { actorHash: await actorHash(payload) } };
  } catch {
    return { ok: false, response: json({ error: "Not authorized." }, 401) };
  }
}

function accessIssuer(value: string | undefined): string | null {
  if (!value) return null;
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" || url.username || url.password || url.port || url.pathname !== "/" || url.search || url.hash || !url.hostname.endsWith(".cloudflareaccess.com")) return null;
    return url.origin;
  } catch {
    return null;
  }
}

async function actorHash(payload: JWTPayload): Promise<string> {
  return sha256(`${payload.iss ?? ""}:${payload.sub}`);
}

async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  const encoder = new TextEncoder();
  const [aDigest, bDigest] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(a)),
    crypto.subtle.digest("SHA-256", encoder.encode(b)),
  ]);
  const subtle = crypto.subtle as SubtleCrypto & {
    timingSafeEqual(left: ArrayBuffer, right: ArrayBuffer): boolean;
  };
  return subtle.timingSafeEqual(aDigest, bDigest);
}

export async function readJsonObject(request: Request, allowedKeys: readonly string[], maxBytes = 8192): Promise<Record<string, unknown>> {
  if (!request.headers.get("content-type")?.toLowerCase().startsWith("application/json")) throw new Error("Content-Type must be application/json.");
  const contentLength = Number(request.headers.get("content-length") ?? "0");
  if (!Number.isFinite(contentLength) || contentLength < 0 || contentLength > maxBytes) throw new Error("Request body is too large.");
  if (!request.body) throw new Error("Request body is required.");

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel("Request body is too large.");
      throw new Error("Request body is too large.");
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  const parsed: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Request body must be a JSON object.");
  const object = parsed as Record<string, unknown>;
  if (Object.keys(object).some((key) => !allowedKeys.includes(key))) throw new Error("Request body contains unsupported fields.");
  return object;
}
