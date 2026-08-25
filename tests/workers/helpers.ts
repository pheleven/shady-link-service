import { env as platformEnv } from "cloudflare:workers";
import type { LifetimeDays, ReputationResult } from "@shady/shared";
import type { CreatorEnv } from "../../workers/creator/src/types";

let linkSequence = 0;

export async function resetDatabase(): Promise<void> {
  await platformEnv.DB.batch([
    platformEnv.DB.prepare("DELETE FROM redirect_outbox"),
    platformEnv.DB.prepare("DELETE FROM reports"),
    platformEnv.DB.prepare("DELETE FROM reputation_events"),
    platformEnv.DB.prepare("DELETE FROM service_errors"),
    platformEnv.DB.prepare("DELETE FROM admin_audit"),
    platformEnv.DB.prepare("DELETE FROM web_risk_daily_usage"),
    platformEnv.DB.prepare("DELETE FROM creation_quotas"),
    platformEnv.DB.prepare("DELETE FROM invites"),
    platformEnv.DB.prepare("DELETE FROM links"),
  ]);
}

export function creatorEnv(overrides: Partial<CreatorEnv> = {}): CreatorEnv {
  return {
    DB: platformEnv.DB,
    LINKS: platformEnv.LINKS,
    REPUTATION: { check: async (): Promise<ReputationResult> => ({ provider: "google-web-risk", status: "no_match", threatTypes: [], checkedAt: "2026-08-23T00:00:00.000Z", validUntil: null }) },
    CREATE_RATE_LIMITER: { limit: async () => ({ success: true }) },
    REPORT_RATE_LIMITER: { limit: async () => ({ success: true }) },
    MANAGEMENT_RATE_LIMITER: { limit: async () => ({ success: true }) },
    MANAGEMENT_GLOBAL_RATE_LIMITER: { limit: async () => ({ success: true }) },
    ASSETS: { fetch: async () => new Response("not found", { status: 404 }) } as unknown as Fetcher,
    TURNSTILE_SECRET: "test-secret",
    TURNSTILE_SITE_KEY: "test-site-key",
    TURNSTILE_EXPECTED_HOSTNAME: "make.shady.link",
    ABUSE_HASH_SECRET: "test-abuse-secret-at-least-32-bytes",
    ADMIN_API_TOKEN: "test-admin-token-at-least-32-bytes",
    SHORT_BASE_URL: "https://shady.link",
    CREATOR_BASE_URL: "https://make.shady.link",
    ENVIRONMENT: "local",
    LOCAL_TURNSTILE_BYPASS: "true",
    LOCAL_REPUTATION_BYPASS: "true",
    LOCAL_ACCESS_BYPASS: "true",
    WEB_RISK_DAILY_LIMIT: "100",
    ACCESS_TEAM_DOMAIN: "test.cloudflareaccess.com",
    ACCESS_AUD: "test-access-audience",
    ...overrides,
  };
}

export function kvFailingOn(real: KVNamespace, calls: number[] | "always"): KVNamespace {
  let putCalls = 0;
  return new Proxy(real, {
    get(target, property) {
      if (property === "put") return async (...args: Parameters<KVNamespace["put"]>) => {
        putCalls++;
        if (calls === "always" || calls.includes(putCalls)) throw new Error("injected_kv_failure");
        return target.put(...args);
      };
      const value = target[property as keyof KVNamespace];
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

export function dbFailingBatchOn(real: D1Database, calls: number[]): D1Database {
  let batchCalls = 0;
  return new Proxy(real, {
    get(target, property) {
      if (property === "batch") return async (statements: D1PreparedStatement[]) => {
        batchCalls++;
        if (calls.includes(batchCalls)) throw new Error("injected_d1_batch_failure");
        return target.batch(statements);
      };
      const value = target[property as keyof D1Database];
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

export async function seedLink(options: {
  code?: string;
  createdAt?: string;
  expiresAt?: string;
  status?: "pending" | "active" | "revoked" | "expired" | "blocked_reputation";
  lifetimeDays?: LifetimeDays;
  maxLifetimeDays?: LifetimeDays;
  tokenHash?: string;
  deleteAfter?: string;
} = {}): Promise<string> {
  const code = options.code ?? `aB${String(++linkSequence).padStart(6, "0")}`;
  const createdAt = options.createdAt ?? "2026-08-23T00:00:00.000Z";
  const expiresAt = options.expiresAt ?? "2026-09-22T00:00:00.000Z";
  await platformEnv.DB.prepare(`INSERT INTO links (
    code, destination, created_at, expires_at, status, lifetime_days, max_lifetime_days, access_class,
    management_token_hash, reputation_status, reputation_threat_types, reputation_checked_at,
    reputation_valid_until, next_reputation_check_at, status_changed_at, delete_after, desired_redirect_record
  ) VALUES (?1, 'https://example.com/path', ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'no_match', '[]', ?2, NULL, NULL, ?2, ?9, ?10)`)
    .bind(
      code,
      createdAt,
      expiresAt,
      options.status ?? "active",
      options.lifetimeDays ?? 30,
      options.maxLifetimeDays ?? 30,
      (options.maxLifetimeDays ?? 30) > 30 ? "invite" : "public",
      options.tokenHash ?? "unused-token-hash",
      options.deleteAfter ?? "2026-10-22T00:00:00.000Z",
      JSON.stringify((options.status ?? "active") === "active"
        ? { destination: "https://example.com/path", expiresAt, status: "active" }
        : { expiresAt, status: (options.status ?? "active") === "blocked_reputation" ? "blocked_reputation" : "revoked" }),
    ).run();
  return code;
}

export function createRequest(input: unknown): Request {
  return new Request("http://localhost/api/links", {
    method: "POST",
    headers: { "content-type": "application/json", "CF-Connecting-IP": "192.0.2.10" },
    body: JSON.stringify(input),
  });
}
