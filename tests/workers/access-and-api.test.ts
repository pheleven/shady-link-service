import { env as platformEnv } from "cloudflare:workers";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from "jose";
import { handleCreator } from "../../workers/creator/src/index";
import { requireAdmin } from "../../workers/creator/src/security";
import { createLink } from "../../workers/creator/src/links";
import { createRequest, creatorEnv, resetDatabase, seedLink } from "./helpers";

describe("Cloudflare Access administration", () => {
  beforeEach(resetDatabase);

  it("requires the bearer and a valid RS256 Access issuer, audience, and subject", async () => {
    const { publicKey, privateKey } = await generateKeyPair("RS256");
    const jwk = await exportJWK(publicKey);
    Object.assign(jwk, { kid: "test-key", alg: "RS256", use: "sig" });
    const resolver = createLocalJWKSet({ keys: [jwk] });
    const issuer = "https://shady-test.cloudflareaccess.com";
    const audience = "access-audience";
    const token = await new SignJWT({})
      .setProtectedHeader({ alg: "RS256", kid: "test-key" })
      .setIssuer(issuer)
      .setAudience(audience)
      .setSubject("opaque-access-user")
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(privateKey);
    const request = new Request("https://make.shady.link/api/admin/reports", {
      headers: { authorization: "Bearer test-admin-token-at-least-32-bytes", "Cf-Access-Jwt-Assertion": token },
    });
    const env = creatorEnv({ ENVIRONMENT: "production", LOCAL_ACCESS_BYPASS: "false", ACCESS_TEAM_DOMAIN: issuer, ACCESS_AUD: audience });
    const accepted = await requireAdmin(request, env, () => resolver);
    expect(accepted.ok).toBe(true);
    if (accepted.ok) expect(accepted.identity.actorHash).toMatch(/^[A-Za-z0-9_-]{43}$/);

    const wrongAudience = await requireAdmin(request, { ...env, ACCESS_AUD: "wrong" }, () => resolver);
    expect(wrongAudience.ok).toBe(false);
    const noBearer = await requireAdmin(new Request(request.url, { headers: { "Cf-Access-Jwt-Assertion": token } }), env, () => resolver);
    expect(noBearer.ok).toBe(false);
  });

  it("fails closed for missing or malformed Access configuration", async () => {
    const request = new Request("https://make.shady.link/api/admin/reports", { headers: { authorization: "Bearer test-admin-token-at-least-32-bytes", "Cf-Access-Jwt-Assertion": "not-a-jwt" } });
    expect((await requireAdmin(request, creatorEnv({ ENVIRONMENT: "production", LOCAL_ACCESS_BYPASS: "false" }))).ok).toBe(false);
    expect((await requireAdmin(request, creatorEnv({ ENVIRONMENT: "production", LOCAL_ACCESS_BYPASS: "false", ACCESS_TEAM_DOMAIN: "https://attacker.example", ACCESS_AUD: "aud" }))).ok).toBe(false);
  });

  it("records only a pseudonymous actor and operation before an admin call", async () => {
    const response = await handleCreator(new Request("http://localhost/api/admin/sync/status", {
      headers: { authorization: "Bearer test-admin-token-at-least-32-bytes" },
    }), creatorEnv());
    expect(response.status).toBe(200);
    const audit = await platformEnv.DB.prepare("SELECT actor_hash, operation FROM admin_audit").first<{ actor_hash: string; operation: string }>();
    expect(audit?.operation).toBe("sync_status");
    expect(audit?.actor_hash).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(JSON.stringify(audit)).not.toContain("@");
  });
});

describe("API method behavior", () => {
  beforeEach(resetDatabase);

  it("returns route-specific Allow headers", async () => {
    const wrong = await handleCreator(new Request("http://localhost/api/links", { method: "GET" }), creatorEnv());
    expect(wrong.status).toBe(405);
    expect(wrong.headers.get("allow")).toBe("POST, OPTIONS");
    expect(wrong.headers.get("x-content-type-options")).toBe("nosniff");

    const options = await handleCreator(new Request("http://localhost/api/config", { method: "OPTIONS" }), creatorEnv());
    expect(options.status).toBe(204);
    expect(options.headers.get("allow")).toBe("GET, OPTIONS");

    const unknown = await handleCreator(new Request("http://localhost/api/unknown", { method: "OPTIONS" }), creatorEnv());
    expect(unknown.status).toBe(404);
  });

  it("rate-limits before parsing but does not consume daily quota for invalid input", async () => {
    const limit = vi.fn(async () => ({ success: true }));
    const response = await createLink(new Request("http://localhost/api/links", {
      method: "POST",
      headers: { "content-type": "application/json", "CF-Connecting-IP": "192.0.2.10" },
      body: "null",
    }), creatorEnv({ CREATE_RATE_LIMITER: { limit } }));
    expect(response.status).toBe(400);
    expect(limit).toHaveBeenCalledOnce();
    expect(await platformEnv.DB.prepare("SELECT COUNT(*) AS count FROM creation_quotas").first()).toMatchObject({ count: 0 });
  });

  it("stops rate-limited creation before reading an invalid body", async () => {
    const response = await createLink(new Request("http://localhost/api/links", {
      method: "POST",
      headers: { "content-type": "text/plain" },
      body: "not json",
    }), creatorEnv({ CREATE_RATE_LIMITER: { limit: async () => ({ success: false }) } }));
    expect(response.status).toBe(429);
  });
});

describe("abuse report controls", () => {
  beforeEach(resetDatabase);

  const report = (code: string) => new Request("http://localhost/api/reports", {
    method: "POST",
    headers: { "content-type": "application/json", "CF-Connecting-IP": "192.0.2.44" },
    body: JSON.stringify({ code, reason: "phishing", turnstileToken: "local-dev" }),
  });

  it("requires an existing retained link and deduplicates by daily reporter", async () => {
    const code = await seedLink();
    expect((await handleCreator(report("ZZZZZZZZ"), creatorEnv())).status).toBe(404);
    expect((await handleCreator(report(code), creatorEnv())).status).toBe(202);
    expect((await handleCreator(report(code), creatorEnv())).status).toBe(409);
    expect(await platformEnv.DB.prepare("SELECT COUNT(*) AS count FROM reports").first()).toMatchObject({ count: 1 });
  });

  it("enforces a service-wide UTC daily ceiling", async () => {
    const code = await seedLink();
    const today = new Date().toISOString().slice(0, 10);
    await platformEnv.DB.prepare(`WITH RECURSIVE sequence(value) AS (
      SELECT 1 UNION ALL SELECT value + 1 FROM sequence WHERE value < 1000
    ) INSERT INTO reports (code, reason, created_at, reporter_fingerprint)
      SELECT printf('%08d', value), 'spam', ?1, printf('reporter-%d', value) FROM sequence`)
      .bind(`${today}T00:00:00.000Z`).run();
    expect((await handleCreator(report(code), creatorEnv())).status).toBe(429);
  });
});

describe("report moderation", () => {
  beforeEach(resetDatabase);

  it("paginates the complete open queue and removes closed reports", async () => {
    const code = await seedLink();
    await platformEnv.DB.prepare(`WITH RECURSIVE sequence(value) AS (
      SELECT 1 UNION ALL SELECT value + 1 FROM sequence WHERE value < 125
    ) INSERT INTO reports (code, reason, created_at, reporter_fingerprint)
      SELECT ?1, 'spam', '2026-08-24T00:00:00.000Z', printf('moderator-test-%d', value) FROM sequence`).bind(code).run();
    const adminRequest = (url: string, init: RequestInit = {}) => new Request(url, { ...init, headers: { authorization: "Bearer test-admin-token-at-least-32-bytes", ...(init.headers ?? {}) } });
    const first = await handleCreator(adminRequest("http://localhost/api/admin/reports?limit=100"), creatorEnv());
    const firstBody = await first.json<{ reports: Array<{ id: number }>; nextCursor: string | null }>();
    expect(firstBody.reports).toHaveLength(100);
    expect(firstBody.nextCursor).not.toBeNull();
    const second = await handleCreator(adminRequest(`http://localhost/api/admin/reports?limit=100&cursor=${firstBody.nextCursor}`), creatorEnv());
    expect((await second.json<{ reports: unknown[] }>()).reports).toHaveLength(25);

    const id = firstBody.reports[0]!.id;
    const closed = await handleCreator(adminRequest(`http://localhost/api/admin/reports/${id}`, {
      method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify({ status: "closed" }),
    }), creatorEnv());
    expect(closed.status).toBe(200);
    const refreshed = await handleCreator(adminRequest("http://localhost/api/admin/reports?limit=100"), creatorEnv());
    expect((await refreshed.json<{ reports: Array<{ id: number }> }>()).reports.map((report) => report.id)).not.toContain(id);
    expect(await platformEnv.DB.prepare("SELECT operation FROM admin_audit WHERE operation = 'report_update'").first()).toEqual({ operation: "report_update" });
  });
});
