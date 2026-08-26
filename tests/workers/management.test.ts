import { env as platformEnv } from "cloudflare:workers";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { sha256 } from "@shady/shared";
import { handleCreator } from "../../workers/creator/src/index";
import { manageLink } from "../../workers/creator/src/links";
import { creatorEnv, resetDatabase, seedLink } from "./helpers";

describe("link management", () => {
  beforeEach(resetDatabase);

  it("returns the environment-specific short URL", async () => {
    const token = "management-secret";
    const code = await seedLink({ tokenHash: await sha256(token) });
    const response = await manageLink(new Request(`https://make-test.shady.link/api/links/${code}`, {
      headers: { authorization: `Bearer ${token}` },
    }), creatorEnv({ SHORT_BASE_URL: "https://test.shady.link" }), code);
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ shortUrl: `https://test.shady.link/${code}` });
  });

  it("anchors an extension to the original creation time", async () => {
    const token = "management-secret";
    const code = await seedLink({
      createdAt: "2026-08-23T00:00:00.000Z",
      expiresAt: "2026-09-01T00:00:00.000Z",
      lifetimeDays: 1,
      maxLifetimeDays: 30,
      tokenHash: await sha256(token),
    });
    const response = await manageLink(new Request(`https://make.shady.link/api/links/${code}`, {
      method: "PATCH",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({ lifetimeDays: 30 }),
    }), creatorEnv(), code);
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ expiresAt: "2026-09-22T00:00:00.000Z" });
    expect(await platformEnv.DB.prepare("SELECT expires_at, lifetime_days FROM links WHERE code = ?1").bind(code).first())
      .toMatchObject({ expires_at: "2026-09-22T00:00:00.000Z", lifetime_days: 30 });
  });

  it("does not create a new timer when the requested lifetime is already exhausted", async () => {
    const token = "management-secret";
    const code = await seedLink({
      createdAt: "2026-05-01T00:00:00.000Z",
      expiresAt: "2026-08-25T00:00:00.000Z",
      lifetimeDays: 90,
      maxLifetimeDays: 180,
      tokenHash: await sha256(token),
    });
    const response = await manageLink(new Request(`https://make.shady.link/api/links/${code}`, {
      method: "PATCH",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({ lifetimeDays: 90 }),
    }), creatorEnv(), code);
    expect(response.status).toBe(409);
  });

  it("enforces the lifetime authorized by the original invite", async () => {
    const token = "management-secret";
    const code = await seedLink({ lifetimeDays: 30, maxLifetimeDays: 90, tokenHash: await sha256(token) });
    const response = await manageLink(new Request(`https://make.shady.link/api/links/${code}`, {
      method: "PATCH",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({ lifetimeDays: 180 }),
    }), creatorEnv(), code);
    expect(response.status).toBe(403);
  });

  it("rejects unsupported fields before changing state", async () => {
    const token = "management-secret";
    const code = await seedLink({ tokenHash: await sha256(token) });
    const response = await manageLink(new Request(`https://make.shady.link/api/links/${code}`, {
      method: "PATCH",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({ lifetimeDays: 30, destination: "https://attacker.example" }),
    }), creatorEnv(), code);
    expect(response.status).toBe(400);
    expect(await platformEnv.DB.prepare("SELECT destination FROM links WHERE code = ?1").bind(code).first())
      .toMatchObject({ destination: "https://example.com/path" });
  });

  it("does not let a stale extension reactivate a concurrently revoked link", async () => {
    const token = "management-secret";
    const code = await seedLink({ createdAt: "2026-08-23T00:00:00.000Z", expiresAt: "2026-09-01T00:00:00.000Z", lifetimeDays: 1, maxLifetimeDays: 30, tokenHash: await sha256(token) });
    let release!: () => void;
    let checking!: () => void;
    const reachedCheck = new Promise<void>((resolve) => { checking = resolve; });
    const delayed = new Promise<void>((resolve) => { release = resolve; });
    const env = creatorEnv({ REPUTATION: { check: async () => {
      checking();
      await delayed;
      return { provider: "google-web-risk", status: "no_match", threatTypes: [], checkedAt: "2026-08-24T00:00:00.000Z", validUntil: null };
    } } });
    const extension = manageLink(new Request(`https://make.shady.link/api/links/${code}`, {
      method: "PATCH",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({ lifetimeDays: 30 }),
    }), env, code);
    await reachedCheck;
    const { revokeLink } = await import("../../workers/creator/src/links");
    expect(await revokeLink(env, { code }, new Date("2026-08-24T00:01:00.000Z"))).toBe(true);
    release();
    expect((await extension).status).toBe(409);
    expect(await platformEnv.DB.prepare("SELECT status FROM links WHERE code = ?1").bind(code).first()).toMatchObject({ status: "revoked" });
    expect(await platformEnv.LINKS.get(`link:${code}`, "json")).toMatchObject({ status: "revoked" });
  });

  it("rate-limits management before token hashing or D1 lookup", async () => {
    const prepare = vi.fn(() => { throw new Error("D1 must not be reached"); });
    const response = await handleCreator(new Request("https://make.shady.link/api/links/aB123456", { headers: { authorization: "Bearer guess", "CF-Connecting-IP": "192.0.2.8" } }),
      creatorEnv({ DB: { prepare } as unknown as D1Database, MANAGEMENT_RATE_LIMITER: { limit: async () => ({ success: false }) } }));
    expect(response.status).toBe(429);
    expect(prepare).not.toHaveBeenCalled();
  });

  it("contains unhandled binding failures and records only an error category", async () => {
    const failingDb = new Proxy(platformEnv.DB, {
      get(target, property) {
        if (property === "prepare") return (query: string) => {
          if (query.includes("SELECT * FROM links")) throw new Error("destination=https://secret.example/token");
          return target.prepare(query);
        };
        const value = target[property as keyof D1Database];
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    const response = await handleCreator(new Request("https://make.shady.link/api/links/aB123456", {
      headers: { authorization: "Bearer anything" },
    }), creatorEnv({ DB: failingDb }));
    expect(response.status).toBe(500);
    expect(await response.json()).toEqual({ error: "Internal service error." });
    const row = await platformEnv.DB.prepare("SELECT component, operation, category FROM service_errors").first();
    expect(row).toEqual({ component: "creator", operation: "link_management", category: "unhandled_request_error" });
    expect(JSON.stringify(row)).not.toContain("secret.example");
  });
});
