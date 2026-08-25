import { env as platformEnv } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";
import { terminalDenyKey } from "@shady/shared";
import { createLink, revokeLink, blockForReputation } from "../../workers/creator/src/links";
import { applyRedirectSync, commitRedirectTransition, reconcileRedirects, redirectSyncHealth } from "../../workers/creator/src/operations";
import { handleRedirect } from "../../workers/redirect/src/index";
import { createRequest, creatorEnv, dbFailingBatchOn, kvFailingOn, resetDatabase, seedLink } from "./helpers";

describe("D1 desired state and KV reconciliation", () => {
  beforeEach(resetDatabase);
  it("commits desired state and removes the outbox only after KV succeeds", async () => {
    const code = await seedLink();
    const env = creatorEnv();
    const applied = await revokeLink(env, { code }, new Date("2026-08-24T00:00:00.000Z"));
    expect(applied).toBe(true);
    expect(await platformEnv.DB.prepare("SELECT status FROM links WHERE code = ?1").bind(code).first()).toMatchObject({ status: "revoked" });
    expect(await platformEnv.DB.prepare("SELECT COUNT(*) AS count FROM redirect_outbox").first()).toMatchObject({ count: 0 });
    expect(await platformEnv.LINKS.get(`link:${code}`, "json")).toMatchObject({ status: "revoked" });
    expect(await platformEnv.LINKS.get(terminalDenyKey(code))).toBe("revoked");
  });

  it("reasserts a terminal deny state on repeated revocation", async () => {
    const code = await seedLink({ status: "revoked" });
    await platformEnv.LINKS.put(`link:${code}`, JSON.stringify({ destination: "https://example.com/path", expiresAt: "2026-09-22T00:00:00.000Z", status: "active" }));
    expect(await revokeLink(creatorEnv(), { code }, new Date("2026-08-24T00:00:00.000Z"))).toBe(true);
    expect(await platformEnv.LINKS.get(`link:${code}`, "json")).toMatchObject({ status: "revoked" });
  });

  it("retains a deny transition in the outbox when KV fails, then reconciles it", async () => {
    const code = await seedLink();
    const failing = creatorEnv({ LINKS: kvFailingOn(platformEnv.LINKS, "always") });
    expect(await revokeLink(failing, { code }, new Date("2026-08-24T00:00:00.000Z"))).toBe(false);
    expect(await platformEnv.DB.prepare("SELECT status FROM links WHERE code = ?1").bind(code).first()).toMatchObject({ status: "revoked" });
    expect(await platformEnv.DB.prepare("SELECT attempts, last_error_category FROM redirect_outbox WHERE code = ?1").bind(code).first()).toMatchObject({ attempts: 1, last_error_category: "kv_write_failed" });
    expect(await platformEnv.DB.prepare("SELECT COUNT(*) AS count FROM service_errors").first()).toMatchObject({ count: 1 });

    await platformEnv.DB.prepare("UPDATE redirect_outbox SET next_attempt_at = '2026-08-24T00:00:00.000Z' WHERE code = ?1").bind(code).run();
    const result = await reconcileRedirects(creatorEnv(), new Date("2026-08-24T00:01:00.000Z"));
    expect(result).toEqual({ attempted: 1, applied: 1, failed: 0 });
    expect(await platformEnv.DB.prepare("SELECT COUNT(*) AS count FROM redirect_outbox").first()).toMatchObject({ count: 0 });
    expect(await platformEnv.LINKS.get(`link:${code}`, "json")).toMatchObject({ status: "revoked" });
  });

  it("writes the terminal deny key before attempting the mutable deny record", async () => {
    const code = await seedLink();
    await platformEnv.LINKS.put(`link:${code}`, JSON.stringify({ destination: "https://example.com/path", expiresAt: "2026-09-22T00:00:00.000Z", status: "active" }));

    const applied = await revokeLink(creatorEnv({ LINKS: kvFailingOn(platformEnv.LINKS, [2]) }), { code }, new Date("2026-08-24T00:00:00.000Z"));

    expect(applied).toBe(false);
    expect(await platformEnv.LINKS.get(terminalDenyKey(code))).toBe("revoked");
    expect(await platformEnv.LINKS.get(`link:${code}`, "json")).toMatchObject({ status: "active" });
    expect(await platformEnv.DB.prepare("SELECT COUNT(*) AS count FROM redirect_outbox WHERE code = ?1").bind(code).first()).toMatchObject({ count: 1 });
    const response = await handleRedirect(new Request(`https://shady.link/${code}`), {
      LINKS: platformEnv.LINKS,
      PERSONAL_SITE_URL: "https://www.shady.link/",
    }, new Date("2026-08-24T00:01:00.000Z"));
    expect(response.status).toBe(410);
  });

  it("does not write KV when the transactional D1 transition fails", async () => {
    const code = await seedLink();
    const env = creatorEnv({ DB: dbFailingBatchOn(platformEnv.DB, [1]) });
    const record = { expiresAt: "2026-08-24T00:00:00.000Z", status: "revoked" } as const;
    await expect(commitRedirectTransition(env, code, record, 2,
      env.DB.prepare("UPDATE links SET status = 'revoked', state_version = 2, desired_redirect_record = ?2 WHERE code = ?1 AND state_version = 1").bind(code, JSON.stringify(record))))
      .rejects.toThrow("injected_d1_batch_failure");
    expect(await platformEnv.LINKS.get(`link:${code}`)).toBeNull();
    expect(await platformEnv.DB.prepare("SELECT status FROM links WHERE code = ?1").bind(code).first()).toMatchObject({ status: "active" });
  });

  it("repairs outbox data that does not match authoritative link state", async () => {
    const code = await seedLink();
    const env = creatorEnv({ LINKS: kvFailingOn(platformEnv.LINKS, "always") });
    await revokeLink(env, { code }, new Date("2026-08-24T00:00:00.000Z"));
    const before = await platformEnv.DB.prepare("SELECT version FROM redirect_outbox WHERE code = ?1").bind(code).first<{ version: number }>();
    let raced = false;
    const racingKv = new Proxy(platformEnv.LINKS, {
      get(target, property) {
        if (property === "put") return async (...args: Parameters<KVNamespace["put"]>) => {
          if (!raced) {
            raced = true;
            await platformEnv.DB.prepare("UPDATE redirect_outbox SET desired_record = ?2, version = version + 1 WHERE code = ?1")
              .bind(code, JSON.stringify({ expiresAt: "2026-08-24T00:00:00.000Z", status: "revoked" })).run();
          }
          return target.put(...args);
        };
        const value = target[property as keyof KVNamespace];
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    expect(await applyRedirectSync(creatorEnv({ LINKS: racingKv }), code, new Date("2026-08-24T00:01:00.000Z"))).toBe(true);
    expect(before?.version).toBe(1);
    expect(await platformEnv.DB.prepare("SELECT COUNT(*) AS count FROM redirect_outbox WHERE code = ?1").bind(code).first()).toMatchObject({ count: 0 });
    expect(await platformEnv.LINKS.get(`link:${code}`, "json")).toMatchObject({ status: "revoked" });
  });

  it("reapplies newer D1 authority when an older KV writer finishes last", async () => {
    const code = await seedLink();
    const active = JSON.stringify({ destination: "https://example.com/path", expiresAt: "2026-09-22T00:00:00.000Z", status: "active" });
    await platformEnv.DB.prepare(`INSERT INTO redirect_outbox
      (code, desired_record, version, state_version, attempts, next_attempt_at, created_at, updated_at)
      VALUES (?1, ?2, 1, 1, 0, '2026-08-24T00:00:00.000Z', '2026-08-24T00:00:00.000Z', '2026-08-24T00:00:00.000Z')`).bind(code, active).run();
    let release!: () => void;
    let started!: () => void;
    const writeStarted = new Promise<void>((resolve) => { started = resolve; });
    const blocked = new Promise<void>((resolve) => { release = resolve; });
    let first = true;
    const delayedKv = new Proxy(platformEnv.LINKS, {
      get(target, property) {
        if (property === "put") return async (...args: Parameters<KVNamespace["put"]>) => {
          if (first) { first = false; started(); await blocked; }
          return target.put(...args);
        };
        const value = target[property as keyof KVNamespace];
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
    const staleApply = applyRedirectSync(creatorEnv({ LINKS: delayedKv }), code, new Date("2026-08-24T00:00:00.000Z"));
    await writeStarted;
    expect(await revokeLink(creatorEnv(), { code }, new Date("2026-08-24T00:01:00.000Z"))).toBe(true);
    release();
    expect(await staleApply).toBe(true);
    expect(await platformEnv.LINKS.get(`link:${code}`, "json")).toMatchObject({ status: "revoked" });
    expect(await platformEnv.DB.prepare("SELECT COUNT(*) AS count FROM redirect_outbox WHERE code = ?1").bind(code).first()).toMatchObject({ count: 0 });
  });

  it("keeps terminal denial authoritative when an old active writer loses D1 after its KV write", async () => {
    const code = await seedLink();
    const active = JSON.stringify({ destination: "https://example.com/path", expiresAt: "2026-09-22T00:00:00.000Z", status: "active" });
    await platformEnv.DB.prepare(`INSERT INTO redirect_outbox
      (code, desired_record, version, state_version, attempts, next_attempt_at, created_at, updated_at)
      VALUES (?1, ?2, 1, 1, 0, '2026-08-24T00:00:00.000Z', '2026-08-24T00:00:00.000Z', '2026-08-24T00:00:00.000Z')`).bind(code, active).run();

    let release!: () => void;
    let started!: () => void;
    const writeStarted = new Promise<void>((resolve) => { started = resolve; });
    const blocked = new Promise<void>((resolve) => { release = resolve; });
    let firstPut = true;
    const delayedKv = new Proxy(platformEnv.LINKS, {
      get(target, property) {
        if (property === "put") return async (...args: Parameters<KVNamespace["put"]>) => {
          if (firstPut) { firstPut = false; started(); await blocked; }
          return target.put(...args);
        };
        const value = target[property as keyof KVNamespace];
        return typeof value === "function" ? value.bind(target) : value;
      },
    });

    let authorityReads = 0;
    const failingDb = new Proxy(platformEnv.DB, {
      get(target, property) {
        if (property === "prepare") return (query: string) => {
          const statement = target.prepare(query);
          if (!query.includes("SELECT state_version, desired_redirect_record FROM links")) return statement;
          const wrap = (current: D1PreparedStatement): D1PreparedStatement => new Proxy(current, {
            get(statementTarget, statementProperty) {
              if (statementProperty === "bind") return (...values: unknown[]) => wrap(statementTarget.bind(...values));
              if (statementProperty === "first") return async <T>() => {
                authorityReads++;
                if (authorityReads === 2) throw new Error("injected_post_write_d1_failure");
                return statementTarget.first<T>();
              };
              const value = statementTarget[statementProperty as keyof D1PreparedStatement];
              return typeof value === "function" ? value.bind(statementTarget) : value;
            },
          });
          return wrap(statement);
        };
        const value = target[property as keyof D1Database];
        return typeof value === "function" ? value.bind(target) : value;
      },
    });

    const staleApply = applyRedirectSync(creatorEnv({ DB: failingDb, LINKS: delayedKv }), code, new Date("2026-08-24T00:00:00.000Z"));
    await writeStarted;
    expect(await revokeLink(creatorEnv(), { code }, new Date("2026-08-24T00:01:00.000Z"))).toBe(true);
    release();

    expect(await staleApply).toBe(false);
    expect(await platformEnv.DB.prepare("SELECT status FROM links WHERE code = ?1").bind(code).first()).toMatchObject({ status: "revoked" });
    expect(await platformEnv.DB.prepare("SELECT COUNT(*) AS count FROM redirect_outbox WHERE code = ?1").bind(code).first()).toMatchObject({ count: 0 });
    expect(await platformEnv.LINKS.get(`link:${code}`, "json")).toMatchObject({ status: "active" });
    expect(await platformEnv.LINKS.get(terminalDenyKey(code))).toBe("revoked");

    const response = await handleRedirect(new Request(`https://shady.link/${code}`), {
      LINKS: platformEnv.LINKS,
      PERSONAL_SITE_URL: "https://www.shady.link/",
    }, new Date("2026-08-24T00:02:00.000Z"));
    expect(response.status).toBe(410);
  });

  it("marks a reputation match durably even when the deny write is pending", async () => {
    const code = await seedLink();
    const env = creatorEnv({ LINKS: kvFailingOn(platformEnv.LINKS, "always") });
    const applied = await blockForReputation(env, { code, destination: "https://example.com/path", expires_at: "2026-09-22T00:00:00.000Z", state_version: 1 }, {
      provider: "google-web-risk", status: "matched", threatTypes: ["MALWARE"], checkedAt: "2026-08-24T00:00:00.000Z", validUntil: "2026-08-25T00:00:00.000Z",
    });
    expect(applied).toEqual({ committed: true, synced: false });
    expect(await platformEnv.DB.prepare("SELECT status FROM links WHERE code = ?1").bind(code).first()).toMatchObject({ status: "blocked_reputation" });
    expect(await platformEnv.DB.prepare("SELECT COUNT(*) AS count FROM redirect_outbox WHERE code = ?1").bind(code).first()).toMatchObject({ count: 1 });
  });

  it("does not make a reversible reputation block terminal", async () => {
    const code = await seedLink();
    const result = await blockForReputation(creatorEnv(), { code, destination: "https://example.com/path", expires_at: "2026-09-22T00:00:00.000Z", state_version: 1 }, {
      provider: "google-web-risk", status: "matched", threatTypes: ["MALWARE"], checkedAt: "2026-08-24T00:00:00.000Z", validUntil: "2026-08-25T00:00:00.000Z",
    });
    expect(result).toEqual({ committed: true, synced: true });
    expect(await platformEnv.LINKS.get(`link:${code}`, "json")).toMatchObject({ status: "blocked_reputation" });
    expect(await platformEnv.LINKS.get(terminalDenyKey(code))).toBeNull();
  });

  it("fails creation closed when the initial deny write fails", async () => {
    const env = creatorEnv({ LINKS: kvFailingOn(platformEnv.LINKS, "always") });
    const response = await createLink(createRequest({ destination: "https://example.com", lifetimeDays: 30, turnstileToken: "local-dev" }), env);
    expect(response.status).toBe(503);
    expect(await platformEnv.DB.prepare("SELECT status FROM links").first()).toMatchObject({ status: "revoked" });
    expect(await platformEnv.DB.prepare("SELECT COUNT(*) AS count FROM redirect_outbox").first()).toMatchObject({ count: 1 });
  });

  it("reverses activation when the active KV write fails after the deny prewrite", async () => {
    const env = creatorEnv({ LINKS: kvFailingOn(platformEnv.LINKS, [2]) });
    const response = await createLink(createRequest({ destination: "https://example.com", lifetimeDays: 30, turnstileToken: "local-dev" }), env);
    expect(response.status).toBe(503);
    const row = await platformEnv.DB.prepare("SELECT code, status FROM links").first<{ code: string; status: string }>();
    expect(row?.status).toBe("revoked");
    expect(await platformEnv.LINKS.get(`link:${row!.code}`, "json")).toMatchObject({ status: "revoked" });
    expect(await platformEnv.DB.prepare("SELECT COUNT(*) AS count FROM redirect_outbox").first()).toMatchObject({ count: 0 });
  });

  it("reverses activation when the D1 activation batch fails", async () => {
    const env = creatorEnv({ DB: dbFailingBatchOn(platformEnv.DB, [1]) });
    const response = await createLink(createRequest({ destination: "https://example.com", lifetimeDays: 30, turnstileToken: "local-dev" }), env);
    expect(response.status).toBe(503);
    expect(await platformEnv.DB.prepare("SELECT status FROM links").first()).toMatchObject({ status: "revoked" });
  });

  it("reports stale reconciliation without disclosing link identifiers", async () => {
    const code = await seedLink();
    await revokeLink(creatorEnv({ LINKS: kvFailingOn(platformEnv.LINKS, "always") }), { code }, new Date("2026-08-24T00:00:00.000Z"));
    const health = await redirectSyncHealth(creatorEnv(), new Date("2026-08-24T00:03:00.000Z"));
    expect(health).toMatchObject({ pending: 1, maxAttempts: 1, stale: true });
    expect(JSON.stringify(health)).not.toContain(code);
  });
});
