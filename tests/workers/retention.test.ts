import { env as platformEnv } from "cloudflare:workers";
import { beforeEach, describe, expect, it } from "vitest";
import { terminalDenyKey } from "@shady/shared";
import { applyRetention } from "../../workers/creator/src/retention";
import { reputationBacklogHealth } from "../../workers/creator/src/scheduled";
import { creatorEnv, resetDatabase, seedLink } from "./helpers";

describe("data retention", () => {
  beforeEach(resetDatabase);

  it("deletes expired operational data at the documented deadlines", async () => {
    const code = await seedLink({ deleteAfter: "2026-09-30T00:00:00.000Z" });
    await platformEnv.DB.batch([
      platformEnv.DB.prepare("INSERT INTO creation_quotas (fingerprint, day, count) VALUES ('old', '2026-08-22', 1), ('previous', '2026-08-23', 1), ('current', '2026-08-24', 1)"),
      platformEnv.DB.prepare("INSERT INTO web_risk_daily_usage (day, count) VALUES ('2026-08-22', 1), ('2026-08-23', 1), ('2026-08-24', 1)"),
      platformEnv.DB.prepare("INSERT INTO reputation_events (code, destination_hash, result, checked_at) VALUES (?1, 'old', 'no_match', '2026-08-15T00:00:00.000Z'), (?1, 'keep', 'no_match', '2026-08-17T00:00:00.001Z')").bind(code),
      platformEnv.DB.prepare("INSERT INTO service_errors (component, operation, category, occurred_at) VALUES ('creator', 'old', 'test', '2026-08-15T00:00:00.000Z'), ('creator', 'keep', 'test', '2026-08-17T00:00:00.001Z')"),
      platformEnv.DB.prepare("INSERT INTO admin_audit (actor_hash, operation, occurred_at) VALUES ('old', 'old', '2026-07-20T00:00:00.000Z'), ('keep', 'keep', '2026-07-25T00:00:00.001Z')"),
      platformEnv.DB.prepare("INSERT INTO reports (code, reason, created_at, reporter_fingerprint) VALUES (?1, 'spam', '2026-07-20T00:00:00.000Z', 'old'), (?1, 'spam', '2026-07-25T00:00:00.001Z', 'keep')").bind(code),
      platformEnv.DB.prepare("INSERT INTO invites (code_hash, label, created_at, expires_at, remaining_uses, revoked_at) VALUES ('old', 'old', '2026-01-01T00:00:00.000Z', '2026-07-20T00:00:00.000Z', 1, NULL), ('keep', 'keep', '2026-01-01T00:00:00.000Z', '2026-08-25T00:00:00.000Z', 1, NULL)"),
    ]);
    await applyRetention(creatorEnv(), new Date("2026-08-24T00:00:00.000Z"));
    expect((await platformEnv.DB.prepare("SELECT fingerprint FROM creation_quotas ORDER BY fingerprint").all()).results).toEqual([{ fingerprint: "current" }, { fingerprint: "previous" }]);
    expect((await platformEnv.DB.prepare("SELECT day FROM web_risk_daily_usage ORDER BY day").all()).results).toEqual([{ day: "2026-08-23" }, { day: "2026-08-24" }]);
    expect((await platformEnv.DB.prepare("SELECT destination_hash FROM reputation_events").all()).results).toEqual([{ destination_hash: "keep" }]);
    expect((await platformEnv.DB.prepare("SELECT operation FROM service_errors").all()).results).toEqual([{ operation: "keep" }]);
    expect((await platformEnv.DB.prepare("SELECT operation FROM admin_audit").all()).results).toEqual([{ operation: "keep" }]);
    expect((await platformEnv.DB.prepare("SELECT reporter_fingerprint FROM reports").all()).results).toEqual([{ reporter_fingerprint: "keep" }]);
    expect((await platformEnv.DB.prepare("SELECT label FROM invites").all()).results).toEqual([{ label: "keep" }]);
  });

  it("marks logical expiry and deletes link data only after its retention deadline", async () => {
    const expired = await seedLink({ expiresAt: "2026-08-23T23:59:59.000Z", deleteAfter: "2026-09-23T23:59:59.000Z" });
    const purge = await seedLink({ expiresAt: "2026-07-01T00:00:00.000Z", status: "expired", deleteAfter: "2026-08-23T23:59:59.000Z" });
    await applyRetention(creatorEnv(), new Date("2026-08-24T00:00:00.000Z"));
    expect(await platformEnv.DB.prepare("SELECT status FROM links WHERE code = ?1").bind(expired).first()).toMatchObject({ status: "expired" });
    expect(await platformEnv.LINKS.get(terminalDenyKey(expired))).toBe("revoked");
    expect(await platformEnv.DB.prepare("SELECT code FROM links WHERE code = ?1").bind(purge).first()).toBeNull();
  });

  it("retains link data while a redirect reconciliation item exists", async () => {
    const code = await seedLink({ status: "revoked", deleteAfter: "2026-08-23T23:59:59.000Z" });
    await platformEnv.DB.prepare(`INSERT INTO redirect_outbox
      (code, desired_record, version, attempts, next_attempt_at, created_at, updated_at)
      VALUES (?1, ?2, 1, 0, ?3, ?3, ?3)`)
      .bind(code, JSON.stringify({ expiresAt: "2026-08-23T00:00:00.000Z", status: "revoked" }), "2026-08-24T00:00:00.000Z").run();
    await applyRetention(creatorEnv(), new Date("2026-08-24T00:00:00.000Z"));
    expect(await platformEnv.DB.prepare("SELECT code FROM links WHERE code = ?1").bind(code).first()).toMatchObject({ code });
  });

  it("reports reputation backlog age and count without link identifiers", async () => {
    const code = await seedLink();
    await platformEnv.DB.prepare("UPDATE links SET next_reputation_check_at = '2026-08-23T23:00:00.000Z' WHERE code = ?1").bind(code).run();
    const health = await reputationBacklogHealth(creatorEnv(), new Date("2026-08-24T00:00:00.000Z"));
    expect(health).toEqual({ due: 1, oldestDueAt: "2026-08-23T23:00:00.000Z", stale: true });
    expect(JSON.stringify(health)).not.toContain(code);
  });
});
