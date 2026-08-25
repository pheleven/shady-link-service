import { env as platformEnv } from "cloudflare:workers";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ReputationResult } from "@shady/shared";
import { checkDestination, WebRiskDailyLimitExceeded } from "../../workers/creator/src/reputation";
import { creatorEnv, resetDatabase } from "./helpers";

describe("Web Risk daily budget", () => {
  beforeEach(resetDatabase);

  it("atomically caps concurrent provider calls", async () => {
    const remote = vi.fn(async (): Promise<ReputationResult> => ({
      provider: "google-web-risk",
      status: "no_match",
      threatTypes: [],
      checkedAt: "2026-08-25T00:00:00.000Z",
      validUntil: null,
    }));
    const env = creatorEnv({
      ENVIRONMENT: "staging",
      LOCAL_REPUTATION_BYPASS: "false",
      WEB_RISK_DAILY_LIMIT: "2",
      REPUTATION: { check: remote },
    });
    const now = new Date("2026-08-25T12:00:00.000Z");
    const results = await Promise.allSettled(Array.from({ length: 10 }, () => checkDestination(env, "https://example.com", undefined, now)));

    expect(results.filter(({ status }) => status === "fulfilled")).toHaveLength(2);
    for (const rejected of results.filter(({ status }) => status === "rejected")) {
      expect((rejected as PromiseRejectedResult).reason).toBeInstanceOf(WebRiskDailyLimitExceeded);
    }
    expect(remote).toHaveBeenCalledTimes(2);
    expect(await platformEnv.DB.prepare("SELECT day, count FROM web_risk_daily_usage").first()).toEqual({ day: "2026-08-25", count: 2 });
  });

  it("consumes a reservation when the provider fails", async () => {
    const env = creatorEnv({
      ENVIRONMENT: "staging",
      LOCAL_REPUTATION_BYPASS: "false",
      WEB_RISK_DAILY_LIMIT: "1",
      REPUTATION: { check: async () => { throw new Error("provider failure"); } },
    });
    const now = new Date("2026-08-25T12:00:00.000Z");

    await expect(checkDestination(env, "https://example.com", undefined, now)).rejects.toThrow("provider failure");
    await expect(checkDestination(env, "https://example.com", undefined, now)).rejects.toBeInstanceOf(WebRiskDailyLimitExceeded);
    expect(await platformEnv.DB.prepare("SELECT count FROM web_risk_daily_usage").first()).toEqual({ count: 1 });
  });
});
