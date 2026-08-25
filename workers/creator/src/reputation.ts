import type { ReputationResult } from "@shady/shared";
import type { CreatorEnv } from "./types";

const MAX_WEB_RISK_DAILY_LIMIT = 2_800;

export class WebRiskDailyLimitExceeded extends Error {
  constructor() {
    super("Web Risk daily allowance exhausted");
    this.name = "WebRiskDailyLimitExceeded";
  }
}

export function isWebRiskDailyLimitExceeded(error: unknown): error is WebRiskDailyLimitExceeded {
  return error instanceof WebRiskDailyLimitExceeded;
}

export async function checkDestination(env: CreatorEnv, destination: string, request?: Request, now = new Date()): Promise<ReputationResult> {
  const hostname = request ? new URL(request.url).hostname : null;
  if (env.ENVIRONMENT === "local" && env.LOCAL_REPUTATION_BYPASS === "true" && (hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]")) {
    return { provider: "google-web-risk", status: "no_match", threatTypes: [], checkedAt: new Date().toISOString(), validUntil: null };
  }
  const limit = parseDailyLimit(env.WEB_RISK_DAILY_LIMIT);
  const reservation = await env.DB.prepare(`INSERT INTO web_risk_daily_usage (day, count) VALUES (?1, 1)
    ON CONFLICT(day) DO UPDATE SET count = count + 1 WHERE count < ?2
    RETURNING count`).bind(now.toISOString().slice(0, 10), limit).first<{ count: number }>();
  if (!reservation) throw new WebRiskDailyLimitExceeded();
  return env.REPUTATION.check(destination);
}

function parseDailyLimit(value: string): number {
  const limit = Number(value);
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > MAX_WEB_RISK_DAILY_LIMIT) throw new Error("WEB_RISK_DAILY_LIMIT is invalid");
  return limit;
}
