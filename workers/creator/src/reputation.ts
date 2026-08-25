import type { ReputationResult } from "@shady/shared";
import type { CreatorEnv } from "./types";

export async function checkDestination(env: CreatorEnv, destination: string, request?: Request): Promise<ReputationResult> {
  const hostname = request ? new URL(request.url).hostname : null;
  if (env.ENVIRONMENT === "local" && env.LOCAL_REPUTATION_BYPASS === "true" && (hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]")) {
    return { provider: "google-web-risk", status: "no_match", threatTypes: [], checkedAt: new Date().toISOString(), validUntil: null };
  }
  return env.REPUTATION.check(destination);
}
