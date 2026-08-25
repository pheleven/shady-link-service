import { WorkerEntrypoint } from "cloudflare:workers";
import type { ReputationResult } from "@shady/shared";
import { lookupWebRisk } from "./lookup";
import type { ReputationBindings } from "./bindings.generated";

type Env = ReputationBindings & { GOOGLE_WEB_RISK_API_KEY: string };

export class ReputationService extends WorkerEntrypoint<Env> {
  async fetch(): Promise<Response> {
    return new Response(null, { status: 404 });
  }

  async check(destination: string): Promise<ReputationResult> {
    return lookupWebRisk(destination, this.env.GOOGLE_WEB_RISK_API_KEY);
  }
}

export default ReputationService;
