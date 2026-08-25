import type { ReputationResult } from "@shady/shared";
import type { CreatorBindings } from "./bindings.generated";

export interface ReputationBinding {
  check(destination: string): Promise<ReputationResult>;
}

export type CreatorEnv = Omit<CreatorBindings, "REPUTATION"> & {
  REPUTATION: ReputationBinding;
  TURNSTILE_SECRET: string;
  ABUSE_HASH_SECRET: string;
  ADMIN_API_TOKEN: string;
};

export interface LinkRow {
  code: string;
  destination: string;
  created_at: string;
  expires_at: string;
  status: "pending" | "active" | "revoked" | "expired" | "blocked_reputation";
  lifetime_days: 1 | 7 | 30 | 90 | 180;
  max_lifetime_days: 1 | 7 | 30 | 90 | 180;
  access_class: "public" | "invite";
  management_token_hash: string;
  reputation_status: "pending" | "no_match" | "matched" | "lookup_error" | "stale";
  reputation_threat_types: string;
  reputation_checked_at: string | null;
  reputation_valid_until: string | null;
  next_reputation_check_at: string | null;
  status_changed_at: string;
  delete_after: string;
  state_version: number;
  desired_redirect_record: string;
}

export interface RedirectSyncRow {
  code: string;
  desired_record: string;
  version: number;
  state_version: number;
  attempts: number;
  next_attempt_at: string;
  created_at: string;
  updated_at: string;
}
