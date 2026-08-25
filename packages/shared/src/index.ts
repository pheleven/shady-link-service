import ipaddr from "ipaddr.js";

export const PUBLIC_LIFETIMES = [1, 7, 30] as const;
export const INVITE_LIFETIMES = [90, 180] as const;
export const ALL_LIFETIMES = [...PUBLIC_LIFETIMES, ...INVITE_LIFETIMES] as const;
export type LifetimeDays = (typeof ALL_LIFETIMES)[number];
export type AccessClass = "public" | "invite";

export type ReputationStatus = "pending" | "no_match" | "matched" | "lookup_error" | "stale";

export interface ReputationResult {
  provider: "google-web-risk";
  status: "no_match" | "matched";
  threatTypes: string[];
  checkedAt: string;
  validUntil: string | null;
}

export type RedirectRecord =
  | { destination: string; expiresAt: string; status: "active" }
  | { expiresAt: string; status: "revoked" }
  | { expiresAt: string; status: "blocked_reputation"; threatTypes: string[]; reputationValidUntil?: string | null };

export interface CreateLinkInput {
  destination: string;
  lifetimeDays: number;
  inviteCode?: string;
  turnstileToken: string;
}

export const CODE_PATTERN = /^[0-9A-Za-z]{8}$/;
const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

export function terminalDenyKey(code: string): string {
  return `deny:${code}`;
}

export function randomBase62(length = 8): string {
  const output: string[] = [];
  while (output.length < length) {
    const bytes = crypto.getRandomValues(new Uint8Array(length * 2));
    for (const byte of bytes) {
      if (byte < 248) output.push(BASE62[byte % 62]!);
      if (output.length === length) break;
    }
  }
  return output.join("");
}

export function randomToken(bytes = 32): string {
  const value = crypto.getRandomValues(new Uint8Array(bytes));
  return base64Url(value);
}

export function base64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return base64Url(new Uint8Array(digest));
}

export async function hmacSha256(secret: string, value: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const digest = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value));
  return base64Url(new Uint8Array(digest));
}

export function isLifetimeDays(value: number): value is LifetimeDays {
  return (ALL_LIFETIMES as readonly number[]).includes(value);
}

export function accessClassForLifetime(days: LifetimeDays): AccessClass {
  return (INVITE_LIFETIMES as readonly number[]).includes(days) ? "invite" : "public";
}

export function nextReputationCheck(days: LifetimeDays, now: Date): string | null {
  if (days === 1) return null;
  const hours = days >= 90 ? 24 : 72;
  return new Date(now.getTime() + hours * 3_600_000).toISOString();
}

export function logicalExpiry(days: LifetimeDays, now: Date): string {
  return new Date(now.getTime() + days * 86_400_000).toISOString();
}

export function expiryFromOrigin(days: LifetimeDays, createdAt: string): string {
  return new Date(new Date(createdAt).getTime() + days * 86_400_000).toISOString();
}

export function retentionDeadline(from: Date, days = 30): string {
  return new Date(from.getTime() + days * 86_400_000).toISOString();
}

export function kvRetentionSeconds(expiresAt: string, now: Date): number {
  const logicalSeconds = Math.ceil((new Date(expiresAt).getTime() - now.getTime()) / 1000);
  return Math.max(60, logicalSeconds + 30 * 86_400);
}

export function validateDestination(raw: string, shortHost = "shady.link"): { ok: true; url: string } | { ok: false; error: string } {
  if (raw.length > 4096) return { ok: false, error: "Destination is too long." };
  let parsed: URL;
  try { parsed = new URL(raw); } catch { return { ok: false, error: "Enter a complete URL." }; }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return { ok: false, error: "Only HTTP and HTTPS destinations are supported." };
  if (parsed.username || parsed.password) return { ok: false, error: "URLs containing embedded credentials are not accepted." };
  const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || host === shortHost || host.endsWith(`.${shortHost}`)) return { ok: false, error: "The shortener cannot redirect to itself." };
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) return { ok: false, error: "Local destinations are not accepted." };
  if (isNonGlobalIpLiteral(host)) return { ok: false, error: "Only global-unicast address literals are accepted." };
  parsed.hash = "";
  return { ok: true, url: parsed.href };
}

function isNonGlobalIpLiteral(host: string): boolean {
  const value = host.replace(/^\[|\]$/g, "");
  if (!ipaddr.isValid(value)) return false;
  return ipaddr.process(value).range() !== "unicast";
}

export function json(data: unknown, status = 200, headers: HeadersInit = {}): Response {
  return new Response(JSON.stringify(data), { status, headers: { ...SECURITY_HEADERS, "content-type": "application/json; charset=utf-8", ...headers } });
}

export const SECURITY_HEADERS: HeadersInit = {
  "cache-control": "no-store",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  "cross-origin-resource-policy": "same-origin",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
};
