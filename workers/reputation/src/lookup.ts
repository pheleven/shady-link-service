import type { ReputationResult } from "@shady/shared";

export async function lookupWebRisk(destination: string, apiKey: string, fetcher: typeof fetch = fetch, timeoutMs = 8_000): Promise<ReputationResult> {
  if (!apiKey) throw new Error("Web Risk is not configured");
  const endpoint = new URL("https://webrisk.googleapis.com/v1/uris:search");
  for (const threat of ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"]) endpoint.searchParams.append("threatTypes", threat);
  endpoint.searchParams.set("uri", destination);
  endpoint.searchParams.set("key", apiKey);

  const response = await fetcher(endpoint, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(timeoutMs) });
  if (!response.ok) throw new Error(`Web Risk lookup failed with ${response.status}`);
  const body = await response.json<{ threat?: { threatTypes?: string[]; expireTime?: string } }>();
  const threatTypes = body.threat?.threatTypes ?? [];
  return {
    provider: "google-web-risk",
    status: threatTypes.length ? "matched" : "no_match",
    threatTypes,
    checkedAt: new Date().toISOString(),
    validUntil: body.threat?.expireTime ?? null,
  };
}
