import { describe, expect, it, vi } from "vitest";
import { lookupWebRisk } from "../workers/reputation/src/lookup";
import { checkDestination } from "../workers/creator/src/reputation";
import { readJsonObject, verifyTurnstile } from "../workers/creator/src/security";
import type { CreatorEnv } from "../workers/creator/src/types";

describe("Web Risk adapter", () => {
  it("returns no_match for an empty provider result", async () => {
    const fetcher = vi.fn(async () => Response.json({}));
    const result = await lookupWebRisk("https://example.com", "secret", fetcher as unknown as typeof fetch);
    expect(result.status).toBe("no_match");
    const called = new URL(String((fetcher.mock.calls as unknown[][])[0]![0]));
    expect(called.searchParams.get("uri")).toBe("https://example.com");
    expect(called.searchParams.getAll("threatTypes")).toEqual(["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"]);
  });

  it("preserves match types and provider expiry", async () => {
    const fetcher = vi.fn(async () => Response.json({ threat: { threatTypes: ["MALWARE"], expireTime: "2026-08-24T00:00:00Z" } }));
    const result = await lookupWebRisk("https://bad.example", "secret", fetcher as unknown as typeof fetch);
    expect(result).toMatchObject({ status: "matched", threatTypes: ["MALWARE"], validUntil: "2026-08-24T00:00:00Z" });
  });

  it("fails closed on provider errors", async () => {
    const fetcher = vi.fn(async () => new Response(null, { status: 503 }));
    await expect(lookupWebRisk("https://example.com", "secret", fetcher as unknown as typeof fetch)).rejects.toThrow("503");
  });
});

it("permits reputation bypass only in explicitly local mode", async () => {
  const remote = vi.fn(async () => { throw new Error("must not be called"); });
  const env = { ENVIRONMENT: "local", LOCAL_REPUTATION_BYPASS: "true", REPUTATION: { check: remote } } as unknown as CreatorEnv;
  expect((await checkDestination(env, "https://example.com", new Request("http://localhost/api/links"))).status).toBe("no_match");
  expect(remote).not.toHaveBeenCalled();
  await expect(checkDestination(env, "https://example.com", new Request("https://make.shady.link/api/links"))).rejects.toThrow();
  await expect(checkDestination(env, "https://example.com")).rejects.toThrow();
  env.ENVIRONMENT = "production";
  await expect(checkDestination(env, "https://example.com")).rejects.toThrow();
});

it("bounds Web Risk requests with an abort signal", async () => {
  const fetcher = vi.fn((_input: RequestInfo | URL, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
    init?.signal?.addEventListener("abort", () => reject(init.signal?.reason), { once: true });
  }));
  await expect(lookupWebRisk("https://example.com", "secret", fetcher as typeof fetch, 1)).rejects.toThrow();
  expect((fetcher.mock.calls[0]?.[1] as RequestInit).signal).toBeInstanceOf(AbortSignal);
});

it("permits Turnstile bypass only in explicitly local mode on localhost", async () => {
  const env = { ENVIRONMENT: "local", LOCAL_TURNSTILE_BYPASS: "true" } as unknown as CreatorEnv;
  expect(await verifyTurnstile(new Request("http://localhost/api/links"), env, "", "create_link")).toBe(true);
  env.ENVIRONMENT = "production";
  expect(await verifyTurnstile(new Request("http://localhost/api/links"), env, "", "create_link")).toBe(false);
  env.ENVIRONMENT = "local";
  expect(await verifyTurnstile(new Request("https://make.shady.link/api/links"), env, "", "create_link")).toBe(false);
});

describe("Turnstile verification", () => {
  const env = {
    ENVIRONMENT: "production",
    TURNSTILE_SECRET: "secret",
    TURNSTILE_EXPECTED_HOSTNAME: "make.shady.link",
  } as CreatorEnv;
  const request = new Request("https://make.shady.link/api/links", { headers: { "CF-Connecting-IP": "192.0.2.1" } });

  it("requires an exact hostname and action", async () => {
    const valid = vi.fn(async () => Response.json({ success: true, hostname: "make.shady.link", action: "create_link" }));
    expect(await verifyTurnstile(request, env, "token", "create_link", valid as unknown as typeof fetch)).toBe(true);
    const body = new URLSearchParams(String((valid.mock.calls as unknown[][])[0]![1] && ((valid.mock.calls as unknown[][])[0]![1] as RequestInit).body));
    expect(body.get("remoteip")).toBe("192.0.2.1");
    expect(body.get("idempotency_key")).toMatch(/^[0-9a-f-]{36}$/);

    const wrongHost = vi.fn(async () => Response.json({ success: true, hostname: "attacker.example", action: "create_link" }));
    expect(await verifyTurnstile(request, env, "token", "create_link", wrongHost as unknown as typeof fetch)).toBe(false);
    const wrongAction = vi.fn(async () => Response.json({ success: true, hostname: "make.shady.link", action: "report_link" }));
    expect(await verifyTurnstile(request, env, "token", "create_link", wrongAction as unknown as typeof fetch)).toBe(false);
  });

  it("fails closed on provider and token errors", async () => {
    expect(await verifyTurnstile(request, env, "x".repeat(2049), "create_link", vi.fn() as unknown as typeof fetch)).toBe(false);
    expect(await verifyTurnstile(request, env, "token", "create_link", vi.fn(async () => new Response(null, { status: 503 })) as unknown as typeof fetch)).toBe(false);
    expect(await verifyTurnstile(request, env, "token", "create_link", vi.fn(async () => { throw new Error("timeout"); }) as unknown as typeof fetch)).toBe(false);
  });
});

describe("bounded JSON parsing", () => {
  const request = (body: string, contentType = "application/json") => new Request("https://make.shady.link/api/test", {
    method: "POST",
    headers: { "content-type": contentType },
    body,
  });

  it("accepts only a JSON object with allowlisted fields", async () => {
    await expect(readJsonObject(request('{"allowed":true}'), ["allowed"])).resolves.toEqual({ allowed: true });
    await expect(readJsonObject(request('{"allowed":true,"extra":1}'), ["allowed"])).rejects.toThrow("unsupported fields");
    await expect(readJsonObject(request("null"), ["allowed"])).rejects.toThrow("JSON object");
    await expect(readJsonObject(request("[]"), ["allowed"])).rejects.toThrow("JSON object");
  });

  it("enforces the byte limit even without a Content-Length header", async () => {
    const streamed = request(`{"allowed":"${"é".repeat(20)}"}`);
    expect(streamed.headers.has("content-length")).toBe(false);
    await expect(readJsonObject(streamed, ["allowed"], 32)).rejects.toThrow("too large");
    await expect(readJsonObject(request("{}", "text/plain"), [], 32)).rejects.toThrow("Content-Type");
  });
});
