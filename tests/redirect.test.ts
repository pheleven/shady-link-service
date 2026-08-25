import { describe, expect, it } from "vitest";
import { handleRedirect, type RedirectEnv } from "../workers/redirect/src/index";
import { terminalDenyKey, type RedirectRecord } from "@shady/shared";

function envWith(record: RedirectRecord | null, terminalDeny = false): RedirectEnv {
  return {
    LINKS: {
      get: async (key: string) => key === terminalDenyKey("aB39zQ1x")
        ? (terminalDeny ? "revoked" : null)
        : record,
    } as unknown as KVNamespace,
    PERSONAL_SITE_URL: "https://www.shady.link/",
  };
}

describe("redirect worker", () => {
  it("redirects only active, unexpired records", async () => {
    const response = await handleRedirect(new Request("https://shady.link/aB39zQ1x"), envWith({ destination: "https://example.com/path", expiresAt: "2026-09-01T00:00:00Z", status: "active" }), new Date("2026-08-23T00:00:00Z"));
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe("https://example.com/path");
    expect(response.headers.get("cache-control")).toBe("no-store");
  });

  it("returns gone for expired or revoked records", async () => {
    const response = await handleRedirect(new Request("https://shady.link/aB39zQ1x"), envWith({ destination: "https://example.com", expiresAt: "2026-08-22T00:00:00Z", status: "active" }), new Date("2026-08-23T00:00:00Z"));
    expect(response.status).toBe(410);
  });

  it("treats the terminal deny key as authoritative over a stale active record", async () => {
    const response = await handleRedirect(
      new Request("https://shady.link/aB39zQ1x"),
      envWith({ destination: "https://example.com", expiresAt: "2026-09-01T00:00:00Z", status: "active" }, true),
      new Date("2026-08-23T00:00:00Z"),
    );
    expect(response.status).toBe(410);
    expect(response.headers.get("location")).toBeNull();
  });

  it("blocks matched destinations with qualified Google attribution", async () => {
    const response = await handleRedirect(new Request("https://shady.link/aB39zQ1x"), envWith({ expiresAt: "2026-09-01T00:00:00Z", status: "blocked_reputation", threatTypes: ["SOCIAL_ENGINEERING"] }));
    expect(response.status).toBe(451);
    const body = await response.text();
    expect(body).toContain("Potentially harmful");
    expect(body).toContain("Advisory provided by");
    expect(body).not.toContain("bad.example");
  });

  it("does not resolve malformed paths or non-read methods", async () => {
    expect((await handleRedirect(new Request("https://shady.link/not/one"), envWith(null))).status).toBe(404);
    expect((await handleRedirect(new Request("https://shady.link/aB39zQ1x", { method: "POST" }), envWith(null))).status).toBe(405);
  });

  it("applies the common header baseline to the root redirect", async () => {
    const response = await handleRedirect(new Request("https://shady.link/"), envWith(null));
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe("https://www.shady.link/");
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("x-content-type-options")).toBe("nosniff");
  });
});
