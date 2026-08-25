import { describe, expect, it } from "vitest";
import { accessClassForLifetime, CODE_PATTERN, isLifetimeDays, kvRetentionSeconds, nextReputationCheck, sha256, terminalDenyKey, validateDestination } from "@shady/shared";

describe("destination policy", () => {
  it("normalizes public HTTP destinations and removes fragments", () => {
    expect(validateDestination("https://Example.com/a?x=1#private")).toEqual({ ok: true, url: "https://example.com/a?x=1" });
  });

  it.each([
    "javascript:alert(1)",
    "https://user:password@example.com/",
    "http://localhost/admin",
    "http://127.0.0.1/admin",
    "http://10.2.3.4/",
    "http://192.168.1.10/",
    "http://[::1]/",
    "http://[::ffff:127.0.0.1]/",
    "http://[ff02::1]/",
    "http://100.64.0.1/",
    "http://224.0.0.1/",
    "http://255.255.255.255/",
    "https://shady.link/loop",
    "https://make.shady.link/loop",
  ])("rejects %s", (value) => expect(validateDestination(value).ok).toBe(false));

  it.each([
    "https://8.8.8.8/",
    "https://[2001:4860:4860::8888]/",
  ])("accepts global-unicast literal %s", (value) => expect(validateDestination(value).ok).toBe(true));
});

describe("lifetime policy", () => {
  it("separates public and invite-only lifetimes", () => {
    expect(accessClassForLifetime(30)).toBe("public");
    expect(accessClassForLifetime(90)).toBe("invite");
    expect(accessClassForLifetime(180)).toBe("invite");
    expect(isLifetimeDays(365)).toBe(false);
  });

  it("schedules more frequent rechecks for longer links", () => {
    const now = new Date("2026-08-23T00:00:00Z");
    expect(nextReputationCheck(1, now)).toBeNull();
    expect(nextReputationCheck(30, now)).toBe("2026-08-26T00:00:00.000Z");
    expect(nextReputationCheck(90, now)).toBe("2026-08-24T00:00:00.000Z");
  });

  it("retains redirect records for a 30-day tombstone period", () => {
    const now = new Date("2026-08-23T00:00:00Z");
    expect(kvRetentionSeconds("2026-08-24T00:00:00Z", now)).toBe(31 * 86_400);
  });
});

it("uses fixed-format opaque codes and stable token hashes", async () => {
  expect(CODE_PATTERN.test("aB39zQ1x")).toBe(true);
  expect(CODE_PATTERN.test("too-short")).toBe(false);
  expect(terminalDenyKey("aB39zQ1x")).toBe("deny:aB39zQ1x");
  expect(await sha256("management-secret")).toBe(await sha256("management-secret"));
});
