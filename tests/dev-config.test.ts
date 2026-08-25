import { describe, expect, it } from "vitest";
import manifest from "../package.json" with { type: "json" };

describe("documented local creator workflow", () => {
  it("preserves localhost as the Worker request host", () => {
    expect(manifest.scripts["dev:creator"]).toContain("--local-upstream localhost");
  });
});
