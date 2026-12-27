import { describe, expect, it } from "vitest";
import { formatOpenPorts } from "../src/tools/dashboard/index.js";
import { getToolByName } from "../src/tools/registry.js";
import { explainOwnership, ownershipMessage } from "../src/tools/ownership.js";

describe("schema", () => {
  it("rejects a comma-separated severity string", () => {
    const tool = getToolByName("get_vulnerabilities");
    expect(tool).toBeDefined();
    expect(tool!.schema.safeParse({ severity: "4,5" }).success).toBe(false);
    expect(tool!.schema.safeParse({ severity: [4, 5], status: [0] }).success).toBe(true);
  });

  it("rejects a comma-separated asset string", () => {
    const tool = getToolByName("check_asset_type");
    expect(tool!.schema.safeParse({ assets: "a.com,b.com" }).success).toBe(false);
    expect(tool!.schema.safeParse({ assets: ["a.com", "b.com"] }).success).toBe(true);
  });

  it("allows a risk score request with no filter", () => {
    const tool = getToolByName("get_asset_risk_score");
    expect(tool!.schema.safeParse({}).success).toBe(true);
    expect(tool!.schema.safeParse({ assets: "alpha.example.test" }).success).toBe(false);
  });
});

describe("formatOpenPorts", () => {
  it("does not print an undefined port", () => {
    const text = formatOpenPorts([{ count: 3 } as never]);
    expect(text).toBe("No open ports found.");
    expect(text).not.toContain("undefined");
  });

  it("prints the port number the API returns", () => {
    const text = formatOpenPorts([{ port: 443, count: 2 }]);
    expect(text).toContain("Port 443");
  });
});

describe("explainOwnership", () => {
  it("maps the API sentences", () => {
    expect(explainOwnership("Looks like you already have some assets.")).toBe("owned_by_you");
    expect(explainOwnership("Looks like some assets already added by other users.")).toBe("owned_by_other");
    expect(explainOwnership("Assets are available for addition.")).toBe("available");
    expect(ownershipMessage("owned_by_you")).toBe("You already own these assets.");
    expect(ownershipMessage("owned_by_other")).toBe("Another account owns these assets.");
  });
});
