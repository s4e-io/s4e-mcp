import { describe, expect, it } from "vitest";
import { matchAssets, resolveAsset, type AssetCatalog, type AssetRef } from "../src/core/resolve.js";

function asset(id: number, name: string, type = "domain"): AssetRef {
  return { id, name, type };
}

const catalog: AssetRef[] = [
  asset(795997, "vertil.s4e.link"),
  asset(11, "asdf.com"),
  asset(12, "asdf.net"),
  asset(20, "Example.COM"),
  asset(21, "www.resources.s4e.io", "subdomain"),
];

describe("matchAssets", () => {
  it("matches a numeric id", () => {
    expect(matchAssets("795997", catalog)).toEqual({
      kind: "exact",
      asset: asset(795997, "vertil.s4e.link"),
    });
  });

  it("matches an exact name", () => {
    expect(matchAssets("asdf.com", catalog).kind).toBe("exact");
  });

  it("treats a www prefix as the same asset", () => {
    const result = matchAssets("resources.s4e.io", catalog);
    expect(result.kind).toBe("exact");
    if (result.kind === "exact") expect(result.asset.id).toBe(21);
  });

  it("strips scheme and a trailing slash", () => {
    const result = matchAssets("https://example.com/", catalog);
    expect(result.kind).toBe("exact");
    if (result.kind === "exact") expect(result.asset.id).toBe(20);
  });

  it("matches case-insensitively after normalize", () => {
    const result = matchAssets("example.com", catalog);
    expect(result.kind).toBe("exact");
    if (result.kind === "exact") expect(result.asset.name).toBe("Example.COM");
  });

  it("returns a typo as similar, not exact", () => {
    const result = matchAssets("vertle.s4e.link", catalog);
    expect(result.kind).toBe("similar");
    if (result.kind === "similar") {
      expect(result.candidates.map((item) => item.id)).toContain(795997);
    }
  });

  it("returns both candidates for a shared label and does not pick one", () => {
    const result = matchAssets("asdf", catalog);
    expect(result.kind).toBe("similar");
    if (result.kind === "similar") {
      expect(result.candidates.map((item) => item.name).sort()).toEqual(["asdf.com", "asdf.net"]);
    }
  });

  it("does not treat a shared parent domain as a match", () => {
    const fleet: AssetRef[] = [
      asset(1, "vestel.s4e.link"),
      asset(2, "test.s4e.link"),
      asset(3, "harbor.s4e.link"),
      asset(4, "static.s4e.io"),
      asset(5, "api.s4e.io"),
      asset(795997, "vertil.s4e.link"),
    ];
    const exact = matchAssets("https://www.vertil.s4e.link/", fleet);
    expect(exact).toEqual({ kind: "exact", asset: asset(795997, "vertil.s4e.link") });

    const typo = matchAssets("vertle.s4e.link", fleet);
    expect(typo.kind).toBe("similar");
    if (typo.kind === "similar") {
      expect(typo.candidates.map((item) => item.name)).toEqual(["vertil.s4e.link"]);
    }
  });

  it("returns not_found when nothing is close", () => {
    expect(matchAssets("qqq-no-such-host.invalid", catalog)).toEqual({ kind: "not_found" });
  });

  it("returns not_found for a missing id", () => {
    expect(matchAssets("404", catalog)).toEqual({ kind: "not_found" });
  });

  it("rejects an empty query", () => {
    expect(matchAssets("   ", catalog).kind).toBe("invalid_input");
  });

  it("finds one exact name inside a 512 asset catalog", () => {
    const many: AssetRef[] = Array.from({ length: 511 }, (_, index) =>
      asset(index + 1, `host-${index}.example`)
    );
    many.push(asset(9000, "needle.example"));
    const result = matchAssets("needle.example", many);
    expect(result).toEqual({ kind: "exact", asset: asset(9000, "needle.example") });
    expect(many).toHaveLength(512);
  });
});

describe("resolveAsset", () => {
  it("reports a forbidden catalog instead of an empty list", async () => {
    const source: AssetCatalog = {
      async list() {
        return { forbidden: true, assets: [] };
      },
    };
    const result = await resolveAsset(source, "vertil.s4e.link");
    expect(result.kind).toBe("forbidden");
  });

  it("treats a deleted id as not_found", async () => {
    const source: AssetCatalog = {
      async list() {
        return { assets: catalog };
      },
      async getById() {
        return null;
      },
    };
    expect(await resolveAsset(source, "795997")).toEqual({ kind: "not_found" });
  });
});
