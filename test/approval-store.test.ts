import { afterEach, describe, expect, it } from "vitest";
import {
  DEFAULT_APPROVAL_GLOBAL_CAP,
  MAX_PENDING_PER_TOKEN,
  clearApprovalStore,
  createPending,
  pendingCountForToken,
  pendingCountGlobal,
  resetApprovalNow,
  setApprovalNow,
  takePending,
} from "../src/tools/approval-store.js";

afterEach(() => {
  clearApprovalStore();
  resetApprovalNow();
  delete process.env.MCP_APPROVAL_TTL_MS;
});

describe("approval-store", () => {
  it("creates and takes a pending approval once", () => {
    const id = createPending("add_assets", "tok1", { assets: ["a.test"] });
    const first = takePending(id, "add_assets", "tok1");
    expect(first).toEqual({ params: { assets: ["a.test"] } });
    expect(takePending(id, "add_assets", "tok1")).toEqual({ error: "unknown" });
  });

  it("returns expired when the clock advances past TTL", () => {
    process.env.MCP_APPROVAL_TTL_MS = "1000";
    let now = 1_000_000;
    setApprovalNow(() => now);
    const id = createPending("add_assets", "tok1", { assets: ["a.test"] });
    now += 1001;
    expect(takePending(id, "add_assets", "tok1")).toEqual({ error: "expired" });
  });

  it("does not consume on tool or token mismatch so the owner can still take", () => {
    const idTool = createPending("add_assets", "tok1", { assets: ["a"] });
    expect(takePending(idTool, "delete_assets", "tok1")).toEqual({ error: "mismatch" });
    expect(takePending(idTool, "add_assets", "tok1")).toEqual({ params: { assets: ["a"] } });

    const idToken = createPending("add_assets", "tok1", { assets: ["b"] });
    expect(takePending(idToken, "add_assets", "tok2")).toEqual({ error: "mismatch" });
    expect(takePending(idToken, "add_assets", "tok1")).toEqual({ params: { assets: ["b"] } });
  });

  it("keeps at most 20 pending approvals per tokenHash", () => {
    const tokenHash = "cap-token";
    const ids: string[] = [];
    for (let i = 0; i < MAX_PENDING_PER_TOKEN + 5; i++) {
      ids.push(createPending("add_assets", tokenHash, { i }));
    }
    expect(pendingCountForToken(tokenHash)).toBe(MAX_PENDING_PER_TOKEN);
    expect(takePending(ids[0]!, "add_assets", tokenHash)).toEqual({ error: "unknown" });
    expect(takePending(ids[5]!, "add_assets", tokenHash)).toEqual({ params: { i: 5 } });
  });

  it("keeps at most the global pending cap", () => {
    let now = 10_000_000;
    setApprovalNow(() => now);
    const ids: string[] = [];
    for (let i = 0; i < DEFAULT_APPROVAL_GLOBAL_CAP + 3; i++) {
      now += 1;
      // Distinct token hashes so the per-token cap does not apply first.
      ids.push(createPending("add_assets", `tok-${i}`, { i }));
    }
    expect(pendingCountGlobal()).toBe(DEFAULT_APPROVAL_GLOBAL_CAP);
    expect(takePending(ids[0]!, "add_assets", "tok-0")).toEqual({ error: "unknown" });
    expect(
      takePending(
        ids[3]!,
        "add_assets",
        `tok-3`
      )
    ).toEqual({ params: { i: 3 } });
  });
});
