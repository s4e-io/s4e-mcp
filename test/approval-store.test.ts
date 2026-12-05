import { afterEach, describe, expect, it } from "vitest";
import {
  MAX_PENDING_PER_TOKEN,
  clearApprovalStore,
  createPending,
  pendingCountForToken,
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

  it("consumes on tool mismatch and token mismatch", () => {
    const idTool = createPending("add_assets", "tok1", { assets: ["a"] });
    expect(takePending(idTool, "delete_assets", "tok1")).toEqual({ error: "mismatch" });
    expect(takePending(idTool, "add_assets", "tok1")).toEqual({ error: "unknown" });

    const idToken = createPending("add_assets", "tok1", { assets: ["b"] });
    expect(takePending(idToken, "add_assets", "tok2")).toEqual({ error: "mismatch" });
    expect(takePending(idToken, "add_assets", "tok1")).toEqual({ error: "unknown" });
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
});
