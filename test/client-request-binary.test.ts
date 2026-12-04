import { afterEach, describe, expect, it, vi } from "vitest";
import { S4EClient } from "../src/core/client.js";

const originalFetch = globalThis.fetch;

afterEach(() => {
  vi.restoreAllMocks();
  globalThis.fetch = originalFetch;
});

describe("S4EClient.requestBinary", () => {
  it("returns an error response for non-2xx html payloads", async () => {
    globalThis.fetch = vi.fn(async () =>
      new Response("<html><body>Bad gateway</body></html>", {
        status: 502,
        statusText: "Bad Gateway",
        headers: { "content-type": "text/html; charset=utf-8" },
      })
    ) as unknown as typeof fetch;

    const client = new S4EClient({ apiUrl: "https://api.example.test", token: "token" });
    const result = await client.requestBinary("/report/export", { output_type: "pdf" });

    expect(result.kind).toBe("json");
    if (result.kind !== "json") return;
    expect(result.response.success).toBe(false);
    expect(result.response.message).toContain("Bad gateway");
  });

  it("returns binary metadata for a valid pdf response", async () => {
    const pdfBytes = new Uint8Array([0x25, 0x50, 0x44, 0x46]); // %PDF
    globalThis.fetch = vi.fn(async () =>
      new Response(pdfBytes, {
        status: 200,
        headers: {
          "content-type": "application/pdf",
          "content-disposition": 'attachment; filename="scan-report.pdf"',
        },
      })
    ) as unknown as typeof fetch;

    const client = new S4EClient({ apiUrl: "https://api.example.test", token: "token" });
    const result = await client.requestBinary("/report/export", { output_type: "pdf" });

    expect(result.kind).toBe("binary");
    if (result.kind !== "binary") return;
    expect(result.contentType).toBe("application/pdf");
    expect(result.filename).toBe("scan-report.pdf");
    expect(result.bytes).toEqual(pdfBytes);
  });
});
