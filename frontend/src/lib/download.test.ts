import { afterEach, describe, expect, it, vi } from "vitest";
import { createApiClient } from "./api";
import { downloadFile, filenameFromDisposition } from "./download";

describe("filenameFromDisposition", () => {
  it("reads a quoted filename", () => {
    expect(filenameFromDisposition('attachment; filename="report-2026.pdf"', "x")).toBe("report-2026.pdf");
  });
  it("prefers RFC 5987 filename*", () => {
    expect(filenameFromDisposition("attachment; filename=a.csv; filename*=UTF-8''r%C3%A9sum%C3%A9.csv", "x")).toBe(
      "résumé.csv",
    );
  });
  it("strips path components and control characters", () => {
    expect(filenameFromDisposition('attachment; filename="../../etc/pa\u0000sswd"', "x")).toBe("passwd");
  });
  it("falls back when the header is missing or empty", () => {
    expect(filenameFromDisposition(null, "iocs.csv")).toBe("iocs.csv");
    expect(filenameFromDisposition('attachment; filename=""', "iocs.csv")).toBe("iocs.csv");
  });
});

describe("downloadFile", () => {
  afterEach(() => vi.restoreAllMocks());

  it("fetches with credentials, saves the blob under the server filename and revokes the URL", async () => {
    const fetchImpl = vi.fn(
      async () =>
        new Response("a,b\n1,2\n", {
          status: 200,
          headers: { "content-type": "text/csv", "content-disposition": 'attachment; filename="iocs.csv"' },
        }),
    );
    const client = createApiClient({ fetch: fetchImpl as unknown as typeof fetch, redirect: vi.fn(), currentPath: () => "/iocs" });
    const create = vi.fn(() => "blob:mock");
    const revoke = vi.fn();
    Object.assign(URL, { createObjectURL: create, revokeObjectURL: revoke });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});

    const name = await downloadFile(client, "/iocs/export", { format: "csv", type: "domain" }, "export.bin");

    expect(name).toBe("iocs.csv");
    expect(fetchImpl).toHaveBeenCalledWith(
      "/api/v1/iocs/export?format=csv&type=domain",
      expect.objectContaining({ credentials: "same-origin", method: "GET" }),
    );
    expect(create).toHaveBeenCalledTimes(1);
    expect(click).toHaveBeenCalledTimes(1);
    const anchor = click.mock.contexts[0] as HTMLAnchorElement;
    expect(anchor.download).toBe("iocs.csv");
    expect(anchor.rel).toBe("noopener");
    await new Promise((r) => setTimeout(r, 0));
    expect(revoke).toHaveBeenCalledWith("blob:mock");
  });

  it("propagates API errors (e.g. 429 on export) instead of saving an error page", async () => {
    const fetchImpl = vi.fn(
      async () =>
        new Response(JSON.stringify({ error: { code: "rate_limited", message: "slow", request_id: "r" } }), {
          status: 429,
          headers: { "content-type": "application/json", "retry-after": "60" },
        }),
    );
    const client = createApiClient({ fetch: fetchImpl as unknown as typeof fetch, redirect: vi.fn(), currentPath: () => "/" });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    await expect(downloadFile(client, "/iocs/export", { format: "stix" }, "x.json")).rejects.toMatchObject({
      status: 429,
      retryAfter: 60,
    });
    expect(click).not.toHaveBeenCalled();
  });
});
