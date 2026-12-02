// @vitest-environment node
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createMockServer, mockState } from "./server.mjs";

let server;
let base;
const me = () => fetch(`${base}/api/auth/me`).then((r) => r.json());
const post = (path, body, token) =>
  fetch(`${base}${path}`, { method: "POST", headers: { "content-type": "application/json", ...(token ? { "x-csrf-token": token } : {}) }, body: JSON.stringify(body) });

beforeAll(async () => {
  server = createMockServer({ role: "analyst" });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  base = `http://127.0.0.1:${server.address().port}`;
});
afterAll(() => new Promise((r) => server.close(r)));

describe("mock API", () => {
  it("derives /me permissions from the role", async () => {
    const m = await me();
    expect(m.roles).toEqual(["analyst"]);
    expect(m.permissions).toContain("alerts:write");
    expect(m.permissions).not.toContain("channels:write");
    expect(m.csrf_token).toBeTruthy();
  });

  it("rejects unsafe requests without the CSRF token and forbids missing permissions", async () => {
    const { csrf_token } = await me();
    const noToken = await post("/api/v1/channels", { type: "email", name: "x", config: { recipients: ["a@example.com"] } });
    expect(noToken.status).toBe(403);
    expect((await noToken.json()).error.code).toBe("csrf_failed");
    const forbidden = await post("/api/v1/channels", { type: "email", name: "x", config: { recipients: ["a@example.com"] } }, csrf_token);
    expect(forbidden.status).toBe(403);
    expect((await forbidden.json()).error.code).toBe("forbidden");
  });

  it("paginates with opaque cursors and repeatable status filters", async () => {
    const p1 = await fetch(`${base}/api/v1/alerts?limit=5&status=new&status=acknowledged`).then((r) => r.json());
    expect(p1.items).toHaveLength(5);
    expect(p1.items.every((a) => ["new", "acknowledged"].includes(a.status))).toBe(true);
    const p2 = await fetch(`${base}/api/v1/alerts?limit=5&status=new&status=acknowledged&cursor=${p1.next_cursor}`).then((r) => r.json());
    expect(p2.items[0].id).not.toBe(p1.items[0].id);
    const bad = await fetch(`${base}/api/v1/alerts?cursor=%%%`);
    expect(bad.status).toBe(422);
  });

  it("returns 409 with current_version on a stale rule update", async () => {
    const { csrf_token } = await me();
    const [rule] = await fetch(`${base}/api/v1/rules`).then((r) => r.json());
    const { id, created_at: _c, updated_at: _u, ...body } = rule;
    const res = await fetch(`${base}/api/v1/rules/${id}`, { method: "PUT", headers: { "content-type": "application/json", "x-csrf-token": csrf_token }, body: JSON.stringify({ ...body, version: rule.version - 1 || 99 }) });
    expect(res.status).toBe(409);
    expect((await res.json()).error.details).toEqual({ current_version: rule.version });
  });

  it("masks emails for viewers and enforces use_reset on the exposure workflow", async () => {
    mockState.role = "viewer";
    const page = await fetch(`${base}/api/v1/exposures?limit=3`).then((r) => r.json());
    expect(page.items.every((e) => e.email === e.email_masked && e.email.includes("***"))).toBe(true);
    mockState.role = "analyst";
    const { csrf_token } = await me();
    const triaged = (await fetch(`${base}/api/v1/exposures?status=triaged&limit=1`).then((r) => r.json())).items[0];
    const res = await post(`/api/v1/exposures/${triaged.id}/transition`, { to: "reset_requested" }, csrf_token);
    expect(res.status).toBe(409);
    expect((await res.json()).error.code).toBe("use_reset");
  });
});
