import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, buildQuery, createApiClient, parseRetryAfter } from "./api";

type Call = { url: string; init: RequestInit };

function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

function setup(responses: Array<Response | ((call: Call) => Response)>) {
  const calls: Call[] = [];
  const queue = [...responses];
  const fetchImpl = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const call = { url: String(input), init };
    calls.push(call);
    const next = queue.shift();
    if (!next) throw new Error(`unexpected fetch ${call.url}`);
    return typeof next === "function" ? next(call) : next;
  });
  const redirect = vi.fn();
  const client = createApiClient({
    fetch: fetchImpl as unknown as typeof fetch,
    redirect,
    currentPath: () => "/alerts?status=new&severity=high",
  });
  return { client, calls, redirect, fetchImpl };
}

function header(call: Call | undefined, name: string): string | null {
  return new Headers(call?.init.headers).get(name);
}

const ME = { csrf_token: "tok-from-me", user: { id: "u1" }, roles: ["analyst"], permissions: [] };

describe("buildQuery", () => {
  it("repeats arrays, drops empty values and serialises booleans", () => {
    expect(
      buildQuery({ status: ["new", "acknowledged"], q: "", severity: undefined, kev: true, min_cvss: 7, x: null }),
    ).toBe("?status=new&status=acknowledged&kev=true&min_cvss=7");
  });

  it("returns an empty string when nothing is set", () => {
    expect(buildQuery({ a: undefined, b: [] })).toBe("");
  });
});

describe("parseRetryAfter", () => {
  it("parses delta-seconds", () => {
    expect(parseRetryAfter("30")).toBe(30);
  });
  it("parses an HTTP date relative to now", () => {
    const now = Date.parse("2026-01-01T00:00:00Z");
    expect(parseRetryAfter("Thu, 01 Jan 2026 00:00:45 GMT", now)).toBe(45);
  });
  it("returns null for missing or garbage values", () => {
    expect(parseRetryAfter(null)).toBeNull();
    expect(parseRetryAfter("soon")).toBeNull();
  });
});

describe("api client", () => {
  let env: ReturnType<typeof setup>;

  describe("safe requests", () => {
    beforeEach(() => {
      env = setup([jsonResponse(200, { items: [], next_cursor: null })]);
    });

    it("prefixes /api/v1, sends same-origin credentials and no CSRF header", async () => {
      const page = await env.client.get("/alerts", { status: ["new"] });
      expect(page).toEqual({ items: [], next_cursor: null });
      const call = env.calls[0];
      expect(call?.url).toBe("/api/v1/alerts?status=new");
      expect(call?.init.credentials).toBe("same-origin");
      expect(call?.init.method).toBe("GET");
      expect(header(call, "X-CSRF-Token")).toBeNull();
      expect(header(call, "Accept")).toBe("application/json");
    });
  });

  it("leaves /api/auth paths unprefixed", async () => {
    env = setup([jsonResponse(200, ME)]);
    await env.client.get("/api/auth/me");
    expect(env.calls[0]?.url).toBe("/api/auth/me");
  });

  it("sends X-CSRF-Token and a JSON body on unsafe methods", async () => {
    env = setup([jsonResponse(200, { ok: true })]);
    env.client.setCsrfToken("tok-1");
    await env.client.post("/alerts/a1/transition", { to: "acknowledged" });
    const call = env.calls[0];
    expect(call?.init.method).toBe("POST");
    expect(header(call, "X-CSRF-Token")).toBe("tok-1");
    expect(header(call, "Content-Type")).toBe("application/json");
    expect(call?.init.body).toBe(JSON.stringify({ to: "acknowledged" }));
    expect(call?.init.credentials).toBe("same-origin");
  });

  it.each(["put", "patch", "del"] as const)("%s also carries the CSRF token", async (m) => {
    env = setup([jsonResponse(200, {})]);
    env.client.setCsrfToken("tok-2");
    if (m === "del") await env.client.del("/rules/r1");
    else await env.client[m]("/rules/r1", { a: 1 });
    expect(header(env.calls[0], "X-CSRF-Token")).toBe("tok-2");
  });

  it("fetches /api/auth/me for a CSRF token when none is known yet", async () => {
    env = setup([jsonResponse(200, ME), jsonResponse(201, { id: "x" })]);
    await env.client.post("/rules", { name: "r" });
    expect(env.calls[0]?.url).toBe("/api/auth/me");
    expect(header(env.calls[1], "X-CSRF-Token")).toBe("tok-from-me");
  });

  it("refreshes the token once and retries after a csrf_failed 403", async () => {
    env = setup([
      jsonResponse(403, { error: { code: "csrf_failed", message: "CSRF", request_id: "r1" } }),
      jsonResponse(200, { ...ME, csrf_token: "fresh" }),
      jsonResponse(200, { ok: true }),
    ]);
    env.client.setCsrfToken("stale");
    await expect(env.client.post("/channels/c1/test")).resolves.toEqual({ ok: true });
    expect(header(env.calls[2], "X-CSRF-Token")).toBe("fresh");
    expect(env.calls).toHaveLength(3);
  });

  it("does not loop when the retried request fails CSRF again", async () => {
    const csrf = () => jsonResponse(403, { error: { code: "csrf_failed", message: "CSRF", request_id: "r" } });
    env = setup([csrf(), jsonResponse(200, ME), csrf()]);
    env.client.setCsrfToken("stale");
    await expect(env.client.post("/x")).rejects.toMatchObject({ status: 403, code: "csrf_failed" });
    expect(env.calls).toHaveLength(3);
  });

  it("redirects to login with return_to on 401", async () => {
    env = setup([jsonResponse(401, { error: { code: "unauthenticated", message: "login", request_id: "r" } })]);
    const err = await env.client.get("/alerts").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(401);
    expect(env.redirect).toHaveBeenCalledWith(
      "/api/auth/login?return_to=" + encodeURIComponent("/alerts?status=new&severity=high"),
    );
  });

  it("surfaces Retry-After on 429 without redirecting", async () => {
    env = setup([
      jsonResponse(429, { error: { code: "rate_limited", message: "slow down", request_id: "r" } }, { "Retry-After": "12" }),
    ]);
    const err = (await env.client.get("/iocs").catch((e: unknown) => e)) as ApiError;
    expect(err.status).toBe(429);
    expect(err.isRateLimited).toBe(true);
    expect(err.retryAfter).toBe(12);
    expect(err.message).toMatch(/12 ?s/);
    expect(env.redirect).not.toHaveBeenCalled();
  });

  it("maps a plain 403 to a forbidden error (inline not-permitted state)", async () => {
    env = setup([jsonResponse(403, { error: { code: "forbidden", message: "Missing permission", request_id: "r9" } })]);
    const err = (await env.client.get("/audit").catch((e: unknown) => e)) as ApiError;
    expect(err.isForbidden).toBe(true);
    expect(err.requestId).toBe("r9");
    expect(env.redirect).not.toHaveBeenCalled();
  });

  it("parses 422 details and 409 conflicts", async () => {
    env = setup([
      jsonResponse(422, {
        error: { code: "validation_error", message: "bad", request_id: "r", details: [{ loc: ["body", "name"], msg: "too short", type: "x" }] },
      }),
      jsonResponse(409, { error: { code: "conflict", message: "stale version", request_id: "r" } }),
    ]);
    env.client.setCsrfToken("t");
    const v = (await env.client.post("/rules", {}).catch((e: unknown) => e)) as ApiError;
    expect(v.isValidation).toBe(true);
    expect(v.fieldErrors()).toEqual({ name: "too short" });
    const c = (await env.client.put("/rules/r1", {}).catch((e: unknown) => e)) as ApiError;
    expect(c.isConflict).toBe(true);
  });

  it("returns undefined for 204 and tolerates non-JSON error bodies", async () => {
    env = setup([new Response(null, { status: 204 }), new Response("<html>bad gateway</html>", { status: 502 })]);
    env.client.setCsrfToken("t");
    await expect(env.client.del("/assets/a1")).resolves.toBeUndefined();
    const err = (await env.client.get("/assets").catch((e: unknown) => e)) as ApiError;
    expect(err.status).toBe(502);
    expect(err.code).toBe("http_502");
  });
});
