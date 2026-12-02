/**
 * Same-origin API client. The browser holds no tokens: the session is an HttpOnly cookie and every call goes to
 * /api on this origin (proxied to the backend). Unsafe methods carry X-CSRF-Token from GET /api/auth/me.
 */

export type QueryValue = string | number | boolean | Date | null | undefined | ReadonlyArray<string | number>;
export type Query = Record<string, QueryValue>;

export interface ErrorDetail {
  loc?: Array<string | number>;
  msg?: string;
  type?: string;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | null;
  readonly details: unknown;
  readonly retryAfter: number | null;

  constructor(init: {
    status: number;
    code: string;
    message: string;
    requestId?: string | null;
    details?: unknown;
    retryAfter?: number | null;
  }) {
    super(init.message);
    this.name = "ApiError";
    this.status = init.status;
    this.code = init.code;
    this.requestId = init.requestId ?? null;
    this.details = init.details;
    this.retryAfter = init.retryAfter ?? null;
  }

  get isUnauthenticated() {
    return this.status === 401;
  }
  get isForbidden() {
    return this.status === 403;
  }
  get isNotFound() {
    return this.status === 404;
  }
  get isConflict() {
    return this.status === 409;
  }
  get isValidation() {
    return this.status === 422;
  }
  get isRateLimited() {
    return this.status === 429;
  }

  /** 422 details → { fieldName: message } using the last element of `loc`. */
  fieldErrors(): Record<string, string> {
    const out: Record<string, string> = {};
    if (!Array.isArray(this.details)) return out;
    for (const d of this.details as ErrorDetail[]) {
      const loc = d.loc ?? [];
      const key = String(loc[loc.length - 1] ?? "_");
      if (!(key in out)) out[key] = d.msg ?? "invalid";
    }
    return out;
  }
}

export function buildQuery(params?: Query): string {
  if (!params) return "";
  const sp = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === "") continue;
    if (Array.isArray(value)) {
      for (const v of value) if (v !== "" && v != null) sp.append(key, String(v));
    } else if (value instanceof Date) {
      sp.append(key, value.toISOString());
    } else {
      sp.append(key, String(value));
    }
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

/** Retry-After is either delta-seconds or an HTTP-date. Returns whole seconds, or null. */
export function parseRetryAfter(value: string | null, now: number = Date.now()): number | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (/^\d+$/.test(trimmed)) return Number(trimmed);
  const at = Date.parse(trimmed);
  if (Number.isNaN(at)) return null;
  return Math.max(0, Math.round((at - now) / 1000));
}

const UNSAFE = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export function resolvePath(path: string): string {
  if (path.startsWith("/api/")) return path;
  return `/api/v1${path.startsWith("/") ? path : `/${path}`}`;
}

export interface ApiClientOptions {
  fetch?: typeof fetch;
  /** Full-page navigation used for the 401 → login redirect. */
  redirect?: (url: string) => void;
  /** Path + query of the current page, used for `return_to`. */
  currentPath?: () => string;
}

export interface RequestOptions {
  query?: Query;
  body?: unknown;
  signal?: AbortSignal;
}

export function loginUrl(returnTo: string): string {
  const safe = returnTo.startsWith("/") && !returnTo.startsWith("//") ? returnTo : "/";
  return `/api/auth/login?return_to=${encodeURIComponent(safe)}`;
}

async function toApiError(res: Response): Promise<ApiError> {
  let code = `http_${res.status}`;
  let message = res.statusText || `Request failed (${res.status})`;
  let requestId: string | null = res.headers.get("x-request-id");
  let details: unknown;
  const ct = res.headers.get("content-type") ?? "";
  if (ct.includes("json")) {
    try {
      const body = (await res.json()) as { error?: { code?: string; message?: string; request_id?: string; details?: unknown } };
      if (body?.error) {
        code = body.error.code ?? code;
        message = body.error.message ?? message;
        requestId = body.error.request_id ?? requestId;
        details = body.error.details;
      }
    } catch {
      /* keep the generic message */
    }
  }
  const retryAfter = res.status === 429 ? parseRetryAfter(res.headers.get("retry-after")) : null;
  if (res.status === 429) {
    message = retryAfter != null ? `Rate limited, retry in ${retryAfter}s` : "Rate limited, retry shortly";
  }
  return new ApiError({ status: res.status, code, message, requestId, details, retryAfter });
}

export type ApiClient = ReturnType<typeof createApiClient>;

export function createApiClient(opts: ApiClientOptions = {}) {
  const doFetch: typeof fetch = opts.fetch ?? ((...args) => globalThis.fetch(...args));
  const redirect = opts.redirect ?? ((url: string) => window.location.assign(url));
  const currentPath = opts.currentPath ?? (() => window.location.pathname + window.location.search);
  let csrfToken: string | null = null;
  let csrfInFlight: Promise<string | null> | null = null;

  function setCsrfToken(token: string | null) {
    csrfToken = token;
  }

  async function refreshCsrf(): Promise<string | null> {
    if (!csrfInFlight) {
      csrfInFlight = (async () => {
        const res = await doFetch("/api/auth/me", {
          method: "GET",
          credentials: "same-origin",
          headers: { Accept: "application/json" },
        });
        if (res.status === 401) {
          redirect(loginUrl(currentPath()));
          throw await toApiError(res);
        }
        if (!res.ok) throw await toApiError(res);
        const me = (await res.json()) as { csrf_token?: string };
        csrfToken = me.csrf_token ?? null;
        return csrfToken;
      })().finally(() => {
        csrfInFlight = null;
      });
    }
    return csrfInFlight;
  }

  async function send(method: string, path: string, ro: RequestOptions, accept: string): Promise<Response> {
    const url = resolvePath(path) + buildQuery(ro.query);
    const unsafe = UNSAFE.has(method);
    let retried = false;
    for (;;) {
      const headers = new Headers({ Accept: accept });
      if (ro.body !== undefined) headers.set("Content-Type", "application/json");
      if (unsafe) {
        const token = csrfToken ?? (await refreshCsrf());
        if (token) headers.set("X-CSRF-Token", token);
      }
      const res = await doFetch(url, {
        method,
        headers,
        credentials: "same-origin",
        body: ro.body === undefined ? undefined : JSON.stringify(ro.body),
        signal: ro.signal,
        cache: "no-store",
      });
      if (res.ok) return res;
      const err = await toApiError(res);
      if (res.status === 401) {
        redirect(loginUrl(currentPath()));
        throw err;
      }
      if (unsafe && res.status === 403 && err.code === "csrf_failed" && !retried) {
        retried = true;
        csrfToken = null;
        await refreshCsrf();
        continue;
      }
      throw err;
    }
  }

  async function request<T>(method: string, path: string, ro: RequestOptions = {}): Promise<T> {
    const res = await send(method, path, ro, "application/json");
    if (res.status === 204) return undefined as T;
    const text = await res.text();
    if (!text) return undefined as T;
    return JSON.parse(text) as T;
  }

  return {
    setCsrfToken,
    request,
    /** Raw response for downloads (same auth/CSRF/error handling, no JSON parsing). */
    raw: (path: string, query?: Query, signal?: AbortSignal) => send("GET", path, { query, signal }, "*/*"),
    get: <T>(path: string, query?: Query, signal?: AbortSignal) => request<T>("GET", path, { query, signal }),
    post: <T>(path: string, body?: unknown) => request<T>("POST", path, { body }),
    put: <T>(path: string, body?: unknown) => request<T>("PUT", path, { body }),
    patch: <T>(path: string, body?: unknown) => request<T>("PATCH", path, { body }),
    del: <T = void>(path: string) => request<T>("DELETE", path, {}),
  };
}

/** The app-wide client. */
export const api = createApiClient();
