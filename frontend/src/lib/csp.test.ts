import { describe, expect, it } from "vitest";
import { buildCsp, securityHeaders } from "./csp";

function directives(csp: string): Map<string, string> {
  return new Map(
    csp
      .split(";")
      .map((d) => d.trim())
      .filter(Boolean)
      .map((d) => {
        const [name, ...rest] = d.split(/\s+/);
        return [name ?? "", rest.join(" ")];
      }),
  );
}

describe("buildCsp", () => {
  it("uses a nonce with strict-dynamic and no unsafe-eval in production", () => {
    const d = directives(buildCsp("abc123", { dev: false }));
    expect(d.get("script-src")).toBe("'self' 'nonce-abc123' 'strict-dynamic'");
    expect(d.get("script-src")).not.toContain("unsafe-eval");
    expect(d.get("script-src")).not.toContain("unsafe-inline");
  });

  it("only allows unsafe-eval in development (React dev tooling)", () => {
    const d = directives(buildCsp("n", { dev: true }));
    expect(d.get("script-src")).toContain("'unsafe-eval'");
  });

  it("locks down framing, connections, objects and base-uri", () => {
    const d = directives(buildCsp("n", { dev: false }));
    expect(d.get("default-src")).toBe("'self'");
    expect(d.get("frame-ancestors")).toBe("'none'");
    expect(d.get("connect-src")).toBe("'self'");
    expect(d.get("object-src")).toBe("'none'");
    expect(d.get("base-uri")).toBe("'none'");
    expect(d.get("form-action")).toBe("'self'");
  });
});

describe("securityHeaders", () => {
  it("sets referrer, nosniff and permissions policy", () => {
    const h = securityHeaders();
    expect(h["Referrer-Policy"]).toBe("no-referrer");
    expect(h["X-Content-Type-Options"]).toBe("nosniff");
    expect(h["Permissions-Policy"]).toMatch(/camera=\(\)/);
    expect(h["X-Frame-Options"]).toBe("DENY");
  });
});
