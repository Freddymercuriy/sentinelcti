import { describe, expect, it } from "vitest";
import { monitorBlocker } from "./assets";
import type { Asset } from "./types";

const a = (o: Partial<Asset>) => ({ type: "domain", verified: true, ...o }) as Asset;

describe("monitorBlocker (monitoring only on verified own assets)", () => {
  it("blocks every monitor on unverified assets", () => {
    for (const f of ["monitor_hibp", "monitor_asm", "monitor_brand"] as const) expect(monitorBlocker(a({ verified: false }), f)).toMatch(/Verify/);
  });
  it("applies type rules once verified", () => {
    expect(monitorBlocker(a({}), "monitor_hibp")).toBeNull();
    expect(monitorBlocker(a({ type: "ipv4" }), "monitor_hibp")).toMatch(/domains only/);
    expect(monitorBlocker(a({ type: "cidr" }), "monitor_asm")).toBeNull();
    expect(monitorBlocker(a({ type: "application" }), "monitor_asm")).toMatch(/network/);
    expect(monitorBlocker(a({ type: "brand" }), "monitor_brand")).toBeNull();
    expect(monitorBlocker(a({ type: "hostname" }), "monitor_brand")).toMatch(/brands/);
  });
});
