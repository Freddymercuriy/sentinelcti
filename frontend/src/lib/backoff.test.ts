import { describe, expect, it } from "vitest";
import { backoffDelay } from "./backoff";

describe("backoffDelay", () => {
  it("grows exponentially from 1s and caps at 30s", () => {
    const noJitter = () => 0.5;
    expect(backoffDelay(0, noJitter)).toBe(1000);
    expect(backoffDelay(1, noJitter)).toBe(2000);
    expect(backoffDelay(3, noJitter)).toBe(8000);
    expect(backoffDelay(10, noJitter)).toBe(30000);
  });

  it("applies ±20% jitter", () => {
    expect(backoffDelay(2, () => 0)).toBe(3200);
    expect(backoffDelay(2, () => 1)).toBe(4800);
  });
});
