import { describe, expect, it } from "vitest";
import { acceptedUntilIso, checkFormErrors, toCheckRequest } from "./exposure";

const base = { asset_id: "a1", lawful_basis: "", purpose: "", lia_ref: "", consent_ref: "" };

describe("exposure check form (lawful basis is mandatory)", () => {
  it("requires a lawful basis and a purpose of 10..500 chars", () => {
    expect(checkFormErrors(base)).toMatchObject({ lawful_basis: expect.any(String), purpose: expect.any(String) });
    expect(checkFormErrors({ ...base, lawful_basis: "contract", purpose: "too short" }).purpose).toMatch(/10/);
    expect(checkFormErrors({ ...base, lawful_basis: "contract", purpose: "x".repeat(501) }).purpose).toMatch(/500/);
  });

  it("requires lia_ref for legitimate interests and consent_ref for consent", () => {
    const purpose = "Detect compromised employee credentials";
    expect(checkFormErrors({ ...base, lawful_basis: "legitimate_interests", purpose })).toEqual({ lia_ref: expect.stringMatching(/LIA/) });
    expect(checkFormErrors({ ...base, lawful_basis: "consent", purpose })).toEqual({ consent_ref: expect.stringMatching(/consent/i) });
    expect(checkFormErrors({ ...base, lawful_basis: "legitimate_interests", purpose, lia_ref: "LIA-2026-003" })).toEqual({});
  });

  it("builds a minimal request body (only the reference that applies)", () => {
    const body = toCheckRequest({ ...base, lawful_basis: "legitimate_interests", purpose: "  Detect compromised employee credentials ", lia_ref: " LIA-1 ", consent_ref: "C-9" });
    expect(body).toEqual({ asset_id: "a1", lawful_basis: "legitimate_interests", purpose: "Detect compromised employee credentials", lia_ref: "LIA-1" });
  });
});

describe("acceptedUntilIso", () => {
  const now = Date.parse("2026-12-02T10:00:00Z");
  it("turns a date into an end-of-day UTC timestamp with a timezone", () => {
    expect(acceptedUntilIso("2027-01-31", now)).toBe("2027-01-31T23:59:59Z");
  });
  it("rejects past dates and dates more than 365 days ahead", () => {
    expect(acceptedUntilIso("2026-11-30", now)).toBeNull();
    expect(acceptedUntilIso("2028-01-01", now)).toBeNull();
    expect(acceptedUntilIso("", now)).toBeNull();
  });
});
