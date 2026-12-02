import { describe, expect, it } from "vitest";
import { describeCron } from "./cron";

describe("describeCron", () => {
  it("gives a human-readable preview for valid 5-field schedules", () => {
    expect(describeCron("0 8 * * 1")).toEqual({ ok: true, text: expect.stringMatching(/08:00.*Monday/) });
    expect(describeCron("30 6 1 * *").ok).toBe(true);
  });
  it("rejects wrong field counts and schedules more frequent than hourly (backend rule)", () => {
    expect(describeCron("0 8 * *")).toMatchObject({ ok: false, error: expect.stringMatching(/5 fields/) });
    expect(describeCron("*/15 * * * *")).toMatchObject({ ok: false, error: expect.stringMatching(/hourly/) });
    expect(describeCron("0,30 * * * *")).toMatchObject({ ok: false });
  });
  it("treats an empty schedule as on-demand only", () => {
    expect(describeCron("")).toEqual({ ok: true, text: "No schedule: generate on demand" });
  });
});
