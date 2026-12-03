import { describe, expect, it } from "vitest";
import { SEVERITIES, compareSeverity, isSeverity, severityFromScore, severityRank, severityStyle } from "./severity";

describe("severityFromScore (ARCHITECTURE §5.3 thresholds)", () => {
  it.each([
    [100, "critical"],
    [90, "critical"],
    [89, "high"],
    [70, "high"],
    [69, "medium"],
    [40, "medium"],
    [39, "low"],
    [15, "low"],
    [14, "info"],
    [0, "info"],
  ])("score %i → %s", (score, sev) => {
    expect(severityFromScore(score)).toBe(sev);
  });

  it("treats null/NaN as info", () => {
    expect(severityFromScore(null)).toBe("info");
    expect(severityFromScore(Number.NaN)).toBe("info");
  });
});

describe("severity ordering and guards", () => {
  it("orders critical first", () => {
    expect([...SEVERITIES]).toEqual(["critical", "high", "medium", "low", "info"]);
    const sorted = (["low", "critical", "info", "medium", "high"] as const).slice().sort(compareSeverity);
    expect(sorted).toEqual(["critical", "high", "medium", "low", "info"]);
  });

  it("recognises severities and rejects others", () => {
    expect(isSeverity("high")).toBe(true);
    expect(isSeverity("HIGH")).toBe(false);
    expect(isSeverity("urgent")).toBe(false);
  });
});

describe("severityStyle", () => {
  it("maps each severity to its theme colour", () => {
    expect(severityStyle("critical").badge).toContain("sev-critical");
    expect(severityStyle("high").badge).toContain("sev-high");
    expect(severityStyle("medium").badge).toContain("sev-medium");
    expect(severityStyle("low").badge).toContain("sev-low");
    expect(severityStyle("info").badge).toContain("sev-info");
    // chart fills are CSS variables, so one value serves the light and the dark mode
    expect(severityStyle("critical").color).toBe("var(--color-sev-critical-solid)");
  });

  it("gives every level its own shape, so the scale never relies on colour alone", () => {
    const shapes = SEVERITIES.map((s) => severityStyle(s).shape);
    expect(new Set(shapes).size).toBe(SEVERITIES.length);
    expect(severityRank("critical")).toBeLessThan(severityRank("info"));
    expect(severityRank("bogus")).toBe(SEVERITIES.length);
  });

  it("falls back to info styling for unknown values", () => {
    expect(severityStyle("bogus").badge).toContain("sev-info");
    expect(severityStyle(null).label).toBe("unknown");
  });
});
