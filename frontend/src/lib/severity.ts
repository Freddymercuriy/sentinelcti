export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

export function isSeverity(v: unknown): v is Severity {
  return typeof v === "string" && (SEVERITIES as readonly string[]).includes(v);
}

/** ARCHITECTURE §5.3: critical ≥ 90 · high ≥ 70 · medium ≥ 40 · low ≥ 15 · info. */
export function severityFromScore(score: number | null | undefined): Severity {
  if (score == null || Number.isNaN(score)) return "info";
  if (score >= 90) return "critical";
  if (score >= 70) return "high";
  if (score >= 40) return "medium";
  if (score >= 15) return "low";
  return "info";
}

export function compareSeverity(a: Severity, b: Severity): number {
  return SEVERITIES.indexOf(a) - SEVERITIES.indexOf(b);
}

export interface SeverityStyle {
  label: string;
  /** Tailwind classes for a badge (text + translucent background + border). */
  badge: string;
  /** Tailwind class for a solid dot / bar. */
  dot: string;
  /** Raw colour for charts. */
  hex: string;
}

const STYLES: Record<Severity, SeverityStyle> = {
  critical: {
    label: "critical",
    badge: "text-sev-critical bg-sev-critical/15 border-sev-critical/40",
    dot: "bg-sev-critical",
    hex: "#ef4444",
  },
  high: { label: "high", badge: "text-sev-high bg-sev-high/15 border-sev-high/40", dot: "bg-sev-high", hex: "#f97316" },
  medium: {
    label: "medium",
    badge: "text-sev-medium bg-sev-medium/15 border-sev-medium/40",
    dot: "bg-sev-medium",
    hex: "#f59e0b",
  },
  low: { label: "low", badge: "text-sev-low bg-sev-low/15 border-sev-low/40", dot: "bg-sev-low", hex: "#3b82f6" },
  info: { label: "info", badge: "text-sev-info bg-sev-info/15 border-sev-info/40", dot: "bg-sev-info", hex: "#9ca3af" },
};

export function severityStyle(sev: string | null | undefined): SeverityStyle {
  if (isSeverity(sev)) return STYLES[sev];
  return { ...STYLES.info, label: sev ? String(sev) : "unknown" };
}
