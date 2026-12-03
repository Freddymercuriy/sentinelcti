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

/** Sort key: 0 for critical … 4 for info, 5 for anything unknown. */
export function severityRank(sev: string | null | undefined): number {
  const i = (SEVERITIES as readonly string[]).indexOf(sev ?? "");
  return i < 0 ? SEVERITIES.length : i;
}

/** The mark that carries a level beside its colour, so the scale never relies on colour alone. */
export type SeverityShape = "diamond" | "triangle" | "square" | "circle" | "ring";

export interface SeverityStyle {
  label: string;
  /** Tailwind classes for a badge (AA text on a soft tint of the same hue). */
  badge: string;
  /** Tailwind text class (AA on every surface). */
  text: string;
  /** Tailwind class for a solid dot / bar. */
  dot: string;
  /** Chart fill: a CSS variable, so it follows the light or dark mode without JavaScript. */
  color: string;
  shape: SeverityShape;
}

const STYLES: Record<Severity, SeverityStyle> = {
  critical: { label: "critical", badge: "text-sev-critical bg-sev-critical-soft", text: "text-sev-critical", dot: "bg-sev-critical-solid", color: "var(--color-sev-critical-solid)", shape: "diamond" },
  high: { label: "high", badge: "text-sev-high bg-sev-high-soft", text: "text-sev-high", dot: "bg-sev-high-solid", color: "var(--color-sev-high-solid)", shape: "triangle" },
  medium: { label: "medium", badge: "text-sev-medium bg-sev-medium-soft", text: "text-sev-medium", dot: "bg-sev-medium-solid", color: "var(--color-sev-medium-solid)", shape: "square" },
  low: { label: "low", badge: "text-sev-low bg-sev-low-soft", text: "text-sev-low", dot: "bg-sev-low-solid", color: "var(--color-sev-low-solid)", shape: "circle" },
  info: { label: "info", badge: "text-sev-info bg-sev-info-soft", text: "text-sev-info", dot: "bg-sev-info-solid", color: "var(--color-sev-info-solid)", shape: "ring" },
};

export function severityStyle(sev: string | null | undefined): SeverityStyle {
  if (isSeverity(sev)) return STYLES[sev];
  return { ...STYLES.info, label: sev ? String(sev) : "unknown" };
}
