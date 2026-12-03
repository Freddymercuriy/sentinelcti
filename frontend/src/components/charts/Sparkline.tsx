import { ArrowDownRight, ArrowUpRight, Minus } from "lucide-react";
import { cx } from "@/lib/format";

/** Change of the latest period against the one before it; null when there is nothing to compare with. */
export function periodDelta(values: readonly number[], period = 7): { current: number; previous: number; pct: number | null } | null {
  if (values.length < period * 2) return null;
  const sum = (xs: readonly number[]) => xs.reduce((n, v) => n + v, 0);
  const current = sum(values.slice(-period));
  const previous = sum(values.slice(-period * 2, -period));
  return { current, previous, pct: previous === 0 ? (current === 0 ? 0 : null) : Math.round(((current - previous) / previous) * 100) };
}

/**
 * A stat tile's trend: the whole range in a quiet grey, the latest period in the accent. Decorative: the
 * numbers it draws are stated in the tile's own text.
 */
export function Sparkline({ values, period = 7, width = 84, height = 28 }: { values: readonly number[]; period?: number; width?: number; height?: number }) {
  if (values.length < 2) return null;
  const max = Math.max(...values, 1);
  const pad = 2;
  const x = (i: number) => pad + (i * (width - pad * 2)) / (values.length - 1);
  const y = (v: number) => height - pad - (v / max) * (height - pad * 2);
  const points = values.map((v, i) => `${x(i).toFixed(1)},${y(v).toFixed(1)}`);
  const split = Math.max(0, values.length - period);
  const last = values.length - 1;
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} aria-hidden className="shrink-0 overflow-visible" fill="none" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
      <polyline points={points.slice(0, split + 1).join(" ")} stroke="var(--color-neutral-solid)" opacity="0.6" />
      <polyline points={points.slice(split).join(" ")} stroke="var(--color-accent-solid)" />
      <circle cx={x(last)} cy={y(values[last] ?? 0)} r="2.5" fill="var(--color-accent-solid)" stroke="var(--color-panel)" strokeWidth="1.5" />
    </svg>
  );
}

/**
 * "+12% vs prior 7 days". `upIs` says what a rise means for this number, so the tone is right: more alerts is a
 * warning, more indicators ingested is neither good nor bad. The arrow and the sign carry the direction.
 */
export function Delta({ values, period = 7, upIs = "neutral" }: { values: readonly number[]; period?: number; upIs?: "bad" | "good" | "neutral" }) {
  const d = periodDelta(values, period);
  if (!d) return null;
  const dir = d.current > d.previous ? "up" : d.current < d.previous ? "down" : "flat";
  const Icon = dir === "up" ? ArrowUpRight : dir === "down" ? ArrowDownRight : Minus;
  const tone = dir === "flat" || upIs === "neutral" ? "text-muted" : (dir === "up") === (upIs === "bad") ? "text-warn" : "text-ok";
  const text = dir === "flat" ? "no change" : d.pct === null ? `${dir === "up" ? "+" : "−"}${Math.abs(d.current - d.previous)}` : `${dir === "up" ? "+" : "−"}${Math.abs(d.pct)}%`;
  return (
    <span className="inline-flex items-center gap-1 whitespace-nowrap">
      <span className={cx("inline-flex items-center gap-0.5 font-medium", tone)}>
        <Icon size={13} aria-hidden />
        {text}
      </span>{" "}
      <span>vs prior {period} days</span>
    </span>
  );
}
