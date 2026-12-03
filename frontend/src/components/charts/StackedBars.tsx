"use client";

import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { formatNumber } from "@/lib/format";
import type { Timeseries } from "@/lib/types";

/**
 * The one chart theme. Every colour is a CSS variable, so charts follow the light or dark mode with no
 * JavaScript and no re-render; text wears text tokens, never a series colour; grid and axes are recessive.
 */
export const CHART = {
  axis: { stroke: "var(--color-chart-axis)", tick: { fill: "var(--color-muted)", fontSize: 11 }, tickLine: false },
  grid: { stroke: "var(--color-chart-grid)", vertical: false },
  cursor: { fill: "var(--color-neutral-soft)" },
  surface: "var(--color-panel)",
} as const;

/** Categorical series colours in their fixed order (never cycled: a series past the last one is not drawn in a new hue). */
export const SERIES_COLORS = [
  "var(--color-chart-1)",
  "var(--color-chart-2)",
  "var(--color-chart-3)",
  "var(--color-chart-4)",
  "var(--color-chart-5)",
  "var(--color-chart-6)",
  "var(--color-chart-7)",
] as const;

export interface Series {
  key: string;
  color: string;
  label?: string;
}

export function rows(ts: Timeseries | null) {
  return (ts?.points ?? []).map((p) => ({ date: p.date.slice(5), total: p.total, ...p.breakdown }));
}

type Row = Record<string, number | string>;

interface TipProps {
  active?: boolean;
  label?: string | number;
  payload?: ReadonlyArray<{ dataKey?: unknown; name?: unknown; value?: unknown; color?: string }>;
}

function ChartTooltip({ active, label, payload }: TipProps) {
  if (!active || !payload?.length) return null;
  const items = [...payload].reverse();
  const total = items.reduce((n, p) => n + (typeof p.value === "number" ? p.value : 0), 0);
  return (
    <div className="min-w-36 rounded-md border border-line-strong bg-panel px-2.5 py-2 text-xs shadow-pop">
      <div className="mb-1 font-medium text-fg">{label}</div>
      <ul className="space-y-0.5">
        {items.map((p) => (
          <li key={String(p.dataKey)} className="flex items-center gap-2 text-fg-2">
            <span aria-hidden className="h-2 w-2 shrink-0 rounded-sm" style={{ background: p.color }} />
            <span className="flex-1">{String(p.name)}</span>
            <span className="font-mono tabular-nums text-fg">{typeof p.value === "number" ? formatNumber(p.value) : String(p.value)}</span>
          </li>
        ))}
      </ul>
      {items.length > 1 ? (
        <div className="mt-1 flex justify-between border-t border-line pt-1 text-muted">
          <span>Total</span>
          <span className="font-mono tabular-nums text-fg">{formatNumber(total)}</span>
        </div>
      ) : null}
    </div>
  );
}

/** Legend under a chart: a coloured swatch beside a name in the text colour. One series needs none. */
export function ChartLegend({ series }: { series: Series[] }) {
  if (series.length < 2) return null;
  return (
    <ul className="mt-2 flex flex-wrap justify-center gap-x-3 gap-y-1 text-xs text-muted" aria-label="Legend">
      {series.map((s) => (
        <li key={s.key} className="flex items-center gap-1.5">
          <span aria-hidden className="h-2 w-2 rounded-sm" style={{ background: s.color }} />
          {s.label ?? s.key}
        </li>
      ))}
    </ul>
  );
}

/** The same numbers as a table for screen readers (the drawing itself is hidden from them). */
function DataTable({ data, series, caption }: { data: Row[]; series: Series[]; caption: string }) {
  return (
    <table className="sr-only">
      <caption>{caption}</caption>
      <thead>
        <tr>
          <th scope="col">Date</th>
          {series.map((s) => (
            <th key={s.key} scope="col">
              {s.label ?? s.key}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {data.map((r) => (
          <tr key={String(r.date)}>
            <th scope="row">{r.date}</th>
            {series.map((s) => (
              <td key={s.key}>{r[s.key] ?? 0}</td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

interface ChartProps {
  data: Row[];
  series: Series[];
  height?: number;
  /** Names the chart for screen readers (caption of the data table). */
  label?: string;
}

const MARGIN = { top: 8, right: 8, bottom: 0, left: -18 };

export function StackedBarChart({ data, series, height = 220, label = "Chart data" }: ChartProps) {
  return (
    <figure className="m-0">
      <div aria-hidden>
        <ResponsiveContainer width="100%" height={height}>
          <BarChart data={data} margin={MARGIN} barCategoryGap="22%" accessibilityLayer={false}>
            <CartesianGrid {...CHART.grid} />
            <XAxis dataKey="date" {...CHART.axis} interval="preserveStartEnd" minTickGap={16} />
            <YAxis allowDecimals={false} {...CHART.axis} axisLine={false} width={52} />
            <Tooltip content={<ChartTooltip />} cursor={CHART.cursor} isAnimationActive={false} />
            {series.map((s, i) => (
              <Bar
                key={s.key}
                dataKey={s.key}
                name={s.label ?? s.key}
                stackId="a"
                fill={s.color}
                stroke={CHART.surface}
                strokeWidth={1}
                maxBarSize={24}
                radius={i === series.length - 1 ? [3, 3, 0, 0] : 0}
                isAnimationActive={false}
              />
            ))}
          </BarChart>
        </ResponsiveContainer>
      </div>
      <ChartLegend series={series} />
      <DataTable data={data} series={series} caption={label} />
    </figure>
  );
}

export function StackedAreaChart({ data, series, height = 220, label = "Chart data" }: ChartProps) {
  return (
    <figure className="m-0">
      <div aria-hidden>
        <ResponsiveContainer width="100%" height={height}>
          <AreaChart data={data} margin={MARGIN} accessibilityLayer={false}>
            <CartesianGrid {...CHART.grid} />
            <XAxis dataKey="date" {...CHART.axis} interval="preserveStartEnd" minTickGap={16} />
            <YAxis allowDecimals={false} {...CHART.axis} axisLine={false} width={52} />
            <Tooltip content={<ChartTooltip />} cursor={{ stroke: "var(--color-chart-axis)" }} isAnimationActive={false} />
            {series.map((s) => (
              <Area key={s.key} type="monotone" dataKey={s.key} name={s.label ?? s.key} stackId="a" stroke={s.color} strokeWidth={2} fill={s.color} fillOpacity={0.22} isAnimationActive={false} />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      </div>
      <ChartLegend series={series} />
      <DataTable data={data} series={series} caption={label} />
    </figure>
  );
}
