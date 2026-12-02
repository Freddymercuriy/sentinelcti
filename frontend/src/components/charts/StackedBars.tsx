"use client";

import { Area, AreaChart, Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import type { Timeseries } from "@/lib/types";

const AXIS = { stroke: "#64748b", fontSize: 11, tickLine: false };
const TOOLTIP = {
  contentStyle: { background: "#0b0f17", border: "1px solid #334155", borderRadius: 6, fontSize: 12, color: "#e5e9f0" },
  labelStyle: { color: "#94a3b8" },
  cursor: { fill: "rgba(148,163,184,0.08)" },
};

export function rows(ts: Timeseries | null) {
  return (ts?.points ?? []).map((p) => ({ date: p.date.slice(5), total: p.total, ...p.breakdown }));
}

export function StackedBarChart({ data, series, height = 220 }: { data: Record<string, number | string>[]; series: Array<{ key: string; color: string; label?: string }>; height?: number }) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -18 }}>
        <CartesianGrid stroke="#1f2937" vertical={false} />
        <XAxis dataKey="date" {...AXIS} />
        <YAxis allowDecimals={false} {...AXIS} />
        <Tooltip {...TOOLTIP} />
        <Legend wrapperStyle={{ fontSize: 11, color: "#94a3b8" }} iconSize={8} itemSorter={null} />
        {series.map((s) => (
          <Bar key={s.key} dataKey={s.key} name={s.label ?? s.key} stackId="a" fill={s.color} isAnimationActive={false} />
        ))}
      </BarChart>
    </ResponsiveContainer>
  );
}

export function StackedAreaChart({ data, series, height = 220 }: { data: Record<string, number | string>[]; series: Array<{ key: string; color: string; label?: string }>; height?: number }) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <AreaChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -18 }}>
        <CartesianGrid stroke="#1f2937" vertical={false} />
        <XAxis dataKey="date" {...AXIS} />
        <YAxis allowDecimals={false} {...AXIS} />
        <Tooltip {...TOOLTIP} />
        <Legend wrapperStyle={{ fontSize: 11, color: "#94a3b8" }} iconSize={8} itemSorter={null} />
        {series.map((s) => (
          <Area key={s.key} type="monotone" dataKey={s.key} name={s.label ?? s.key} stackId="a" stroke={s.color} fill={s.color} fillOpacity={0.35} isAnimationActive={false} />
        ))}
      </AreaChart>
    </ResponsiveContainer>
  );
}
