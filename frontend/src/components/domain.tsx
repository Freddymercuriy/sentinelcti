"use client";

import { Badge, StatusBadge } from "@/components/ui/Badge";
import { KeyValue } from "@/components/ui/Display";
import { formatDateTime, humanize } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { useAuth } from "@/lib/auth";
import type { AttackTechnique, ScoreBreakdown, TimelineEntry } from "@/lib/types";

export function Timeline({ entries }: { entries: TimelineEntry[] }) {
  if (entries.length === 0) return <p className="text-sm text-muted">No history yet.</p>;
  return (
    <ol className="relative ml-2 border-l border-line-strong">
      {entries.map((e, i) => {
        const d = e.details ?? {};
        const move = typeof d.from === "string" || typeof d.to === "string" ? `${humanize(String(d.from ?? "—"))} → ${humanize(String(d.to ?? "—"))}` : null;
        return (
          <li key={`${e.ts}-${i}`} className="mb-3 ml-4">
            <span className="absolute -left-[5px] mt-1.5 h-2.5 w-2.5 rounded-full border border-slate-900 bg-slate-500" aria-hidden />
            <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
              <time dateTime={e.ts}>{formatDateTime(e.ts)}</time>
              <span className="text-fg">{e.actor_display ?? "system"}</span>
              {e.outcome !== "success" ? <StatusBadge status={e.outcome === "denied" ? "failed" : "error"} /> : null}
            </div>
            <div className="text-sm text-fg">
              <span className="font-mono text-xs text-sky-200">{e.action}</span>
              {move ? <span className="ml-2">{move}</span> : null}
            </div>
            {typeof d.note === "string" && d.note ? <div className="mt-0.5 text-xs italic text-slate-300">“{d.note}”</div> : null}
            {typeof d.provider === "string" ? <div className="text-xs text-muted">provider {d.provider}{d.reset_ref ? ` · ref ${String(d.reset_ref)}` : ""}</div> : null}
          </li>
        );
      })}
    </ol>
  );
}

const BREAKDOWN_LABELS: Record<string, string> = {
  model: "Model",
  cvss: "CVSS",
  base: "Base",
  asset_criticality: "Asset criticality",
  asset_factor: "Asset factor",
  kev_bonus: "KEV bonus",
  ransomware_bonus: "Ransomware bonus",
  c2_bonus: "C2 bonus",
  raw: "Raw score",
  score: "Score",
  severity_from_score: "Severity (from score)",
  severity_floor: "Severity floor",
  severity_override: "Severity override",
  severity: "Final severity",
};

export function ScoreBreakdownView({ breakdown }: { breakdown: ScoreBreakdown }) {
  const entries = Object.entries(breakdown ?? {});
  if (entries.length === 0) return <p className="text-sm text-muted">No breakdown recorded.</p>;
  return (
    <KeyValue
      items={entries.map(([k, v]) => [
        BREAKDOWN_LABELS[k] ?? humanize(k),
        <span key={k} className="font-mono text-xs">
          {v === null || v === undefined ? "—" : typeof v === "object" ? JSON.stringify(v) : String(v)}
        </span>,
      ])}
    />
  );
}

/** ATT&CK technique chips with names from the catalogue (attack:read); ids are monospace. */
export function TechniqueChips({ ids }: { ids: string[] }) {
  const { can } = useAuth();
  const { data } = useApiQuery<AttackTechnique[]>(can("attack:read") && ids.length ? "/attack/techniques" : null, { limit: 200 });
  const names = new Map((data ?? []).map((t) => [t.id, t.name]));
  if (ids.length === 0) return <span className="text-sm text-muted">none</span>;
  return (
    <span className="flex flex-wrap gap-1">
      {ids.map((id) => (
        <Badge key={id} className="border-violet-500/40 bg-violet-500/10 font-mono normal-case tracking-normal text-violet-200" title={names.get(id) ?? id}>
          {id}
          {names.get(id) ? <span className="font-sans text-violet-300/80">· {names.get(id)}</span> : null}
        </Badge>
      ))}
    </span>
  );
}

export const TECHNIQUE_RE = /^T\d{4}(\.\d{3})?$/;
export const TAG_RE = /^[a-z0-9:._-]{1,64}$/;
