"use client";

import Link from "next/link";
import type { ReactNode } from "react";
import { Badge, SeverityBadge, StatusBadge } from "@/components/ui/Badge";
import { Kpi, PageHeader } from "@/components/ui/Display";
import { EmptyState, ErrorState, NotPermitted, Skeleton } from "@/components/ui/States";
import { useAuth } from "@/lib/auth";
import { cx, formatNumber, humanize, timeAgo } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { SEVERITIES } from "@/lib/severity";
import {
  REGIONAL_CATEGORIES,
  REGIONAL_COUNTRIES,
  type FeedStatus,
  type RegionalOverview,
  type RegionalOverviewWindow,
  type RegionalPipeline,
  type RegionalSource,
} from "@/lib/types";

/** Sources an analyst should look at: failing runs or a missing API key (disabled ones are a decision, not a fault). */
const ATTENTION: readonly FeedStatus[] = ["failing", "missing_key"];
const HEALTH_ORDER: readonly FeedStatus[] = ["ok", "failing", "missing_key", "never_run", "disabled"];
const NO_COUNTRY = "__none";

interface Row {
  key: string;
  label: ReactNode;
  text: string;
}

function OnOff({ on }: { on: boolean }) {
  return (
    <Badge className={on ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300" : "border-slate-600/40 bg-slate-600/10 text-slate-400"}>
      {on ? "on" : "off"}
    </Badge>
  );
}

function plural(n: number, one: string, many: string): string {
  return `${formatNumber(n)} ${n === 1 ? one : many}`;
}

/** One breakdown (country, category or severity): a row per value, the 7-day and the 30-day count side by side. */
function Breakdown({ title, head, rows, week, month }: { title: string; head: string; rows: Row[]; week: Record<string, number>; month: Record<string, number> }) {
  return (
    <section className="card p-3" aria-label={title}>
      <h2 className="mb-2 text-sm font-semibold text-fg">{title}</h2>
      <table className="w-full text-sm" aria-label={title}>
        <thead>
          <tr className="text-left text-[11px] uppercase tracking-wider text-muted">
            <th scope="col" className="pb-1 font-semibold">
              {head}
            </th>
            <th scope="col" className="pb-1 text-right font-semibold">
              7 days
            </th>
            <th scope="col" className="pb-1 text-right font-semibold">
              30 days
            </th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {rows.map((r) => {
            const w = week[r.key] ?? 0;
            const m = month[r.key] ?? 0;
            return (
              <tr key={r.key} aria-label={r.text}>
                <td className="py-1">{r.label}</td>
                <td className={cx("py-1 text-right tabular-nums", w === 0 && "text-muted")}>{formatNumber(w)}</td>
                <td className={cx("py-1 text-right tabular-nums", m === 0 && "text-muted")}>{formatNumber(m)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}

function Counts({ week, month }: { week: RegionalOverviewWindow; month: RegionalOverviewWindow }) {
  if (month.total === 0) {
    return (
      <div className="card p-3">
        <EmptyState title="No incidents in the last 30 days">Incidents appear once relevant items from enabled sources are classified and clustered.</EmptyState>
      </div>
    );
  }
  const countries: Row[] = [
    ...REGIONAL_COUNTRIES.map((c) => ({ key: c, label: c, text: c })),
    { key: NO_COUNTRY, label: <span className="text-muted">No country (global)</span>, text: "No country (global)" },
  ];
  const categories: Row[] = REGIONAL_CATEGORIES.map((c) => ({ key: c, label: humanize(c), text: humanize(c) }));
  const severities: Row[] = SEVERITIES.map((s) => ({ key: s, label: <SeverityBadge severity={s} />, text: s }));
  return (
    <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
      <Breakdown
        title="Incidents by country"
        head="Country"
        rows={countries}
        week={{ ...week.by_country, [NO_COUNTRY]: week.without_country }}
        month={{ ...month.by_country, [NO_COUNTRY]: month.without_country }}
      />
      <Breakdown title="Incidents by category" head="Category" rows={categories} week={week.by_category} month={month.by_category} />
      <Breakdown title="Incidents by severity" head="Severity" rows={severities} week={week.by_severity} month={month.by_severity} />
    </div>
  );
}

function PipelineCard({ pipeline, canConfigure }: { pipeline: RegionalPipeline; canConfigure: boolean }) {
  const rows: Array<[string, boolean, string]> = [
    ["Local LLM", pipeline.llm_enabled, "Classification and Uzbek summaries on the local model"],
    ["Image analysis", pipeline.media_enabled, pipeline.vision_enabled ? "Vision step on" : "Vision step off"],
    ["Publishing", pipeline.publishing_enabled, "Telegram channel posts and the daily digest"],
    ["Telegram reading", pipeline.telegram_sources_enabled > 0, plural(pipeline.telegram_sources_enabled, "enabled Telegram source", "enabled Telegram sources")],
    ["Onion listings", pipeline.onion_sources_enabled > 0, plural(pipeline.onion_sources_enabled, "enabled onion source", "enabled onion sources")],
  ];
  return (
    <section className="card p-3" aria-label="Pipeline status">
      <div className="mb-2 flex items-center justify-between">
        <h2 className="text-sm font-semibold">Pipeline</h2>
        {canConfigure ? (
          <Link href="/regional/settings" className="text-xs text-sky-300 hover:underline">
            Open regional settings
          </Link>
        ) : null}
      </div>
      <table className="w-full text-sm" aria-label="Pipeline">
        <tbody className="divide-y divide-line">
          {rows.map(([name, on, detail]) => (
            <tr key={name} aria-label={name}>
              <td className="py-1.5 font-medium">{name}</td>
              <td className="py-1.5">
                <OnOff on={on} />
              </td>
              <td className="py-1.5 text-xs text-muted">{detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="mt-2 text-xs text-muted">
        Everything starts off. Each switch is an admin decision with its own checks; see the Module 8 operator checklist in docs/STEP_BY_STEP.md.
      </p>
    </section>
  );
}

function SourceHealth({ sources }: { sources: RegionalSource[] | null; }) {
  return (
    <section className="card p-3" aria-label="Source health">
      <div className="mb-2 flex items-center justify-between">
        <h2 className="text-sm font-semibold">Source health</h2>
        <Link href="/regional/sources" className="text-xs text-sky-300 hover:underline">
          Manage sources
        </Link>
      </div>
      {!sources ? (
        <Skeleton className="h-32 w-full" />
      ) : sources.length === 0 ? (
        <EmptyState title="No regional sources yet">Approve a candidate or register a source.</EmptyState>
      ) : (
        <SourceHealthList sources={sources} />
      )}
    </section>
  );
}

function SourceHealthList({ sources }: { sources: RegionalSource[] }) {
  const counts = new Map<FeedStatus, number>();
  for (const s of sources) counts.set(s.status, (counts.get(s.status) ?? 0) + 1);
  const attention = sources.filter((s) => ATTENTION.includes(s.status));
  return (
    <>
      <div className="mb-2 flex flex-wrap gap-2 text-xs">
        {HEALTH_ORDER.filter((s) => counts.has(s)).map((s) => (
          <span key={s} className="flex items-center gap-1">
            <StatusBadge status={s} />
            <span className="tabular-nums text-muted">{formatNumber(counts.get(s) ?? 0)}</span>
          </span>
        ))}
      </div>
      {attention.length === 0 ? (
        <p className="py-2 text-sm text-muted">No enabled source is failing or missing its key.</p>
      ) : (
        <ul className="divide-y divide-line">
          {attention.map((s) => (
            <li key={s.key} className="flex items-center justify-between gap-2 py-1.5 text-sm">
              <span className="min-w-0">
                <span className="block truncate" title={s.name}>
                  {s.name}
                </span>
                <span className="text-xs text-muted">
                  {s.status === "failing" ? plural(s.consecutive_failures, "failure in a row", "failures in a row") : "API key missing"}
                  {" · last success "}
                  {s.last_success_at ? timeAgo(s.last_success_at) : "never"}
                </span>
              </span>
              <StatusBadge status={s.status} />
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

export default function RegionalOverviewPage() {
  const { can } = useAuth();
  const allowed = can("regional:read");
  const overview = useApiQuery<RegionalOverview>(allowed ? "/regional/overview" : null);
  const sources = useApiQuery<RegionalSource[]>(allowed ? "/regional/sources" : null);
  if (!allowed) return <NotPermitted />;
  const o = overview.data;
  const [week, month] = o ? [o.windows.find((w) => w.days === 7), o.windows.find((w) => w.days === 30)] : [undefined, undefined];
  const list = sources.data;
  const enabled = list?.filter((s) => s.enabled).length ?? 0;
  const attention = list?.filter((s) => ATTENTION.includes(s.status)).length ?? 0;
  return (
    <div className="space-y-3">
      <PageHeader
        title="Regional overview"
        description={
          <>
            Central Asia threat feed at a glance: incidents with activity in the last 7 and 30 days (those reviewed as irrelevant are left out, as in
            the <Link href="/regional" className="text-sky-300 hover:underline">incident feed</Link>), source health and the pipeline switches.
            {o ? ` Generated ${timeAgo(o.generated_at)}.` : ""}
          </>
        }
      />
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <Kpi label="Incidents · 7 days" value={week ? formatNumber(week.total) : <Skeleton className="h-7 w-10" />} href="/regional" />
        <Kpi label="Incidents · 30 days" value={month ? formatNumber(month.total) : <Skeleton className="h-7 w-10" />} href="/regional" />
        <Kpi label="Enabled sources" value={list ? `${formatNumber(enabled)} / ${formatNumber(list.length)}` : <Skeleton className="h-7 w-12" />} href="/regional/sources" />
        <Kpi
          label="Need attention"
          value={list ? formatNumber(attention) : <Skeleton className="h-7 w-8" />}
          sub="failing or missing a key"
          href="/regional/sources"
          accent={attention > 0 ? "text-red-300" : undefined}
        />
      </div>
      {overview.error ? (
        <ErrorState error={overview.error} onRetry={overview.reload} />
      ) : !o || !week || !month ? (
        <Skeleton className="h-56 w-full" />
      ) : (
        <Counts week={week} month={month} />
      )}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        {o ? <PipelineCard pipeline={o.pipeline} canConfigure={can("regional:configure")} /> : overview.error ? null : <Skeleton className="h-48 w-full" />}
        {sources.error ? <ErrorState error={sources.error} onRetry={sources.reload} /> : <SourceHealth sources={list} />}
      </div>
    </div>
  );
}
