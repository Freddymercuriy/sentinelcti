"use client";

import { ArrowRight, Radio, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Delta, Sparkline } from "@/components/charts/Sparkline";
import { SERIES_COLORS, StackedAreaChart, StackedBarChart, rows } from "@/components/charts/StackedBars";
import { Badge, SeverityBadge, SeverityMark, StatusBadge } from "@/components/ui/Badge";
import { Card, Kpi, PageHeader, ScoreBar } from "@/components/ui/Display";
import { EmptyState, ErrorState, NotPermitted, Skeleton } from "@/components/ui/States";
import { useAuth } from "@/lib/auth";
import { cx, formatDate, formatNumber, timeAgo } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { useLiveEvent } from "@/lib/live";
import { SEVERITIES, severityRank, severityStyle } from "@/lib/severity";
import { IOC_TYPES, type AlertSummary, type DashboardSummary, type Page, type RegionalIncident, type Timeseries, type VulnSummary } from "@/lib/types";

const SEV_SERIES = [...SEVERITIES].reverse().map((s) => ({ key: s, color: severityStyle(s).color }));
const IOC_SERIES = IOC_TYPES.map((t, i) => ({ key: t, color: SERIES_COLORS[i] ?? "var(--color-neutral-solid)" }));
const OPEN_STATUSES = ["new", "acknowledged", "in_progress"];
const DAYS = 14;

const totals = (ts: Timeseries | null): number[] => (ts?.points ?? []).map((p) => p.total);

function MoreLink({ href, children }: { href: string; children: ReactNode }) {
  return (
    <Link href={href} className="link inline-flex items-center gap-1 whitespace-nowrap">
      {children}
      <ArrowRight size={12} aria-hidden />
    </Link>
  );
}

function ChartCard({ title, ts, children, className }: { title: string; ts: { loading: boolean; error: unknown; reload: () => void }; children: ReactNode; className?: string }) {
  return (
    <Card title={title} className={className}>
      {ts.error ? <ErrorState error={ts.error} onRetry={ts.reload} compact /> : ts.loading ? <Skeleton className="h-[220px] w-full" /> : children}
    </Card>
  );
}

/** Open alerts as one segmented bar (share per severity) with the count of each level linking to its list. */
function OpenAlerts({ s }: { s: DashboardSummary | null }) {
  const counts = SEVERITIES.map((sev) => ({ sev, n: s?.alerts.open_by_severity[sev] ?? 0 }));
  const total = counts.reduce((n, c) => n + c.n, 0);
  return (
    <div className="card col-span-2 flex flex-col p-4 2xl:col-span-3">
      <div className="flex items-baseline justify-between gap-2">
        <div className="text-xs font-medium text-muted">Open alerts</div>
        <MoreLink href="/alerts?status=new&status=acknowledged&status=in_progress">Open queue</MoreLink>
      </div>
      <div className="mt-1.5 text-2xl font-semibold leading-none text-fg">{s ? formatNumber(total) : <Skeleton className="h-6 w-12" />}</div>
      <div className="mt-3 flex h-2 gap-0.5 overflow-hidden rounded-full bg-panel-3" role="img" aria-label={s ? `Open alerts by severity: ${counts.map((c) => `${c.n} ${c.sev}`).join(", ")}` : "Loading"}>
        {total > 0 ? counts.filter((c) => c.n > 0).map((c) => <span key={c.sev} className={cx("h-full", severityStyle(c.sev).dot)} style={{ width: `${(c.n / total) * 100}%` }} />) : null}
      </div>
      <ul className="mt-3 grid grid-cols-5 gap-1">
        {counts.map(({ sev, n }) => (
          <li key={sev} className="min-w-0">
            <Link href={`/alerts?severity=${sev}`} title={`Open ${sev} alerts`} className="block rounded-md px-1.5 py-1 hover:bg-panel-2">
              <div className="text-base font-semibold tabular-nums leading-tight text-fg">{s ? formatNumber(n) : "–"}</div>
              <div className="flex items-center gap-1 text-xs text-muted">
                <SeverityMark severity={sev} />
                <span className="truncate first-letter:uppercase">{sev}</span>
              </div>
            </Link>
          </li>
        ))}
      </ul>
    </div>
  );
}

function ListSkeleton({ rows: n = 5 }: { rows?: number }) {
  return (
    <div className="space-y-3 p-4" role="status" aria-label="Loading">
      {Array.from({ length: n }, (_, i) => (
        <Skeleton key={i} className="h-5 w-full" />
      ))}
    </div>
  );
}

const rowCls = "flex items-center gap-3 border-b border-line px-4 py-2.5 last:border-b-0 hover:bg-panel-2/70";

function TopAlerts({ q }: { q: ReturnType<typeof useApiQuery<Page<AlertSummary>>> }) {
  const items = useMemo(
    () => [...(q.data?.items ?? [])].sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || b.risk_score - a.risk_score).slice(0, 6),
    [q.data],
  );
  return (
    <Card title="Needs attention" label="Top open alerts" actions={<MoreLink href="/alerts?severity=critical&severity=high&status=new&status=acknowledged&status=in_progress">All critical and high</MoreLink>} flush className="xl:col-span-2">
      {q.error ? (
        <div className="p-4">
          <ErrorState error={q.error} onRetry={q.reload} compact />
        </div>
      ) : !q.data ? (
        <ListSkeleton rows={6} />
      ) : items.length === 0 ? (
        <EmptyState icon={ShieldCheck} title="No open critical or high alerts">
          The queue is clear at the top. Lower severities are in the <Link href="/alerts" className="link">alert list</Link>.
        </EmptyState>
      ) : (
        <ul>
          {items.map((a) => (
            <li key={a.id} className={rowCls}>
              <span className="w-[5.5rem] shrink-0">
                <SeverityBadge severity={a.severity} />
              </span>
              <div className="min-w-0 flex-1">
                <Link href={`/alerts?open=${a.id}`} className="block truncate font-medium text-fg hover:underline" title={a.title}>
                  {a.title}
                </Link>
                <div className="flex flex-wrap items-center gap-x-2 text-xs text-muted">
                  {a.asset ? <span className="max-w-56 truncate font-mono">{a.asset.value}</span> : null}
                  <span>{a.assignee?.display_name ?? "Unassigned"}</span>
                  <span>{timeAgo(a.last_seen_at)}</span>
                </div>
              </div>
              <span className="hidden shrink-0 sm:block">
                <StatusBadge status={a.status} />
              </span>
              <span className="shrink-0">
                <ScoreBar score={a.risk_score} />
              </span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function ExploitedVulns({ q }: { q: ReturnType<typeof useApiQuery<Page<VulnSummary>>> }) {
  const items = useMemo(
    () => [...(q.data?.items ?? [])].sort((a, b) => b.open_matches - a.open_matches || (b.kev_date_added ?? "").localeCompare(a.kev_date_added ?? "")).slice(0, 6),
    [q.data],
  );
  return (
    <Card title="Exploited vulnerabilities (KEV)" actions={<MoreLink href="/vulnerabilities?kev=true">KEV catalogue</MoreLink>} flush>
      {q.error ? (
        <div className="p-4">
          <ErrorState error={q.error} onRetry={q.reload} compact />
        </div>
      ) : !q.data ? (
        <ListSkeleton rows={6} />
      ) : items.length === 0 ? (
        <EmptyState title="No KEV entries yet">
          They arrive with the CISA KEV feed. Check it under <Link href="/feeds" className="link">Feeds</Link>.
        </EmptyState>
      ) : (
        <ul>
          {items.map((v) => (
            <li key={v.cve_id} className={rowCls}>
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                  <Link href={`/vulnerabilities?cve=${v.cve_id}`} className="font-mono text-[13px] font-medium text-fg hover:underline">
                    {v.cve_id}
                  </Link>
                  {v.open_matches > 0 ? (
                    <Badge tone="danger">
                      {v.open_matches} {v.open_matches === 1 ? "asset" : "assets"} affected
                    </Badge>
                  ) : null}
                  {v.kev_ransomware === "Known" ? <Badge tone="magenta">Ransomware</Badge> : null}
                </div>
                <div className="truncate text-xs text-muted" title={v.description ?? undefined}>
                  {v.description ?? "No description"}
                </div>
              </div>
              <div className="shrink-0 text-right text-xs text-muted">
                <div className="font-mono text-[13px] tabular-nums text-fg">{v.cvss_score != null ? `CVSS ${v.cvss_score.toFixed(1)}` : "CVSS —"}</div>
                <div>{v.kev_due_date ? `due ${formatDate(v.kev_due_date)}` : v.kev_date_added ? `added ${formatDate(v.kev_date_added)}` : ""}</div>
              </div>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function RegionalIncidents({ q }: { q: ReturnType<typeof useApiQuery<Page<RegionalIncident>>> }) {
  const items = q.data?.items ?? [];
  return (
    <Card title="Regional incidents" actions={<MoreLink href="/regional">All incidents</MoreLink>} flush>
      {q.error ? (
        <div className="p-4">
          <ErrorState error={q.error} onRetry={q.reload} compact />
        </div>
      ) : !q.data ? (
        <ListSkeleton />
      ) : items.length === 0 ? (
        <EmptyState title="No regional incidents yet">
          Enable a source under <Link href="/regional/sources" className="link">Regional sources</Link> to start collecting.
        </EmptyState>
      ) : (
        <ul>
          {items.map((i) => (
            <li key={i.id} className={rowCls}>
              <span className="w-[5.5rem] shrink-0">
                <SeverityBadge severity={i.severity} />
              </span>
              <div className="min-w-0 flex-1">
                <Link href={`/regional/incidents/${i.id}`} className="block truncate font-medium text-fg hover:underline" title={i.title}>
                  {i.title}
                </Link>
                <div className="flex flex-wrap items-center gap-x-2 text-xs text-muted">
                  <span>{i.countries.length ? i.countries.join(", ") : "Global"}</span>
                  <span>{i.category.replace(/_/g, " ")}</span>
                  <span>
                    {i.source_count} {i.source_count === 1 ? "source" : "sources"}
                  </span>
                  <span>{timeAgo(i.last_seen_at)}</span>
                </div>
              </div>
              <span className="shrink-0">
                <StatusBadge status={i.review_status} />
              </span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

export default function DashboardPage() {
  const { can } = useAuth();
  const allowed = can("dashboard:read");
  const summary = useApiQuery<DashboardSummary>(allowed ? "/dashboard/summary" : null);
  const q = (metric: string) => ({ metric, days: DAYS });
  const alertsTs = useApiQuery<Timeseries>(allowed ? "/dashboard/timeseries" : null, q("alerts"));
  const iocsTs = useApiQuery<Timeseries>(allowed ? "/dashboard/timeseries" : null, q("iocs"));
  const kevTs = useApiQuery<Timeseries>(allowed ? "/dashboard/timeseries" : null, q("kev"));
  const expTs = useApiQuery<Timeseries>(allowed ? "/dashboard/timeseries" : null, q("exposures"));
  const showAlerts = allowed && can("alerts:read");
  const showVulns = allowed && can("vulns:read");
  const showRegional = allowed && can("regional:read");
  const topAlerts = useApiQuery<Page<AlertSummary>>(showAlerts ? "/alerts" : null, { status: OPEN_STATUSES, severity: ["critical", "high"], limit: 30 });
  const kev = useApiQuery<Page<VulnSummary>>(showVulns ? "/vulnerabilities" : null, { kev: true, limit: 30 });
  const regional = useApiQuery<Page<RegionalIncident>>(showRegional ? "/regional/incidents" : null, { limit: 5 });
  const [ticker, setTicker] = useState<Array<AlertSummary & { _event: string; _at: number }>>([]);
  const { setData, reload } = summary;
  const reloadTop = topAlerts.reload;

  // Counters update locally on alert.created; alert.updated may change open counts, so refetch (debounced).
  const refetchTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const scheduleRefetch = useCallback(() => {
    if (refetchTimer.current) clearTimeout(refetchTimer.current);
    refetchTimer.current = setTimeout(() => {
      reload();
      reloadTop();
    }, 1500);
  }, [reload, reloadTop]);
  useEffect(() => () => void (refetchTimer.current && clearTimeout(refetchTimer.current)), []);

  useLiveEvent(["alert.created", "alert.updated"], (type, alert) => {
    setTicker((t) => [{ ...alert, _event: type, _at: Date.now() }, ...t.filter((x) => !(x.id === alert.id && x._event === type))].slice(0, 12));
    if (type === "alert.created") {
      setData((s) =>
        s
          ? {
              ...s,
              alerts: {
                new_24h: s.alerts.new_24h + 1,
                open_by_severity: { ...s.alerts.open_by_severity, [alert.severity]: (s.alerts.open_by_severity[alert.severity] ?? 0) + 1 },
              },
            }
          : s,
      );
      if (alert.severity === "critical" || alert.severity === "high") scheduleRefetch();
    } else scheduleRefetch();
  });
  useLiveEvent(["feed.run_finished", "exposure.detected"], () => scheduleRefetch());

  if (!allowed) return <NotPermitted />;
  const s = summary.data;
  const unhealthy = s ? s.feeds.filter((f) => f.status === "failing" || f.status === "missing_key").length : 0;
  const feeds = s ? [...s.feeds].sort((a, b) => Number(b.status === "failing") - Number(a.status === "failing") || Number(b.status === "missing_key") - Number(a.status === "missing_key")) : [];

  return (
    <div>
      <PageHeader title="Dashboard" description={s ? `Security posture at a glance · updated ${timeAgo(s.generated_at)}` : "Security posture at a glance"} />
      {summary.error ? (
        <div className="mb-4">
          <ErrorState error={summary.error} onRetry={summary.reload} />
        </div>
      ) : (
        <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-4 2xl:grid-cols-9">
          <OpenAlerts s={s} />
          <Kpi
            label="New alerts, 24 h"
            value={s ? formatNumber(s.alerts.new_24h) : <Skeleton className="h-6 w-12" />}
            trend={<Sparkline values={totals(alertsTs.data)} />}
            sub={<Delta values={totals(alertsTs.data)} upIs="bad" />}
            href="/alerts"
          />
          <Kpi
            label="Active IOCs"
            value={s ? formatNumber(s.iocs.active) : <Skeleton className="h-6 w-16" />}
            trend={<Sparkline values={totals(iocsTs.data)} />}
            sub={s ? `+${formatNumber(s.iocs.new_24h)} in 24 h` : null}
            href="/iocs"
          />
          <Kpi
            label="KEV added, 7 days"
            value={s ? formatNumber(s.vulns.kev_added_7d) : <Skeleton className="h-6 w-10" />}
            trend={<Sparkline values={totals(kevTs.data)} />}
            sub={s ? `${formatNumber(s.vulns.kev_total)} in catalogue` : null}
            href="/vulnerabilities?kev=true"
          />
          <Kpi
            label="Vulnerable assets"
            value={s ? formatNumber(s.vulns.open_matches) : <Skeleton className="h-6 w-12" />}
            sub={s ? <span className={s.vulns.critical_open_matches > 0 ? "font-medium text-danger" : undefined}>{formatNumber(s.vulns.critical_open_matches)} critical · open matches</span> : null}
            href="/vulnerabilities?matched=true"
          />
          <Kpi
            label="Open exposures"
            value={s ? formatNumber(s.exposures.open) : <Skeleton className="h-6 w-10" />}
            trend={<Sparkline values={totals(expTs.data)} />}
            sub={s ? `+${formatNumber(s.exposures.new_7d)} in 7 days` : null}
            href="/exposures"
          />
          <Kpi
            label="Feeds healthy"
            value={s ? <>{formatNumber(s.feeds.filter((f) => f.status === "ok").length)}<span className="text-base font-medium text-muted"> / {formatNumber(s.feeds.length)}</span></> : <Skeleton className="h-6 w-14" />}
            sub={s ? <span className={unhealthy > 0 ? "font-medium text-danger" : undefined}>{unhealthy > 0 ? `${formatNumber(unhealthy)} need attention` : "none need attention"}</span> : null}
            href="/feeds"
          />
        </div>
      )}

      <div className="grid grid-cols-1 gap-3 xl:grid-cols-3">
        {showAlerts ? <TopAlerts q={topAlerts} /> : null}
        <Card
          title="Feed health"
          actions={
            <>
              {s ? unhealthy > 0 ? <Badge tone="danger">{unhealthy} need attention</Badge> : <Badge tone="ok">All healthy</Badge> : null}
              <MoreLink href="/feeds">Manage feeds</MoreLink>
            </>
          }
          flush
        >
          {!s ? (
            summary.error ? null : <ListSkeleton rows={6} />
          ) : (
            <ul>
              {feeds.map((f) => (
                <li key={f.key} className="flex items-center justify-between gap-2 border-b border-line px-4 py-2 text-sm last:border-b-0">
                  <span className="truncate" title={f.name}>
                    {f.name}
                  </span>
                  <span className="flex shrink-0 items-center gap-2">
                    <span className="text-xs text-muted">{f.last_success_at ? timeAgo(f.last_success_at) : "never"}</span>
                    <StatusBadge status={f.status} />
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <ChartCard title={`Alerts by severity · ${DAYS} days`} ts={alertsTs} className="xl:col-span-2">
          <StackedBarChart data={rows(alertsTs.data)} series={SEV_SERIES} label={`Alerts per day by severity, last ${DAYS} days`} />
        </ChartCard>
        {showVulns ? <ExploitedVulns q={kev} /> : null}

        {showRegional ? <RegionalIncidents q={regional} /> : null}
        <ChartCard title={`IOC ingest by type · ${DAYS} days`} ts={iocsTs}>
          <StackedBarChart data={rows(iocsTs.data)} series={IOC_SERIES} label={`Indicators ingested per day by type, last ${DAYS} days`} />
        </ChartCard>
        <Card title="Live alerts" label="Live alerts" actions={<span className="text-muted">as they are created or updated</span>} flush>
          {ticker.length === 0 ? (
            <EmptyState icon={Radio} title="Waiting for events…">
              New and updated alerts appear here as they happen.
            </EmptyState>
          ) : (
            <ul aria-live="polite">
              {ticker.map((a) => (
                <li key={`${a.id}-${a._event}`} className={rowCls}>
                  <SeverityBadge severity={a.severity} />
                  <div className="min-w-0 flex-1">
                    <Link href={`/alerts?open=${a.id}`} className="block truncate text-sm text-fg hover:underline" title={a.title}>
                      {a.title}
                    </Link>
                    <div className="flex items-center gap-2 text-xs text-muted">
                      <span>{a._event === "alert.created" ? "created" : "updated"}</span>
                      <StatusBadge status={a.status} />
                      <span>{timeAgo(new Date(a._at).toISOString())}</span>
                    </div>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <ChartCard title={`KEV additions · ${DAYS} days`} ts={kevTs}>
          <StackedBarChart data={rows(kevTs.data)} series={[{ key: "total", color: SERIES_COLORS[0], label: "KEV added" }]} label={`KEV entries added per day, last ${DAYS} days`} />
        </ChartCard>
        <ChartCard title={`Exposures trend · ${DAYS} days`} ts={expTs} className="xl:col-span-2">
          <StackedAreaChart data={rows(expTs.data)} series={SEV_SERIES} label={`Exposures detected per day by severity, last ${DAYS} days`} />
        </ChartCard>
      </div>
    </div>
  );
}
