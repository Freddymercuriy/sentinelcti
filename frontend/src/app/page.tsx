"use client";

import Link from "next/link";
import { useCallback, useEffect, useRef, useState } from "react";
import { StackedAreaChart, StackedBarChart, rows } from "@/components/charts/StackedBars";
import { SeverityBadge, StatusBadge } from "@/components/ui/Badge";
import { PageHeader } from "@/components/ui/Display";
import { ErrorState, NotPermitted, Skeleton } from "@/components/ui/States";
import { useAuth } from "@/lib/auth";
import { cx, formatNumber, timeAgo } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { useLiveEvent } from "@/lib/live";
import { SEVERITIES, severityStyle } from "@/lib/severity";
import { IOC_TYPES, type AlertSummary, type DashboardSummary, type Timeseries } from "@/lib/types";

const SEV_SERIES = [...SEVERITIES].reverse().map((s) => ({ key: s, color: severityStyle(s).hex }));
const IOC_COLORS = ["#38bdf8", "#a78bfa", "#34d399", "#f472b6", "#2dd4bf", "#a3e635", "#818cf8"];
const IOC_SERIES = IOC_TYPES.map((t, i) => ({ key: t, color: IOC_COLORS[i] ?? "#94a3b8" }));

function Kpi({ label, value, sub, href, accent }: { label: string; value: React.ReactNode; sub?: React.ReactNode; href?: string; accent?: string }) {
  const body = (
    <div className={cx("card h-full p-3 transition-colors", href && "hover:border-line-strong")}>
      <div className="text-[11px] font-semibold uppercase tracking-wider text-muted">{label}</div>
      <div className={cx("mt-1 text-2xl font-semibold tabular-nums", accent ?? "text-fg")}>{value}</div>
      {sub ? <div className="mt-0.5 text-xs text-muted">{sub}</div> : null}
    </div>
  );
  return href ? (
    <Link href={href} className="block rounded-lg">
      {body}
    </Link>
  ) : (
    body
  );
}

function ChartCard({ title, ts, children }: { title: string; ts: { loading: boolean; error: unknown; reload: () => void }; children: React.ReactNode }) {
  return (
    <section className="card p-3" aria-label={title}>
      <h2 className="mb-2 text-sm font-semibold text-fg">{title}</h2>
      {ts.error ? <ErrorState error={ts.error} onRetry={ts.reload} compact /> : ts.loading ? <Skeleton className="h-[220px] w-full" /> : children}
    </section>
  );
}

export default function DashboardPage() {
  const { can } = useAuth();
  const allowed = can("dashboard:read");
  const summary = useApiQuery<DashboardSummary>(allowed ? "/dashboard/summary" : null);
  const q = (metric: string) => ({ metric, days: 14 });
  const alertsTs = useApiQuery<Timeseries>(allowed ? "/dashboard/timeseries" : null, q("alerts"));
  const iocsTs = useApiQuery<Timeseries>(allowed ? "/dashboard/timeseries" : null, q("iocs"));
  const kevTs = useApiQuery<Timeseries>(allowed ? "/dashboard/timeseries" : null, q("kev"));
  const expTs = useApiQuery<Timeseries>(allowed ? "/dashboard/timeseries" : null, q("exposures"));
  const [ticker, setTicker] = useState<Array<AlertSummary & { _event: string; _at: number }>>([]);
  const { setData, reload } = summary;

  // Counters update locally on alert.created; alert.updated may change open counts, so refetch (debounced).
  const refetchTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const scheduleRefetch = useCallback(() => {
    if (refetchTimer.current) clearTimeout(refetchTimer.current);
    refetchTimer.current = setTimeout(reload, 1500);
  }, [reload]);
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
    } else scheduleRefetch();
  });
  useLiveEvent(["feed.run_finished", "exposure.detected"], () => scheduleRefetch());

  if (!allowed) return <NotPermitted />;
  const s = summary.data;
  const openTotal = s ? SEVERITIES.reduce((n, sev) => n + (s.alerts.open_by_severity[sev] ?? 0), 0) : 0;

  return (
    <div>
      <PageHeader title="Dashboard" description={s ? `Generated ${timeAgo(s.generated_at)}` : "Security posture at a glance"} />
      {summary.error ? (
        <ErrorState error={summary.error} onRetry={summary.reload} />
      ) : (
        <div className="mb-4 grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-7">
          <div className="card col-span-2 p-3 md:col-span-4 xl:col-span-2">
            <div className="flex items-baseline justify-between">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-muted">Open alerts</div>
              <div className="text-xs text-muted">{s ? `${formatNumber(openTotal)} total` : ""}</div>
            </div>
            <div className="mt-2 grid grid-cols-5 gap-1">
              {SEVERITIES.map((sev) => (
                <Link key={sev} href={`/alerts?severity=${sev}`} title={`Open ${sev} alerts`} className="min-w-0 rounded-md border border-line bg-panel-2 px-0.5 py-1.5 text-center hover:border-line-strong">
                  <div className={cx("text-xl font-semibold tabular-nums", severityStyle(sev).badge.split(" ")[0])}>
                    {s ? formatNumber(s.alerts.open_by_severity[sev] ?? 0) : <Skeleton className="h-6 w-8" />}
                  </div>
                  <div className="truncate text-[10px] tracking-tight text-muted">{sev}</div>
                </Link>
              ))}
            </div>
          </div>
          <Kpi label="New alerts 24h" value={s ? formatNumber(s.alerts.new_24h) : <Skeleton className="h-7 w-12" />} href="/alerts" />
          <Kpi label="Active IOCs" value={s ? formatNumber(s.iocs.active) : <Skeleton className="h-7 w-16" />} sub={s ? `+${formatNumber(s.iocs.new_24h)} in 24h` : null} href="/iocs" />
          <Kpi
            label="KEV added 7d"
            value={s ? formatNumber(s.vulns.kev_added_7d) : <Skeleton className="h-7 w-10" />}
            sub={s ? `${formatNumber(s.vulns.kev_total)} in catalogue` : null}
            href="/vulnerabilities?kev=true"
            accent="text-sev-high"
          />
          <Kpi
            label="Vuln matches"
            value={s ? `${formatNumber(s.vulns.open_matches)} / ${formatNumber(s.vulns.critical_open_matches)}` : <Skeleton className="h-7 w-16" />}
            sub="open / critical"
            href="/vulnerabilities?matched=true"
          />
          <Kpi label="Open exposures" value={s ? formatNumber(s.exposures.open) : <Skeleton className="h-7 w-10" />} sub={s ? `+${formatNumber(s.exposures.new_7d)} in 7d` : null} href="/exposures" />
        </div>
      )}

      <div className="grid grid-cols-1 gap-3 xl:grid-cols-3">
        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2 xl:col-span-2">
          <ChartCard title="Alerts by severity · 14 days" ts={alertsTs}>
            <StackedBarChart data={rows(alertsTs.data)} series={SEV_SERIES} />
          </ChartCard>
          <ChartCard title="IOC ingest by type · 14 days" ts={iocsTs}>
            <StackedBarChart data={rows(iocsTs.data)} series={IOC_SERIES} />
          </ChartCard>
          <ChartCard title="KEV additions · 14 days" ts={kevTs}>
            <StackedBarChart data={rows(kevTs.data)} series={[{ key: "total", color: "#f97316", label: "KEV added" }]} />
          </ChartCard>
          <ChartCard title="Exposures trend · 14 days" ts={expTs}>
            <StackedAreaChart data={rows(expTs.data)} series={SEV_SERIES} />
          </ChartCard>
        </div>
        <div className="flex flex-col gap-3">
          <section className="card p-3" aria-label="Live alerts">
            <div className="mb-2 flex items-center justify-between">
              <h2 className="text-sm font-semibold">Live alert ticker</h2>
              <span className="text-xs text-muted">alert.created / alert.updated</span>
            </div>
            {ticker.length === 0 ? (
              <p className="py-6 text-center text-sm text-muted">Waiting for events…</p>
            ) : (
              <ul className="space-y-1.5" aria-live="polite">
                {ticker.map((a) => (
                  <li key={`${a.id}-${a._event}`} className="flex items-start gap-2 rounded-md border border-line bg-panel-2 px-2 py-1.5">
                    <SeverityBadge severity={a.severity} />
                    <div className="min-w-0 flex-1">
                      <Link href={`/alerts?open=${a.id}`} className="block truncate text-sm text-fg hover:underline" title={a.title}>
                        {a.title}
                      </Link>
                      <div className="flex items-center gap-2 text-[11px] text-muted">
                        <span>{a._event === "alert.created" ? "created" : "updated"}</span>
                        <StatusBadge status={a.status} />
                        <span>{timeAgo(new Date(a._at).toISOString())}</span>
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </section>
          <section className="card p-3" aria-label="Feed health">
            <div className="mb-2 flex items-center justify-between">
              <h2 className="text-sm font-semibold">Feed health</h2>
              <Link href="/feeds" className="text-xs text-sky-300 hover:underline">
                Manage feeds
              </Link>
            </div>
            {!s ? (
              <Skeleton className="h-40 w-full" />
            ) : (
              <ul className="divide-y divide-line">
                {s.feeds.map((f) => (
                  <li key={f.key} className="flex items-center justify-between gap-2 py-1.5 text-sm">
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
          </section>
        </div>
      </div>
    </div>
  );
}
