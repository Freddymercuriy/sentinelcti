"use client";

import { useEffect, useState } from "react";
import { StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Mono, PageHeader, tableCls } from "@/components/ui/Display";
import { Field, Toggle } from "@/components/ui/Form";
import { Drawer, Modal } from "@/components/ui/Overlay";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { SortHead, TableToolbar, useSort, type Column } from "@/components/ui/Table";
import { useAuth } from "@/lib/auth";
import { cx, formatDateTime, timeAgo } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { useLiveEvent } from "@/lib/live";
import { RELIABILITIES, TLPS, type Feed, type FeedRun, type FeedUpdate, type Reliability, type Tlp } from "@/lib/types";
import { useAction } from "@/lib/useAction";

const interval = (s: number) => (s % 86400 === 0 ? `${s / 86400} d` : s % 3600 === 0 ? `${s / 3600} h` : `${Math.round(s / 60)} min`);

function RunHistory({ feed, onClose }: { feed: Feed | null; onClose: () => void }) {
  const runs = useApiQuery<FeedRun[]>(feed ? `/feeds/${feed.key}/runs` : null, { limit: 50 });
  return (
    <Drawer open={!!feed} onClose={onClose} title={feed ? `${feed.name} · run history` : ""} subtitle={feed ? <Mono>{feed.key}</Mono> : null}>
      {runs.error ? (
        <ErrorState error={runs.error} onRetry={runs.reload} />
      ) : !runs.data ? (
        <TableSkeleton rows={8} cols={6} />
      ) : runs.data.length === 0 ? (
        <EmptyState title="This feed has never run" />
      ) : (
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <thead>
              <tr>{["Started", "Trigger", "Status", "Duration", "Fetched", "Created", "Updated", "Rejected", "Allowlisted"].map((h) => <th key={h} className={tableCls.th}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {runs.data.map((r) => (
                <tr key={r.id} className={tableCls.tr}>
                  <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>{formatDateTime(r.started_at)}{r.error ? <div className="max-w-64 truncate text-danger" title={r.error}>{r.error}</div> : null}</td>
                  <td className={cx(tableCls.td, "text-xs")}>{r.trigger}</td>
                  <td className={tableCls.td}><StatusBadge status={r.status} /></td>
                  <td className={cx(tableCls.td, "text-xs tabular-nums")}>{r.finished_at ? `${Math.max(0, Math.round((Date.parse(r.finished_at) - Date.parse(r.started_at)) / 1000))} s` : "…"}</td>
                  {[r.fetched, r.created, r.updated, r.rejected, r.allowlisted].map((n, i) => <td key={i} className={cx(tableCls.td, "text-right font-mono text-xs tabular-nums")}>{n}</td>)}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Drawer>
  );
}

function ConfigureDialog({ feed, onClose, onSaved }: { feed: Feed | null; onClose: () => void; onSaved: (f: Feed) => void }) {
  const { client } = useAuth();
  const { attempt, busy } = useAction();
  const [form, setForm] = useState<Required<{ [K in keyof FeedUpdate]: NonNullable<FeedUpdate[K]> }> | null>(null);
  useEffect(() => {
    if (feed) setForm({ enabled: feed.enabled, interval_seconds: feed.interval_seconds, reliability: feed.reliability, default_confidence: feed.default_confidence, default_tlp: feed.default_tlp });
  }, [feed]);
  const intervalOk = !!form && form.interval_seconds >= 60 && form.interval_seconds <= 604800;
  const confOk = !!form && form.default_confidence >= 0 && form.default_confidence <= 100;
  return (
    <Modal
      open={!!feed && !!form}
      onClose={onClose}
      title={feed ? `Configure ${feed.name}` : ""}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={!intervalOk || !confOk} busy={busy === "save"} onClick={async () => {
            if (!feed || !form) return;
            const f = await attempt("save", () => client.patch<Feed>(`/feeds/${feed.key}`, form), "Feed updated");
            if (f) onSaved(f);
          }}>Save</Button>
        </>
      }
    >
      {form ? (
        <div className="grid grid-cols-2 gap-3">
          <label className="col-span-2 flex items-center gap-2 text-sm"><Toggle label="Feed enabled" checked={form.enabled} onChange={(v) => setForm({ ...form, enabled: v })} /> Enabled</label>
          <Field label="Interval (seconds)" hint="60 s – 7 days" error={intervalOk ? null : "Between 60 and 604800"}>
            <input className="input" type="number" min={60} max={604800} value={form.interval_seconds} onChange={(e) => setForm({ ...form, interval_seconds: Number(e.target.value) })} />
          </Field>
          <Field label="Source reliability (Admiralty)">
            <select className="input" value={form.reliability} onChange={(e) => setForm({ ...form, reliability: e.target.value as Reliability })}>
              {RELIABILITIES.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
          </Field>
          <Field label="Default confidence" error={confOk ? null : "0–100"}>
            <input className="input" type="number" min={0} max={100} value={form.default_confidence} onChange={(e) => setForm({ ...form, default_confidence: Number(e.target.value) })} />
          </Field>
          <Field label="Default TLP">
            <select className="input" value={form.default_tlp} onChange={(e) => setForm({ ...form, default_tlp: e.target.value as Tlp })}>
              {TLPS.map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
          </Field>
          <p className="col-span-2 text-xs text-muted">API keys are managed under Admin → Integrations.</p>
        </div>
      ) : null}
    </Modal>
  );
}

const HEALTH_RANK: Record<string, number> = { failing: 0, missing_key: 1, never_run: 2, ok: 3, disabled: 4 };
const COLUMNS: Column<Feed>[] = [
  { label: "Feed", sort: (f) => f.name },
  { label: "Status", sort: (f) => HEALTH_RANK[f.status] ?? 5 },
  { label: "Schedule", sort: (f) => f.interval_seconds },
  { label: "Reliability", sort: (f) => f.reliability },
  { label: "Conf.", sort: (f) => f.default_confidence },
  { label: "TLP", sort: (f) => f.default_tlp },
  { label: "Last run", sort: (f) => f.last_run?.started_at },
  { label: "Last success", sort: (f) => f.last_success_at },
  { label: "Failures", sort: (f) => f.consecutive_failures, align: "center" },
  { label: "", srLabel: "Actions" },
];

export default function FeedsPage() {
  const { client, can } = useAuth();
  const allowed = can("feeds:read");
  const feeds = useApiQuery<Feed[]>(allowed ? "/feeds" : null, { module: "intel" });
  const { attempt, busy } = useAction();
  const [history, setHistory] = useState<Feed | null>(null);
  const [configuring, setConfiguring] = useState<Feed | null>(null);
  const { sorted, sort, toggle } = useSort(feeds.data, COLUMNS);
  useLiveEvent(["feed.run_finished"], () => feeds.reload());
  if (!allowed) return <NotPermitted />;
  return (
    <div>
      <PageHeader title="Threat feeds" description="Connector health, schedules and manual pulls" />
      {feeds.error ? (
        <ErrorState error={feeds.error} onRetry={feeds.reload} />
      ) : (
        <>
        <TableToolbar>{feeds.data ? `${feeds.data.length} feeds · ${feeds.data.filter((f) => f.status === "ok").length} healthy · ${feeds.data.filter((f) => f.status === "failing" || f.status === "missing_key").length} need attention` : null}</TableToolbar>
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <SortHead columns={COLUMNS} sort={sort} onSort={toggle} />
            <tbody>
              {!feeds.data ? (
                <tr><td colSpan={10}><TableSkeleton rows={7} cols={8} /></td></tr>
              ) : (
                sorted.map((f) => {
                  const runnable = f.enabled && (!f.requires_key || f.has_key);
                  return (
                    <tr key={f.key} className={tableCls.tr}>
                      <td className={tableCls.td}>
                        <div className="font-medium">{f.name}</div>
                        <div className="font-mono text-xs text-muted">{f.key}{f.requires_key ? (f.has_key ? " · key set" : " · key missing") : ""}</div>
                      </td>
                      <td className={tableCls.td}><StatusBadge status={f.status} /></td>
                      <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>every {interval(f.interval_seconds)}</td>
                      <td className={cx(tableCls.td, "font-mono")}>{f.reliability}</td>
                      <td className={cx(tableCls.td, "font-mono text-xs")}>{f.default_confidence}</td>
                      <td className={cx(tableCls.td, "text-xs")}>{f.default_tlp}</td>
                      <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>
                        {f.last_run ? (
                          <>
                            <StatusBadge status={f.last_run.status} /> <span className="text-muted">{timeAgo(f.last_run.started_at)}</span>
                            <div className="text-muted">{f.last_run.fetched} fetched · {f.last_run.created} new</div>
                          </>
                        ) : <span className="text-muted">never</span>}
                      </td>
                      <td className={cx(tableCls.td, "text-xs text-muted")}>{f.last_success_at ? timeAgo(f.last_success_at) : "never"}</td>
                      <td className={cx(tableCls.td, "text-center", f.consecutive_failures > 0 && "font-semibold text-danger")}>{f.consecutive_failures}</td>
                      <td className={cx(tableCls.td, "space-x-1 whitespace-nowrap text-right")}>
                        {can("feeds:run") ? (
                          <Button size="sm" disabled={!runnable} title={runnable ? "Queue a manual pull" : "Enable the feed and set its API key first"} busy={busy === `run-${f.key}`} onClick={() => void attempt(`run-${f.key}`, () => client.post(`/feeds/${f.key}/run`), `${f.name}: run queued`)}>
                            Run now
                          </Button>
                        ) : null}
                        <Button size="sm" variant="ghost" onClick={() => setHistory(f)}>History</Button>
                        {can("feeds:configure") ? <Button size="sm" variant="ghost" onClick={() => setConfiguring(f)}>Configure</Button> : null}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
        </>
      )}
      <RunHistory feed={history} onClose={() => setHistory(null)} />
      <ConfigureDialog feed={configuring} onClose={() => setConfiguring(null)} onSaved={(f) => { setConfiguring(null); feeds.setData((l) => (l ?? []).map((x) => (x.key === f.key ? f : x))); }} />
    </div>
  );
}
