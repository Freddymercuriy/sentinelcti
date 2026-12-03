"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useMemo, useState } from "react";
import { TAG_RE, TECHNIQUE_RE, ScoreBreakdownView, TechniqueChips, Timeline } from "@/components/domain";
import { SeverityBadge, StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { JsonViewer, KeyValue, Mono, PageHeader, ScoreBar, Section, tableCls } from "@/components/ui/Display";
import { ChipGroup, Field, ListInput } from "@/components/ui/Form";
import { Drawer, useConfirm } from "@/components/ui/Overlay";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { SortHead, TableFooter, TableToolbar, useSort, type Column } from "@/components/ui/Table";
import { useAuth } from "@/lib/auth";
import { cx, formatDateTime, humanize, localInputToIso, timeAgo } from "@/lib/format";
import { useApiQuery, useCursorList, useDebounced } from "@/lib/hooks";
import { useLiveEvent } from "@/lib/live";
import { SEVERITIES, isSeverity, severityRank, type Severity } from "@/lib/severity";
import { ALERT_EVENT_TYPES, ALERT_STATUSES, type AlertDetail, type AlertStatus, type AlertSummary, type User } from "@/lib/types";
import { useAction } from "@/lib/useAction";
import { alertActions } from "@/lib/workflow";

function AlertDrawer({ id, onClose, onChanged }: { id: string | null; onClose: () => void; onChanged: (a: AlertSummary) => void }) {
  const { client, can, isAdmin } = useAuth();
  const { data, error, loading, reload, setData } = useApiQuery<AlertDetail>(id ? `/alerts/${id}` : null);
  const users = useApiQuery<User[]>(id && can("users:read") && can("alerts:write") ? "/users" : null);
  const { attempt, busy } = useAction();
  const confirm = useConfirm();
  const [tags, setTags] = useState<string[]>([]);
  const [techs, setTechs] = useState<string[]>([]);
  const [note, setNote] = useState("");
  useEffect(() => {
    if (data) {
      setTags(data.tags);
      setTechs(data.attack_techniques);
    }
  }, [data]);
  const writable = can("alerts:write");
  const apply = (a: AlertDetail | undefined) => {
    if (a) {
      setData(a);
      onChanged(a);
    }
  };
  const dirty = !!data && (tags.join() !== data.tags.join() || techs.join() !== data.attack_techniques.join());

  return (
    <Drawer
      open={!!id}
      onClose={onClose}
      title={data ? data.title : "Alert"}
      subtitle={data ? <span className="font-mono">{data.id}</span> : null}
    >
      {error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : loading || !data ? (
        <TableSkeleton rows={8} cols={2} />
      ) : (
        <div>
          <div className="mb-4 flex flex-wrap items-center gap-2">
            <SeverityBadge severity={data.severity} />
            <StatusBadge status={data.status} />
            <ScoreBar score={data.risk_score} />
            <span className="text-xs text-muted">
              {data.occurrences}× · first {timeAgo(data.first_seen_at)} · last {timeAgo(data.last_seen_at)}
            </span>
          </div>

          {writable ? (
            <Section title="Actions">
              <div className="flex flex-wrap items-end gap-2">
                {alertActions(data.status, { can, isAdmin }).map((a) => (
                  <Button
                    key={a.to}
                    size="sm"
                    variant={a.to === "resolved" ? "primary" : a.confirm ? "danger" : "secondary"}
                    busy={busy === `t-${a.to}`}
                    onClick={async () => {
                      if (a.confirm && !(await confirm({ title: `${a.label}?`, body: "The alert leaves the open queue. It can be reopened later.", confirmLabel: a.label, danger: true }))) return;
                      apply(await attempt(`t-${a.to}`, () => client.post<AlertDetail>(`/alerts/${data.id}/transition`, { to: a.to, note: note.trim() || null }), `Alert moved to ${humanize(a.to)}`));
                      setNote("");
                    }}
                  >
                    {a.label}
                  </Button>
                ))}
              </div>
              <div className="mt-2 grid grid-cols-1 gap-2 md:grid-cols-2">
                <Field label="Transition note (optional)">
                  <input className="input" maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
                </Field>
                <Field label="Assignee">
                  <select
                    className="input"
                    value={data.assignee?.id ?? ""}
                    disabled={!users.data || busy === "assign"}
                    onChange={async (e) =>
                      apply(await attempt("assign", () => client.post<AlertDetail>(`/alerts/${data.id}/assign`, { assignee_id: e.target.value || null }), "Assignee updated"))
                    }
                  >
                    <option value="">Unassigned</option>
                    {(users.data ?? []).map((u) => (
                      <option key={u.id} value={u.id}>
                        {u.display_name ?? u.email ?? u.id}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
            </Section>
          ) : null}

          <Section title="Summary">
            <p className="mb-2 text-sm text-fg-2">{data.summary ?? "—"}</p>
            <KeyValue
              items={[
                ["Event type", <Mono key="e">{data.event_type}</Mono>],
                ["Rule", data.rule?.name || "—"],
                ["Asset", data.asset ? <Mono key="a">{data.asset.value}</Mono> : "—"],
                ["Entity", <Mono key="en">{`${data.entity_type} · ${data.entity_id}`}</Mono>],
                ["CVSS", data.cvss_score ?? "—"],
                ["Assignee", data.assignee?.display_name ?? "unassigned"],
                ["Created", formatDateTime(data.created_at)],
              ]}
            />
          </Section>

          <Section title="ATT&CK techniques">
            <TechniqueChips ids={data.attack_techniques} />
          </Section>

          {writable ? (
            <Section title="Tags & techniques">
              <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                <ListInput label="Tags" value={tags} onChange={setTags} placeholder="add tag, Enter" normalize={(s) => s.trim().toLowerCase()} validate={(s) => (TAG_RE.test(s) ? null : "Tags: a-z 0-9 : . _ - (max 64)")} />
                <ListInput label="Techniques" mono value={techs} onChange={setTechs} placeholder="T1190" normalize={(s) => s.trim().toUpperCase()} validate={(s) => (TECHNIQUE_RE.test(s) ? null : "Use an ATT&CK id like T1566 or T1566.001")} />
              </div>
              <div className="mt-2 flex justify-end gap-2">
                <Button size="sm" disabled={!dirty} onClick={() => { setTags(data.tags); setTechs(data.attack_techniques); }}>
                  Reset
                </Button>
                <Button
                  size="sm"
                  variant="primary"
                  disabled={!dirty}
                  busy={busy === "patch"}
                  onClick={async () => apply(await attempt("patch", () => client.patch<AlertDetail>(`/alerts/${data.id}`, { tags, attack_techniques: techs }), "Alert updated"))}
                >
                  Save
                </Button>
              </div>
            </Section>
          ) : data.tags.length ? (
            <Section title="Tags">
              <div className="flex flex-wrap gap-1">{data.tags.map((t) => <StatusBadge key={t} status={t} />)}</div>
            </Section>
          ) : null}

          <Section title="Score breakdown">
            <ScoreBreakdownView breakdown={data.score_breakdown} />
          </Section>

          <Section title="Notifications">
            {data.notifications.length === 0 ? (
              <p className="text-sm text-muted">No channels notified.</p>
            ) : (
              <div className={tableCls.wrap}>
                <table className={tableCls.table}>
                  <thead>
                    <tr>
                      {["Channel", "Type", "Status", "Attempts", "Sent", "Last error"].map((h) => (
                        <th key={h} className={tableCls.th}>{h}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {data.notifications.map((n) => (
                      <tr key={n.channel_id}>
                        <td className={tableCls.td}>{n.channel_name}</td>
                        <td className={tableCls.td}><Mono>{n.channel_type}</Mono></td>
                        <td className={tableCls.td}><StatusBadge status={n.status} /></td>
                        <td className={tableCls.td}>{n.attempts}</td>
                        <td className={tableCls.td}>{formatDateTime(n.sent_at)}</td>
                        <td className={cx(tableCls.td, "text-xs text-danger")}>{n.last_error ?? ""}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Section>

          <Section title="Evidence">
            <JsonViewer value={data.evidence} label="evidence.json" />
          </Section>

          <Section title="Timeline">
            <Timeline entries={data.timeline} />
          </Section>
        </div>
      )}
    </Drawer>
  );
}

const COLUMNS: Column<AlertSummary>[] = [
  { label: "Severity", sort: (a) => severityRank(a.severity) },
  { label: "Alert", sort: (a) => a.title },
  { label: "Status", sort: (a) => a.status },
  { label: "Risk", sort: (a) => a.risk_score },
  { label: "Asset", sort: (a) => a.asset?.value },
  { label: "Assignee", sort: (a) => a.assignee?.display_name },
  { label: "Seen", sort: (a) => a.occurrences },
  { label: "Last seen", sort: (a) => a.last_seen_at },
];

function AlertsView() {
  const params = useSearchParams();
  const { can } = useAuth();
  const [status, setStatus] = useState<AlertStatus[]>(() => params.getAll("status").filter((s): s is AlertStatus => (ALERT_STATUSES as readonly string[]).includes(s)));
  const [severity, setSeverity] = useState<Severity[]>(() => params.getAll("severity").filter(isSeverity));
  const [eventType, setEventType] = useState(params.get("event_type") ?? "");
  const [technique, setTechnique] = useState("");
  const [q, setQ] = useState(params.get("q") ?? "");
  const [since, setSince] = useState("");
  const [openId, setOpenId] = useState<string | null>(params.get("open"));
  const dq = useDebounced(q);
  const dTech = useDebounced(technique);
  const techValid = !dTech || TECHNIQUE_RE.test(dTech.toUpperCase());
  const query = useMemo(
    () => ({ status, severity, event_type: eventType, technique: techValid ? dTech.toUpperCase() : undefined, q: dq.trim() || undefined, since: localInputToIso(since) }),
    [status, severity, eventType, dTech, techValid, dq, since],
  );
  const list = useCursorList<AlertSummary>(can("alerts:read") ? "/alerts" : null, query);
  const unfiltered = !status.length && !severity.length && !eventType && !dTech && !dq && !since;
  const { setItems } = list;
  const { sorted, sort, toggle } = useSort(list.items, COLUMNS);
  const active = status.length + severity.length + [eventType, dTech, dq, since].filter(Boolean).length;

  useLiveEvent(["alert.created", "alert.updated"], (type, a) => {
    setItems((items) => {
      const i = items.findIndex((x) => x.id === a.id);
      if (i >= 0) return items.map((x) => (x.id === a.id ? a : x));
      return type === "alert.created" && unfiltered ? [a, ...items] : items;
    });
  });

  if (!can("alerts:read")) return <NotPermitted />;
  const clear = () => {
    setStatus([]);
    setSeverity([]);
    setEventType("");
    setTechnique("");
    setQ("");
    setSince("");
  };

  return (
    <div>
      <PageHeader title="Alerts" description="Rule-driven alerts across intelligence, vulnerabilities and exposures" />
      <div className="card mb-3 space-y-3 p-3" role="search" aria-label="Alert filters">
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-[minmax(0,2fr)_repeat(3,minmax(0,1fr))]">
          <Field label="Search title" className="col-span-2 lg:col-span-1">
            <input className="input" type="search" maxLength={200} value={q} onChange={(e) => setQ(e.target.value)} placeholder="e.g. CVE-2024-3400" />
          </Field>
          <Field label="Event type">
            <select className="input" value={eventType} onChange={(e) => setEventType(e.target.value)}>
              <option value="">Any</option>
              {ALERT_EVENT_TYPES.map((t) => (
                <option key={t} value={t}>{t}</option>
              ))}
            </select>
          </Field>
          <Field label="Technique" error={techValid ? null : "e.g. T1190"}>
            <input className="input font-mono" value={technique} onChange={(e) => setTechnique(e.target.value)} placeholder="T1190" />
          </Field>
          <Field label="Created since">
            <input className="input" type="datetime-local" value={since} onChange={(e) => setSince(e.target.value)} />
          </Field>
        </div>
        <div className="flex flex-wrap items-end gap-x-8 gap-y-3">
          <ChipGroup label="Status" options={ALERT_STATUSES} value={status} onChange={setStatus} />
          <ChipGroup label="Severity" options={SEVERITIES} value={severity} onChange={setSeverity} />
          <div className="ml-auto">
            <Button size="sm" variant="ghost" disabled={active === 0} onClick={clear}>
              Clear filters
            </Button>
          </div>
        </div>
      </div>
      <TableToolbar>{active > 0 ? `${active} ${active === 1 ? "filter" : "filters"} applied` : "All alerts, newest first"}</TableToolbar>

      {list.error ? (
        <ErrorState error={list.error} onRetry={list.reload} />
      ) : (
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <SortHead columns={COLUMNS} sort={sort} onSort={toggle} />
            <tbody>
              {list.loading ? (
                <tr><td colSpan={8}><TableSkeleton rows={8} cols={6} /></td></tr>
              ) : list.items.length === 0 ? (
                <tr><td colSpan={8}><EmptyState title={active > 0 ? "No alerts match these filters" : "No alerts yet"} action={active > 0 ? <Button size="sm" onClick={clear}>Clear filters</Button> : undefined}>{active > 0 ? "Adjust or clear the filters." : "Alerts appear here when a rule matches new intelligence, a vulnerability or an exposure."}</EmptyState></td></tr>
              ) : (
                sorted.map((a) => (
                  <tr key={a.id} className={cx(tableCls.trClickable, openId === a.id && "bg-panel-2")} onClick={() => setOpenId(a.id)}>
                    <td className={tableCls.td}><SeverityBadge severity={a.severity} /></td>
                    <td className={cx(tableCls.td, "max-w-[22rem] 2xl:max-w-[34rem]")}>
                      <button type="button" className="block max-w-full truncate text-left text-fg hover:underline" title={a.title} onClick={(e) => { e.stopPropagation(); setOpenId(a.id); }}>
                        {a.title}
                      </button>
                      <div className="flex flex-wrap gap-x-2 text-[11px] text-muted">
                        <span className="font-mono">{a.event_type}</span>
                        {a.attack_techniques.slice(0, 3).map((t) => <span key={t} className="font-mono text-violet">{t}</span>)}
                      </div>
                    </td>
                    <td className={tableCls.td}><StatusBadge status={a.status} /></td>
                    <td className={tableCls.td}><ScoreBar score={a.risk_score} /></td>
                    <td className={cx(tableCls.td, "max-w-[12rem] truncate font-mono text-xs")} title={a.asset?.value}>{a.asset?.value ?? "—"}</td>
                    <td className={cx(tableCls.td, "text-xs")}>{a.assignee?.display_name ?? <span className="text-muted">—</span>}</td>
                    <td className={cx(tableCls.td, "text-xs tabular-nums")}>{a.occurrences}×</td>
                    <td className={cx(tableCls.td, "whitespace-nowrap text-xs text-muted")} title={formatDateTime(a.last_seen_at)}>{timeAgo(a.last_seen_at)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
          <TableFooter shown={list.items.length} hasMore={list.hasMore} loadingMore={list.loadingMore} onLoadMore={() => void list.loadMore()} noun="alerts" />
        </div>
      )}
      <AlertDrawer id={openId} onClose={() => setOpenId(null)} onChanged={(a) => setItems((items) => items.map((x) => (x.id === a.id ? { ...x, ...a } : x)))} />
    </div>
  );
}

/** Remounts the view when the address changes (a search from the command palette while already on this page). */
function AlertsRoute() {
  return <AlertsView key={useSearchParams().toString()} />;
}

export default function AlertsPage() {
  return (
    <Suspense fallback={<TableSkeleton />}>
      <AlertsRoute />
    </Suspense>
  );
}
