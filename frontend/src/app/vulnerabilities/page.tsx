"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useMemo, useState } from "react";
import { Badge, Chip, SeverityBadge, StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { KeyValue, Mono, PageHeader, Section, tableCls } from "@/components/ui/Display";
import { ChipGroup, Field, Toggle } from "@/components/ui/Form";
import { Drawer } from "@/components/ui/Overlay";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { SortHead, TableFooter, TableToolbar, useSort, type Column } from "@/components/ui/Table";
import { useAuth } from "@/lib/auth";
import { cx, formatDate, formatDateTime, timeAgo } from "@/lib/format";
import { useApiQuery, useCursorList, useDebounced } from "@/lib/hooks";
import { cveParam } from "@/lib/regional";
import { CVSS_SEVERITIES, MATCH_STATUSES, type CvssSeverity, type MatchStatus, type VulnDetail, type VulnMatch, type VulnStats, type VulnSummary } from "@/lib/types";
import { useAction } from "@/lib/useAction";

const cvssSev = (s: CvssSeverity | null) => (s === "none" || s === null ? "info" : s);

function KevBadge({ v }: { v: Pick<VulnSummary, "kev" | "kev_ransomware"> }) {
  if (!v.kev) return null;
  return (
    <span className="inline-flex gap-1">
      <Badge className="border-orange-line bg-orange-soft text-orange">KEV</Badge>
      {v.kev_ransomware === "Known" ? <Badge className="border-danger-line bg-danger-soft text-danger" title="Known ransomware campaign use">ransomware</Badge> : null}
    </span>
  );
}

function safeHttpUrl(u: string): string | null {
  try {
    const url = new URL(u);
    return url.protocol === "https:" || url.protocol === "http:" ? url.href : null;
  } catch {
    return null;
  }
}

function VulnDrawer({ cve, onClose, onChanged }: { cve: string | null; onClose: () => void; onChanged: () => void }) {
  const { client, can } = useAuth();
  const { data, error, loading, reload, setData } = useApiQuery<VulnDetail>(cve ? `/vulnerabilities/${encodeURIComponent(cve)}` : null);
  const { attempt, busy } = useAction();
  const today = new Date().toISOString().slice(0, 10);
  const setStatus = async (m: VulnMatch, status: MatchStatus) => {
    const updated = await attempt(m.id, () => client.patch<VulnMatch>(`/vulnerabilities/${encodeURIComponent(data!.cve_id)}/matches/${m.id}`, { status }), `Match marked ${status.replace(/_/g, " ")}`);
    if (updated && data) {
      setData({ ...data, matches: data.matches.map((x) => (x.id === m.id ? updated : x)), open_matches: data.matches.filter((x) => (x.id === m.id ? updated.status : x.status) === "open").length });
      onChanged();
    }
  };
  return (
    <Drawer open={!!cve} onClose={onClose} title={<span className="font-mono">{cve}</span>} subtitle={data?.kev_name ?? undefined}>
      {error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : loading || !data ? (
        <TableSkeleton rows={8} cols={2} />
      ) : (
        <div>
          <div className="mb-4 flex flex-wrap items-center gap-2">
            <SeverityBadge severity={cvssSev(data.cvss_severity)} />
            <span className="font-mono text-sm">CVSS {data.cvss_score ?? "—"} {data.cvss_version ? `(v${data.cvss_version})` : ""}</span>
            <KevBadge v={data} />
          </div>
          <Section title="Description">
            <p className="whitespace-pre-line text-sm text-fg-2">{data.description ?? "—"}</p>
          </Section>
          {data.kev ? (
            <Section title="CISA KEV">
              <div className="rounded-md border border-orange-line bg-orange-soft p-3">
                <KeyValue
                  items={[
                    ["Name", data.kev_name],
                    ["Vendor / product", `${data.kev_vendor ?? "—"} / ${data.kev_product ?? "—"}`],
                    ["Date added", formatDate(data.kev_date_added)],
                    [
                      "Due date",
                      <span key="d" className={cx(data.kev_due_date && data.kev_due_date < today && data.open_matches > 0 && "font-semibold text-danger")}>
                        {formatDate(data.kev_due_date)}
                        {data.kev_due_date && data.kev_due_date < today && data.open_matches > 0 ? " · overdue with open matches" : ""}
                      </span>,
                    ],
                    ["Ransomware use", data.kev_ransomware === "Known" ? <span key="r" className="font-semibold text-danger">Known</span> : data.kev_ransomware ?? "Unknown"],
                    ["Required action", data.kev_required_action],
                  ]}
                />
              </div>
            </Section>
          ) : null}
          <Section title="Details">
            <KeyValue
              items={[
                ["CVSS vector", <Mono key="v" className="break-all">{data.cvss_vector ?? "—"}</Mono>],
                ["CWE", data.cwe_ids.length ? <span key="c" className="flex flex-wrap gap-1">{data.cwe_ids.map((c) => <Chip key={c} mono>{c}</Chip>)}</span> : "—"],
                ["Published", formatDateTime(data.published)],
                ["Last modified", formatDateTime(data.last_modified)],
              ]}
            />
          </Section>
          <Section title={`Asset matches (${data.matches.length})`}>
            {data.matches.length === 0 ? (
              <p className="text-sm text-muted">No organisation assets match this CVE.</p>
            ) : (
              <div className={tableCls.wrap}>
                <table className={tableCls.table}>
                  <thead>
                    <tr>{["Asset", "Crit.", "Match", "First matched", "Status"].map((h) => <th key={h} className={tableCls.th}>{h}</th>)}</tr>
                  </thead>
                  <tbody>
                    {data.matches.map((m) => (
                      <tr key={m.id}>
                        <td className={tableCls.td}><Mono>{m.asset_value}</Mono> <span className="text-xs text-muted">{m.asset_type}</span></td>
                        <td className={tableCls.td}>{m.criticality}</td>
                        <td className={cx(tableCls.td, "text-xs")}>{m.match_type}{m.matched_on ? <div className="font-mono text-muted">{m.matched_on}</div> : null}</td>
                        <td className={cx(tableCls.td, "text-xs")}>{formatDateTime(m.first_matched_at)}</td>
                        <td className={tableCls.td}>
                          {can("vulns:write") ? (
                            <select aria-label={`Status for ${m.asset_value}`} className="input py-1 text-xs" value={m.status} disabled={busy === m.id} onChange={(e) => void setStatus(m, e.target.value as MatchStatus)}>
                              {MATCH_STATUSES.map((s) => <option key={s} value={s}>{s.replace(/_/g, " ")}</option>)}
                            </select>
                          ) : (
                            <StatusBadge status={m.status} />
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Section>
          <Section title="References">
            <ul className="space-y-1 text-sm">
              {data.reference_urls.map((u) => {
                const href = safeHttpUrl(u);
                return (
                  <li key={u} className="break-all">
                    {href ? <a className="text-accent underline" href={href} target="_blank" rel="noopener noreferrer nofollow">{u}</a> : <Mono>{u}</Mono>}
                  </li>
                );
              })}
            </ul>
          </Section>
        </div>
      )}
    </Drawer>
  );
}

const COLUMNS: Column<VulnSummary>[] = [
  { label: "CVE", sort: (v) => v.cve_id },
  { label: "CVSS", sort: (v) => v.cvss_score },
  { label: "KEV", sort: (v) => (v.kev ? (v.kev_ransomware === "Known" ? 0 : 1) : 2) },
  { label: "Description" },
  { label: "Open matches", sort: (v) => v.open_matches, align: "center" },
  { label: "Due", sort: (v) => v.kev_due_date },
  { label: "Modified", sort: (v) => v.last_modified },
];

function VulnsView() {
  const params = useSearchParams();
  const { can } = useAuth();
  // ?cve=CVE-YYYY-NNNN (links from regional incidents): search for it and open its drawer
  const linkedCve = cveParam(params.get("cve"));
  const [q, setQ] = useState(linkedCve ?? params.get("q") ?? "");
  const [kevOnly, setKevOnly] = useState(params.get("kev") === "true");
  const [matched, setMatched] = useState(params.get("matched") === "true");
  const [minCvss, setMinCvss] = useState("");
  const [severity, setSeverity] = useState<CvssSeverity[]>([]);
  const [open, setOpen] = useState<string | null>(linkedCve);
  useEffect(() => {
    if (!linkedCve) return;
    setQ(linkedCve);
    setOpen(linkedCve);
  }, [linkedCve]);
  const dq = useDebounced(q);
  const dMin = useDebounced(minCvss);
  const query = useMemo(
    () => ({ q: dq.trim() || undefined, kev: kevOnly || undefined, matched: matched || undefined, min_cvss: dMin && Number(dMin) >= 0 && Number(dMin) <= 10 ? Number(dMin) : undefined, severity }),
    [dq, kevOnly, matched, dMin, severity],
  );
  const list = useCursorList<VulnSummary>(can("vulns:read") ? "/vulnerabilities" : null, query);
  const stats = useApiQuery<VulnStats>(can("vulns:read") ? "/vulnerabilities/stats" : null);
  const { sorted, sort, toggle } = useSort(list.items, COLUMNS);
  const active = [q.trim(), minCvss, kevOnly, matched].filter(Boolean).length + severity.length;
  const clear = () => {
    setQ("");
    setMinCvss("");
    setSeverity([]);
    setKevOnly(false);
    setMatched(false);
  };
  if (!can("vulns:read")) return <NotPermitted />;
  return (
    <div>
      <PageHeader
        title="Vulnerabilities"
        description="NVD CVEs and the CISA KEV catalogue, matched against your asset inventory"
        actions={
          stats.data ? (
            <div className="flex gap-4 text-sm text-muted">
              <span><b className="text-fg">{stats.data.kev_total}</b> KEV</span>
              <span><b className="text-sev-high">{stats.data.kev_added_7d}</b> KEV added 7d</span>
              <span><b className="text-fg">{stats.data.open_matches}</b> open matches</span>
              <span><b className="text-sev-critical">{stats.data.critical_open_matches}</b> critical</span>
            </div>
          ) : null
        }
      />
      <div className="card mb-3 flex flex-wrap items-end gap-4 p-3">
        <Field label="Search CVE / description" className="min-w-64 flex-1">
          <input className="input" type="search" maxLength={100} value={q} onChange={(e) => setQ(e.target.value)} placeholder="CVE-2024-3400 or fortios" />
        </Field>
        <Field label="Min CVSS" className="w-28">
          <input className="input" type="number" min={0} max={10} step={0.1} value={minCvss} onChange={(e) => setMinCvss(e.target.value)} placeholder="0–10" />
        </Field>
        <ChipGroup label="CVSS severity" options={CVSS_SEVERITIES} value={severity} onChange={setSeverity} />
        <label className="flex items-center gap-2 pb-1.5 text-sm"><Toggle label="KEV only" checked={kevOnly} onChange={setKevOnly} /> KEV only</label>
        <label className="flex items-center gap-2 pb-1.5 text-sm"><Toggle label="Matched assets only" checked={matched} onChange={setMatched} /> Matched only</label>
        <div className="ml-auto">
          <Button size="sm" variant="ghost" disabled={active === 0} onClick={clear}>Clear filters</Button>
        </div>
      </div>
      <TableToolbar>{active > 0 ? `${active} ${active === 1 ? "filter" : "filters"} applied` : "All vulnerabilities, most recently modified first"}</TableToolbar>
      {list.error ? (
        <ErrorState error={list.error} onRetry={list.reload} />
      ) : (
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <SortHead columns={COLUMNS} sort={sort} onSort={toggle} />
            <tbody>
              {list.loading ? (
                <tr><td colSpan={7}><TableSkeleton rows={10} cols={6} /></td></tr>
              ) : list.items.length === 0 ? (
                <tr><td colSpan={7}><EmptyState title={active > 0 ? "No vulnerabilities match" : "No vulnerabilities yet"} action={active > 0 ? <Button size="sm" onClick={clear}>Clear filters</Button> : undefined}>{active > 0 ? "Adjust or clear the filters." : "CVEs arrive with the NVD and CISA KEV feeds."}</EmptyState></td></tr>
              ) : (
                sorted.map((v) => (
                  <tr key={v.cve_id} className={cx(tableCls.trClickable, open === v.cve_id && "bg-panel-2")} onClick={() => setOpen(v.cve_id)}>
                    <td className={cx(tableCls.td, "whitespace-nowrap")}>
                      <button type="button" className="font-mono text-sm text-accent hover:underline" onClick={(e) => { e.stopPropagation(); setOpen(v.cve_id); }}>{v.cve_id}</button>
                    </td>
                    <td className={cx(tableCls.td, "whitespace-nowrap")}>
                      <span className="mr-2 font-mono text-xs tabular-nums">{v.cvss_score?.toFixed(1) ?? "—"}</span>
                      <SeverityBadge severity={cvssSev(v.cvss_severity)} />
                    </td>
                    <td className={tableCls.td}><KevBadge v={v} /></td>
                    <td className={cx(tableCls.td, "max-w-[32rem] text-xs text-fg-2")}><span className="line-clamp-2">{v.description}</span></td>
                    <td className={cx(tableCls.td, "text-center")}>{v.open_matches > 0 ? <span className="font-semibold text-sev-high">{v.open_matches}</span> : <span className="text-muted">0</span>}</td>
                    <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>{v.kev_due_date ?? "—"}</td>
                    <td className={cx(tableCls.td, "whitespace-nowrap text-xs text-muted")}>{timeAgo(v.last_modified)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
          <TableFooter shown={list.items.length} hasMore={list.hasMore} loadingMore={list.loadingMore} onLoadMore={() => void list.loadMore()} noun="vulnerabilities" />
        </div>
      )}
      <VulnDrawer cve={open} onClose={() => setOpen(null)} onChanged={() => { list.reload(); stats.reload(); }} />
    </div>
  );
}

export default function VulnerabilitiesPage() {
  return (
    <Suspense fallback={<TableSkeleton />}>
      <VulnsView />
    </Suspense>
  );
}
