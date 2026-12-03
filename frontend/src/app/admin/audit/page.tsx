"use client";

import { ChevronDown, ChevronRight } from "lucide-react";
import { Fragment, useMemo, useState } from "react";
import { StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { JsonViewer, KeyValue, Mono, PageHeader, tableCls } from "@/components/ui/Display";
import { Field } from "@/components/ui/Form";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { SortHead, TableFooter, TableToolbar, useSort, type Column } from "@/components/ui/Table";
import { useAuth } from "@/lib/auth";
import { cx, formatDateTime, localInputToIso, shortHash } from "@/lib/format";
import { useCursorList, useDebounced } from "@/lib/hooks";
import type { AuditEntry, AuditVerify } from "@/lib/types";
import { useAction } from "@/lib/useAction";

const COLUMNS: Column<AuditEntry>[] = [
  { label: "#", sort: (r) => r.id },
  { label: "Time", sort: (r) => r.ts },
  { label: "Actor", sort: (r) => r.actor_display ?? r.actor_type },
  { label: "Action", sort: (r) => r.action },
  { label: "Target", sort: (r) => r.target_type },
  { label: "Outcome", sort: (r) => r.outcome },
  { label: "IP", sort: (r) => r.ip },
  { label: "Hash" },
];

export default function AuditPage() {
  const { client, can } = useAuth();
  const allowed = can("audit:read");
  const [f, setF] = useState({ action: "", actor_id: "", target_type: "", target_id: "", outcome: "", since: "", until: "" });
  const df = useDebounced(f);
  const query = useMemo(() => ({ action: df.action.trim(), actor_id: df.actor_id.trim(), target_type: df.target_type.trim(), target_id: df.target_id.trim(), outcome: df.outcome, since: localInputToIso(df.since), until: localInputToIso(df.until) }), [df]);
  const list = useCursorList<AuditEntry>(allowed ? "/audit" : null, query);
  const { attempt, busy } = useAction();
  const [verify, setVerify] = useState<AuditVerify | null>(null);
  const [expanded, setExpanded] = useState<number | null>(null);
  const { sorted, sort, toggle } = useSort(list.items, COLUMNS);
  const active = Object.values(f).filter(Boolean).length;
  if (!allowed) return <NotPermitted />;
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF((s) => ({ ...s, [k]: e.target.value }));
  return (
    <div>
      <PageHeader
        title="Audit log"
        description="Insert-only, hash-chained record of every state change, export and access decision"
        actions={can("audit:verify") ? <Button variant="primary" busy={busy === "verify"} onClick={async () => { const r = await attempt("verify", () => client.get<AuditVerify>("/audit/verify")); if (r) setVerify(r); }}>Verify chain</Button> : null}
      />
      {verify ? (
        <div role="status" className={cx("mb-3 rounded-md border p-3 text-sm", verify.ok ? "border-ok-line bg-ok-soft text-ok" : "border-danger-line bg-danger-soft text-danger")}>
          <div className="font-semibold">{verify.ok ? `Chain intact: ${verify.checked} entries verified` : `Chain broken at entry #${verify.first_broken_id}`}</div>
          <div className="mt-1 text-xs">head #{verify.head_id} · <Mono>{verify.head_hash}</Mono>{verify.reason ? ` · ${verify.reason}` : ""}</div>
        </div>
      ) : null}
      <div className="card mb-3 grid grid-cols-2 gap-2 p-3 md:grid-cols-4 xl:grid-cols-7">
        <Field label="Action"><input className="input font-mono" maxLength={100} value={f.action} onChange={set("action")} placeholder="alert.transition" /></Field>
        <Field label="Actor id"><input className="input font-mono" maxLength={100} value={f.actor_id} onChange={set("actor_id")} /></Field>
        <Field label="Target type"><input className="input font-mono" maxLength={50} value={f.target_type} onChange={set("target_type")} /></Field>
        <Field label="Target id"><input className="input font-mono" maxLength={200} value={f.target_id} onChange={set("target_id")} /></Field>
        <Field label="Outcome">
          <select className="input" value={f.outcome} onChange={set("outcome")}>
            <option value="">Any</option>
            {["success", "denied", "error"].map((o) => <option key={o} value={o}>{o}</option>)}
          </select>
        </Field>
        <Field label="Since"><input className="input" type="datetime-local" value={f.since} onChange={set("since")} /></Field>
        <Field label="Until"><input className="input" type="datetime-local" value={f.until} onChange={set("until")} /></Field>
      </div>
      <TableToolbar actions={<Button size="sm" variant="ghost" disabled={active === 0} onClick={() => setF({ action: "", actor_id: "", target_type: "", target_id: "", outcome: "", since: "", until: "" })}>Clear filters</Button>}>
        {active > 0 ? `${active} ${active === 1 ? "filter" : "filters"} applied` : "All entries, newest first"}
      </TableToolbar>
      {list.error ? (
        <ErrorState error={list.error} onRetry={list.reload} />
      ) : (
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <SortHead columns={COLUMNS} sort={sort} onSort={toggle} />
            <tbody>
              {list.loading ? (
                <tr><td colSpan={8}><TableSkeleton rows={10} cols={7} /></td></tr>
              ) : list.items.length === 0 ? (
                <tr><td colSpan={8}><EmptyState title="No audit entries match">Widen the time range or clear a filter.</EmptyState></td></tr>
              ) : sorted.map((r) => (
                <Fragment key={r.id}>
                  <tr className={tableCls.trClickable} onClick={() => setExpanded(expanded === r.id ? null : r.id)}>
                    <td className={cx(tableCls.td, "font-mono text-xs text-muted")}>
                      <button
                        type="button"
                        aria-expanded={expanded === r.id}
                        aria-label={`Entry ${r.id}: details`}
                        className="inline-flex items-center gap-1 rounded hover:text-fg"
                        onClick={(e) => {
                          e.stopPropagation();
                          setExpanded(expanded === r.id ? null : r.id);
                        }}
                      >
                        {expanded === r.id ? <ChevronDown size={12} aria-hidden /> : <ChevronRight size={12} aria-hidden />}
                        {r.id}
                      </button>
                    </td>
                    <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>{formatDateTime(r.ts)}</td>
                    <td className={cx(tableCls.td, "text-sm")}>{r.actor_display ?? r.actor_type}<div className="text-xs text-muted">{r.actor_type}</div></td>
                    <td className={cx(tableCls.td, "font-mono text-xs text-accent")}>{r.action}</td>
                    <td className={cx(tableCls.td, "max-w-56 truncate font-mono text-xs")} title={r.target_id ?? ""}>{r.target_type ?? "—"}{r.target_id ? ` · ${r.target_id}` : ""}</td>
                    <td className={tableCls.td}><StatusBadge status={r.outcome} /></td>
                    <td className={cx(tableCls.td, "font-mono text-xs")}>{r.ip ?? "—"}</td>
                    <td className={cx(tableCls.td, "font-mono text-xs text-muted")}>{shortHash(r.hash, 10)}</td>
                  </tr>
                  {expanded === r.id ? (
                    <tr>
                      <td colSpan={8} className="border-b border-line bg-inset p-3">
                        <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                          <KeyValue items={[["Request id", <Mono key="r">{r.request_id ?? "—"}</Mono>], ["User agent", r.user_agent ?? "—"], ["Hash", <Mono key="h" className="break-all text-xs">{r.hash}</Mono>], ["Previous", <Mono key="p" className="break-all text-xs">{r.prev_hash}</Mono>]]} />
                          <JsonViewer value={r.details} label="details" maxHeight="max-h-48" />
                        </div>
                      </td>
                    </tr>
                  ) : null}
                </Fragment>
              ))}
            </tbody>
          </table>
          <TableFooter shown={list.items.length} hasMore={list.hasMore} loadingMore={list.loadingMore} onLoadMore={() => void list.loadMore()} noun="entries" />
        </div>
      )}
    </div>
  );
}
