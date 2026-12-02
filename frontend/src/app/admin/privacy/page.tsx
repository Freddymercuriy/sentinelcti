"use client";

import { useMemo, useState } from "react";
import { StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Mono, PageHeader, Tabs, tableCls } from "@/components/ui/Display";
import { Field, Toggle } from "@/components/ui/Form";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { useAuth } from "@/lib/auth";
import { cx, formatDateTime, humanize, timeAgo } from "@/lib/format";
import { useApiQuery, useCursorList } from "@/lib/hooks";
import { LAWFUL_BASES, type ProcessingRecord, type RetentionAction, type RetentionPolicy } from "@/lib/types";
import { useAction } from "@/lib/useAction";

const CHECK_TYPES = ["feed_ingest", "hibp_domain_search", "manual_lookup", "asm_scan", "brand_scan", "leak_watch", "identity_risk_check", "report_generation"];

function Records() {
  const [f, setF] = useState({ check_type: "", lawful_basis: "", outcome: "" });
  const query = useMemo(() => ({ ...f }), [f]);
  const list = useCursorList<ProcessingRecord>("/privacy/processing-records", query);
  return (
    <>
      <div className="card mb-3 flex flex-wrap gap-3 p-3">
        <Field label="Check type" className="w-52"><select className="input" value={f.check_type} onChange={(e) => setF({ ...f, check_type: e.target.value })}><option value="">Any</option>{CHECK_TYPES.map((c) => <option key={c} value={c}>{humanize(c)}</option>)}</select></Field>
        <Field label="Lawful basis" className="w-52"><select className="input" value={f.lawful_basis} onChange={(e) => setF({ ...f, lawful_basis: e.target.value })}><option value="">Any</option>{LAWFUL_BASES.map((c) => <option key={c} value={c}>{humanize(c)}</option>)}</select></Field>
        <Field label="Outcome" className="w-40"><select className="input" value={f.outcome} onChange={(e) => setF({ ...f, outcome: e.target.value })}><option value="">Any</option>{["running", "success", "partial", "failed"].map((c) => <option key={c} value={c}>{c}</option>)}</select></Field>
      </div>
      {list.error ? <ErrorState error={list.error} onRetry={list.reload} /> : (
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <thead><tr>{["Started", "Check", "Subject", "Lawful basis", "Purpose", "Performed by", "Outcome", "Result", "Retain until"].map((h) => <th key={h} className={tableCls.th}>{h}</th>)}</tr></thead>
            <tbody>
              {list.loading ? <tr><td colSpan={9}><TableSkeleton rows={8} cols={7} /></td></tr> : list.items.length === 0 ? <tr><td colSpan={9}><EmptyState title="No processing records" /></td></tr> : list.items.map((r) => (
                <tr key={r.id} className={tableCls.tr}>
                  <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>{formatDateTime(r.started_at)}</td>
                  <td className={cx(tableCls.td, "text-xs")}>{humanize(r.check_type)}</td>
                  <td className={cx(tableCls.td, "max-w-40 truncate text-xs")} title={r.subject_ref}>{r.subject_type} · <Mono>{r.subject_ref}</Mono></td>
                  <td className={cx(tableCls.td, "text-xs")}>{humanize(r.lawful_basis)}{r.lia_ref ? <div className="font-mono text-muted">{r.lia_ref}</div> : null}{r.consent_ref ? <div className="font-mono text-muted">{r.consent_ref}</div> : null}</td>
                  <td className={cx(tableCls.td, "max-w-72 text-xs text-slate-300")}>{r.purpose}</td>
                  <td className={cx(tableCls.td, "text-xs")}>{r.performed_by_system ?? <Mono>{r.performed_by?.slice(0, 8) ?? "—"}</Mono>}</td>
                  <td className={tableCls.td}><StatusBadge status={r.outcome} /></td>
                  <td className={cx(tableCls.td, "font-mono text-xs text-muted")}>{Object.entries(r.result_summary).map(([k, v]) => `${k}=${String(v)}`).join(" ")}</td>
                  <td className={cx(tableCls.td, "whitespace-nowrap text-xs text-muted")}>{formatDateTime(r.retention_until).slice(0, 10)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {list.hasMore ? <div className="flex justify-center border-t border-line p-2"><Button size="sm" busy={list.loadingMore} onClick={() => void list.loadMore()}>Load more</Button></div> : null}
        </div>
      )}
    </>
  );
}

function RetentionRow({ p, writable, onSaved }: { p: RetentionPolicy; writable: boolean; onSaved: (p: RetentionPolicy) => void }) {
  const { client } = useAuth();
  const { attempt, busy } = useAction();
  const [days, setDays] = useState(String(p.retention_days));
  const [hold, setHold] = useState(p.legal_hold);
  const [action, setAction] = useState<RetentionAction>(p.action);
  const n = Number(days);
  const valid = Number.isInteger(n) && n >= 1 && n <= 3650;
  const dirty = n !== p.retention_days || hold !== p.legal_hold || action !== p.action;
  return (
    <tr className={tableCls.tr}>
      <td className={cx(tableCls.td, "font-mono text-sm")}>{p.data_class}</td>
      <td className={tableCls.td}>
        <input aria-label={`Retention days for ${p.data_class}`} className={cx("input w-28", !valid && "border-red-500")} type="number" min={1} max={3650} disabled={!writable} value={days} onChange={(e) => setDays(e.target.value)} />
        <span className="ml-2 text-xs text-muted">≈ {valid ? (n / 365).toFixed(1) : "?"} y</span>
      </td>
      <td className={tableCls.td}>
        <select aria-label={`Action for ${p.data_class}`} className="input w-32" disabled={!writable} value={action} onChange={(e) => setAction(e.target.value as RetentionAction)}>
          <option value="delete">delete</option>
          <option value="anonymize">anonymize</option>
        </select>
      </td>
      <td className={tableCls.td}><Toggle label={`Legal hold for ${p.data_class}`} checked={hold} disabled={!writable} onChange={setHold} /></td>
      <td className={cx(tableCls.td, "text-xs text-muted")}>{timeAgo(p.updated_at)}</td>
      <td className={cx(tableCls.td, "text-right")}>
        {writable ? <Button size="sm" variant="primary" disabled={!dirty || !valid} busy={busy === "save"} onClick={async () => {
          const r = await attempt("save", () => client.put<RetentionPolicy>(`/privacy/retention/${p.data_class}`, { retention_days: n, legal_hold: hold, action }), `Retention for ${p.data_class} saved`);
          if (r) onSaved(r);
        }}>Save</Button> : null}
      </td>
    </tr>
  );
}

function Retention() {
  const { can } = useAuth();
  const { data, error, reload, setData } = useApiQuery<RetentionPolicy[]>("/privacy/retention");
  if (error) return <ErrorState error={error} onRetry={reload} />;
  return (
    <div className={tableCls.wrap}>
      <table className={tableCls.table}>
        <thead><tr>{["Data class", "Retention (days, 1–3650)", "When expired", "Legal hold", "Updated", ""].map((h, i) => <th key={i} className={tableCls.th}>{h}</th>)}</tr></thead>
        <tbody>
          {!data ? <tr><td colSpan={6}><TableSkeleton rows={9} cols={5} /></td></tr> : data.map((p) => (
            <RetentionRow key={`${p.data_class}-${p.updated_at}`} p={p} writable={can("retention:write")} onSaved={(r) => setData((l) => (l ?? []).map((x) => (x.data_class === r.data_class ? r : x)))} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function PrivacyPage() {
  const { can } = useAuth();
  const [tab, setTab] = useState<"records" | "retention">("records");
  if (!can("privacy:read")) return <NotPermitted />;
  return (
    <div>
      <PageHeader title="Privacy" description="Records of processing (lawful basis for every check) and data retention policy" />
      <Tabs tabs={[{ id: "records", label: "Processing records" }, { id: "retention", label: "Retention policy" }]} value={tab} onChange={setTab} />
      {tab === "records" ? <Records /> : <Retention />}
    </div>
  );
}
