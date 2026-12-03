"use client";

import { useEffect, useMemo, useState } from "react";
import { StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { CopyButton, Mono, PageHeader, Section, tableCls } from "@/components/ui/Display";
import { Field, Toggle } from "@/components/ui/Form";
import { Modal, useConfirm } from "@/components/ui/Overlay";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { DensityToggle, SortHead, TableFooter, useSort, type Column } from "@/components/ui/Table";
import { useAuth } from "@/lib/auth";
import { describeCron } from "@/lib/cron";
import { downloadFile } from "@/lib/download";
import { cx, formatBytes, formatDate, formatDateTime, humanize, timeAgo } from "@/lib/format";
import { useApiQuery, useCursorList } from "@/lib/hooks";
import { SEVERITIES, type Severity } from "@/lib/severity";
import { REPORT_FORMATS, REPORT_TYPES, type Channel, type Report, type ReportDefinition, type ReportDefinitionIn, type ReportFormat, type ReportType } from "@/lib/types";
import { useAction } from "@/lib/useAction";

const EMPTY: ReportDefinitionIn = { name: "", report_type: "executive_summary", format: "pdf", schedule_cron: "0 8 * * 1", timezone: "UTC", filters: { attach: false }, recipient_channel_ids: [], enabled: true };

function timezones(): string[] {
  try {
    return (Intl as unknown as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf?.("timeZone") ?? ["UTC"];
  } catch {
    return ["UTC"];
  }
}

function DefinitionDialog({ def, onClose, onSaved }: { def: ReportDefinition | "new" | null; onClose: () => void; onSaved: () => void }) {
  const { client, can } = useAuth();
  const { attempt, busy } = useAction();
  const channels = useApiQuery<Channel[]>(def && can("channels:read") ? "/channels" : null);
  const [form, setForm] = useState<ReportDefinitionIn>(EMPTY);
  useEffect(() => {
    if (def === "new") setForm(EMPTY);
    else if (def) setForm({ name: def.name, report_type: def.report_type, format: def.format, schedule_cron: def.schedule_cron ?? "", timezone: def.timezone, filters: def.filters, recipient_channel_ids: def.recipient_channel_ids, enabled: def.enabled });
  }, [def]);
  const tzs = useMemo(timezones, []);
  const preview = describeCron(form.schedule_cron ?? "");
  const valid = form.name.trim().length > 0 && preview.ok && !!form.timezone;
  const filters = form.filters ?? { attach: false };
  return (
    <Modal
      open={!!def}
      onClose={onClose}
      size="max-w-2xl"
      title={def === "new" ? "New report definition" : "Edit report definition"}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            variant="primary"
            disabled={!valid}
            busy={busy === "save"}
            onClick={async () => {
              const body: ReportDefinitionIn = { ...form, name: form.name.trim(), schedule_cron: form.schedule_cron?.trim() || null };
              const ok = await attempt("save", () => (def === "new" || !def ? client.post("/report-definitions", body) : client.put(`/report-definitions/${def.id}`, body)), "Report definition saved");
              if (ok) onSaved();
            }}
          >
            Save
          </Button>
        </>
      }
    >
      <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
        <Field label="Name" className="md:col-span-2">
          <input className="input" maxLength={100} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
        </Field>
        <Field label="Report type">
          <select className="input" value={form.report_type} onChange={(e) => setForm({ ...form, report_type: e.target.value as ReportType })}>
            {REPORT_TYPES.map((t) => <option key={t} value={t}>{humanize(t)}</option>)}
          </select>
        </Field>
        <Field label="Format">
          <select className="input" value={form.format} onChange={(e) => setForm({ ...form, format: e.target.value as ReportFormat })}>
            {REPORT_FORMATS.map((t) => <option key={t} value={t}>{t.toUpperCase()}</option>)}
          </select>
        </Field>
        <Field label="Schedule (cron)" error={preview.ok ? null : preview.error} hint={preview.ok ? preview.text : undefined}>
          <input className="input font-mono" maxLength={100} value={form.schedule_cron ?? ""} onChange={(e) => setForm({ ...form, schedule_cron: e.target.value })} placeholder="0 8 * * 1" />
        </Field>
        <Field label="Timezone">
          <input className="input" list="tz-list" maxLength={64} value={form.timezone} onChange={(e) => setForm({ ...form, timezone: e.target.value })} />
        </Field>
        <datalist id="tz-list">{tzs.map((t) => <option key={t} value={t} />)}</datalist>
        <Field label="Min severity (filter)">
          <select className="input" value={filters.min_severity ?? ""} onChange={(e) => setForm({ ...form, filters: { ...filters, min_severity: (e.target.value || null) as Severity | null } })}>
            <option value="">any</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </Field>
        <Field label="Period (days)" hint="1–366; empty = report type default">
          <input className="input" type="number" min={1} max={366} value={filters.period_days ?? ""} onChange={(e) => setForm({ ...form, filters: { ...filters, period_days: e.target.value ? Math.max(1, Math.min(366, Number(e.target.value))) : null } })} />
        </Field>
        <label className="flex items-center gap-2 text-sm"><Toggle label="Attach file to notifications" checked={!!filters.attach} onChange={(v) => setForm({ ...form, filters: { ...filters, attach: v } })} /> Attach the file to recipient messages</label>
        <label className="flex items-center gap-2 text-sm"><Toggle label="Definition enabled" checked={form.enabled ?? true} onChange={(v) => setForm({ ...form, enabled: v })} /> Enabled</label>
        <fieldset className="md:col-span-2">
          <legend className="label">Recipients (channels, max 20)</legend>
          {!can("channels:read") ? (
            <p className="text-sm text-muted">{form.recipient_channel_ids?.length ?? 0} channel(s)</p>
          ) : (
            <div className="grid grid-cols-1 gap-1 sm:grid-cols-2">
              {(channels.data ?? []).map((c) => (
                <label key={c.id} className="flex items-center gap-2 text-sm">
                  <input type="checkbox" className="accent-accent-solid" checked={form.recipient_channel_ids?.includes(c.id) ?? false} onChange={(e) => { const ids = form.recipient_channel_ids ?? []; setForm({ ...form, recipient_channel_ids: e.target.checked ? [...ids, c.id] : ids.filter((x) => x !== c.id) }); }} />
                  {c.name} <span className="font-mono text-xs text-muted">{c.type}</span>
                </label>
              ))}
            </div>
          )}
        </fieldset>
      </div>
    </Modal>
  );
}

const DEF_COLUMNS: Column<ReportDefinition>[] = [
  { label: "Name", sort: (d) => d.name },
  { label: "Type", sort: (d) => d.report_type },
  { label: "Format", sort: (d) => d.format },
  { label: "Schedule", sort: (d) => d.schedule_cron },
  { label: "Recipients", sort: (d) => d.recipient_channel_ids.length },
  { label: "Next run", sort: (d) => d.next_run_at },
  { label: "Last run", sort: (d) => d.last_run_at },
  { label: "", srLabel: "Actions" },
];
const REPORT_COLUMNS: Column<Report>[] = [
  { label: "Created", sort: (r) => r.created_at },
  { label: "Type", sort: (r) => r.report_type },
  { label: "Format", sort: (r) => r.format },
  { label: "Status", sort: (r) => r.status },
  { label: "Period", sort: (r) => r.period_start },
  { label: "Size", sort: (r) => r.size_bytes },
  { label: "SHA-256" },
  { label: "Expires", sort: (r) => r.expires_at },
  { label: "", srLabel: "Actions" },
];

export default function ReportsPage() {
  const { client, can } = useAuth();
  const allowed = can("reports:read");
  const writable = can("reports:write");
  const defs = useApiQuery<ReportDefinition[]>(allowed ? "/report-definitions" : null);
  const reports = useCursorList<Report>(allowed ? "/reports" : null, undefined, 25);
  const { attempt, busy } = useAction();
  const confirm = useConfirm();
  const [editing, setEditing] = useState<ReportDefinition | "new" | null>(null);
  const [gen, setGen] = useState<{ report_type: ReportType; format: ReportFormat; start: string; end: string } | null>(null);
  // Poll only for reports queued in the last 10 minutes, so a stuck job does not poll forever.
  const pending = reports.items.some((r) => r.status === "pending" && Date.now() - Date.parse(r.created_at) < 600_000);
  const { reload } = reports;
  const defSort = useSort(defs.data, DEF_COLUMNS);
  const reportSort = useSort(reports.items, REPORT_COLUMNS);
  useEffect(() => {
    if (!pending) return;
    const t = setInterval(reload, 3000);
    return () => clearInterval(t);
  }, [pending, reload]);
  if (!allowed) return <NotPermitted />;

  return (
    <div>
      <PageHeader
        title="Reports"
        description="Scheduled and on-demand PDF/CSV reports; files are integrity-hashed and expire per retention policy"
        actions={writable ? (
          <>
            <Button onClick={() => setGen({ report_type: "executive_summary", format: "pdf", start: "", end: "" })}>Generate now</Button>
            <Button variant="primary" onClick={() => setEditing("new")}>New definition</Button>
          </>
        ) : null}
      />
      <Section title="Definitions" actions={<DensityToggle />}>
        {defs.error ? (
          <ErrorState error={defs.error} onRetry={defs.reload} />
        ) : (
          <div className={tableCls.wrap}>
            <table className={tableCls.table}>
              <SortHead columns={DEF_COLUMNS} sort={defSort.sort} onSort={defSort.toggle} />
              <tbody>
                {!defs.data ? (
                  <tr><td colSpan={8}><TableSkeleton rows={3} cols={6} /></td></tr>
                ) : defs.data.length === 0 ? (
                  <tr><td colSpan={8}><EmptyState title="No report definitions" action={writable ? <Button size="sm" variant="primary" onClick={() => setEditing("new")}>New definition</Button> : undefined}>A definition schedules a report and sends it to your channels.</EmptyState></td></tr>
                ) : (
                  defSort.sorted.map((d) => {
                    const p = describeCron(d.schedule_cron ?? "");
                    return (
                      <tr key={d.id} className={tableCls.tr}>
                        <td className={tableCls.td}>
                          <div className="font-medium">{d.name}</div>
                          {!d.enabled ? <StatusBadge status="disabled" /> : null}
                        </td>
                        <td className={cx(tableCls.td, "text-sm")}>{humanize(d.report_type)}</td>
                        <td className={cx(tableCls.td, "font-mono text-xs uppercase")}>{d.format}</td>
                        <td className={tableCls.td}>
                          {d.schedule_cron ? <Mono>{d.schedule_cron}</Mono> : <span className="text-muted">on demand</span>}
                          {d.schedule_cron ? <div className="text-xs text-muted">{p.ok ? p.text : ""} · {d.timezone}</div> : null}
                        </td>
                        <td className={tableCls.td}>{d.recipient_channel_ids.length}</td>
                        <td className={cx(tableCls.td, "text-xs")}>{d.next_run_at ? formatDateTime(d.next_run_at) : "—"}</td>
                        <td className={cx(tableCls.td, "text-xs text-muted")}>{d.last_run_at ? timeAgo(d.last_run_at) : "never"}</td>
                        <td className={cx(tableCls.td, "whitespace-nowrap text-right")}>
                          {writable ? (
                            <>
                              <Button size="sm" variant="ghost" onClick={() => setEditing(d)}>Edit</Button>
                              <Button size="sm" variant="danger" className="ml-1" busy={busy === `del-${d.id}`} onClick={async () => {
                                if (!(await confirm({ title: `Delete “${d.name}”?`, body: "Generated reports are kept until they expire.", confirmLabel: "Delete", danger: true }))) return;
                                await attempt(`del-${d.id}`, () => client.del(`/report-definitions/${d.id}`), "Definition deleted");
                                defs.reload();
                              }}>Delete</Button>
                            </>
                          ) : null}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        )}
      </Section>
      <Section title="Generated reports">
        {reports.error ? (
          <ErrorState error={reports.error} onRetry={reports.reload} />
        ) : (
          <div className={tableCls.wrap}>
            <table className={tableCls.table}>
              <SortHead columns={REPORT_COLUMNS} sort={reportSort.sort} onSort={reportSort.toggle} />
              <tbody>
                {reports.loading ? (
                  <tr><td colSpan={9}><TableSkeleton rows={5} cols={7} /></td></tr>
                ) : reports.items.length === 0 ? (
                  <tr><td colSpan={9}><EmptyState title="No reports generated yet">{writable ? "Use Generate now for a one-off report, or wait for the next scheduled run." : "Reports appear here after the next scheduled run."}</EmptyState></td></tr>
                ) : (
                  reportSort.sorted.map((r) => (
                    <tr key={r.id} className={tableCls.tr}>
                      <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>{formatDateTime(r.created_at)}</td>
                      <td className={cx(tableCls.td, "text-sm")}>{humanize(r.report_type)}{!r.definition_id ? <span className="ml-1 text-xs text-muted">(ad hoc)</span> : null}</td>
                      <td className={cx(tableCls.td, "font-mono text-xs uppercase")}>{r.format}</td>
                      <td className={tableCls.td}><StatusBadge status={r.status} />{r.error ? <div className="max-w-48 truncate text-xs text-danger" title={r.error}>{r.error}</div> : null}</td>
                      <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>{formatDate(r.period_start)} → {formatDate(r.period_end)}</td>
                      <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>{formatBytes(r.size_bytes)}</td>
                      <td className={tableCls.td}>
                        {r.sha256 ? <span className="inline-flex items-center"><Mono className="text-xs" >{r.sha256.slice(0, 12)}…</Mono><CopyButton text={r.sha256} label="Copy" /></span> : "—"}
                      </td>
                      <td className={cx(tableCls.td, "whitespace-nowrap text-xs text-muted")}>{formatDate(r.expires_at)}</td>
                      <td className={cx(tableCls.td, "text-right")}>
                        <Button size="sm" disabled={r.status !== "done"} busy={busy === `dl-${r.id}`} onClick={() => void attempt(`dl-${r.id}`, () => downloadFile(client, `/reports/${r.id}/download`, undefined, `report-${r.id}.${r.format}`), "Download started")}>
                          Download
                        </Button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
            <TableFooter shown={reports.items.length} hasMore={reports.hasMore} loadingMore={reports.loadingMore} onLoadMore={() => void reports.loadMore()} noun="reports" />
          </div>
        )}
      </Section>
      <DefinitionDialog def={editing} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); defs.reload(); }} />
      <Modal
        open={!!gen}
        onClose={() => setGen(null)}
        title="Generate a report now"
        footer={
          <>
            <Button onClick={() => setGen(null)}>Cancel</Button>
            <Button variant="primary" busy={busy === "gen"} disabled={!!gen && !!gen.start && !!gen.end && gen.start >= gen.end} onClick={async () => {
              if (!gen) return;
              const r = await attempt("gen", () => client.post<{ report_id: string }>("/reports/generate", { report_type: gen.report_type, format: gen.format, period_start: gen.start ? `${gen.start}T00:00:00Z` : null, period_end: gen.end ? `${gen.end}T23:59:59Z` : null }), "Report queued");
              if (r) {
                setGen(null);
                reports.reload();
              }
            }}>Generate</Button>
          </>
        }
      >
        {gen ? (
          <div className="grid grid-cols-2 gap-3">
            <Field label="Report type">
              <select className="input" value={gen.report_type} onChange={(e) => setGen({ ...gen, report_type: e.target.value as ReportType })}>
                {REPORT_TYPES.map((t) => <option key={t} value={t}>{humanize(t)}</option>)}
              </select>
            </Field>
            <Field label="Format">
              <select className="input" value={gen.format} onChange={(e) => setGen({ ...gen, format: e.target.value as ReportFormat })}>
                {REPORT_FORMATS.map((t) => <option key={t} value={t}>{t.toUpperCase()}</option>)}
              </select>
            </Field>
            <Field label="Period start (optional)" hint="Default: last 7 days">
              <input className="input" type="date" value={gen.start} onChange={(e) => setGen({ ...gen, start: e.target.value })} />
            </Field>
            <Field label="Period end (optional)" error={gen.start && gen.end && gen.start >= gen.end ? "End must be after start" : null}>
              <input className="input" type="date" value={gen.end} onChange={(e) => setGen({ ...gen, end: e.target.value })} />
            </Field>
          </div>
        ) : null}
      </Modal>
    </div>
  );
}
