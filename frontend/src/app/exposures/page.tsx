"use client";

import { useMemo, useState } from "react";
import { ScoreBreakdownView, Timeline } from "@/components/domain";
import { SafeHtml } from "@/components/SafeHtml";
import { Badge, Chip, SeverityBadge, StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { KeyValue, Mono, PageHeader, ScoreBar, Section, tableCls } from "@/components/ui/Display";
import { Field } from "@/components/ui/Form";
import { Drawer, Modal, useConfirm } from "@/components/ui/Overlay";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { SortHead, TableFooter, TableToolbar, useSort, type Column } from "@/components/ui/Table";
import { useAuth } from "@/lib/auth";
import { acceptedUntilIso, checkFormErrors, toCheckRequest, type CheckForm } from "@/lib/exposure";
import { cx, formatDate, formatDateTime, formatNumber, humanize, timeAgo } from "@/lib/format";
import { useApiQuery, useCursorList } from "@/lib/hooks";
import { SEVERITIES, severityRank } from "@/lib/severity";
import {
  EXPOSURE_STATUSES,
  LAWFUL_BASES,
  RESET_PROVIDERS,
  type BulkResetResult,
  type Exposure,
  type ExposureDetail,
  type ExposureStats,
  type MonitoredDomain,
  type ResetProvider,
} from "@/lib/types";
import { useAction } from "@/lib/useAction";
import { exposureActions, type ExposureAction } from "@/lib/workflow";

function EmailCell({ e }: { e: Exposure }) {
  const { can } = useAuth();
  return (
    <span className="inline-flex items-center gap-1.5">
      <Mono>{can("exposures:read_pii") ? e.email : e.email_masked}</Mono>
      {!can("exposures:read_pii") ? <Badge className="border-line-strong bg-panel-3 text-muted">masked</Badge> : null}
    </span>
  );
}

const PROVIDER_HELP: Record<ResetProvider, string> = {
  keycloak: "Forces a password reset through the Keycloak admin API.",
  webhook: "Calls the signed reset webhook of the identity team.",
  manual: "No external call; record that the reset was requested out of band.",
};

function ResetFields({ provider, setProvider, note, setNote, noteLabel = "Note (optional)", noteMin = 0 }: { provider: ResetProvider; setProvider: (p: ResetProvider) => void; note: string; setNote: (s: string) => void; noteLabel?: string; noteMin?: number }) {
  return (
    <div className="grid gap-3">
      <fieldset>
        <legend className="label">Reset provider</legend>
        <div className="grid gap-1.5">
          {RESET_PROVIDERS.map((p) => (
            <label key={p} className={cx("flex cursor-pointer items-start gap-2 rounded-md border p-2 text-sm", provider === p ? "border-accent bg-accent-soft" : "border-line-strong")}>
              <input type="radio" name="provider" className="mt-1 accent-accent-solid" checked={provider === p} onChange={() => setProvider(p)} />
              <span><span className="font-medium">{p}</span><span className="block text-xs text-muted">{PROVIDER_HELP[p]}</span></span>
            </label>
          ))}
        </div>
      </fieldset>
      <Field label={noteLabel} error={noteMin && note.trim().length > 0 && note.trim().length < noteMin ? `At least ${noteMin} characters` : null}>
        <textarea className="input" rows={2} maxLength={1000} value={note} onChange={(e) => setNote(e.target.value)} />
      </Field>
    </div>
  );
}

function ExposureDrawer({ id, onClose, onChanged }: { id: string | null; onClose: () => void; onChanged: (e: Exposure) => void }) {
  const { client, can, isAdmin } = useAuth();
  const { data, error, loading, reload, setData } = useApiQuery<ExposureDetail>(id ? `/exposures/${id}` : null);
  const { attempt, busy } = useAction();
  const confirm = useConfirm();
  const [note, setNote] = useState("");
  const [dialog, setDialog] = useState<null | "reset" | "accept">(null);
  const [provider, setProvider] = useState<ResetProvider>("keycloak");
  const [acceptDate, setAcceptDate] = useState("");

  const after = async (e: Exposure | undefined) => {
    if (!e) return;
    onChanged(e);
    setNote("");
    setDialog(null);
    reload(); // the transition endpoints return Exposure, not the detail: refresh timeline
    if (data) setData({ ...data, ...e });
  };
  const run = async (a: ExposureAction) => {
    if (!data) return;
    if (a.kind === "reset") return setDialog("reset");
    if (a.needsAcceptedUntil) return setDialog("accept");
    if (a.confirm && !(await confirm({ title: `${a.label}?`, body: a.to === "false_positive" ? "Only an administrator can reopen a false positive." : "Closing ends the workflow for this exposure.", confirmLabel: a.label, danger: true }))) return;
    if (a.kind === "reset_complete") return after(await attempt(a.to, () => client.post<Exposure>(`/exposures/${data.id}/reset/complete`, { note: note.trim() || null }), "Reset marked completed"));
    return after(await attempt(a.to, () => client.post<Exposure>(`/exposures/${data.id}/transition`, { to: a.to, note: note.trim() || null }), `Moved to ${humanize(a.to)}`));
  };
  const acceptIso = acceptedUntilIso(acceptDate);
  const actions = data ? exposureActions(data.status, { can, isAdmin }) : [];

  return (
    <Drawer open={!!id} onClose={onClose} title={data ? <EmailCell e={data} /> : "Exposure"} subtitle={data ? `${data.breach.title} · ${data.asset.value}` : null}>
      {error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : loading && !data ? (
        <TableSkeleton rows={8} cols={2} />
      ) : data ? (
        <div>
          <div className="mb-4 flex flex-wrap items-center gap-2">
            <SeverityBadge severity={data.severity} />
            <StatusBadge status={data.status} />
            <ScoreBar score={data.risk_score} />
            <span className="text-xs text-muted">detected {timeAgo(data.first_detected_at)}</span>
          </div>
          <Section title="Workflow">
            {actions.length === 0 ? (
              <p className="text-sm text-muted">{data.status === "closed" ? "Closed: no further actions." : "No actions available for your role in this state."}</p>
            ) : (
              <>
                <div className="flex flex-wrap gap-2">
                  {actions.map((a) => (
                    <Button key={`${a.kind}-${a.to}`} size="sm" variant={a.kind === "reset" ? "primary" : a.confirm ? "danger" : "secondary"} busy={busy === a.to} onClick={() => void run(a)}>
                      {a.label}
                    </Button>
                  ))}
                </div>
                <Field label="Note (optional, recorded in the timeline)" className="mt-2">
                  <input className="input" maxLength={1000} value={note} onChange={(e) => setNote(e.target.value)} />
                </Field>
              </>
            )}
            <div className="mt-3" />
            <KeyValue
              items={[
                ["Reset provider", data.reset_provider ?? "—"],
                ["Reset reference", data.reset_ref ? <Mono key="r">{data.reset_ref}</Mono> : "—"],
                ["Reset requested", formatDateTime(data.reset_requested_at)],
                ["Reset completed", formatDateTime(data.reset_completed_at)],
                ["Risk accepted until", formatDateTime(data.accepted_until)],
                ["Closed", formatDateTime(data.closed_at)],
              ]}
            />
          </Section>
          <Section title="Breach">
            <div className="mb-2 flex flex-wrap gap-1">
              {data.breach.is_verified ? <Badge className="border-ok-line bg-ok-soft text-ok">verified</Badge> : <Badge>unverified</Badge>}
              {data.breach.is_sensitive ? <Badge className="border-magenta-line bg-magenta-soft text-magenta">sensitive</Badge> : null}
              {data.breach.is_stealer_log ? <Badge className="border-danger-line bg-danger-soft text-danger">stealer log</Badge> : null}
            </div>
            <KeyValue
              items={[
                ["Breach", `${data.breach.title} (${data.breach.name})`],
                ["Domain", data.breach.domain ? <Mono key="d">{data.breach.domain}</Mono> : "—"],
                ["Breach date", formatDate(data.breach.breach_date)],
                ["Added to HIBP", formatDate(data.breach.added_date)],
                ["Accounts", formatNumber(data.breach.pwn_count)],
                ["Data classes", data.breach.data_classes.length ? <span key="c" className="flex flex-wrap gap-1">{data.breach.data_classes.map((c) => <Chip key={c}>{c}</Chip>)}</span> : "—"],
              ]}
            />
            {data.breach.description ? <SafeHtml html={data.breach.description} className="mt-2 space-y-2 text-sm text-fg-2" /> : null}
          </Section>
          <Section title="Score breakdown">
            <ScoreBreakdownView breakdown={data.score_breakdown} />
          </Section>
          <Section title="Timeline">
            <Timeline entries={data.timeline} />
          </Section>
        </div>
      ) : null}
      <Modal
        open={dialog === "reset"}
        onClose={() => setDialog(null)}
        title="Request password reset"
        footer={
          <>
            <Button onClick={() => setDialog(null)}>Cancel</Button>
            <Button variant="primary" busy={busy === "reset"} onClick={async () => data && after(await attempt("reset", () => client.post<Exposure>(`/exposures/${data.id}/reset`, { provider, note: note.trim() || null }), "Reset requested"))}>
              Request reset
            </Button>
          </>
        }
      >
        <ResetFields provider={provider} setProvider={setProvider} note={note} setNote={setNote} />
      </Modal>
      <Modal
        open={dialog === "accept"}
        onClose={() => setDialog(null)}
        title="Accept risk"
        footer={
          <>
            <Button onClick={() => setDialog(null)}>Cancel</Button>
            <Button variant="danger" disabled={!acceptIso} busy={busy === "accepted_risk"} onClick={async () => data && acceptIso && after(await attempt("accepted_risk", () => client.post<Exposure>(`/exposures/${data.id}/transition`, { to: "accepted_risk", note: note.trim() || null, accepted_until: acceptIso }), "Risk accepted"))}>
              Accept risk
            </Button>
          </>
        }
      >
        <div className="grid gap-3">
          <p className="text-sm text-muted">The exposure returns to triage automatically when the acceptance expires (at most 365 days).</p>
          <Field label="Accepted until (UTC end of day)" error={acceptDate && !acceptIso ? "Pick a date in the next 365 days" : null}>
            <input className="input" type="date" value={acceptDate} onChange={(e) => setAcceptDate(e.target.value)} />
          </Field>
          <Field label="Justification">
            <textarea className="input" rows={2} maxLength={1000} value={note} onChange={(e) => setNote(e.target.value)} />
          </Field>
        </div>
      </Modal>
    </Drawer>
  );
}

function CheckDialog({ domain, onClose, onDone }: { domain: MonitoredDomain | null; onClose: () => void; onDone: () => void }) {
  const { client } = useAuth();
  const { attempt, busy } = useAction();
  const [form, setForm] = useState<CheckForm>({ asset_id: "", lawful_basis: "", purpose: "", lia_ref: "", consent_ref: "" });
  const [touched, setTouched] = useState(false);
  const f = { ...form, asset_id: domain?.asset_id ?? "" };
  const errors = checkFormErrors(f);
  const valid = Object.keys(errors).length === 0;
  const show = (k: keyof CheckForm) => (touched ? errors[k] : null);
  return (
    <Modal
      open={!!domain}
      onClose={onClose}
      title={<>Check <span className="font-mono">{domain?.domain}</span> for breached accounts</>}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            variant="primary"
            busy={busy === "check"}
            onClick={async () => {
              setTouched(true);
              if (!valid) return;
              const r = await attempt("check", () => client.post<{ queued: boolean; processing_record_id: string }>("/exposures/check", toCheckRequest(f)), "Check queued; recorded in processing records");
              if (r) {
                setForm({ asset_id: "", lawful_basis: "", purpose: "", lia_ref: "", consent_ref: "" });
                setTouched(false);
                onDone();
              }
            }}
          >
            Run check
          </Button>
        </>
      }
    >
      <div className="grid gap-3">
        <p className="text-sm text-muted">Every check opens a processing record. Only verified company domains can be checked; state why this processing is lawful.</p>
        <Field label="Lawful basis" error={show("lawful_basis")}>
          <select className="input" value={form.lawful_basis} onChange={(e) => setForm({ ...form, lawful_basis: e.target.value })} required>
            <option value="">Select…</option>
            {LAWFUL_BASES.map((b) => <option key={b} value={b}>{humanize(b)}</option>)}
          </select>
        </Field>
        <Field label="Purpose" hint="10–500 characters" error={show("purpose")}>
          <textarea className="input" rows={2} maxLength={500} value={form.purpose} onChange={(e) => setForm({ ...form, purpose: e.target.value })} required />
        </Field>
        {form.lawful_basis === "legitimate_interests" ? (
          <Field label="LIA reference" error={show("lia_ref")}>
            <input className="input" maxLength={100} value={form.lia_ref} onChange={(e) => setForm({ ...form, lia_ref: e.target.value })} placeholder="LIA-2026-003" required />
          </Field>
        ) : null}
        {form.lawful_basis === "consent" ? (
          <Field label="Consent reference" error={show("consent_ref")}>
            <input className="input" maxLength={200} value={form.consent_ref} onChange={(e) => setForm({ ...form, consent_ref: e.target.value })} required />
          </Field>
        ) : null}
      </div>
    </Modal>
  );
}

const COLUMNS: Column<Exposure>[] = [
  { label: "Account", sort: (e) => e.email_masked },
  { label: "Breach", sort: (e) => e.breach.title },
  { label: "Severity", sort: (e) => severityRank(e.severity) },
  { label: "Risk", sort: (e) => e.risk_score },
  { label: "Status", sort: (e) => e.status },
  { label: "Domain", sort: (e) => e.asset.value },
  { label: "Detected", sort: (e) => e.first_detected_at },
];

export default function ExposuresPage() {
  const { client, can } = useAuth();
  const allowed = can("exposures:read");
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [assetId, setAssetId] = useState("");
  const [breach, setBreach] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const [checkFor, setCheckFor] = useState<MonitoredDomain | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulkOpen, setBulkOpen] = useState(false);
  const [bulkProvider, setBulkProvider] = useState<ResetProvider>("keycloak");
  const [bulkReason, setBulkReason] = useState("");
  const [bulkResult, setBulkResult] = useState<BulkResetResult | null>(null);
  const { attempt, busy } = useAction();
  const query = useMemo(() => ({ status, severity, asset_id: assetId, breach }), [status, severity, assetId, breach]);
  const list = useCursorList<Exposure>(allowed ? "/exposures" : null, query);
  const stats = useApiQuery<ExposureStats>(allowed ? "/exposures/stats" : null);
  const domains = useApiQuery<MonitoredDomain[]>(allowed ? "/exposures/domains" : null);
  const bulk = can("exposures:reset_bulk");
  const { sorted, sort, toggle: onSort } = useSort(list.items, COLUMNS);
  const active = [status, severity, assetId, breach].filter(Boolean).length;
  const clear = () => {
    setStatus("");
    setSeverity("");
    setAssetId("");
    setBreach("");
  };

  if (!allowed) return <NotPermitted />;
  const toggle = (id: string) => setSelected((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const allOnPage = list.items.length > 0 && list.items.every((e) => selected.has(e.id));

  return (
    <div>
      <PageHeader
        title="Credential exposures"
        description="Employee accounts on verified company domains found in breach corpora (HIBP)"
        actions={
          stats.data ? (
            <div className="flex flex-wrap gap-3 text-sm text-muted">
              <span><b className="text-fg">{stats.data.open}</b> open</span>
              <span><b className="text-fg">{stats.data.new_7d}</b> new 7d</span>
              {SEVERITIES.filter((s) => (stats.data?.by_severity[s] ?? 0) > 0).map((s) => (
                <span key={s} className="inline-flex items-center gap-1"><SeverityBadge severity={s} />{stats.data?.by_severity[s]}</span>
              ))}
            </div>
          ) : null
        }
      />
      <section className="card mb-3 p-3" aria-label="Monitored domains">
        <h2 className="mb-2 text-sm font-semibold">Monitored domains</h2>
        {domains.error ? (
          <ErrorState error={domains.error} onRetry={domains.reload} compact />
        ) : !domains.data ? (
          <TableSkeleton rows={2} cols={4} />
        ) : domains.data.length === 0 ? (
          <EmptyState title="No monitored domains">Verify a domain asset and enable HIBP monitoring on the Assets page.</EmptyState>
        ) : (
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2 xl:grid-cols-3">
            {domains.data.map((d) => (
              <div key={d.asset_id} className="flex items-center justify-between gap-2 rounded-md border border-line bg-panel-2 px-3 py-2">
                <div className="min-w-0">
                  <div className="truncate font-mono text-sm">{d.domain}</div>
                  <div className="text-xs text-muted">
                    {d.open_exposures} open · checked {d.last_checked_at ? timeAgo(d.last_checked_at) : "never"}
                    {d.last_outcome ? <> · <StatusBadge status={d.last_outcome} /></> : null}
                  </div>
                </div>
                {can("exposures:check") ? <Button size="sm" onClick={() => setCheckFor(d)}>Check now</Button> : null}
              </div>
            ))}
          </div>
        )}
      </section>

      <div className="card mb-3 flex flex-wrap items-end gap-3 p-3">
        <Field label="Status" className="w-44">
          <select className="input" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">Any</option>
            {EXPOSURE_STATUSES.map((s) => <option key={s} value={s}>{humanize(s)}</option>)}
          </select>
        </Field>
        <Field label="Severity" className="w-36">
          <select className="input" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">Any</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </Field>
        <Field label="Domain" className="w-52">
          <select className="input" value={assetId} onChange={(e) => setAssetId(e.target.value)}>
            <option value="">Any</option>
            {(domains.data ?? []).map((d) => <option key={d.asset_id} value={d.asset_id}>{d.domain}</option>)}
          </select>
        </Field>
        <Field label="Breach" className="w-56">
          <select className="input" value={breach} onChange={(e) => setBreach(e.target.value)}>
            <option value="">Any</option>
            {(stats.data?.top_breaches ?? []).map((b) => <option key={b.name} value={b.name}>{b.title} ({b.count})</option>)}
          </select>
        </Field>
        <div className="ml-auto">
          <Button size="sm" variant="ghost" disabled={active === 0} onClick={clear}>Clear filters</Button>
        </div>
      </div>
      <TableToolbar
        actions={
          bulk ? (
            <div className="mr-2 flex items-center gap-2">
              <span className="text-sm text-muted">{selected.size} selected</span>
              <Button size="sm" variant="danger" disabled={selected.size === 0} onClick={() => { setBulkResult(null); setBulkOpen(true); }}>
                Bulk reset…
              </Button>
            </div>
          ) : null
        }
      >
        {active > 0 ? `${active} ${active === 1 ? "filter" : "filters"} applied` : "All exposures, newest first"}
      </TableToolbar>

      {list.error ? (
        <ErrorState error={list.error} onRetry={list.reload} />
      ) : (
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <SortHead
              columns={COLUMNS}
              sort={sort}
              onSort={onSort}
              leading={
                bulk ? (
                  <th className={cx(tableCls.th, "w-8")}>
                    <input type="checkbox" aria-label="Select all on this page" className="accent-accent-solid" checked={allOnPage} onChange={() => setSelected(allOnPage ? new Set() : new Set(list.items.map((e) => e.id)))} />
                  </th>
                ) : null
              }
            />
            <tbody>
              {list.loading ? (
                <tr><td colSpan={8}><TableSkeleton rows={8} cols={6} /></td></tr>
              ) : list.items.length === 0 ? (
                <tr><td colSpan={8}><EmptyState title={active > 0 ? "No exposures match" : "No exposures found"} action={active > 0 ? <Button size="sm" onClick={clear}>Clear filters</Button> : undefined}>{active > 0 ? "Adjust or clear the filters." : "Run a check on a verified domain above to look for breached accounts."}</EmptyState></td></tr>
              ) : (
                sorted.map((e) => (
                  <tr key={e.id} className={cx(tableCls.trClickable, open === e.id && "bg-panel-2")} onClick={() => setOpen(e.id)}>
                    {bulk ? (
                      <td className={tableCls.td} onClick={(ev) => ev.stopPropagation()}>
                        <input type="checkbox" className="accent-accent-solid" aria-label={`Select ${e.email_masked}`} checked={selected.has(e.id)} onChange={() => toggle(e.id)} />
                      </td>
                    ) : null}
                    <td className={tableCls.td}>
                      <button type="button" className="text-left hover:underline" onClick={(ev) => { ev.stopPropagation(); setOpen(e.id); }}><EmailCell e={e} /></button>
                    </td>
                    <td className={cx(tableCls.td, "max-w-[16rem] truncate text-sm")} title={e.breach.title}>
                      {e.breach.title}
                      {e.breach.is_stealer_log ? <Badge className="ml-1 border-danger-line bg-danger-soft text-danger">stealer</Badge> : null}
                    </td>
                    <td className={tableCls.td}><SeverityBadge severity={e.severity} /></td>
                    <td className={tableCls.td}><ScoreBar score={e.risk_score} /></td>
                    <td className={tableCls.td}><StatusBadge status={e.status} /></td>
                    <td className={cx(tableCls.td, "font-mono text-xs")}>{e.asset.value}</td>
                    <td className={cx(tableCls.td, "whitespace-nowrap text-xs text-muted")} title={formatDateTime(e.first_detected_at)}>{timeAgo(e.first_detected_at)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
          <TableFooter shown={list.items.length} hasMore={list.hasMore} loadingMore={list.loadingMore} onLoadMore={() => void list.loadMore()} noun="exposures" />
        </div>
      )}

      <ExposureDrawer id={open} onClose={() => setOpen(null)} onChanged={(e) => { list.setItems((items) => items.map((x) => (x.id === e.id ? e : x))); stats.reload(); }} />
      <CheckDialog domain={checkFor} onClose={() => setCheckFor(null)} onDone={() => { setCheckFor(null); domains.reload(); }} />
      <Modal
        open={bulkOpen}
        onClose={() => setBulkOpen(false)}
        title={`Bulk password reset (${selected.size})`}
        footer={
          bulkResult ? (
            <Button variant="primary" onClick={() => setBulkOpen(false)}>Done</Button>
          ) : (
            <>
              <Button onClick={() => setBulkOpen(false)}>Cancel</Button>
              <Button
                variant="danger"
                disabled={bulkReason.trim().length < 3 || selected.size === 0 || selected.size > 100}
                busy={busy === "bulk"}
                onClick={async () => {
                  const r = await attempt("bulk", () => client.post<BulkResetResult>("/exposures/bulk-reset", { ids: [...selected], provider: bulkProvider, reason: bulkReason.trim() }));
                  if (r) {
                    setBulkResult(r);
                    setSelected(new Set(r.failed.map((f) => f.id)));
                    list.reload();
                    stats.reload();
                  }
                }}
              >
                Reset {selected.size} accounts
              </Button>
            </>
          )
        }
      >
        {bulkResult ? (
          <div className="text-sm">
            <p className="mb-2"><b className="text-ok">{bulkResult.requested.length}</b> resets requested, <b className={bulkResult.failed.length ? "text-danger" : ""}>{bulkResult.failed.length}</b> failed.</p>
            {bulkResult.failed.length ? (
              <ul className="space-y-1">
                {bulkResult.failed.map((f) => (
                  <li key={f.id} className="flex justify-between gap-2"><Mono className="truncate">{list.items.find((e) => e.id === f.id)?.email_masked ?? f.id}</Mono><span className="text-danger">{humanize(f.error)}</span></li>
                ))}
              </ul>
            ) : null}
            <p className="mt-2 text-xs text-muted">Only triaged exposures can be reset; failed ones stay selected.</p>
          </div>
        ) : (
          <ResetFields provider={bulkProvider} setProvider={setBulkProvider} note={bulkReason} setNote={setBulkReason} noteLabel="Reason (required, 3–1000 characters)" noteMin={3} />
        )}
      </Modal>
    </div>
  );
}
