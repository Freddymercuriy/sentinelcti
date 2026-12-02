"use client";

import { useState } from "react";
import { Badge, StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Mono, PageHeader, Tabs, tableCls } from "@/components/ui/Display";
import { ChipGroup, Field } from "@/components/ui/Form";
import { Modal } from "@/components/ui/Overlay";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { useAuth } from "@/lib/auth";
import { cx, humanize, timeAgo } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { ApproveDialog, RejectDialog } from "@/components/regional/CandidateDialogs";
import { buildConfig, isTelegram, legalRefError, sourceKeyError, targetError, targetLabel } from "@/lib/regional";
import {
  CANDIDATE_STATUSES,
  PUBLICATION_POLICIES,
  REGIONAL_CONNECTORS,
  REGIONAL_COUNTRIES,
  REGIONAL_SOURCE_TYPES,
  RELIABILITIES,
  type CandidateStatus,
  type PublicationPolicy,
  type RegionalCandidate,
  type RegionalConnector,
  type RegionalCountry,
  type RegionalSource,
  type RegionalSourceCreate,
  type RegionalSourceType,
  type Reliability,
} from "@/lib/types";
import { useAction } from "@/lib/useAction";

type Tab = "sources" | "candidates";

function CreateSourceDialog({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: () => void }) {
  const { client } = useAuth();
  const { attempt, busy } = useAction();
  const [form, setForm] = useState({
    key: "",
    name: "",
    connector: "rss" as RegionalConnector,
    target: "",
    reliability: "C" as Reliability,
    source_type: "news" as RegionalSourceType,
    legal_ref: "",
    country_focus: [] as RegionalCountry[],
    publication_policy: "" as PublicationPolicy | "",
  });
  const errors = {
    key: form.key ? sourceKeyError(form.key) : "Required",
    name: form.name.trim() ? null : "Required",
    target: targetError(form.connector, form.target),
    legal_ref: legalRefError(form.legal_ref),
    countries: form.connector === "ransomwarelive" && form.country_focus.length === 0 ? "Pick at least one country" : null,
  };
  const valid = Object.values(errors).every((e) => !e);
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="max-w-2xl"
      title="Register a regional source"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button
            variant="primary"
            disabled={!valid}
            busy={busy === "create"}
            onClick={async () => {
              const body: RegionalSourceCreate = {
                key: form.key,
                name: form.name.trim(),
                connector: form.connector,
                config: buildConfig(form.connector, form.target, form.country_focus),
                reliability: form.reliability,
                source_type: form.source_type,
                legal_ref: form.legal_ref.trim(),
                country_focus: form.country_focus,
                publication_policy: form.publication_policy || null,
              };
              const done = await attempt("create", () => client.post("/regional/sources", body), "Source registered (disabled)");
              if (done) onDone();
            }}
          >
            Register
          </Button>
        </>
      }
    >
      <div className="grid grid-cols-2 gap-3">
        <p className="col-span-2 text-xs text-muted">Published sources only. Sources are created disabled; secrets never go in the config.</p>
        <Field label="Key" error={form.key ? errors.key : null}>
          <input className="input font-mono" value={form.key} onChange={(e) => setForm({ ...form, key: e.target.value })} maxLength={48} />
        </Field>
        <Field label="Name" error={form.name ? errors.name : null}>
          <input className="input" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} maxLength={200} />
        </Field>
        <Field label="Connector">
          <select
            className="input"
            value={form.connector}
            onChange={(e) => {
              const connector = e.target.value as RegionalConnector;
              // Telegram sources are always "telegram_channel" (the backend refuses any other type)
              setForm({ ...form, connector, source_type: isTelegram(connector) ? "telegram_channel" : form.source_type === "telegram_channel" ? "news" : form.source_type });
            }}
          >
            {REGIONAL_CONNECTORS.map((c) => <option key={c} value={c}>{humanize(c)}</option>)}
          </select>
        </Field>
        <Field label={targetLabel(form.connector)} error={form.target ? errors.target : null} hint={isTelegram(form.connector) ? "Public channel, e.g. example_channel (no invite links)" : undefined}>
          <input className="input" value={form.target} disabled={form.connector === "ransomwarelive"} onChange={(e) => setForm({ ...form, target: e.target.value })} maxLength={2048} />
        </Field>
        {isTelegram(form.connector) ? (
          <p className="col-span-2 rounded-md border border-cyan-500/30 bg-cyan-500/5 p-2 text-xs text-cyan-200" role="note">
            {form.connector === "telegram_web"
              ? "Reads the public web preview t.me/s/<channel>; no account needed."
              : "Reads through the dedicated reader account: run make telegram-login on the host before enabling."}{" "}
            Only the message id, date, masked text and link are kept; authors, forwards, replies, reactions and views are dropped.
            Telegram content never goes to an LLM, and new Telegram sources default to the review policy.
          </p>
        ) : null}
        <Field label="Source type">
          <select className="input" value={form.source_type} disabled={isTelegram(form.connector)} onChange={(e) => setForm({ ...form, source_type: e.target.value as RegionalSourceType })}>
            {REGIONAL_SOURCE_TYPES.map((t) => <option key={t} value={t}>{humanize(t)}</option>)}
          </select>
        </Field>
        <Field label="Reliability">
          <select className="input" value={form.reliability} onChange={(e) => setForm({ ...form, reliability: e.target.value as Reliability })}>
            {RELIABILITIES.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
        </Field>
        <div className="col-span-2">
          <ChipGroup label="Country focus" options={REGIONAL_COUNTRIES} value={form.country_focus} onChange={(v) => setForm({ ...form, country_focus: v })} />
          {errors.countries ? <div className="mt-1 text-xs text-red-300">{errors.countries}</div> : null}
        </div>
        <Field label="Legal reference" error={form.legal_ref ? errors.legal_ref : null} hint="Required">
          <input className="input" value={form.legal_ref} onChange={(e) => setForm({ ...form, legal_ref: e.target.value })} maxLength={64} />
        </Field>
        <Field label="Publication policy">
          <select className="input" value={form.publication_policy} onChange={(e) => setForm({ ...form, publication_policy: e.target.value as PublicationPolicy | "" })}>
            <option value="">{isTelegram(form.connector) ? "Default for Telegram (review)" : "Default for the reliability"}</option>
            {PUBLICATION_POLICIES.map((p) => <option key={p} value={p}>{humanize(p)}</option>)}
          </select>
        </Field>
      </div>
    </Modal>
  );
}

function SourcesTable({ sources, onChanged }: { sources: RegionalSource[]; onChanged: (s: RegionalSource) => void }) {
  const { client, can } = useAuth();
  const { attempt, busy } = useAction();
  const configure = can("regional:configure");
  if (sources.length === 0) return <EmptyState title="No regional sources yet">Approve a candidate or register a source.</EmptyState>;
  return (
    <div className={tableCls.wrap}>
      <table className={tableCls.table}>
        <thead>
          <tr>{["Source", "Connector", "Reliability", "Policy", "Status", "Last run", "Failures", ""].map((h, i) => <th key={i} className={tableCls.th}>{h}</th>)}</tr>
        </thead>
        <tbody>
          {sources.map((s) => (
            <tr key={s.key} className={tableCls.tr}>
              <td className={tableCls.td}>
                <div className="font-medium">{s.name}</div>
                <div className="font-mono text-xs text-muted">{s.key}</div>
              </td>
              <td className={cx(tableCls.td, "text-xs")}>
                {humanize(s.connector)} {s.connector_available ? null : <Badge title="This connector ships in a later stage">not available</Badge>}
              </td>
              <td className={cx(tableCls.td, "font-mono")}>{s.reliability}</td>
              <td className={cx(tableCls.td, "text-xs")}>{s.profile ? humanize(s.profile.publication_policy) : "—"}</td>
              <td className={tableCls.td}><StatusBadge status={s.status} /></td>
              <td className={cx(tableCls.td, "whitespace-nowrap text-xs text-muted")}>{s.last_run_at ? timeAgo(s.last_run_at) : "never"}</td>
              <td className={cx(tableCls.td, "text-center", s.consecutive_failures > 0 && "font-semibold text-red-300")}>{s.consecutive_failures}</td>
              <td className={cx(tableCls.td, "whitespace-nowrap text-right")}>
                {configure ? (
                  s.enabled ? (
                    <Button size="sm" busy={busy === s.key} onClick={async () => {
                      const r = await attempt(s.key, () => client.post<RegionalSource>(`/regional/sources/${s.key}/disable`), `${s.name} disabled`);
                      if (r) onChanged(r);
                    }}>Disable</Button>
                  ) : (
                    <Button size="sm" disabled={!s.connector_available} title={s.connector_available ? "Enable collection" : "The connector is not available in this release"} busy={busy === s.key} onClick={async () => {
                      const r = await attempt(s.key, () => client.post<RegionalSource>(`/regional/sources/${s.key}/enable`), `${s.name} enabled`);
                      if (r) onChanged(r);
                    }}>Enable</Button>
                  )
                ) : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function CandidatesTable({ onApproved }: { onApproved: () => void }) {
  const { can } = useAuth();
  const [status, setStatus] = useState<CandidateStatus | "">("proposed");
  const candidates = useApiQuery<RegionalCandidate[]>("/regional/candidates", status ? { status } : undefined);
  const [approving, setApproving] = useState<RegionalCandidate | null>(null);
  const [rejecting, setRejecting] = useState<RegionalCandidate | null>(null);
  const configure = can("regional:configure");
  return (
    <div>
      <div className="mb-3 flex items-end gap-3">
        <Field label="Status">
          <select className="input" value={status} onChange={(e) => setStatus(e.target.value as CandidateStatus | "")}>
            <option value="">All</option>
            {CANDIDATE_STATUSES.map((s) => <option key={s} value={s}>{humanize(s)}</option>)}
          </select>
        </Field>
      </div>
      {candidates.error ? (
        <ErrorState error={candidates.error} onRetry={candidates.reload} />
      ) : !candidates.data ? (
        <TableSkeleton rows={8} cols={6} />
      ) : candidates.data.length === 0 ? (
        <EmptyState title="No candidates" />
      ) : (
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <thead>
              <tr>{["Candidate", "URL", "Connector", "Type", "Countries", "Suggested", "Status", ""].map((h, i) => <th key={i} className={tableCls.th}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {candidates.data.map((c) => (
                <tr key={c.id} className={tableCls.tr}>
                  <td className={tableCls.td}>
                    <div className="font-medium">{c.name}</div>
                    {c.rationale ? <div className="max-w-72 text-xs text-muted">{c.rationale}</div> : null}
                  </td>
                  <td className={cx(tableCls.td, "max-w-72 truncate text-xs")}><Mono>{c.url}</Mono></td>
                  <td className={cx(tableCls.td, "text-xs")}>{humanize(c.connector)}</td>
                  <td className={cx(tableCls.td, "text-xs")}>{humanize(c.source_type)}</td>
                  <td className={cx(tableCls.td, "text-xs")}>{c.country_focus.length ? c.country_focus.join(", ") : "—"}</td>
                  <td className={cx(tableCls.td, "font-mono")}>{c.suggested_reliability}</td>
                  <td className={tableCls.td}>
                    <StatusBadge status={c.status} />
                    {c.source_key ? <div className="font-mono text-xs text-muted">{c.source_key}</div> : null}
                  </td>
                  <td className={cx(tableCls.td, "whitespace-nowrap text-right")}>
                    {configure && c.status === "proposed" ? (
                      <>
                        <Button size="sm" variant="primary" onClick={() => setApproving(c)}>Approve</Button>{" "}
                        <Button size="sm" variant="ghost" onClick={() => setRejecting(c)}>Reject</Button>
                      </>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <ApproveDialog candidate={approving} onClose={() => setApproving(null)} onDone={() => { candidates.reload(); onApproved(); }} />
      <RejectDialog candidate={rejecting} onClose={() => setRejecting(null)} onDone={() => { setRejecting(null); candidates.reload(); }} />
    </div>
  );
}

export default function RegionalSourcesPage() {
  const { can } = useAuth();
  const allowed = can("regional:read");
  const sources = useApiQuery<RegionalSource[]>(allowed ? "/regional/sources" : null);
  const [tab, setTab] = useState<Tab>("sources");
  const [creating, setCreating] = useState(false);
  if (!allowed) return <NotPermitted />;
  return (
    <div>
      <PageHeader
        title="Regional sources"
        description="Admin-approved published sources for the Central Asia threat feed"
        actions={can("regional:configure") ? <Button variant="primary" onClick={() => setCreating(true)}>New source</Button> : null}
      />
      <Tabs tabs={[{ id: "sources", label: "Sources" }, { id: "candidates", label: "Candidates" }]} value={tab} onChange={setTab} />
      {tab === "sources" ? (
        sources.error ? (
          <ErrorState error={sources.error} onRetry={sources.reload} />
        ) : !sources.data ? (
          <TableSkeleton rows={6} cols={7} />
        ) : (
          <SourcesTable sources={sources.data} onChanged={(s) => sources.setData((l) => (l ?? []).map((x) => (x.key === s.key ? s : x)))} />
        )
      ) : (
        <CandidatesTable onApproved={sources.reload} />
      )}
      <CreateSourceDialog open={creating} onClose={() => setCreating(false)} onDone={() => { setCreating(false); sources.reload(); }} />
    </div>
  );
}
