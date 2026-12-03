"use client";

import { CircleCheck, CircleDashed, CirclePause, CircleX, LoaderCircle, type LucideIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { Badge, StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Mono, PageHeader, Tabs, tableCls } from "@/components/ui/Display";
import { ChipGroup, Field } from "@/components/ui/Form";
import { Modal, useConfirm } from "@/components/ui/Overlay";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { SortHead, TableToolbar, useSort, type Column } from "@/components/ui/Table";
import { useAuth } from "@/lib/auth";
import { cx, humanize, timeAgo } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { ApproveDialog, RejectDialog } from "@/components/regional/CandidateDialogs";
import { OnionBadge } from "@/components/regional/IncidentBadges";
import {
  buildConfig,
  isOnion,
  isPolicyLocked,
  isTelegram,
  legalRefError,
  listPathsError,
  requiredSourceType,
  type SelectorProfile,
  sourceKeyError,
  targetError,
  targetLabel,
} from "@/lib/regional";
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
  type SourceConnection,
} from "@/lib/types";
import { useAction } from "@/lib/useAction";

type Tab = "sources" | "candidates";

function SelectorFields({
  onion,
  profile,
  onChange,
  listPathsError,
}: {
  onion: boolean;
  profile: SelectorProfile;
  onChange: (p: SelectorProfile) => void;
  listPathsError: string | null;
}) {
  const field = (k: keyof SelectorProfile, label: string, placeholder: string, hint?: string) => (
    <Field label={label} hint={hint}>
      <input className="input font-mono" value={profile[k] ?? ""} placeholder={placeholder} maxLength={k === "list_paths" ? 2000 : 200} onChange={(e) => onChange({ ...profile, [k]: e.target.value })} />
    </Field>
  );
  return (
    <fieldset className="col-span-2 grid grid-cols-2 gap-3 rounded-md border border-line p-3">
      <legend className="px-1 text-xs text-muted">{onion ? "Leak-site listing (CSS selectors)" : "Page listing (CSS selectors, required before enabling)"}</legend>
      {onion ? field("group", "Group", "e.g. examplegroup", "The ransomware group the site belongs to") : null}
      {onion ? (
        <Field label="List paths" error={listPathsError} hint="One per line or comma separated; default /">
          <textarea className="input font-mono" rows={2} value={profile.list_paths ?? ""} placeholder="/" maxLength={2000} onChange={(e) => onChange({ ...profile, list_paths: e.target.value })} />
        </Field>
      ) : null}
      {field("item_selector", "Item selector", "div.post", "One listing on the page")}
      {onion ? field("victim_selector", "Victim selector", "h2.title") : field("title_selector", "Title selector", "h2 a")}
      {onion ? field("title_selector", "Title selector", "(optional)") : field("link_selector", "Link selector", "h2 a")}
      {field("date_selector", "Date selector", "time")}
      {field("summary_selector", "Summary selector", "p.summary")}
    </fieldset>
  );
}

// Each state has its own icon, so the connection never reads from colour alone.
const CONNECTION_STYLE: Record<SourceConnection, { label: string; icon: LucideIcon; text: string; spin?: boolean }> = {
  online: { label: "Active", icon: CircleCheck, text: "text-ok" },
  offline: { label: "Offline", icon: CircleX, text: "text-danger" },
  checking: { label: "Checking…", icon: LoaderCircle, text: "text-warn", spin: true },
  unknown: { label: "Not checked", icon: CircleDashed, text: "text-muted" },
  paused: { label: "Paused", icon: CirclePause, text: "text-muted" },
};
const CONNECTION_RANK: Record<SourceConnection, number> = { offline: 0, checking: 1, unknown: 2, online: 3, paused: 4 };

export function ConnectionBadge({ source }: { source: Pick<RegionalSource, "connection" | "connection_error" | "last_success_at"> }) {
  const style = CONNECTION_STYLE[source.connection] ?? CONNECTION_STYLE.unknown;
  const title =
    source.connection === "offline"
      ? `Could not reach the source: ${source.connection_error ?? "unknown error"}${source.last_success_at ? ` (last success ${timeAgo(source.last_success_at)})` : ""}`
      : source.connection === "online"
        ? "The source answered on its latest run"
        : source.connection === "paused"
          ? "Disabled: not collected"
          : source.connection === "checking"
            ? "A run is in progress"
            : "Not run yet";
  return (
    <span className={cx("inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium", style.text)} title={title} aria-label={`Connection: ${style.label}`}>
      <style.icon size={14} aria-hidden className={cx("shrink-0", style.spin && "animate-spin")} />
      {style.label}
    </span>
  );
}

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
  const [profile, setProfile] = useState<SelectorProfile>({});
  const hasSelectors = form.connector === "html" || isOnion(form.connector);
  const errors = {
    key: form.key ? sourceKeyError(form.key) : "Required",
    name: form.name.trim() ? null : "Required",
    target: targetError(form.connector, form.target),
    legal_ref: legalRefError(form.legal_ref),
    countries: form.connector === "ransomwarelive" && form.country_focus.length === 0 ? "Pick at least one country" : null,
    list_paths: isOnion(form.connector) ? listPathsError(profile.list_paths) : null,
  };
  const valid = Object.values(errors).every((e) => !e);
  const locked = isPolicyLocked(form.connector);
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
                config: buildConfig(form.connector, form.target, form.country_focus, profile),
                reliability: form.reliability,
                source_type: form.source_type,
                legal_ref: form.legal_ref.trim(),
                country_focus: form.country_focus,
                // ransomware.live and onion sources are locked to "never" (the backend refuses anything else)
                publication_policy: locked ? "never" : form.publication_policy || null,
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
              // Telegram sources are always "telegram_channel", onion sources "onion_site" (the backend refuses others)
              const source_type = requiredSourceType(connector) ?? (requiredSourceType(form.connector) ? "news" : form.source_type);
              setForm({ ...form, connector, source_type });
            }}
          >
            {REGIONAL_CONNECTORS.map((c) => <option key={c} value={c}>{humanize(c)}</option>)}
          </select>
        </Field>
        <Field label={targetLabel(form.connector)} error={form.target ? errors.target : null} hint={isTelegram(form.connector) ? "Public channel, e.g. example_channel or https://t.me/example_channel (no invite links)" : undefined}>
          <input className="input" value={form.target} disabled={form.connector === "ransomwarelive"} onChange={(e) => setForm({ ...form, target: e.target.value })} maxLength={2048} />
        </Field>
        {isTelegram(form.connector) ? (
          <p className="col-span-2 rounded-md border border-cyan-line bg-cyan-soft p-2 text-xs text-cyan" role="note">
            {form.connector === "telegram_web"
              ? "Reads the public web preview t.me/s/<channel>; no account needed."
              : "Reads through the dedicated reader account: run make telegram-login on the host before enabling."}{" "}
            Only the message id, date, masked text and link are kept; authors, forwards, replies, reactions and views are dropped.
            Telegram content never goes to an LLM, and new Telegram sources default to the review policy.
          </p>
        ) : null}
        {isOnion(form.connector) ? (
          <p className="col-span-2 rounded-md border border-warn-line bg-warn-soft p-2 text-xs text-warn" role="note" aria-label="Onion source warning">
            <strong>Owner approval required.</strong> Only the owner enters an onion address, typed in by hand; never one found by
            searching. It is read over Tor by the darkweb worker only (compose profile darkweb), listing pages only: no login,
            CAPTCHA, forms, downloads or links followed. Onion content is never published and never sent to an LLM. Give the
            group and the listing selectors below (they can also be set later); the item and victim selectors are needed
            before enabling.
          </p>
        ) : null}
        {hasSelectors ? <SelectorFields onion={isOnion(form.connector)} profile={profile} onChange={setProfile} listPathsError={errors.list_paths} /> : null}
        <Field label="Source type">
          <select className="input" value={form.source_type} disabled={requiredSourceType(form.connector) !== null} onChange={(e) => setForm({ ...form, source_type: e.target.value as RegionalSourceType })}>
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
          {errors.countries ? <div className="mt-1 text-xs text-danger">{errors.countries}</div> : null}
        </div>
        <Field label="Legal reference" error={form.legal_ref ? errors.legal_ref : null} hint="Required">
          <input className="input" value={form.legal_ref} onChange={(e) => setForm({ ...form, legal_ref: e.target.value })} maxLength={64} />
        </Field>
        <Field label="Publication policy" hint={locked ? "Locked: never published" : undefined}>
          {locked ? (
            <select className="input" value="never" disabled>
              <option value="never">Never (locked)</option>
            </select>
          ) : (
            <select className="input" value={form.publication_policy} onChange={(e) => setForm({ ...form, publication_policy: e.target.value as PublicationPolicy | "" })}>
              <option value="">{isTelegram(form.connector) ? "Default for Telegram (review)" : "Default for the reliability"}</option>
              {PUBLICATION_POLICIES.map((p) => <option key={p} value={p}>{humanize(p)}</option>)}
            </select>
          )}
        </Field>
      </div>
    </Modal>
  );
}

const SOURCE_COLUMNS: Column<RegionalSource>[] = [
  { label: "Source", sort: (s) => s.name },
  { label: "Connector", sort: (s) => s.connector },
  { label: "Connection", sort: (s) => CONNECTION_RANK[s.connection] ?? 5 },
  { label: "Reliability", sort: (s) => s.reliability },
  { label: "Policy", sort: (s) => s.profile?.publication_policy },
  { label: "Status", sort: (s) => s.status },
  { label: "Last run", sort: (s) => s.last_run_at },
  { label: "Failures", sort: (s) => s.consecutive_failures, align: "center" },
  { label: "", srLabel: "Actions" },
];
const CANDIDATE_COLUMNS: Column<RegionalCandidate>[] = [
  { label: "Candidate", sort: (c) => c.name },
  { label: "URL", sort: (c) => c.url },
  { label: "Connector", sort: (c) => c.connector },
  { label: "Type", sort: (c) => c.source_type },
  { label: "Countries", sort: (c) => c.country_focus.join(", ") },
  { label: "Suggested", sort: (c) => c.suggested_reliability },
  { label: "Status", sort: (c) => c.status },
  { label: "", srLabel: "Actions" },
];

function SourcesTable({ sources, onChanged, onDeleted, onChecked }: { sources: RegionalSource[]; onChanged: (s: RegionalSource) => void; onDeleted: (key: string) => void; onChecked: () => void }) {
  const { client, can } = useAuth();
  const { attempt, busy } = useAction();
  const confirm = useConfirm();
  // soft warnings of the last enable request (an onion source whose group ransomware.live already reports)
  const [warnings, setWarnings] = useState<{ name: string; messages: string[] } | null>(null);
  const configure = can("regional:configure");
  const runFeeds = can("feeds:run");
  const { sorted, sort, toggle } = useSort(sources, SOURCE_COLUMNS);
  if (sources.length === 0) return <EmptyState title="No regional sources yet">Approve a candidate or register a source.</EmptyState>;
  const offline = sources.filter((s) => s.connection === "offline").length;
  return (
    <div>
      {warnings ? (
        <div role="alert" className="mb-3 rounded-md border border-warn-line bg-warn-soft p-3 text-sm text-warn">
          <div className="font-medium">{warnings.name} is enabled, with a warning</div>
          <ul className="mt-1 list-disc pl-5 text-xs">{warnings.messages.map((m) => <li key={m}>{m}</li>)}</ul>
          <Button size="sm" variant="ghost" onClick={() => setWarnings(null)}>Dismiss</Button>
        </div>
      ) : null}
      <TableToolbar>{`${sources.length} ${sources.length === 1 ? "source" : "sources"} · ${sources.filter((s) => s.enabled).length} enabled${offline ? ` · ${offline} offline` : ""}`}</TableToolbar>
      <div className={tableCls.wrap}>
        <table className={tableCls.table}>
          <SortHead columns={SOURCE_COLUMNS} sort={sort} onSort={toggle} />
          <tbody>
            {sorted.map((s) => (
              <tr key={s.key} className={tableCls.tr}>
                <td className={tableCls.td}>
                  <div className="font-medium">{s.name}</div>
                  <div className="font-mono text-xs text-muted">{s.key}</div>
                </td>
                <td className={cx(tableCls.td, "text-xs")}>
                  {humanize(s.connector)} {isOnion(s.connector) ? <OnionBadge /> : null}
                  {s.connector_available ? null : <Badge title="This connector ships in a later stage">not available</Badge>}
                </td>
                <td className={tableCls.td}>
                  <ConnectionBadge source={s} />
                  {s.connection === "offline" && s.connection_error ? <div className="max-w-56 truncate text-xs text-danger" title={s.connection_error}>{s.connection_error}</div> : null}
                </td>
                <td className={cx(tableCls.td, "font-mono")}>{s.reliability}</td>
                <td className={cx(tableCls.td, "text-xs")}>{s.profile ? humanize(s.profile.publication_policy) : "—"}</td>
                <td className={tableCls.td}><StatusBadge status={s.status} /></td>
                <td className={cx(tableCls.td, "whitespace-nowrap text-xs text-muted")}>{s.last_run_at ? timeAgo(s.last_run_at) : "never"}</td>
                <td className={cx(tableCls.td, "text-center", s.consecutive_failures > 0 && "font-semibold text-danger")}>{s.consecutive_failures}</td>
                <td className={cx(tableCls.td, "whitespace-nowrap text-right")}>
                  {runFeeds && s.enabled ? (
                    <>
                      <Button size="sm" variant="ghost" busy={busy === `check-${s.key}`} title="Run the source now to check the connection" onClick={async () => {
                        const r = await attempt(`check-${s.key}`, () => client.post(`/feeds/${s.key}/run`), `${s.name}: check queued`);
                        if (r) onChecked();
                      }}>Check</Button>{" "}
                    </>
                  ) : null}
                  {configure ? (
                    s.enabled ? (
                      <Button size="sm" busy={busy === s.key} onClick={async () => {
                        const r = await attempt(s.key, () => client.post<RegionalSource>(`/regional/sources/${s.key}/disable`), `${s.name} disabled`);
                        if (r) onChanged(r);
                      }}>Disable</Button>
                    ) : (
                      <Button size="sm" disabled={!s.connector_available} title={s.connector_available ? "Enable collection" : "The connector is not available in this release"} busy={busy === s.key} onClick={async () => {
                        const r = await attempt(s.key, () => client.post<RegionalSource>(`/regional/sources/${s.key}/enable`), `${s.name} enabled`);
                        if (r) {
                          onChanged(r);
                          setWarnings(r.warnings?.length ? { name: r.name, messages: r.warnings } : null);
                        }
                      }}>Enable</Button>
                    )
                  ) : null}
                  {configure ? (
                    <>
                      {" "}
                      <Button size="sm" variant="danger" busy={busy === `del-${s.key}`} onClick={async () => {
                        const ok = await confirm({
                          title: `Delete ${s.name}?`,
                          body: "The source, its run history and every item collected from it are deleted. This cannot be undone; the audit log keeps a record.",
                          confirmLabel: "Delete",
                          danger: true,
                        });
                        if (!ok) return;
                        const done = await attempt(`del-${s.key}`, async () => {
                          await client.del(`/regional/sources/${s.key}`);
                          return true;
                        }, `${s.name} deleted`);
                        if (done) onDeleted(s.key);
                      }}>Delete</Button>
                    </>
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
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
  const { sorted, sort, toggle } = useSort(candidates.data, CANDIDATE_COLUMNS);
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
        <EmptyState title={status ? `No ${humanize(status)} candidates` : "No candidates"}>{status ? "Choose another status to see the rest." : "Candidates are proposed sources waiting for a decision."}</EmptyState>
      ) : (
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <SortHead columns={CANDIDATE_COLUMNS} sort={sort} onSort={toggle} />
            <tbody>
              {sorted.map((c) => (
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
  // connection states change as runs finish: refresh quietly (faster while a check is in progress)
  const checking = sources.data?.some((s) => s.connection === "checking") ?? false;
  const reload = sources.reload;
  useEffect(() => {
    if (!allowed) return;
    const t = setInterval(reload, checking ? 5000 : 30000);
    return () => clearInterval(t);
  }, [allowed, checking, reload]);
  if (!allowed) return <NotPermitted />;
  return (
    <div>
      <PageHeader
        title="Regional sources"
        description="Telegram channels, websites, feeds and onion sites being monitored: add, enable, check and delete them here"
        actions={can("regional:configure") ? <Button variant="primary" onClick={() => setCreating(true)}>New source</Button> : null}
      />
      <Tabs tabs={[{ id: "sources", label: "Sources" }, { id: "candidates", label: "Candidates" }]} value={tab} onChange={setTab} />
      {tab === "sources" ? (
        sources.error ? (
          <ErrorState error={sources.error} onRetry={sources.reload} />
        ) : !sources.data ? (
          <TableSkeleton rows={6} cols={7} />
        ) : (
          <SourcesTable
            sources={sources.data}
            onChanged={(s) => sources.setData((l) => (l ?? []).map((x) => (x.key === s.key ? s : x)))}
            onDeleted={(key) => sources.setData((l) => (l ?? []).filter((x) => x.key !== key))}
            onChecked={() => setTimeout(sources.reload, 1500)}
          />
        )
      ) : (
        <CandidatesTable onApproved={sources.reload} />
      )}
      <CreateSourceDialog open={creating} onClose={() => setCreating(false)} onDone={() => { setCreating(false); sources.reload(); }} />
    </div>
  );
}
