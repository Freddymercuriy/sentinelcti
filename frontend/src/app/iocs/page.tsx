"use client";

import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useMemo, useState } from "react";
import { TAG_RE, TECHNIQUE_RE, TechniqueChips } from "@/components/domain";
import { Badge, Chip, StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { IocValue, JsonViewer, KeyValue, Mono, PageHeader, Section, Tabs, tableCls } from "@/components/ui/Display";
import { Field, ListInput, Toggle } from "@/components/ui/Form";
import { Drawer, Modal, useConfirm } from "@/components/ui/Overlay";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { SortHead, TableFooter, TableToolbar, useSort, type Column } from "@/components/ui/Table";
import { useAuth } from "@/lib/auth";
import { downloadFile } from "@/lib/download";
import { cx, formatDateTime, localInputToIso, timeAgo } from "@/lib/format";
import { useApiQuery, useCursorList, useDebounced } from "@/lib/hooks";
import { ALLOWLIST_TYPES, FEED_KEYS, IOC_STATUSES, IOC_TYPES, type AllowlistEntry, type AllowlistType, type IocDetail, type IocStats, type IocSummary } from "@/lib/types";
import { useAction } from "@/lib/useAction";

const TLP_TONE: Record<string, string> = {
  clear: "border-neutral-line bg-neutral-soft text-fg-2",
  green: "border-ok-line bg-ok-soft text-ok",
  amber: "border-warn-line bg-warn-soft text-warn",
  "amber+strict": "border-warn-line bg-warn-soft text-warn",
  red: "border-danger-line bg-danger-soft text-danger",
};
const TlpBadge = ({ tlp }: { tlp: string }) => <Badge className={TLP_TONE[tlp]}>TLP:{tlp}</Badge>;

function Confidence({ value }: { value: number }) {
  return (
    <span className="inline-flex items-center gap-1.5" title={`confidence ${value}/100`}>
      <span className="font-mono text-xs tabular-nums">{value}</span>
      <span className="h-1 w-10 overflow-hidden rounded bg-panel-3" aria-hidden>
        <span className={cx("block h-full", value >= 75 ? "bg-ok-solid" : value >= 50 ? "bg-warn-solid" : "bg-neutral-solid")} style={{ width: `${value}%` }} />
      </span>
    </span>
  );
}

function IocDrawer({ id, onClose, onChanged }: { id: string | null; onClose: () => void; onChanged: (i: IocDetail) => void }) {
  const { client, can } = useAuth();
  const { data, error, loading, reload, setData } = useApiQuery<IocDetail>(id ? `/iocs/${id}` : null);
  const { attempt, busy } = useAction();
  const confirm = useConfirm();
  const [tags, setTags] = useState<string[]>([]);
  useEffect(() => setTags(data?.tags ?? []), [data]);
  const apply = (d: IocDetail | undefined) => {
    if (d) {
      setData(d);
      onChanged(d);
    }
  };
  const add = data ? tags.filter((t) => !data.tags.includes(t)) : [];
  const remove = data ? data.tags.filter((t) => !tags.includes(t)) : [];
  const writable = can("iocs:write");

  return (
    <Drawer open={!!id} onClose={onClose} title={data ? <IocValue value={data.value} type={data.type} /> : "Indicator"} subtitle={data ? `${data.type} · ${data.id}` : null}>
      {error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : loading || !data ? (
        <TableSkeleton rows={8} cols={2} />
      ) : (
        <div>
          <div className="mb-4 flex flex-wrap items-center gap-2">
            <StatusBadge status={data.status} />
            <TlpBadge tlp={data.tlp} />
            <Confidence value={data.confidence} />
            {writable && (data.status === "active" || data.status === "false_positive") ? (
              <label className="ml-auto flex items-center gap-2 text-sm">
                <span className="text-muted">False positive</span>
                <Toggle
                  label="Mark as false positive"
                  checked={data.status === "false_positive"}
                  disabled={busy === "fp"}
                  onChange={async (fp) => {
                    if (fp && !(await confirm({ title: "Mark as false positive?", body: "The indicator stops matching assets and is excluded from exports.", confirmLabel: "Mark false positive", danger: true }))) return;
                    apply(await attempt("fp", () => client.patch<IocDetail>(`/iocs/${data.id}`, { status: fp ? "false_positive" : "active" }), fp ? "Marked as false positive" : "Restored"));
                  }}
                />
              </label>
            ) : null}
          </div>
          <Section title="Indicator">
            <KeyValue
              items={[
                ["Confidence", `${data.confidence} (base ${data.base_confidence})`],
                ["Sources", data.sources.join(", ") || "—"],
                ["First seen", formatDateTime(data.first_seen)],
                ["Last seen", formatDateTime(data.last_seen)],
                ["Expires", `${formatDateTime(data.expires_at)} (TTL ${Math.round(data.ttl_seconds / 86400)}d)`],
                ["Threat types", data.threat_types.join(", ") || "—"],
                ["Malware", data.malware_families.join(", ") || "—"],
                ["ATT&CK", <TechniqueChips key="t" ids={data.attack_techniques} />],
              ]}
            />
          </Section>
          <Section title="Tags">
            {writable ? (
              <>
                <ListInput label="Tags" value={tags} onChange={setTags} normalize={(s) => s.trim().toLowerCase()} validate={(s) => (TAG_RE.test(s) ? null : "Tags: a-z 0-9 : . _ - (max 64)")} placeholder="add tag, Enter" />
                <div className="mt-2 flex justify-end">
                  <Button size="sm" variant="primary" disabled={!add.length && !remove.length} busy={busy === "tags"} onClick={async () => apply(await attempt("tags", () => client.post<IocDetail>(`/iocs/${data.id}/tags`, { add, remove }), "Tags saved"))}>
                    Save tags
                  </Button>
                </div>
              </>
            ) : (
              <div className="flex flex-wrap gap-1">{data.tags.length ? data.tags.map((t) => <Chip key={t}>{t}</Chip>) : <span className="text-sm text-muted">none</span>}</div>
            )}
          </Section>
          <Section title={`Sightings (${data.sightings.length})`}>
            <div className={tableCls.wrap}>
              <table className={tableCls.table}>
                <thead>
                  <tr>{["Source", "Reference", "First seen", "Last seen", "Times", "Confidence"].map((h) => <th key={h} className={tableCls.th}>{h}</th>)}</tr>
                </thead>
                <tbody>
                  {data.sightings.map((s, i) => (
                    <tr key={`${s.source}-${i}`}>
                      <td className={tableCls.td} title={s.source_name}>{s.source_name}</td>
                      <td className={cx(tableCls.td, "font-mono text-xs")}>{s.source_ref ?? "—"}</td>
                      <td className={cx(tableCls.td, "text-xs")}>{formatDateTime(s.first_seen)}</td>
                      <td className={cx(tableCls.td, "text-xs")}>{formatDateTime(s.last_seen)}</td>
                      <td className={tableCls.td}>{s.times_seen}</td>
                      <td className={tableCls.td}>{s.source_confidence}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Section>
          <Section title="Attributes">
            <JsonViewer value={data.attributes} label="attributes" maxHeight="max-h-48" />
          </Section>
          <Section title="STIX 2.1">
            <JsonViewer value={data.stix} label="indicator.stix.json" />
          </Section>
        </div>
      )}
    </Drawer>
  );
}

const EMPTY_FILTERS = { q: "", type: "", source: "", status: "", tag: "", technique: "", malware: "", seen_after: "", seen_before: "" };

const IOC_COLUMNS: Column<IocSummary>[] = [
  { label: "Indicator", sort: (i) => i.value },
  { label: "Type", sort: (i) => i.type },
  { label: "Status", sort: (i) => i.status },
  { label: "Confidence", sort: (i) => i.confidence },
  { label: "TLP", sort: (i) => i.tlp },
  { label: "Sources", sort: (i) => i.source_count },
  { label: "Malware / tags" },
  { label: "Last seen", sort: (i) => i.last_seen },
];

function Explorer({ initialQ = "" }: { initialQ?: string }) {
  const { client, can } = useAuth();
  const { attempt, busy } = useAction();
  const [f, setF] = useState({ ...EMPTY_FILTERS, q: initialQ });
  const [minConf, setMinConf] = useState(0);
  const [openId, setOpenId] = useState<string | null>(null);
  const df = useDebounced(f);
  const dConf = useDebounced(minConf);
  const techOk = !df.technique || TECHNIQUE_RE.test(df.technique.toUpperCase());
  const query = useMemo(
    () => ({
      q: df.q.trim() || undefined,
      type: df.type,
      source: df.source,
      status: df.status,
      tag: df.tag.trim().toLowerCase() || undefined,
      technique: techOk ? df.technique.toUpperCase() : undefined,
      malware: df.malware.trim() || undefined,
      min_confidence: dConf || undefined,
      seen_after: localInputToIso(df.seen_after),
      seen_before: localInputToIso(df.seen_before),
    }),
    [df, dConf, techOk],
  );
  const list = useCursorList<IocSummary>("/iocs", query);
  const stats = useApiQuery<IocStats>("/iocs/stats");
  const { sorted, sort, toggle } = useSort(list.items, IOC_COLUMNS);
  const active = Object.values(f).filter(Boolean).length + (minConf > 0 ? 1 : 0);
  const clear = () => {
    setF(EMPTY_FILTERS);
    setMinConf(0);
  };
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF((s) => ({ ...s, [k]: e.target.value }));

  const exportAs = (format: "stix" | "csv") =>
    attempt(`export-${format}`, () => downloadFile(client, "/iocs/export", { ...query, format }, format === "csv" ? "iocs.csv" : "iocs.json"), `Export (${format.toUpperCase()}) downloaded`);

  return (
    <>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap gap-3 text-sm text-muted">
          {stats.data ? (
            <>
              <span><span className="font-semibold text-fg">{stats.data.active}</span> active</span>
              <span><span className="font-semibold text-fg">{stats.data.new_24h}</span> new in 24h</span>
              {Object.entries(stats.data.by_type).map(([t, n]) => (
                <span key={t} className="font-mono text-xs">{t}:{n}</span>
              ))}
            </>
          ) : null}
        </div>
        {can("iocs:export") ? (
          <div className="flex gap-2">
            <Button size="sm" busy={busy === "export-stix"} onClick={() => void exportAs("stix")}>Export STIX 2.1</Button>
            <Button size="sm" busy={busy === "export-csv"} onClick={() => void exportAs("csv")}>Export CSV</Button>
          </div>
        ) : null}
      </div>
      <div className="card mb-3 grid grid-cols-2 gap-2 p-3 md:grid-cols-4 xl:grid-cols-6">
        <Field label="Value contains" className="col-span-2">
          <input className="input font-mono" type="search" maxLength={256} value={f.q} onChange={set("q")} placeholder="domain, IP, hash…" />
        </Field>
        <Field label="Type">
          <select className="input" value={f.type} onChange={set("type")}>
            <option value="">Any</option>
            {IOC_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
        </Field>
        <Field label="Source">
          <select className="input" value={f.source} onChange={set("source")}>
            <option value="">Any</option>
            {FEED_KEYS.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
        </Field>
        <Field label="Status">
          <select className="input" value={f.status} onChange={set("status")}>
            <option value="">Any</option>
            {IOC_STATUSES.map((t) => <option key={t} value={t}>{t.replace(/_/g, " ")}</option>)}
          </select>
        </Field>
        <Field label={`Min confidence: ${minConf}`}>
          <input className="mt-2 w-full accent-accent-solid" type="range" min={0} max={100} step={5} value={minConf} onChange={(e) => setMinConf(Number(e.target.value))} />
        </Field>
        <Field label="Tag">
          <input className="input" value={f.tag} onChange={set("tag")} placeholder="c2" />
        </Field>
        <Field label="Technique" error={techOk ? null : "e.g. T1566"}>
          <input className="input font-mono" value={f.technique} onChange={set("technique")} placeholder="T1566" />
        </Field>
        <Field label="Malware family">
          <input className="input" value={f.malware} onChange={set("malware")} placeholder="QakBot" />
        </Field>
        <Field label="Seen after">
          <input className="input" type="datetime-local" value={f.seen_after} onChange={set("seen_after")} />
        </Field>
        <Field label="Seen before">
          <input className="input" type="datetime-local" value={f.seen_before} onChange={set("seen_before")} />
        </Field>
        <div className="flex items-end">
          <Button size="sm" variant="ghost" disabled={active === 0} onClick={clear}>
            Clear filters
          </Button>
        </div>
      </div>
      <TableToolbar>{active > 0 ? `${active} ${active === 1 ? "filter" : "filters"} applied` : "All indicators, most recently seen first"}</TableToolbar>
      {list.error ? (
        <ErrorState error={list.error} onRetry={list.reload} />
      ) : (
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <SortHead columns={IOC_COLUMNS} sort={sort} onSort={toggle} />
            <tbody>
              {list.loading ? (
                <tr><td colSpan={8}><TableSkeleton rows={10} cols={6} /></td></tr>
              ) : list.items.length === 0 ? (
                <tr><td colSpan={8}><EmptyState title={active > 0 ? "No indicators match" : "No indicators yet"} action={active > 0 ? <Button size="sm" onClick={clear}>Clear filters</Button> : undefined}>{active > 0 ? "Try a lower minimum confidence or fewer filters." : "Indicators arrive with the threat feeds. Check that they are enabled under Feeds."}</EmptyState></td></tr>
              ) : (
                sorted.map((i) => (
                  <tr key={i.id} className={cx(tableCls.trClickable, openId === i.id && "bg-panel-2")} onClick={() => setOpenId(i.id)}>
                    <td className={cx(tableCls.td, "relative max-w-[18rem] 2xl:max-w-[26rem]")} onClick={(e) => e.stopPropagation()}>
                      <div className="flex items-center gap-1">
                        <button type="button" className="sr-only focus:not-sr-only" onClick={() => setOpenId(i.id)}>Open</button>
                        <IocValue value={i.value} type={i.type} />
                      </div>
                    </td>
                    <td className={cx(tableCls.td, "font-mono text-xs")}>{i.type}</td>
                    <td className={tableCls.td}><StatusBadge status={i.status} /></td>
                    <td className={tableCls.td}><Confidence value={i.confidence} /></td>
                    <td className={tableCls.td}><TlpBadge tlp={i.tlp} /></td>
                    <td className={cx(tableCls.td, "text-xs text-muted")}>{i.sources.join(", ")}</td>
                    <td className={cx(tableCls.td, "text-xs")}>
                      <div className="flex max-w-[14rem] flex-wrap gap-1">
                        {[...i.malware_families, ...i.tags].slice(0, 2).map((t) => <Chip key={t}>{t}</Chip>)}
                        {i.malware_families.length + i.tags.length > 2 ? <span className="text-muted">+{i.malware_families.length + i.tags.length - 2}</span> : null}
                      </div>
                    </td>
                    <td className={cx(tableCls.td, "whitespace-nowrap text-xs text-muted")} title={formatDateTime(i.last_seen)}>{timeAgo(i.last_seen)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
          <TableFooter shown={list.items.length} hasMore={list.hasMore} loadingMore={list.loadingMore} onLoadMore={() => void list.loadMore()} noun="indicators" />
        </div>
      )}
      <IocDrawer id={openId} onClose={() => setOpenId(null)} onChanged={(d) => list.setItems((items) => items.map((x) => (x.id === d.id ? { ...x, ...d } : x)))} />
    </>
  );
}

function Allowlist() {
  const { client, can } = useAuth();
  const { data, error, loading, reload } = useApiQuery<AllowlistEntry[]>("/allowlist");
  const { attempt, busy } = useAction();
  const confirm = useConfirm();
  const [open, setOpen] = useState(false);
  const [form, setForm] = useState<{ type: AllowlistType; value: string; reason: string; expires_at: string }>({ type: "domain", value: "", reason: "", expires_at: "" });
  const writable = can("allowlist:write");
  const valid = form.value.trim().length > 0 && form.reason.trim().length >= 3;

  return (
    <>
      <div className="mb-3 flex items-center justify-between">
        <p className="text-sm text-muted">Matching indicators become <em>allowlisted</em> and never alert. Every entry needs a reason; prefer an expiry.</p>
        {writable ? <Button variant="primary" size="sm" onClick={() => setOpen(true)}>Add entry</Button> : null}
      </div>
      {error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : (
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <thead>
              <tr>{["Type", "Value", "Reason", "Expires", "Created", ""].map((h, i) => <th key={i} className={tableCls.th}>{h}</th>)}</tr>
            </thead>
            <tbody>
              {loading ? (
                <tr><td colSpan={6}><TableSkeleton rows={4} cols={5} /></td></tr>
              ) : !data?.length ? (
                <tr><td colSpan={6}><EmptyState title="The allowlist is empty">Add a value your organisation trusts so it never raises an alert.</EmptyState></td></tr>
              ) : (
                data.map((e) => (
                  <tr key={e.id} className={tableCls.tr}>
                    <td className={cx(tableCls.td, "font-mono text-xs")}>{e.type}</td>
                    <td className={tableCls.td}><Mono className="break-all">{e.value}</Mono></td>
                    <td className={cx(tableCls.td, "text-sm")}>{e.reason}</td>
                    <td className={cx(tableCls.td, "text-xs")}>{e.expires_at ? formatDateTime(e.expires_at) : <span className="text-muted">never</span>}</td>
                    <td className={cx(tableCls.td, "text-xs text-muted")}>{timeAgo(e.created_at)}</td>
                    <td className={cx(tableCls.td, "text-right")}>
                      {writable ? (
                        <Button size="sm" variant="ghost" busy={busy === e.id} onClick={async () => {
                          if (!(await confirm({ title: "Remove allowlist entry?", body: <>Indicators matching <Mono>{e.value}</Mono> can alert again.</>, confirmLabel: "Remove", danger: true }))) return;
                          await attempt(e.id, () => client.del(`/allowlist/${e.id}`), "Entry removed");
                          reload();
                        }}>Delete</Button>
                      ) : null}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}
      <Modal
        open={open}
        onClose={() => setOpen(false)}
        title="Add allowlist entry"
        footer={
          <>
            <Button onClick={() => setOpen(false)}>Cancel</Button>
            <Button variant="primary" disabled={!valid} busy={busy === "add"} onClick={async () => {
              const ok = await attempt("add", () => client.post("/allowlist", { type: form.type, value: form.value.trim(), reason: form.reason.trim(), expires_at: localInputToIso(form.expires_at) ?? null }), "Allowlist entry added");
              if (ok) {
                setOpen(false);
                setForm({ type: "domain", value: "", reason: "", expires_at: "" });
                reload();
              }
            }}>Add</Button>
          </>
        }
      >
        <div className="grid gap-3">
          <Field label="Type">
            <select className="input" value={form.type} onChange={(e) => setForm({ ...form, type: e.target.value as AllowlistType })}>
              {ALLOWLIST_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
            </select>
          </Field>
          <Field label="Value" hint="CIDRs broader than /8 (IPv4) or /16 (IPv6) are rejected.">
            <input className="input font-mono" maxLength={2048} value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} />
          </Field>
          <Field label="Reason" hint="3–500 characters; recorded in the audit log.">
            <textarea className="input" rows={2} maxLength={500} value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} />
          </Field>
          <Field label="Expires (optional)">
            <input className="input" type="datetime-local" value={form.expires_at} onChange={(e) => setForm({ ...form, expires_at: e.target.value })} />
          </Field>
        </div>
      </Modal>
    </>
  );
}

function IocsView() {
  const { can } = useAuth();
  // ?q= (a search from the command palette) fills the explorer's search box
  const q = useSearchParams()?.get("q") ?? "";
  const [tab, setTab] = useState<"explorer" | "allowlist">("explorer");
  if (!can("iocs:read")) return <NotPermitted />;
  return (
    <div>
      <PageHeader title="Indicators of compromise" description="Normalised indicators from every feed, with sightings and STIX export" />
      <Tabs tabs={[{ id: "explorer", label: "Explorer" }, { id: "allowlist", label: "Allowlist" }]} value={tab} onChange={setTab} />
      {tab === "explorer" ? <Explorer key={q} initialQ={q} /> : <Allowlist />}
    </div>
  );
}

export default function IocsPage() {
  return (
    <Suspense fallback={<TableSkeleton />}>
      <IocsView />
    </Suspense>
  );
}
