"use client";

import { useEffect, useMemo, useState } from "react";
import { Badge, Chip, StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { KeyValue, Mono, PageHeader, Section, tableCls } from "@/components/ui/Display";
import { Field, ListInput, Toggle } from "@/components/ui/Form";
import { Drawer, Modal, useConfirm } from "@/components/ui/Overlay";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { SortHead, TableFooter, TableToolbar, useSort, type Column } from "@/components/ui/Table";
import { monitorBlocker, type MonitorFlag } from "@/lib/assets";
import { useAuth } from "@/lib/auth";
import { cx, formatDateTime, humanize } from "@/lib/format";
import { useCursorList, useDebounced } from "@/lib/hooks";
import { ASSET_TYPES, ENVIRONMENTS, VERIFICATION_METHODS, type Asset, type AssetType, type Environment, type Software, type VerificationMethod } from "@/lib/types";
import { useAction } from "@/lib/useAction";

const TAG_RE = /^[A-Za-z0-9][A-Za-z0-9 _.:/-]{0,49}$/;
const MONITORS: Array<[MonitorFlag, string]> = [["monitor_hibp", "HIBP"], ["monitor_asm", "ASM"], ["monitor_brand", "Brand"]];

interface AssetForm {
  type: AssetType;
  value: string;
  display_name: string;
  owner_team: string;
  criticality: number;
  environment: Environment;
  internet_facing: boolean;
  tags: string[];
}
const EMPTY: AssetForm = { type: "domain", value: "", display_name: "", owner_team: "", criticality: 3, environment: "prod", internet_facing: false, tags: [] };

function AssetDialog({ asset, onClose, onSaved }: { asset: Asset | "new" | null; onClose: () => void; onSaved: (a: Asset) => void }) {
  const { client } = useAuth();
  const { attempt, busy } = useAction();
  const existing = asset && asset !== "new" ? asset : null;
  const [f, setF] = useState<AssetForm>(EMPTY);
  useEffect(() => {
    setF(existing ? { type: existing.type, value: existing.value, display_name: existing.display_name ?? "", owner_team: existing.owner_team ?? "", criticality: existing.criticality, environment: existing.environment, internet_facing: existing.internet_facing, tags: existing.tags } : EMPTY);
  }, [asset, existing]);
  const valid = f.value.trim().length > 0 && f.criticality >= 1 && f.criticality <= 5;
  return (
    <Modal
      open={!!asset}
      onClose={onClose}
      title={existing ? <>Edit <span className="font-mono">{existing.value}</span></> : "Add asset"}
      size="max-w-xl"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={!valid} busy={busy === "save"} onClick={async () => {
            const common = { display_name: f.display_name.trim() || null, owner_team: f.owner_team.trim() || null, criticality: f.criticality, environment: f.environment, internet_facing: f.internet_facing, tags: f.tags };
            const a = await attempt("save", () => (existing ? client.patch<Asset>(`/assets/${existing.id}`, common) : client.post<Asset>("/assets", { type: f.type, value: f.value.trim(), ...common })), existing ? "Asset updated" : "Asset added (unverified)");
            if (a) onSaved(a);
          }}>Save</Button>
        </>
      }
    >
      <div className="grid grid-cols-2 gap-3">
        <Field label="Type">
          <select className="input" disabled={!!existing} value={f.type} onChange={(e) => setF({ ...f, type: e.target.value as AssetType })}>
            {ASSET_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
        </Field>
        <Field label="Value" hint={existing ? "Type and value are immutable" : "Only assets your organisation owns"}>
          <input className="input font-mono" disabled={!!existing} maxLength={300} value={f.value} onChange={(e) => setF({ ...f, value: e.target.value })} placeholder="example.com" />
        </Field>
        <Field label="Display name"><input className="input" maxLength={200} value={f.display_name} onChange={(e) => setF({ ...f, display_name: e.target.value })} /></Field>
        <Field label="Owner team"><input className="input" maxLength={100} value={f.owner_team} onChange={(e) => setF({ ...f, owner_team: e.target.value })} /></Field>
        <Field label="Criticality (1–5)">
          <select className="input" value={f.criticality} onChange={(e) => setF({ ...f, criticality: Number(e.target.value) })}>
            {[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}</option>)}
          </select>
        </Field>
        <Field label="Environment">
          <select className="input" value={f.environment} onChange={(e) => setF({ ...f, environment: e.target.value as Environment })}>
            {ENVIRONMENTS.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
        </Field>
        <label className="col-span-2 flex items-center gap-2 text-sm"><Toggle label="Internet-facing" checked={f.internet_facing} onChange={(v) => setF({ ...f, internet_facing: v })} /> Internet-facing</label>
        <div className="col-span-2">
          <ListInput label="Tags (max 20)" value={f.tags} onChange={(v) => setF({ ...f, tags: v.slice(0, 20) })} validate={(s) => (TAG_RE.test(s) ? null : "Letters, digits, space _ . : / - (max 50)")} placeholder="crown-jewel" />
        </div>
      </div>
    </Modal>
  );
}

function AssetDrawer({ asset, onClose, onChanged }: { asset: Asset | null; onClose: () => void; onChanged: (a: Asset) => void }) {
  const { client, can } = useAuth();
  const { attempt, busy } = useAction();
  const confirm = useConfirm();
  const writable = can("assets:write");
  const [sw, setSw] = useState({ vendor: "", product: "", version: "", cpe23: "" });
  const [verifyOpen, setVerifyOpen] = useState(false);
  const [method, setMethod] = useState<VerificationMethod>("dns_txt");
  const [evidence, setEvidence] = useState("");
  if (!asset) return null;
  const cpeOk = !sw.cpe23 || /^cpe:2\.3:[aho*-]:/.test(sw.cpe23);
  return (
    <Drawer open onClose={onClose} title={<span className="font-mono">{asset.value}</span>} subtitle={`${asset.type} · ${asset.display_name ?? "no display name"}`}>
      <Section
        title="Ownership verification"
        actions={writable ? (asset.verified ? (
          <Button size="sm" variant="danger" busy={busy === "unverify"} onClick={async () => {
            if (!(await confirm({ title: "Remove verification?", body: "All monitoring on this asset is switched off as well.", confirmLabel: "Unverify", danger: true }))) return;
            const a = await attempt("unverify", () => client.post<Asset>(`/assets/${asset.id}/unverify`), "Verification removed; monitoring disabled");
            if (a) onChanged(a);
          }}>Unverify</Button>
        ) : <Button size="sm" variant="primary" onClick={() => setVerifyOpen(true)}>Verify…</Button>) : null}
      >
        <KeyValue items={[["Status", asset.verified ? <StatusBadge key="v" status="ok" /> : <Badge key="u">unverified</Badge>], ["Method", asset.verification_method ? humanize(asset.verification_method) : "—"], ["Verified at", formatDateTime(asset.verified_at)]]} />
      </Section>
      <Section title={`Software (${asset.software.length})`}>
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <thead><tr>{["Vendor", "Product", "Version", "CPE 2.3", ""].map((h, i) => <th key={i} className={tableCls.th}>{h}</th>)}</tr></thead>
            <tbody>
              {asset.software.length === 0 ? (
                <tr><td colSpan={5}><EmptyState title="No software recorded">Software drives CVE ↔ asset matching.</EmptyState></td></tr>
              ) : asset.software.map((s: Software) => (
                <tr key={s.id} className={tableCls.tr}>
                  <td className={cx(tableCls.td, "font-mono text-xs")}>{s.vendor}</td>
                  <td className={cx(tableCls.td, "font-mono text-xs")}>{s.product}</td>
                  <td className={cx(tableCls.td, "font-mono text-xs")}>{s.version}</td>
                  <td className={cx(tableCls.td, "max-w-56 truncate font-mono text-xs")} title={s.cpe23 ?? ""}>{s.cpe23 ?? "—"}</td>
                  <td className={cx(tableCls.td, "text-right")}>
                    {writable ? <Button size="sm" variant="ghost" busy={busy === s.id} onClick={async () => {
                      if (!(await confirm({ title: `Remove ${s.vendor} ${s.product}?`, confirmLabel: "Remove", danger: true }))) return;
                      const ok = await attempt(s.id, () => client.del(`/assets/${asset.id}/software/${s.id}`).then(() => true), "Software removed");
                      if (ok) onChanged({ ...asset, software: asset.software.filter((x) => x.id !== s.id) });
                    }}>Remove</Button> : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {writable ? (
          <div className="mt-2 grid grid-cols-2 gap-2 md:grid-cols-5">
            <Field label="Vendor"><input className="input font-mono" maxLength={100} value={sw.vendor} onChange={(e) => setSw({ ...sw, vendor: e.target.value })} /></Field>
            <Field label="Product"><input className="input font-mono" maxLength={100} value={sw.product} onChange={(e) => setSw({ ...sw, product: e.target.value })} /></Field>
            <Field label="Version"><input className="input font-mono" maxLength={64} value={sw.version} onChange={(e) => setSw({ ...sw, version: e.target.value })} placeholder="*" /></Field>
            <Field label="CPE 2.3 (optional)" error={cpeOk ? null : "cpe:2.3:…"}><input className="input font-mono" maxLength={255} value={sw.cpe23} onChange={(e) => setSw({ ...sw, cpe23: e.target.value })} /></Field>
            <div className="flex items-end">
              <Button size="sm" variant="primary" disabled={!sw.vendor.trim() || !sw.product.trim() || !cpeOk} busy={busy === "sw"} onClick={async () => {
                const s = await attempt("sw", () => client.post<Software>(`/assets/${asset.id}/software`, { vendor: sw.vendor.trim(), product: sw.product.trim(), version: sw.version.trim() || "*", cpe23: sw.cpe23.trim() || null }), "Software added");
                if (s) { onChanged({ ...asset, software: [...asset.software, s] }); setSw({ vendor: "", product: "", version: "", cpe23: "" }); }
              }}>Add</Button>
            </div>
          </div>
        ) : null}
      </Section>
      <Modal open={verifyOpen} onClose={() => setVerifyOpen(false)} title="Verify ownership" footer={
        <>
          <Button onClick={() => setVerifyOpen(false)}>Cancel</Button>
          <Button variant="primary" busy={busy === "verify"} onClick={async () => {
            const a = await attempt("verify", () => client.post<Asset>(`/assets/${asset.id}/verify`, { method, evidence: evidence.trim() || null }), "Asset verified");
            if (a) { onChanged(a); setVerifyOpen(false); setEvidence(""); }
          }}>Verify</Button>
        </>
      }>
        <div className="grid gap-3">
          <p className="text-sm text-muted">Only assets owned by the organisation may be monitored. Record how ownership was established.</p>
          <Field label="Method">
            <select className="input" value={method} onChange={(e) => setMethod(e.target.value as VerificationMethod)}>
              {VERIFICATION_METHODS.map((m) => <option key={m} value={m}>{humanize(m)}</option>)}
            </select>
          </Field>
          <Field label="Evidence (optional, ≤500)" hint="e.g. TXT record value, IPAM ticket, registrar record id">
            <textarea className="input" rows={2} maxLength={500} value={evidence} onChange={(e) => setEvidence(e.target.value)} />
          </Field>
        </div>
      </Modal>
    </Drawer>
  );
}

const COLUMNS: Column<Asset>[] = [
  { label: "Asset", sort: (a) => a.value },
  { label: "Type", sort: (a) => a.type },
  { label: "Crit.", sort: (a) => a.criticality },
  { label: "Env", sort: (a) => a.environment },
  { label: "Verified", sort: (a) => (a.verified ? 0 : 1) },
  ...MONITORS.map(([flag, label]): Column<Asset> => ({ label, sort: (a) => (a[flag] ? 0 : 1) })),
  { label: "Software", sort: (a) => a.software.length },
  { label: "", srLabel: "Actions" },
];

export default function AssetsPage() {
  const { client, can } = useAuth();
  const allowed = can("assets:read");
  const writable = can("assets:write");
  const [type, setType] = useState("");
  const [verified, setVerified] = useState("");
  const [q, setQ] = useState("");
  const dq = useDebounced(q);
  const query = useMemo(() => ({ type, verified, q: dq.trim() || undefined }), [type, verified, dq]);
  const list = useCursorList<Asset>(allowed ? "/assets" : null, query);
  const { attempt, busy } = useAction();
  const confirm = useConfirm();
  const [editing, setEditing] = useState<Asset | "new" | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);
  const { sorted, sort, toggle } = useSort(list.items, COLUMNS);
  const active = [type, verified, q.trim()].filter(Boolean).length;
  const clear = () => {
    setType("");
    setVerified("");
    setQ("");
  };
  if (!allowed) return <NotPermitted />;
  const replace = (a: Asset) => list.setItems((items) => (items.some((x) => x.id === a.id) ? items.map((x) => (x.id === a.id ? a : x)) : [a, ...items]));
  const open = list.items.find((a) => a.id === openId) ?? null;

  return (
    <div>
      <PageHeader title="Assets" description="The organisation's own domains, hosts, ranges, applications and brands. Monitoring requires verified ownership." actions={writable ? <Button variant="primary" onClick={() => setEditing("new")}>Add asset</Button> : null} />
      <div className="card mb-3 flex flex-wrap items-end gap-3 p-3">
        <Field label="Search value / name" className="min-w-64 flex-1"><input className="input" type="search" maxLength={100} value={q} onChange={(e) => setQ(e.target.value)} /></Field>
        <Field label="Type" className="w-40">
          <select className="input" value={type} onChange={(e) => setType(e.target.value)}>
            <option value="">Any</option>
            {ASSET_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
        </Field>
        <Field label="Verification" className="w-40">
          <select className="input" value={verified} onChange={(e) => setVerified(e.target.value)}>
            <option value="">Any</option>
            <option value="true">Verified</option>
            <option value="false">Unverified</option>
          </select>
        </Field>
        <div className="ml-auto">
          <Button size="sm" variant="ghost" disabled={active === 0} onClick={clear}>Clear filters</Button>
        </div>
      </div>
      <TableToolbar>{active > 0 ? `${active} ${active === 1 ? "filter" : "filters"} applied` : "All assets"}</TableToolbar>
      {list.error ? (
        <ErrorState error={list.error} onRetry={list.reload} />
      ) : (
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <SortHead columns={COLUMNS} sort={sort} onSort={toggle} />
            <tbody>
              {list.loading ? (
                <tr><td colSpan={10}><TableSkeleton rows={8} cols={8} /></td></tr>
              ) : list.items.length === 0 ? (
                <tr><td colSpan={10}><EmptyState title={active > 0 ? "No assets match" : "No assets yet"} action={active > 0 ? <Button size="sm" onClick={clear}>Clear filters</Button> : writable ? <Button size="sm" variant="primary" onClick={() => setEditing("new")}>Add asset</Button> : undefined}>{active > 0 ? "Adjust or clear the filters." : "Add the domains, hosts and applications you own; vulnerabilities and exposures are matched against them."}</EmptyState></td></tr>
              ) : sorted.map((a) => (
                <tr key={a.id} className={tableCls.tr}>
                  <td className={tableCls.td}>
                    <button type="button" className="text-left hover:underline" onClick={() => setOpenId(a.id)}><Mono>{a.value}</Mono></button>
                    <div className="flex flex-wrap items-center gap-1 text-xs text-muted">
                      {a.display_name ?? ""}{a.internet_facing ? <Badge className="border-accent-line bg-accent-soft text-accent">internet</Badge> : null}
                      {a.tags.slice(0, 3).map((t) => <Chip key={t}>{t}</Chip>)}
                    </div>
                  </td>
                  <td className={cx(tableCls.td, "font-mono text-xs")}>{a.type}</td>
                  <td className={cx(tableCls.td, "font-mono", a.criticality >= 5 ? "text-sev-critical" : a.criticality >= 4 ? "text-sev-high" : "")}>{a.criticality}</td>
                  <td className={cx(tableCls.td, "text-xs")}>{a.environment}</td>
                  <td className={tableCls.td}>{a.verified ? <span title={`${humanize(a.verification_method)} · ${formatDateTime(a.verified_at)}`}><StatusBadge status="ok" /></span> : <Badge>no</Badge>}</td>
                  {MONITORS.map(([flag, label]) => {
                    const blocker = monitorBlocker(a, flag);
                    return (
                      <td key={flag} className={tableCls.td}>
                        <Toggle
                          label={`${label} monitoring for ${a.value}`}
                          title={blocker ?? `${label} monitoring`}
                          checked={a[flag]}
                          disabled={!writable || (!!blocker && !a[flag]) || busy === `${flag}-${a.id}`}
                          onChange={async (v) => {
                            const r = await attempt(`${flag}-${a.id}`, () => client.patch<Asset>(`/assets/${a.id}`, { [flag]: v }), `${label} monitoring ${v ? "enabled" : "disabled"}`);
                            if (r) replace(r);
                          }}
                        />
                      </td>
                    );
                  })}
                  <td className={cx(tableCls.td, "text-xs")}>{a.software.length}</td>
                  <td className={cx(tableCls.td, "whitespace-nowrap text-right")}>
                    <Button size="sm" variant="ghost" onClick={() => setOpenId(a.id)}>Details</Button>
                    {writable ? (
                      <>
                        <Button size="sm" variant="ghost" onClick={() => setEditing(a)}>Edit</Button>
                        <Button size="sm" variant="danger" className="ml-1" busy={busy === `del-${a.id}`} onClick={async () => {
                          if (!(await confirm({ title: `Delete ${a.value}?`, body: "Assets referenced by exposures cannot be deleted.", confirmLabel: "Delete", danger: true }))) return;
                          const ok = await attempt(`del-${a.id}`, () => client.del(`/assets/${a.id}`).then(() => true), "Asset deleted");
                          if (ok) list.setItems((items) => items.filter((x) => x.id !== a.id));
                        }}>Delete</Button>
                      </>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <TableFooter shown={list.items.length} hasMore={list.hasMore} loadingMore={list.loadingMore} onLoadMore={() => void list.loadMore()} noun="assets" />
        </div>
      )}
      <AssetDialog asset={editing} onClose={() => setEditing(null)} onSaved={(a) => { setEditing(null); replace(a); }} />
      <AssetDrawer asset={open} onClose={() => setOpenId(null)} onChanged={replace} />
    </div>
  );
}
