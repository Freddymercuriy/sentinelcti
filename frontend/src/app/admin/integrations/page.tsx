"use client";

import { useEffect, useState } from "react";
import { SecretField } from "@/components/SecretField";
import { Button } from "@/components/ui/Button";
import { Mono, PageHeader, tableCls } from "@/components/ui/Display";
import { Field, Toggle } from "@/components/ui/Form";
import { Modal, useConfirm } from "@/components/ui/Overlay";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { SortHead, TableToolbar, useSort, type Column } from "@/components/ui/Table";
import { useAuth } from "@/lib/auth";
import { cx, timeAgo } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { INTEGRATION_KINDS, type Integration, type IntegrationKind, type IntegrationUpsert } from "@/lib/types";
import { useAction } from "@/lib/useAction";

const NAME_RE = /^[a-z0-9][a-z0-9_-]{1,62}$/;
const SECRETISH = /(password|passwd|secret|token|api[_-]?key|auth[_-]?key|private[_-]?key|credential)/i;

function hasSecretKey(v: unknown): boolean {
  if (Array.isArray(v)) return v.some(hasSecretKey);
  if (v && typeof v === "object") return Object.entries(v).some(([k, x]) => SECRETISH.test(k) || hasSecretKey(x));
  return false;
}

function IntegrationDialog({ item, onClose, onSaved }: { item: Integration | "new" | null; onClose: () => void; onSaved: () => void }) {
  const { client } = useAuth();
  const { attempt, busy } = useAction();
  const existing = item && item !== "new" ? item : null;
  const [kind, setKind] = useState<IntegrationKind>("nvd");
  const [name, setName] = useState("");
  const [config, setConfig] = useState("{}");
  const [secret, setSecret] = useState("");
  const [clear, setClear] = useState(false);
  const [enabled, setEnabled] = useState(true);
  useEffect(() => {
    setKind(existing?.kind ?? "nvd");
    setName(existing?.name ?? "");
    setConfig(JSON.stringify(existing?.config ?? {}, null, 2));
    setSecret("");
    setClear(false);
    setEnabled(existing?.enabled ?? true);
  }, [item, existing]);
  let parsed: Record<string, unknown> | null = null;
  let cfgErr: string | null = null;
  try {
    const v: unknown = JSON.parse(config || "{}");
    if (v && typeof v === "object" && !Array.isArray(v)) parsed = v as Record<string, unknown>;
    else cfgErr = "Config must be a JSON object";
  } catch {
    cfgErr = "Invalid JSON";
  }
  if (parsed && hasSecretKey(parsed)) cfgErr = "Secrets do not belong in config: use the write-only secret field";
  if (config.length > 4096) cfgErr = "Config is limited to 4 KiB";
  const nameErr = NAME_RE.test(name) ? null : "lowercase letters, digits, _ or - (2–63)";
  return (
    <Modal
      open={!!item}
      onClose={onClose}
      size="max-w-xl"
      title={existing ? `Integration ${existing.name}` : "Add integration"}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={!!cfgErr || !!nameErr} busy={busy === "save"} onClick={async () => {
            const body: IntegrationUpsert = { kind, config: parsed, enabled, ...(secret ? { secret } : clear ? { clear_secret: true } : {}) };
            const ok = await attempt("save", () => client.put(`/integrations/${encodeURIComponent(name)}`, body), "Integration saved");
            if (ok) onSaved();
          }}>Save</Button>
        </>
      }
    >
      <div className="grid grid-cols-2 gap-3">
        <Field label="Kind">
          <select className="input" value={kind} disabled={!!existing} onChange={(e) => setKind(e.target.value as IntegrationKind)}>
            {INTEGRATION_KINDS.map((k) => <option key={k} value={k}>{k}</option>)}
          </select>
        </Field>
        <Field label="Name" error={name && nameErr ? nameErr : null}>
          <input className="input font-mono" disabled={!!existing} value={name} onChange={(e) => setName(e.target.value)} placeholder={kind} />
        </Field>
        <label className="col-span-2 flex items-center gap-2 text-sm"><Toggle label="Integration enabled" checked={enabled} onChange={setEnabled} /> Enabled</label>
        <Field label="Config (JSON, no secrets)" error={cfgErr} className="col-span-2">
          <textarea className="input h-32 font-mono text-xs" spellCheck={false} value={config} onChange={(e) => setConfig(e.target.value)} />
        </Field>
        <div className="col-span-2">
          <SecretField key={existing?.id ?? "new"} label="Secret (API key / client secret)" hasSecret={!!existing?.has_secret} fingerprint={existing?.secret_fingerprint ?? null} value={secret} onChange={(v) => { setSecret(v); if (v) setClear(false); }} clearable cleared={clear} onClear={setClear} hint="Write-only: stored encrypted, never shown again." />
        </div>
      </div>
    </Modal>
  );
}

const COLUMNS: Column<Integration>[] = [
  { label: "Enabled", sort: (i) => (i.enabled ? 0 : 1) },
  { label: "Name", sort: (i) => i.name },
  { label: "Kind", sort: (i) => i.kind },
  { label: "Secret", sort: (i) => (i.has_secret ? 0 : 1) },
  { label: "Config" },
  { label: "Updated", sort: (i) => i.updated_at },
  { label: "", srLabel: "Actions" },
];

export default function IntegrationsPage() {
  const { client, can } = useAuth();
  const allowed = can("integrations:read");
  const writable = can("integrations:write");
  const { data, error, reload, setData } = useApiQuery<Integration[]>(allowed ? "/integrations" : null);
  const { attempt, busy } = useAction();
  const confirm = useConfirm();
  const [editing, setEditing] = useState<Integration | "new" | null>(null);
  const { sorted, sort, toggle } = useSort(data, COLUMNS);
  if (!allowed) return <NotPermitted />;
  return (
    <div>
      <PageHeader title="Integrations" description="Third-party API credentials and configuration. Secrets are write-only and encrypted at rest." actions={writable ? <Button variant="primary" onClick={() => setEditing("new")}>Add integration</Button> : null} />
      {error ? null : <TableToolbar>{data ? `${data.length} ${data.length === 1 ? "integration" : "integrations"} · ${data.filter((i) => i.enabled).length} enabled` : null}</TableToolbar>}
      {error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : (
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <SortHead columns={COLUMNS} sort={sort} onSort={toggle} />
            <tbody>
              {!data ? (
                <tr><td colSpan={7}><TableSkeleton rows={5} cols={6} /></td></tr>
              ) : data.length === 0 ? (
                <tr><td colSpan={7}><EmptyState title="No integrations configured" action={writable ? <Button size="sm" variant="primary" onClick={() => setEditing("new")}>Add integration</Button> : undefined}>Add API credentials for the connectors that need them (NVD, HIBP, AbuseIPDB and others).</EmptyState></td></tr>
              ) : sorted.map((i) => (
                <tr key={i.id} className={tableCls.tr}>
                  <td className={tableCls.td}>
                    <Toggle label={`Enable ${i.name}`} checked={i.enabled} disabled={!writable || busy === `en-${i.name}`} onChange={async (v) => {
                      const r = await attempt(`en-${i.name}`, () => client.put<Integration>(`/integrations/${i.name}`, { kind: i.kind, enabled: v }), v ? "Enabled" : "Disabled");
                      if (r) setData((l) => (l ?? []).map((x) => (x.id === r.id ? r : x)));
                    }} />
                  </td>
                  <td className={cx(tableCls.td, "font-mono text-sm")}>{i.name}</td>
                  <td className={cx(tableCls.td, "font-mono text-xs")}>{i.kind}</td>
                  <td className={cx(tableCls.td, "text-xs")}>{i.has_secret ? <span className="text-ok">configured · <Mono>{i.secret_fingerprint}</Mono><div className="text-muted">rotated {timeAgo(i.secret_updated_at)}</div></span> : <span className="text-muted">not set</span>}</td>
                  <td className={cx(tableCls.td, "max-w-[22rem] truncate font-mono text-xs text-fg-2")} title={JSON.stringify(i.config)}>{Object.keys(i.config).length ? JSON.stringify(i.config) : "{}"}</td>
                  <td className={cx(tableCls.td, "text-xs text-muted")}>{timeAgo(i.updated_at)}</td>
                  <td className={cx(tableCls.td, "whitespace-nowrap text-right")}>
                    {writable ? (
                      <>
                        <Button size="sm" variant="ghost" onClick={() => setEditing(i)}>Edit</Button>
                        <Button size="sm" variant="danger" className="ml-1" busy={busy === `del-${i.name}`} onClick={async () => {
                          if (!(await confirm({ title: `Delete integration ${i.name}?`, body: "Connectors that depend on it stop working until it is configured again.", confirmLabel: "Delete", danger: true }))) return;
                          await attempt(`del-${i.name}`, () => client.del(`/integrations/${i.name}`), "Integration deleted");
                          reload();
                        }}>Delete</Button>
                      </>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <IntegrationDialog item={editing} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); reload(); }} />
    </div>
  );
}
