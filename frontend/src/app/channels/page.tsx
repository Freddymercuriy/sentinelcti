"use client";

import { useEffect, useState } from "react";
import { SecretField } from "@/components/SecretField";
import { SeverityBadge, StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Mono, PageHeader, tableCls } from "@/components/ui/Display";
import { Field, ListInput, Toggle } from "@/components/ui/Form";
import { Modal, useConfirm, useToast } from "@/components/ui/Overlay";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { SortHead, TableToolbar, useSort, type Column } from "@/components/ui/Table";
import { useAuth } from "@/lib/auth";
import { cx, timeAgo } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { SEVERITIES, severityRank, type Severity } from "@/lib/severity";
import { botTokenError, chatIdError } from "@/lib/regional";
import { CHANNEL_TYPES, type Channel, type ChannelIn, type ChannelType } from "@/lib/types";
import { useAction } from "@/lib/useAction";

const SECRET: Record<ChannelType, { label: string; required: boolean; hint: string; validate?: (s: string) => string | null } | null> = {
  slack: { label: "Incoming webhook URL", required: true, hint: "https://hooks.slack.com/services/…", validate: (s) => (/^https:\/\/hooks\.slack\.com\/services\/[\w-]+\/[\w-]+\/[\w-]+$/.test(s) ? null : "Must be a https://hooks.slack.com/services/… URL") },
  email: null,
  webhook: { label: "HMAC signing key", required: true, hint: "At least 16 characters. Requests carry X-Sentinel-Timestamp and X-Sentinel-Signature.", validate: (s) => (s.length >= 16 ? null : "At least 16 characters") },
  syslog_cef: null,
  telegram: { label: "Bot token", required: true, hint: "From @BotFather. The bot must be an administrator of the channel with only “Post messages”; saving checks it.", validate: botTokenError },
  splunk_hec: { label: "HEC token", required: true, hint: "8–128 letters, digits or dashes", validate: (s) => (/^[A-Za-z0-9-]{8,128}$/.test(s) ? null : "8–128 letters, digits or dashes") },
};
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const httpsOk = (u: unknown) => typeof u === "string" && /^https:\/\/[^\s/?#]+/.test(u);

function configErrors(type: ChannelType, c: Record<string, unknown>): string | null {
  switch (type) {
    case "email": {
      const r = (c.recipients as string[] | undefined) ?? [];
      return r.length < 1 || r.length > 20 ? "1 to 20 recipients" : null;
    }
    case "webhook":
      return httpsOk(c.url) ? null : "An https URL is required";
    case "splunk_hec":
      return httpsOk(c.url) ? null : "An https HEC URL is required";
    case "telegram":
      return chatIdError(String(c.chat_id ?? ""));
    case "syslog_cef":
      return c.host && Number.isInteger(c.port) && Number(c.port) >= 1 && Number(c.port) <= 65535 ? null : "Host and a port 1–65535 are required";
    default:
      return null;
  }
}

function ChannelDialog({ channel, onClose, onSaved }: { channel: Channel | "new" | null; onClose: () => void; onSaved: () => void }) {
  const { client } = useAuth();
  const { attempt, busy } = useAction();
  const existing = channel && channel !== "new" ? channel : null;
  const [type, setType] = useState<ChannelType>("slack");
  const [name, setName] = useState("");
  const [enabled, setEnabled] = useState(true);
  const [minSev, setMinSev] = useState<Severity>("low");
  const [config, setConfig] = useState<Record<string, unknown>>({});
  const [secret, setSecret] = useState("");
  useEffect(() => {
    setType(existing?.type ?? "slack");
    setName(existing?.name ?? "");
    setEnabled(existing?.enabled ?? true);
    setMinSev(existing?.min_severity ?? "low");
    setConfig(existing?.config ?? {});
    setSecret("");
  }, [channel, existing]);
  const spec = SECRET[type];
  const keepsSecret = !!existing && existing.type === type && existing.has_secret;
  const secretErr = spec && secret ? spec.validate?.(secret) ?? null : spec?.required && !secret && !keepsSecret ? "Required" : null;
  const cfgErr = configErrors(type, config);
  const valid = name.trim() && !cfgErr && !secretErr;
  const set = (k: string, v: unknown) => setConfig((c) => ({ ...c, [k]: v }));

  return (
    <Modal
      open={!!channel}
      onClose={onClose}
      title={existing ? `Edit ${existing.name}` : "New channel"}
      size="max-w-xl"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" disabled={!valid} busy={busy === "save"} onClick={async () => {
            // PUT is a full replace: send every field. An omitted secret keeps the stored one.
            const cleanConfig = Object.fromEntries(Object.entries(config).filter(([, v]) => v !== "" && v !== undefined && v !== null));
            const body: ChannelIn = { type, name: name.trim(), enabled, min_severity: minSev, config: type === "slack" ? {} : cleanConfig, ...(spec && secret ? { secret } : {}) };
            const ok = await attempt("save", () => (existing ? client.put(`/channels/${existing.id}`, body) : client.post("/channels", body)), "Channel saved");
            if (ok) onSaved();
          }}>Save</Button>
        </>
      }
    >
      <div className="grid grid-cols-2 gap-3">
        <Field label="Type">
          <select className="input" value={type} disabled={!!existing} onChange={(e) => { const t = e.target.value as ChannelType; setType(t); setConfig(t === "syslog_cef" ? { protocol: "tls" } : t === "telegram" ? { regional_feed: false } : {}); setSecret(""); }}>
            {CHANNEL_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
        </Field>
        <Field label="Name">
          <input className="input" maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Minimum severity">
          <select className="input" value={minSev} onChange={(e) => setMinSev(e.target.value as Severity)}>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </Field>
        <label className="flex items-end gap-2 pb-2 text-sm"><Toggle label="Channel enabled" checked={enabled} onChange={setEnabled} /> Enabled</label>
        <div className="col-span-2 grid gap-3 rounded-md border border-line p-3">
          {type === "slack" ? <p className="text-sm text-muted">Slack channels need only the incoming webhook URL, stored encrypted.</p> : null}
          {type === "email" ? (
            <ListInput label="Recipients (1–20)" value={(config.recipients as string[] | undefined) ?? []} onChange={(v) => set("recipients", v)} normalize={(s) => s.trim().toLowerCase()} validate={(s) => (EMAIL_RE.test(s) && !/[\r\n]/.test(s) ? null : "Invalid email address")} placeholder="soc@example.com" />
          ) : null}
          {type === "webhook" || type === "splunk_hec" ? (
            <Field label={type === "webhook" ? "Webhook URL (https)" : "HEC URL (https)"} error={cfgErr}>
              <input className="input font-mono" maxLength={2048} value={String(config.url ?? "")} onChange={(e) => set("url", e.target.value.trim())} placeholder="https://" />
            </Field>
          ) : null}
          {type === "splunk_hec" ? (
            <div className="grid grid-cols-2 gap-3">
              <Field label="Index (optional)"><input className="input font-mono" maxLength={80} value={String(config.index ?? "")} onChange={(e) => set("index", e.target.value)} /></Field>
              <Field label="Sourcetype (optional)"><input className="input font-mono" maxLength={100} value={String(config.sourcetype ?? "")} onChange={(e) => set("sourcetype", e.target.value)} /></Field>
            </div>
          ) : null}
          {type === "telegram" ? (
            <div className="grid gap-3">
              <Field label="Channel (@username or -100… id)" error={config.chat_id ? cfgErr : null}>
                <input className="input font-mono" maxLength={40} value={String(config.chat_id ?? "")} onChange={(e) => set("chat_id", e.target.value.trim())} placeholder="@example_channel" />
              </Field>
              <label className="flex items-center gap-2 text-sm">
                <Toggle label="Regional feed channel" checked={config.regional_feed === true} onChange={(v) => set("regional_feed", v)} /> Regional feed: receives the Module 8 posts and digests
              </label>
            </div>
          ) : null}
          {type === "syslog_cef" ? (
            <div className="grid grid-cols-3 gap-3">
              <Field label="Host" className="col-span-2"><input className="input font-mono" maxLength={253} value={String(config.host ?? "")} onChange={(e) => set("host", e.target.value.trim().toLowerCase())} /></Field>
              <Field label="Port"><input className="input" type="number" min={1} max={65535} value={config.port === undefined ? "" : String(config.port)} onChange={(e) => set("port", e.target.value ? Number(e.target.value) : undefined)} /></Field>
              <Field label="Protocol">
                <select className="input" value={String(config.protocol ?? "tls")} onChange={(e) => set("protocol", e.target.value)}>
                  {["tls", "tcp", "udp"].map((p) => <option key={p} value={p}>{p}</option>)}
                </select>
              </Field>
            </div>
          ) : null}
          {spec ? (
            <SecretField key={`${type}-${existing?.id ?? "new"}`} label={spec.label} hint={spec.hint} hasSecret={keepsSecret} fingerprint={existing?.secret_fingerprint ?? null} value={secret} onChange={setSecret} error={secret ? secretErr : null} />
          ) : null}
        </div>
      </div>
    </Modal>
  );
}

function configSummary(c: Channel): string {
  switch (c.type) {
    case "email":
      return ((c.config.recipients as string[]) ?? []).join(", ");
    case "syslog_cef":
      return `${String(c.config.host)}:${String(c.config.port)}/${String(c.config.protocol)}`;
    case "telegram":
      return `${String(c.config.chat_id ?? "")}${c.config.regional_feed ? " · regional feed" : ""}`;
    case "webhook":
    case "splunk_hec":
      return String(c.config.url ?? "") + (c.config.index ? ` · index ${String(c.config.index)}` : "");
    default:
      return "webhook URL (secret)";
  }
}

const COLUMNS: Column<Channel>[] = [
  { label: "Channel", sort: (c) => c.name },
  { label: "Type", sort: (c) => c.type },
  { label: "Min severity", sort: (c) => severityRank(c.min_severity) },
  { label: "Destination" },
  { label: "Secret", sort: (c) => (c.has_secret ? 0 : 1) },
  { label: "Updated", sort: (c) => c.updated_at },
  { label: "", srLabel: "Actions" },
];

export default function ChannelsPage() {
  const { client, can } = useAuth();
  const allowed = can("channels:read");
  const writable = can("channels:write");
  const { data, error, reload } = useApiQuery<Channel[]>(allowed ? "/channels" : null);
  const { attempt, busy } = useAction();
  const toast = useToast();
  const confirm = useConfirm();
  const [editing, setEditing] = useState<Channel | "new" | null>(null);
  const { sorted, sort, toggle } = useSort(data, COLUMNS);
  if (!allowed) return <NotPermitted />;
  return (
    <div>
      <PageHeader title="Notification channels" description="Where alerts and reports are delivered. Secrets are write-only and stored encrypted." actions={writable ? <Button variant="primary" onClick={() => setEditing("new")}>New channel</Button> : null} />
      {error ? (
        <ErrorState error={error} onRetry={reload} />
      ) : (
        <>
        <TableToolbar>{data ? `${data.length} ${data.length === 1 ? "channel" : "channels"}` : null}</TableToolbar>
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <SortHead columns={COLUMNS} sort={sort} onSort={toggle} />
            <tbody>
              {!data ? (
                <tr><td colSpan={7}><TableSkeleton rows={4} cols={6} /></td></tr>
              ) : data.length === 0 ? (
                <tr><td colSpan={7}><EmptyState title="No channels configured" action={writable ? <Button size="sm" variant="primary" onClick={() => setEditing("new")}>New channel</Button> : undefined}>Add Slack, email, Telegram or a webhook so alerts and reports reach your team.</EmptyState></td></tr>
              ) : (
                sorted.map((c) => (
                  <tr key={c.id} className={tableCls.tr}>
                    <td className={tableCls.td}><div className="font-medium">{c.name}</div>{!c.enabled ? <StatusBadge status="disabled" /> : null}</td>
                    <td className={cx(tableCls.td, "font-mono text-xs")}>{c.type}</td>
                    <td className={tableCls.td}><SeverityBadge severity={c.min_severity} /></td>
                    <td className={cx(tableCls.td, "max-w-[20rem] truncate font-mono text-xs text-fg-2")} title={configSummary(c)}>{configSummary(c)}</td>
                    <td className={cx(tableCls.td, "text-xs")}>{c.has_secret ? <span className="text-ok">configured · <Mono>{c.secret_fingerprint}</Mono></span> : <span className="text-muted">none</span>}</td>
                    <td className={cx(tableCls.td, "text-xs text-muted")}>{timeAgo(c.updated_at)}</td>
                    <td className={cx(tableCls.td, "whitespace-nowrap text-right")}>
                      {writable ? (
                        <>
                          <Button size="sm" busy={busy === `test-${c.id}`} onClick={async () => {
                            const r = await attempt(`test-${c.id}`, () => client.post<{ ok: boolean; error?: string }>(`/channels/${c.id}/test`));
                            if (r) toast(r.ok ? "success" : "error", r.ok ? `Test message delivered to ${c.name}` : `Test failed: ${r.error ?? "unknown error"}`);
                          }}>Test</Button>
                          <Button size="sm" variant="ghost" onClick={() => setEditing(c)}>Edit</Button>
                          <Button size="sm" variant="danger" className="ml-1" busy={busy === `del-${c.id}`} onClick={async () => {
                            if (!(await confirm({ title: `Delete ${c.name}?`, body: "Rules and report definitions that reference it stop notifying it.", confirmLabel: "Delete", danger: true }))) return;
                            await attempt(`del-${c.id}`, () => client.del(`/channels/${c.id}`), "Channel deleted");
                            reload();
                          }}>Delete</Button>
                        </>
                      ) : null}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        </>
      )}
      <ChannelDialog channel={editing} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); reload(); }} />
    </div>
  );
}
