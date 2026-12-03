"use client";

import { useEffect, useMemo, useState } from "react";
import { TECHNIQUE_RE } from "@/components/domain";
import { ConditionBuilder } from "@/components/rules/ConditionBuilder";
import { SeverityBadge, StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { JsonViewer, Mono, PageHeader, Section, tableCls } from "@/components/ui/Display";
import { Field, ListInput, Toggle } from "@/components/ui/Form";
import { Drawer, Modal, useConfirm } from "@/components/ui/Overlay";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { SortHead, TableToolbar, useSort, type Column } from "@/components/ui/Table";
import { ApiError } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { cx, timeAgo } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { fromCondition, toCondition, validateTree, type GroupNode } from "@/lib/ruleBuilder";
import { SEVERITIES, severityRank, type Severity } from "@/lib/severity";
import type { AlertEventType, Asset, Channel, Page, Rule, RuleIn, RuleSchema, RuleTestOut } from "@/lib/types";
import { useAction } from "@/lib/useAction";
import { ASSET_EVENTS, SAMPLE_PAYLOADS } from "./samples";

const DEDUP_PRESETS: Array<[string, number]> = [["off", 0], ["1 h", 3600], ["24 h", 86400], ["7 d", 604800]];

function toRuleIn(r: Rule): RuleIn {
  return {
    name: r.name,
    description: r.description,
    enabled: r.enabled,
    event_type: r.event_type,
    conditions: r.conditions,
    severity_floor: r.severity_floor,
    severity_override: r.severity_override,
    attack_techniques: r.attack_techniques,
    channel_ids: r.channel_ids,
    dedup_window_seconds: r.dedup_window_seconds,
  };
}

interface Draft extends Omit<RuleIn, "conditions"> {
  tree: GroupNode;
}

function draftFrom(r: Rule | null, schema: RuleSchema): Draft {
  const event_type = r?.event_type ?? schema.event_types[0]?.id ?? "vuln.asset_match";
  return {
    name: r?.name ?? "",
    description: r?.description ?? "",
    enabled: r?.enabled ?? true,
    event_type,
    tree: fromCondition(r?.conditions ?? {}),
    severity_floor: r?.severity_floor ?? null,
    severity_override: r?.severity_override ?? null,
    attack_techniques: r?.attack_techniques ?? [],
    channel_ids: r?.channel_ids ?? [],
    dedup_window_seconds: r?.dedup_window_seconds ?? 86400,
  };
}

function TestPanel({ ruleIn, disabled }: { ruleIn: RuleIn; disabled: boolean }) {
  const { client, can } = useAuth();
  const { attempt, busy } = useAction();
  const [payload, setPayload] = useState(() => JSON.stringify(SAMPLE_PAYLOADS[ruleIn.event_type], null, 2));
  const [assetId, setAssetId] = useState("");
  const [result, setResult] = useState<RuleTestOut | null>(null);
  const [lastType, setLastType] = useState(ruleIn.event_type);
  const needsAsset = ASSET_EVENTS.includes(ruleIn.event_type);
  const assets = useApiQuery<Page<Asset>>(needsAsset && can("assets:read") ? "/assets" : null, { limit: 200 });
  useEffect(() => {
    if (ruleIn.event_type !== lastType) {
      setLastType(ruleIn.event_type);
      setPayload(JSON.stringify(SAMPLE_PAYLOADS[ruleIn.event_type], null, 2));
      setResult(null);
    }
  }, [ruleIn.event_type, lastType]);
  let parsed: Record<string, unknown> | null = null;
  let parseError: string | null = null;
  try {
    const v: unknown = JSON.parse(payload);
    if (typeof v === "object" && v !== null && !Array.isArray(v)) parsed = v as Record<string, unknown>;
    else parseError = "Payload must be a JSON object";
  } catch (e) {
    parseError = e instanceof Error ? e.message : "Invalid JSON";
  }
  return (
    <Section title="Test against a sample event">
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <div>
          <Field label={`Event payload (${ruleIn.event_type})`} error={parseError}>
            <textarea className="input h-56 font-mono text-xs" spellCheck={false} value={payload} onChange={(e) => setPayload(e.target.value)} />
          </Field>
          {needsAsset ? (
            <Field label="Asset (optional)" className="mt-2">
              <select className="input" value={assetId} onChange={(e) => setAssetId(e.target.value)}>
                <option value="">None</option>
                {(assets.data?.items ?? []).map((a) => <option key={a.id} value={a.id}>{a.value} (crit {a.criticality})</option>)}
              </select>
            </Field>
          ) : null}
          <Button
            className="mt-2"
            variant="primary"
            size="sm"
            disabled={disabled || !parsed}
            busy={busy === "test"}
            onClick={async () => {
              const r = await attempt("test", () => client.post<RuleTestOut>("/rules/test", { rule: ruleIn, event: { event_type: ruleIn.event_type, payload: parsed ?? {}, asset_id: assetId || null } }));
              if (r) setResult(r);
            }}
          >
            Run test
          </Button>
        </div>
        <div aria-live="polite">
          {result ? (
            <div className={cx("rounded-md border p-3", result.matched ? "border-ok-line bg-ok-soft" : "border-line-strong bg-panel-2")}>
              <div className="mb-2 flex items-center gap-2">
                <span className={cx("text-sm font-semibold", result.matched ? "text-ok" : "text-fg-2")}>{result.matched ? "Matched: an alert would be raised" : "Not matched"}</span>
                <SeverityBadge severity={result.severity} />
                <span className="font-mono text-xs">risk {result.risk_score}</span>
              </div>
              <ul className="space-y-1 font-mono text-xs">
                {result.reasons.map((r, i) => (
                  <li key={i} className={r.includes(": matched") ? "text-ok" : "text-muted"}>{r}</li>
                ))}
              </ul>
            </div>
          ) : (
            <p className="text-sm text-muted">Run the rule against the payload to see which conditions match, the resulting risk score and severity.</p>
          )}
        </div>
      </div>
    </Section>
  );
}

function RuleEditor({ rule, schema, onClose, onSaved }: { rule: Rule | null; schema: RuleSchema; onClose: () => void; onSaved: (r: Rule) => void }) {
  const { client, can } = useAuth();
  const writable = can("rules:write");
  const { busy, run } = useAction();
  const confirm = useConfirm();
  const channels = useApiQuery<Channel[]>(can("channels:read") ? "/channels" : null);
  const [base, setBase] = useState<Rule | null>(rule);
  const [draft, setDraft] = useState<Draft>(() => draftFrom(rule, schema));
  const [serverErrors, setServerErrors] = useState<string[]>([]);
  const [conflict, setConflict] = useState<number | null>(null);
  const [showJson, setShowJson] = useState(false);
  const fields = schema.fields[draft.event_type] ?? [];
  const treeErrors = validateTree(draft.tree, fields, schema.operators);
  const ruleIn: RuleIn = useMemo(() => {
    const { tree, ...rest } = draft;
    return { ...rest, name: rest.name.trim(), description: rest.description?.trim() || null, conditions: toCondition(tree) };
  }, [draft]);
  const nameError = draft.name.trim() ? null : "Name is required";
  const valid = !nameError && treeErrors.length === 0;

  const save = async () => {
    setServerErrors([]);
    try {
      const saved = base
        ? await run("save", () => client.put<Rule>(`/rules/${base.id}`, { ...ruleIn, version: base.version }), "Rule saved")
        : await run("save", () => client.post<Rule>("/rules", ruleIn), "Rule created");
      if (saved) {
        setBase(saved);
        onSaved(saved);
      }
    } catch (e) {
      if (e instanceof ApiError && e.isConflict && e.details && typeof e.details === "object" && "current_version" in e.details) {
        setConflict(Number((e.details as { current_version: number }).current_version));
      } else if (e instanceof ApiError && e.isValidation && Array.isArray(e.details)) {
        setServerErrors((e.details as Array<{ msg?: string; path?: string; loc?: unknown[] }>).map((d) => `${d.path ?? (d.loc ?? []).slice(1).join(".")}: ${d.msg ?? "invalid"}`));
      }
    }
  };
  const reloadFromServer = async () => {
    if (!base) return;
    const fresh = await client.get<Rule>(`/rules/${base.id}`);
    setBase(fresh);
    setDraft(draftFrom(fresh, schema));
    setConflict(null);
    onSaved(fresh);
  };

  return (
    <Drawer
      open
      onClose={onClose}
      width="max-w-6xl"
      title={base ? base.name : "New rule"}
      subtitle={base ? <>version {base.version} · <Mono>{base.id}</Mono></> : "Rules run on every matching domain event"}
      footer={
        writable ? (
          <div className="flex items-center justify-between gap-2">
            <div className="text-xs text-danger">{nameError ?? (treeErrors.length ? `${treeErrors.length} condition problem(s) to fix` : "")}</div>
            <div className="flex gap-2">
              {base ? (
                <Button variant="ghost" busy={busy === "delete"} onClick={async () => {
                  if (!(await confirm({ title: `Delete “${base.name}”?`, body: "Existing alerts stay; no new alerts will be raised by this rule.", confirmLabel: "Delete rule", danger: true }))) return;
                  try {
                    await run("delete", () => client.del(`/rules/${base.id}`), "Rule deleted");
                    onSaved({ ...base, id: `deleted:${base.id}` });
                    onClose();
                  } catch {
                    /* toasted */
                  }
                }}>Delete</Button>
              ) : null}
              <Button onClick={onClose}>Close</Button>
              <Button variant="primary" disabled={!valid} busy={busy === "save"} onClick={() => void save()}>{base ? "Save changes" : "Create rule"}</Button>
            </div>
          </div>
        ) : null
      }
    >
      <fieldset disabled={!writable} className="min-w-0">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-[2fr_1fr_auto]">
          <Field label="Name" error={draft.name ? null : nameError}>
            <input className="input" maxLength={200} value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
          </Field>
          <Field label="Event type">
            <select
              className="input"
              value={draft.event_type}
              onChange={async (e) => {
                const next = e.target.value as AlertEventType;
                const hasConditions = draft.tree.children.length > 0;
                if (hasConditions && !(await confirm({ title: "Change event type?", body: "Fields differ per event type; conditions that no longer apply will be flagged.", confirmLabel: "Change" }))) return;
                setDraft({ ...draft, event_type: next });
              }}
            >
              {schema.event_types.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
            </select>
          </Field>
          <div>
            <span className="label">Enabled</span>
            <div className="pt-1.5"><Toggle label="Rule enabled" checked={draft.enabled} onChange={(v) => setDraft({ ...draft, enabled: v })} disabled={!writable} /></div>
          </div>
        </div>
        <Field label="Description" className="mt-3">
          <textarea className="input" rows={2} maxLength={2000} value={draft.description ?? ""} onChange={(e) => setDraft({ ...draft, description: e.target.value })} />
        </Field>

        <Section title="Conditions" actions={<Button size="sm" variant="ghost" onClick={() => setShowJson((v) => !v)}>{showJson ? "Hide JSON" : "Show JSON"}</Button>}>
          <div className="mt-1">
            <ConditionBuilder root={draft.tree} onChange={(tree) => setDraft({ ...draft, tree })} fields={fields} operators={schema.operators} errors={treeErrors} readOnly={!writable} />
          </div>
          {showJson ? <div className="mt-2"><JsonViewer value={ruleIn.conditions} label="conditions.json" maxHeight="max-h-64" /></div> : null}
          {serverErrors.length ? (
            <ul role="alert" className="mt-2 space-y-0.5 rounded-md border border-danger-line bg-danger-soft p-2 font-mono text-xs text-danger">
              {serverErrors.map((m, i) => <li key={i}>{m}</li>)}
            </ul>
          ) : null}
        </Section>

        <Section title="Outcome">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
            <Field label="Severity floor" hint="Raise the score-derived severity to at least this">
              <select className="input" value={draft.severity_floor ?? ""} onChange={(e) => setDraft({ ...draft, severity_floor: (e.target.value || null) as Severity | null })}>
                <option value="">none</option>
                {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </Field>
            <Field label="Severity override" hint="Always use this severity">
              <select className="input" value={draft.severity_override ?? ""} onChange={(e) => setDraft({ ...draft, severity_override: (e.target.value || null) as Severity | null })}>
                <option value="">none</option>
                {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </Field>
            <Field label="Dedup window (seconds)" hint={DEDUP_PRESETS.map(([l]) => l).join(" · ")}>
              <input className="input" type="number" min={0} max={2592000} value={draft.dedup_window_seconds} onChange={(e) => setDraft({ ...draft, dedup_window_seconds: Math.max(0, Math.min(2592000, Math.round(Number(e.target.value) || 0))) })} />
            </Field>
            <div className="flex flex-wrap items-end gap-1 pb-5">
              {DEDUP_PRESETS.map(([l, v]) => (
                <Button key={l} size="sm" variant={draft.dedup_window_seconds === v ? "primary" : "secondary"} onClick={() => setDraft({ ...draft, dedup_window_seconds: v })}>{l}</Button>
              ))}
            </div>
          </div>
          <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
            <ListInput label="ATT&CK techniques" mono disabled={!writable} value={draft.attack_techniques} onChange={(v) => setDraft({ ...draft, attack_techniques: v })} normalize={(s) => s.trim().toUpperCase()} validate={(s) => (TECHNIQUE_RE.test(s) ? null : "Use an id like T1190")} placeholder="T1190" />
            <fieldset>
              <legend className="label">Notify channels</legend>
              {!can("channels:read") ? (
                <p className="text-sm text-muted">{draft.channel_ids.length} channel(s) configured (channel names need channels:read).</p>
              ) : !channels.data ? (
                <TableSkeleton rows={2} cols={1} />
              ) : channels.data.length === 0 ? (
                <p className="text-sm text-muted">No channels configured.</p>
              ) : (
                <div className="grid grid-cols-1 gap-1 sm:grid-cols-2">
                  {channels.data.map((c) => (
                    <label key={c.id} className="flex items-center gap-2 text-sm">
                      <input
                        type="checkbox"
                        className="accent-accent-solid"
                        checked={draft.channel_ids.includes(c.id)}
                        onChange={(e) => setDraft({ ...draft, channel_ids: e.target.checked ? [...draft.channel_ids, c.id] : draft.channel_ids.filter((x) => x !== c.id) })}
                      />
                      <span className="truncate">{c.name}</span>
                      <span className="font-mono text-xs text-muted">{c.type}</span>
                      {!c.enabled ? <StatusBadge status="disabled" /> : null}
                    </label>
                  ))}
                </div>
              )}
            </fieldset>
          </div>
        </Section>
      </fieldset>

      {writable ? <TestPanel ruleIn={ruleIn} disabled={treeErrors.length > 0} /> : null}

      <Modal
        open={conflict !== null}
        onClose={() => setConflict(null)}
        title="This rule was changed by someone else"
        footer={
          <>
            <Button onClick={() => setConflict(null)}>Keep my edits</Button>
            <Button variant="primary" onClick={() => void reloadFromServer()}>Reload latest (discard mine)</Button>
          </>
        }
      >
        <p className="text-sm text-muted">
          You edited version {base?.version}; the server now has version {conflict}. Reload to see the latest rule, then re-apply your changes. Saving again without reloading will keep failing.
        </p>
      </Modal>
    </Drawer>
  );
}

const COLUMNS: Column<Rule>[] = [
  { label: "Enabled", sort: (r) => (r.enabled ? 0 : 1) },
  { label: "Rule", sort: (r) => r.name },
  { label: "Event", sort: (r) => r.event_type },
  { label: "Severity", sort: (r) => severityRank(r.severity_override ?? r.severity_floor) },
  { label: "Channels", sort: (r) => r.channel_ids.length },
  { label: "Dedup", sort: (r) => r.dedup_window_seconds ?? 0 },
  { label: "Version", sort: (r) => r.version },
  { label: "Updated", sort: (r) => r.updated_at },
];

export default function RulesPage() {
  const { client, can } = useAuth();
  const allowed = can("rules:read");
  const rules = useApiQuery<Rule[]>(allowed ? "/rules" : null);
  const schema = useApiQuery<RuleSchema>(allowed ? "/rules/schema" : null);
  const { sorted, sort, toggle: onSort } = useSort(rules.data, COLUMNS);
  const [editing, setEditing] = useState<Rule | "new" | null>(null);
  const { attempt, busy } = useAction();
  if (!allowed) return <NotPermitted />;
  const labels = new Map((schema.data?.event_types ?? []).map((e) => [e.id, e.label]));

  const upsert = (r: Rule) =>
    rules.setData((list) => {
      const l = list ?? [];
      if (r.id.startsWith("deleted:")) return l.filter((x) => x.id !== r.id.slice(8));
      return l.some((x) => x.id === r.id) ? l.map((x) => (x.id === r.id ? r : x)) : [...l, r].sort((a, b) => a.name.localeCompare(b.name));
    });

  const toggle = async (r: Rule, enabled: boolean) => {
    // PUT is a full replace guarded by `version`; a 409 means someone else changed it: reload the list.
    try {
      const saved = await attempt(`toggle-${r.id}`, () => client.put<Rule>(`/rules/${r.id}`, { ...toRuleIn(r), enabled, version: r.version }), enabled ? "Rule enabled" : "Rule disabled");
      if (saved) upsert(saved);
      else rules.reload();
    } catch {
      rules.reload();
    }
  };

  return (
    <div>
      <PageHeader
        title="Detection rules"
        description="Conditions over domain events that raise alerts and notify channels"
        actions={can("rules:write") && schema.data ? <Button variant="primary" onClick={() => setEditing("new")}>New rule</Button> : null}
      />
      {rules.error || schema.error ? (
        <ErrorState error={rules.error ?? schema.error} onRetry={() => { rules.reload(); schema.reload(); }} />
      ) : (
        <>
        <TableToolbar>{rules.data ? `${rules.data.length} ${rules.data.length === 1 ? "rule" : "rules"} · ${rules.data.filter((r) => r.enabled).length} enabled` : null}</TableToolbar>
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <SortHead columns={COLUMNS} sort={sort} onSort={onSort} />
            <tbody>
              {rules.loading || !rules.data ? (
                <tr><td colSpan={8}><TableSkeleton rows={5} cols={6} /></td></tr>
              ) : rules.data.length === 0 ? (
                <tr><td colSpan={8}><EmptyState title="No rules yet" action={can("rules:write") && schema.data ? <Button size="sm" variant="primary" onClick={() => setEditing("new")}>New rule</Button> : undefined}>Create a rule to start raising alerts.</EmptyState></td></tr>
              ) : (
                sorted.map((r) => (
                  <tr key={r.id} className={tableCls.trClickable} onClick={() => schema.data && setEditing(r)}>
                    <td className={tableCls.td} onClick={(e) => e.stopPropagation()}>
                      <Toggle label={`Enable ${r.name}`} checked={r.enabled} disabled={!can("rules:write") || busy === `toggle-${r.id}`} onChange={(v) => void toggle(r, v)} />
                    </td>
                    <td className={cx(tableCls.td, "max-w-[26rem]")}>
                      <button type="button" className="text-left font-medium text-fg hover:underline" onClick={(e) => { e.stopPropagation(); if (schema.data) setEditing(r); }}>{r.name}</button>
                      {r.description ? <div className="truncate text-xs text-muted" title={r.description}>{r.description}</div> : null}
                    </td>
                    <td className={cx(tableCls.td, "text-xs")} title={labels.get(r.event_type)}><Mono>{r.event_type}</Mono></td>
                    <td className={cx(tableCls.td, "text-xs")}>
                      {r.severity_override ? <span className="inline-flex items-center gap-1">= <SeverityBadge severity={r.severity_override} /></span> : r.severity_floor ? <span className="inline-flex items-center gap-1">≥ <SeverityBadge severity={r.severity_floor} /></span> : <span className="text-muted">from score</span>}
                    </td>
                    <td className={tableCls.td}>{r.channel_ids.length}</td>
                    <td className={cx(tableCls.td, "text-xs")}>{r.dedup_window_seconds ? `${Math.round(r.dedup_window_seconds / 3600)} h` : "off"}</td>
                    <td className={cx(tableCls.td, "font-mono text-xs")}>v{r.version}</td>
                    <td className={cx(tableCls.td, "whitespace-nowrap text-xs text-muted")}>{timeAgo(r.updated_at)}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
        </>
      )}
      {editing && schema.data ? (
        <RuleEditor key={editing === "new" ? "new" : editing.id} rule={editing === "new" ? null : editing} schema={schema.data} onClose={() => setEditing(null)} onSaved={upsert} />
      ) : null}
    </div>
  );
}
