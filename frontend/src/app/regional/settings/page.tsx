"use client";

import { useEffect, useState } from "react";
import { Button } from "@/components/ui/Button";
import { PageHeader, Section } from "@/components/ui/Display";
import { Field, Toggle } from "@/components/ui/Form";
import { ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { useAuth } from "@/lib/auth";
import { formatDateTime, humanize } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { legalRefError } from "@/lib/regional";
import { SEVERITIES } from "@/lib/severity";
import { PUBLICATION_POLICIES, RELIABILITIES, type PublicationPolicy, type RegionalSettings, type RegionalSettingsInput, type Severity } from "@/lib/types";
import { useAction } from "@/lib/useAction";

function toInput(s: RegionalSettings): RegionalSettingsInput {
  return {
    publication_policy_by_reliability: { ...s.publication_policy_by_reliability },
    thresholds: { ...s.thresholds },
    digest: { ...s.digest },
    global_critical_enabled: s.global_critical_enabled,
    llm: { enabled: s.llm.enabled, telegram_content_allowed: s.llm.telegram_content_allowed, daily_budget_usd: s.llm.daily_budget_usd },
  };
}

export default function RegionalSettingsPage() {
  const { client, can } = useAuth();
  const allowed = can("regional:configure");
  const settings = useApiQuery<RegionalSettings>(allowed ? "/regional/settings" : null);
  const { attempt, busy } = useAction();
  const [form, setForm] = useState<RegionalSettingsInput | null>(null);
  const [legalRef, setLegalRef] = useState("");
  useEffect(() => {
    if (settings.data) setForm(toInput(settings.data));
  }, [settings.data]);
  if (!allowed) return <NotPermitted />;
  if (settings.error) return <ErrorState error={settings.error} onRetry={settings.reload} />;
  if (!settings.data || !form) return <TableSkeleton rows={6} cols={3} />;

  const enablingTelegram = form.llm.telegram_content_allowed && !settings.data.llm.telegram_content_allowed;
  const errors = {
    score: Number.isInteger(form.thresholds.region_min_score) && form.thresholds.region_min_score >= 1 && form.thresholds.region_min_score <= 100 ? null : "1-100",
    time: /^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(form.digest.time) ? null : "HH:MM",
    timezone: form.digest.timezone.trim() ? null : "Required",
    budget: form.llm.daily_budget_usd >= 0 && form.llm.daily_budget_usd <= 10000 ? null : "0-10000",
    legal_ref: enablingTelegram ? legalRefError(legalRef) : null,
  };
  const valid = Object.values(errors).every((e) => !e);
  const set = (patch: Partial<RegionalSettingsInput>) => setForm({ ...form, ...patch });

  return (
    <div className="space-y-4">
      <PageHeader title="Regional settings" description={`Last changed ${formatDateTime(settings.data.updated_at)}`} />
      <Section title="Publication policy by source reliability">
        <div className="grid grid-cols-3 gap-3 md:grid-cols-6">
          {RELIABILITIES.map((r) => (
            <Field key={r} label={`Reliability ${r}`}>
              <select
                className="input"
                value={form.publication_policy_by_reliability[r]}
                onChange={(e) => set({ publication_policy_by_reliability: { ...form.publication_policy_by_reliability, [r]: e.target.value as PublicationPolicy } })}
              >
                {PUBLICATION_POLICIES.map((p) => <option key={p} value={p}>{humanize(p)}</option>)}
              </select>
            </Field>
          ))}
        </div>
      </Section>
      <Section title="Thresholds and digest">
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <Field label="Immediate alert from severity">
            <select className="input" value={form.thresholds.immediate_min_severity} onChange={(e) => set({ thresholds: { ...form.thresholds, immediate_min_severity: e.target.value as Severity } })}>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </Field>
          <Field label="Region score threshold" error={errors.score}>
            <input className="input" type="number" min={1} max={100} value={form.thresholds.region_min_score} onChange={(e) => set({ thresholds: { ...form.thresholds, region_min_score: Number(e.target.value) } })} />
          </Field>
          <Field label="Digest time" error={errors.time}>
            <input className="input" value={form.digest.time} onChange={(e) => set({ digest: { ...form.digest, time: e.target.value } })} maxLength={5} />
          </Field>
          <Field label="Digest time zone" error={errors.timezone}>
            <input className="input" value={form.digest.timezone} onChange={(e) => set({ digest: { ...form.digest, timezone: e.target.value } })} maxLength={64} />
          </Field>
          <label className="flex items-center gap-2 text-sm">
            <Toggle label="Daily digest" checked={form.digest.enabled} onChange={(v) => set({ digest: { ...form.digest, enabled: v } })} /> Daily digest
          </label>
          <label className="flex items-center gap-2 text-sm">
            <Toggle label="Global critical alerts" checked={form.global_critical_enabled} onChange={(v) => set({ global_critical_enabled: v })} /> Global critical alerts
          </label>
        </div>
      </Section>
      <Section title="LLM assistance">
        <div className="grid grid-cols-2 gap-3 md:grid-cols-3">
          <label className="flex items-center gap-2 text-sm">
            <Toggle label="LLM enabled" checked={form.llm.enabled} onChange={(v) => set({ llm: { ...form.llm, enabled: v } })} /> LLM enabled
          </label>
          <Field label="Daily budget (USD)" error={errors.budget}>
            <input className="input" type="number" min={0} max={10000} step="0.5" value={form.llm.daily_budget_usd} onChange={(e) => set({ llm: { ...form.llm, daily_budget_usd: Number(e.target.value) } })} />
          </Field>
          <label className="flex items-center gap-2 text-sm">
            <Toggle label="Send Telegram content to the LLM" checked={form.llm.telegram_content_allowed} onChange={(v) => set({ llm: { ...form.llm, telegram_content_allowed: v } })} /> Telegram content to the LLM
          </label>
          {enablingTelegram ? (
            <Field label="Legal reference approving Telegram content" className="col-span-2" error={legalRef ? errors.legal_ref : "Required to allow Telegram content"}>
              <input className="input" value={legalRef} onChange={(e) => setLegalRef(e.target.value)} maxLength={64} />
            </Field>
          ) : settings.data.llm.telegram_legal_ref ? (
            <p className="col-span-2 text-xs text-muted">Allowed under {settings.data.llm.telegram_legal_ref}</p>
          ) : null}
        </div>
      </Section>
      <div className="flex justify-end gap-2">
        <Button onClick={() => { setForm(toInput(settings.data as RegionalSettings)); setLegalRef(""); }}>Reset</Button>
        <Button
          variant="primary"
          disabled={!valid}
          busy={busy === "save"}
          onClick={async () => {
            const body: RegionalSettingsInput = { ...form, ...(enablingTelegram ? { legal_ref: legalRef.trim() } : {}) };
            const saved = await attempt("save", () => client.put<RegionalSettings>("/regional/settings", body), "Settings saved");
            if (saved) {
              settings.setData(saved);
              setLegalRef("");
            }
          }}
        >
          Save
        </Button>
      </div>
    </div>
  );
}
