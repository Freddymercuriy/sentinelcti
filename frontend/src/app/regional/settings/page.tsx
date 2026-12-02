"use client";

import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { KeyValue, PageHeader, Section } from "@/components/ui/Display";
import { Field, Toggle } from "@/components/ui/Form";
import { useConfirm } from "@/components/ui/Overlay";
import { ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { useAuth } from "@/lib/auth";
import type { ApiError } from "@/lib/api";
import { formatDateTime, formatNumber, humanize } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { MAX_DAILY_CALLS, borderlineError, legalRefError, maxDailyCallsError, modelNameError } from "@/lib/regional";
import { SEVERITIES } from "@/lib/severity";
import {
  PUBLICATION_POLICIES,
  REGIONAL_LLM_PROVIDERS,
  RELIABILITIES,
  type PublicationPolicy,
  type RegionalLlmProvider,
  type RegionalLlmStatus,
  type RegionalMediaSettings,
  type RegionalPublishing,
  type RegionalPublishingInput,
  type RegionalSettings,
  type RegionalSettingsInput,
  type RegionalTelegramStatus,
  type Severity,
} from "@/lib/types";
import { useAction } from "@/lib/useAction";

function toInput(s: RegionalSettings): RegionalSettingsInput {
  return {
    publication_policy_by_reliability: { ...s.publication_policy_by_reliability },
    thresholds: {
      immediate_min_severity: s.thresholds.immediate_min_severity,
      region_min_score: s.thresholds.region_min_score,
      // the backend always returns it; older rows default to half of the minimum, as the backend does
      region_borderline_score: s.thresholds.region_borderline_score ?? Math.max(1, Math.floor(s.thresholds.region_min_score / 2)),
    },
    digest: { ...s.digest },
    global_critical_enabled: s.global_critical_enabled,
    llm: {
      enabled: s.llm.enabled,
      telegram_content_allowed: s.llm.telegram_content_allowed,
      daily_budget_usd: s.llm.daily_budget_usd,
      provider: s.llm.provider ?? "ollama",
      model: s.llm.model ?? null,
      max_daily_calls: s.llm.max_daily_calls ?? 500,
    },
  };
}

function YesNo({ ok, label }: { ok: boolean; label: string }) {
  return (
    <Badge className={ok ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300" : "border-red-500/40 bg-red-500/10 text-red-300"} title={label}>
      {ok ? "yes" : "no"}
    </Badge>
  );
}

function LlmStatusCard({ status, error, onRefresh, loading }: { status: RegionalLlmStatus | null; error: ApiError | null; onRefresh: () => void; loading: boolean }) {
  return (
    <Section title="LLM status" actions={<Button size="sm" variant="ghost" busy={loading} onClick={onRefresh}>Refresh</Button>}>
      {error ? (
        <ErrorState error={error} onRetry={onRefresh} compact />
      ) : !status ? (
        <TableSkeleton rows={4} cols={2} />
      ) : (
        <div className="card p-3" aria-label="LLM status">
          {status.cap_reached ? (
            <div role="alert" className="mb-3 rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-sm text-amber-200">
              Daily call cap reached: no LLM call is made until 00:00 UTC; the rules keep classifying.
            </div>
          ) : null}
          <KeyValue
            items={[
              ["Provider", status.provider],
              ["Model", <span key="m" className="font-mono">{status.model}</span>],
              ["Enabled", <YesNo key="e" ok={status.enabled} label="LLM enabled in these settings" />],
              ["Configured", <YesNo key="c" ok={status.configured} label="The LLM gateway URL is set" />],
              ["Reachable", <YesNo key="r" ok={status.reachable} label="The gateway answered" />],
              ["Model present", <YesNo key="p" ok={status.model_present} label="The model is pulled on the server" />],
              ["Error", status.error ? <span key="x" className="font-mono text-red-300">{status.error}</span> : "—"],
              ["Version", status.version],
              ["Calls today", <span key="t" className={status.cap_reached ? "font-semibold text-amber-300" : undefined}>{formatNumber(status.today.calls)} / {formatNumber(status.max_daily_calls)}</span>],
              ["Errors today", formatNumber(status.today.errors)],
              ["Cache hits today", formatNumber(status.today.cache_hits)],
              ["Tokens today", `${formatNumber(status.today.prompt_tokens)} prompt / ${formatNumber(status.today.output_tokens)} output`],
              ["Telegram content", status.telegram_content_allowed ? "allowed" : "not allowed"],
            ]}
          />
        </div>
      )}
    </Section>
  );
}

function TelegramStatusCard({ status, error, onRefresh, loading }: { status: RegionalTelegramStatus | null; error: ApiError | null; onRefresh: () => void; loading: boolean }) {
  return (
    <Section title="Telegram reader" actions={<Button size="sm" variant="ghost" busy={loading} onClick={onRefresh}>Refresh</Button>}>
      {error ? (
        <ErrorState error={error} onRetry={onRefresh} compact />
      ) : !status ? (
        <TableSkeleton rows={3} cols={2} />
      ) : (
        <div className="card space-y-3 p-3" aria-label="Telegram status">
          {!status.session_present ? (
            <div role="note" className="rounded-md border border-sky-500/30 bg-sky-500/5 p-2 text-sm text-sky-200">
              <code>telegram_web</code> sources need no account. For <code>telegram_mtproto</code> sources: put{" "}
              <code>TELEGRAM_API_ID</code>/<code>TELEGRAM_API_HASH</code> of a separate account in <code>.env</code>, run{" "}
              <code>make load-secrets</code>, then run <code className="font-semibold">{status.login_command}</code> on the host.
              The phone number, code and password are typed there and never stored.
            </div>
          ) : null}
          <KeyValue
            items={[
              ["API credentials", <YesNo key="a" ok={status.api_credentials_present} label="api_id/api_hash stored (Vault-encrypted)" />],
              ["Session", <YesNo key="s" ok={status.session_present} label="A reader session is stored (Vault-encrypted)" />],
              ["Account", status.account_first_name ?? "—"],
              ["Logged in", status.logged_in_at ? formatDateTime(status.logged_in_at) : "—"],
              ["Enabled sources", `${status.web_sources_enabled} web preview / ${status.mtproto_sources_enabled} MTProto`],
              [
                "Last flood wait",
                status.last_flood_wait
                  ? `${formatNumber(status.last_flood_wait.seconds)} s at ${formatDateTime(status.last_flood_wait.at)}${status.last_flood_wait.source_key ? ` (${status.last_flood_wait.source_key})` : ""}`
                  : "none",
              ],
              ["Log out", <code key="l">make telegram-logout</code>],
            ]}
          />
        </div>
      )}
    </Section>
  );
}

// Keeps its own state: saving here must not reset unsaved edits in the settings form below.
function PublishingCard({ initial }: { initial: RegionalPublishing }) {
  const { client } = useAuth();
  const { attempt, busy } = useAction();
  const confirm = useConfirm();
  const [publishing, setPublishing] = useState<RegionalPublishing>(initial);
  const enabled = publishing.enabled;
  const save = async (key: string, body: RegionalPublishingInput, message: string) => {
    const saved = await attempt(key, () => client.put<RegionalSettings>("/regional/settings/publishing", body), message);
    if (saved) setPublishing(saved.publishing);
  };
  const setLlmSummaries = async (on: boolean) => {
    if (on) {
      const ok = await confirm({
        title: "Use LLM summaries in automatic posts?",
        body: "Posts that no analyst approved will carry the local LLM's summary instead of the template. A model summary of published text can repeat a name or overstate a claim; with this off, analysts see and approve it first.",
        confirmLabel: "Use LLM summaries",
        danger: true,
      });
      if (!ok) return;
    }
    await save("llm", { enabled, auto_llm_summary: on }, on ? "LLM summaries allowed in automatic posts" : "Automatic posts use the template summary");
  };
  const toggle = async () => {
    const ok = await confirm(
      enabled
        ? { title: "Turn publishing off?", body: "Nothing more is sent to the Telegram channel. Posts already queued wait; any not sent within 24 hours of being planned are dropped.", confirmLabel: "Turn off" }
        : {
            title: "Turn publishing on?",
            body: "Incidents seen from now on are posted to the Telegram channel according to the publication policy (Telegram-sourced and weakly sourced incidents still need review). Run the smoke test first.",
            confirmLabel: "Turn on",
            danger: true,
          },
    );
    if (!ok) return;
    await save("publishing", { enabled: !enabled }, enabled ? "Publishing turned off" : "Publishing turned on");
  };
  return (
    <Section title="Publishing to Telegram">
      <div className="card space-y-3 p-3" aria-label="Publishing">
        <div className="flex flex-wrap items-center gap-3">
          <Badge className={enabled ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300" : "border-line text-muted"}>{enabled ? "on" : "off"}</Badge>
          <span className="text-sm">
            {enabled
              ? `Publishing since ${publishing.enabled_at ? formatDateTime(publishing.enabled_at) : "—"}`
              : "Nothing is published. The policy is still computed and the review queue works."}
          </span>
          <Button className="ml-auto" variant={enabled ? "secondary" : "primary"} busy={busy === "publishing"} disabled={busy !== null} onClick={() => void toggle()}>
            {enabled ? "Turn publishing off" : "Turn publishing on"}
          </Button>
        </div>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={publishing.auto_llm_summary ?? false} disabled={busy !== null} onChange={(e) => void setLlmSummaries(e.target.checked)} />
          Use LLM summaries in automatic posts (off: template summary until an analyst approves)
        </label>
        <p className="text-xs text-muted">
          Posts go to enabled <code>telegram</code> channels marked as the regional feed (Channels page). Set the bot up with{" "}
          <code>make load-secrets</code>, enable the channel, and run <code>make regional-smoke CONFIRM=yes</code> before turning this on.
        </p>
      </div>
    </Section>
  );
}

const MEDIA_OFF: RegionalMediaSettings = { enabled: false, vision_enabled: false };

// Image analysis (stage 5). Like PublishingCard it keeps its own state, so switching it never resets unsaved edits
// in the settings form below. Both switches are off by default and audited.
function MediaCard({ initial, llmEnabled, telegramAllowed }: { initial: RegionalMediaSettings; llmEnabled: boolean; telegramAllowed: boolean }) {
  const { client } = useAuth();
  const { attempt, busy } = useAction();
  const confirm = useConfirm();
  const [media, setMedia] = useState<RegionalMediaSettings>(initial);
  const save = async (key: string, body: RegionalMediaSettings, message: string) => {
    const saved = await attempt(key, () => client.put<RegionalSettings>("/regional/settings/media", body), message);
    if (saved) setMedia(saved.media ?? MEDIA_OFF);
  };
  const setEnabled = async (on: boolean) => {
    if (on) {
      const ok = await confirm({
        title: "Turn image analysis on?",
        body: "Photos attached to kept reports of enabled telegram_web, RSS and HTML sources are downloaded into the media worker's quarantine (deleted within 7 days), re-encoded without metadata in a sandbox and read with OCR. An image that shows an ID document or a list of people is deleted at once and its report waits for review. Start the media worker first.",
        confirmLabel: "Turn on",
        danger: true,
      });
      if (!ok) return;
    }
    await save("media", { ...media, enabled: on }, on ? "Image analysis turned on" : "Image analysis turned off");
  };
  const setVision = async (on: boolean) => {
    if (on) {
      const ok = await confirm({
        title: "Describe images with the local vision model?",
        body: "Images without personal data are sent to the local LLM, which names the kind of image and the domains, organizations and actors it shows. Telegram images are sent only while Telegram content is allowed for the LLM. The answer is checked against the OCR text before it is stored.",
        confirmLabel: "Use the vision model",
        danger: true,
      });
      if (!ok) return;
    }
    await save("vision", { ...media, vision_enabled: on }, on ? "Vision descriptions turned on" : "Vision descriptions turned off");
  };
  const visionIdle = media.vision_enabled && (!media.enabled || !llmEnabled);
  return (
    <Section title="Image analysis">
      <div className="card space-y-3 p-3" aria-label="Image analysis">
        <div className="flex flex-wrap items-center gap-3">
          <Badge className={media.enabled ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300" : "border-line text-muted"}>{media.enabled ? "on" : "off"}</Badge>
          <span className="text-sm">
            {media.enabled
              ? "Photos of kept reports are sanitized and read with OCR in the media worker."
              : "No image is downloaded. Reports are analysed from their text only."}
          </span>
        </div>
        <label className="flex items-center gap-2 text-sm">
          <Toggle label="Analyse attached images" checked={media.enabled} disabled={busy !== null} onChange={(v) => void setEnabled(v)} /> Analyse attached images (sanitize and OCR)
        </label>
        <label className="flex items-center gap-2 text-sm">
          <Toggle label="Describe images with the vision model" checked={media.vision_enabled} disabled={busy !== null} onChange={(v) => void setVision(v)} /> Describe images with the local vision model
        </label>
        {visionIdle ? (
          <p role="note" className="text-xs text-amber-200">The vision step runs only while image analysis and the LLM are both on.</p>
        ) : null}
        <p className="text-xs text-muted">
          Images are never shown or served: the pages show only what was derived from them (kind, masked OCR text, vision summary, personal-data flag).
          Needs the media worker (<code>docker compose --profile media up -d</code>). Telegram content to the LLM: {telegramAllowed ? "allowed" : "not allowed"}.
        </p>
      </div>
    </Section>
  );
}

export default function RegionalSettingsPage() {
  const { client, can } = useAuth();
  const allowed = can("regional:configure");
  const settings = useApiQuery<RegionalSettings>(allowed ? "/regional/settings" : null);
  const llmStatus = useApiQuery<RegionalLlmStatus>(allowed ? "/regional/llm/status" : null);
  const telegramStatus = useApiQuery<RegionalTelegramStatus>(allowed ? "/regional/telegram/status" : null);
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
    borderline: borderlineError(form.thresholds.region_borderline_score, form.thresholds.region_min_score),
    time: /^([01][0-9]|2[0-3]):[0-5][0-9]$/.test(form.digest.time) ? null : "HH:MM",
    timezone: form.digest.timezone.trim() ? null : "Required",
    budget: form.llm.daily_budget_usd >= 0 && form.llm.daily_budget_usd <= 10000 ? null : "0-10000",
    model: modelNameError(form.llm.model ?? ""),
    calls: maxDailyCallsError(form.llm.max_daily_calls),
    legal_ref: enablingTelegram ? legalRefError(legalRef) : null,
  };
  const valid = Object.values(errors).every((e) => !e);
  const set = (patch: Partial<RegionalSettingsInput>) => setForm({ ...form, ...patch });

  return (
    <div className="space-y-4">
      <PageHeader title="Regional settings" description={`Last changed ${formatDateTime(settings.data.updated_at)}`} />
      <PublishingCard initial={settings.data.publishing} />
      <MediaCard initial={settings.data.media ?? MEDIA_OFF} llmEnabled={settings.data.llm.enabled} telegramAllowed={settings.data.llm.telegram_content_allowed} />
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
          <Field label="Immediate post from severity" hint="Lower severities go into the daily digest">
            <select className="input" value={form.thresholds.immediate_min_severity} onChange={(e) => set({ thresholds: { ...form.thresholds, immediate_min_severity: e.target.value as Severity } })}>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </Field>
          <Field label="Region score threshold" error={errors.score}>
            <input className="input" type="number" min={1} max={100} value={form.thresholds.region_min_score} onChange={(e) => set({ thresholds: { ...form.thresholds, region_min_score: Number(e.target.value) } })} />
          </Field>
          <Field label="Borderline region score" error={errors.borderline} hint="Items scoring from here up to the threshold are sent to the classifier">
            <input className="input" type="number" min={1} max={100} value={form.thresholds.region_borderline_score} onChange={(e) => set({ thresholds: { ...form.thresholds, region_borderline_score: Number(e.target.value) } })} />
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
          <Field label="Provider">
            <select className="input" value={form.llm.provider} onChange={(e) => set({ llm: { ...form.llm, provider: e.target.value as RegionalLlmProvider } })}>
              {REGIONAL_LLM_PROVIDERS.map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
          </Field>
          <Field label="Model" error={errors.model} hint={errors.model ? null : "Empty: the server default"}>
            <input className="input font-mono" value={form.llm.model ?? ""} maxLength={100} placeholder="server default" onChange={(e) => set({ llm: { ...form.llm, model: e.target.value || null } })} />
          </Field>
          <Field label="Max daily calls" error={errors.calls}>
            <input className="input" type="number" min={1} max={MAX_DAILY_CALLS} value={form.llm.max_daily_calls} onChange={(e) => set({ llm: { ...form.llm, max_daily_calls: Number(e.target.value) } })} />
          </Field>
          <Field label="Daily budget (paid providers, unused)" error={errors.budget}>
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
            const body: RegionalSettingsInput = {
              ...form,
              llm: { ...form.llm, model: form.llm.model?.trim() || null },
              ...(enablingTelegram ? { legal_ref: legalRef.trim() } : {}),
            };
            const saved = await attempt("save", () => client.put<RegionalSettings>("/regional/settings", body), "Settings saved");
            if (saved) {
              settings.setData(saved);
              setLegalRef("");
              llmStatus.reload();
            }
          }}
        >
          Save
        </Button>
      </div>
      <LlmStatusCard status={llmStatus.data} error={llmStatus.error} loading={llmStatus.loading} onRefresh={llmStatus.reload} />
      <TelegramStatusCard status={telegramStatus.data} error={telegramStatus.error} loading={telegramStatus.loading} onRefresh={telegramStatus.reload} />
    </div>
  );
}
