"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useState, type ReactNode } from "react";
import { ConfidenceBadge, IncidentFlags, OnionBadge, TelegramBadge, TelegramLink } from "@/components/regional/IncidentBadges";
import { MediaList } from "@/components/regional/MediaList";
import { Badge, Chip, SeverityBadge, StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { IocValue, KeyValue, Mono, PageHeader, Section, tableCls } from "@/components/ui/Display";
import { Field } from "@/components/ui/Form";
import { ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { useAuth } from "@/lib/auth";
import { cx, formatDateTime, humanize } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { REVIEW_NOTE_MAX, classifierLabel, confidencePercent, isOnion, isTelegram, incidentCountries, incidentSources, summarySourceLabel, vulnHref } from "@/lib/regional";
import type { RegionalIncidentDetail, RegionalIncidentReview, RegionalReviewAction } from "@/lib/types";
import { useAction } from "@/lib/useAction";

const list = (values: string[]) => (values.length ? values.join(", ") : "—");

function Breakdown({ incident }: { incident: RegionalIncidentDetail }) {
  if (incident.confidence_breakdown.length === 0) return <p className="text-sm text-muted">No evidence recorded.</p>;
  return (
    <div className={tableCls.wrap}>
      <table className={tableCls.table} aria-label="Confidence breakdown">
        <thead>
          <tr>{["Source family", "Best source", "Reliability", "Probability"].map((h) => <th key={h} className={tableCls.th} scope="col">{h}</th>)}</tr>
        </thead>
        <tbody>
          {incident.confidence_breakdown.map((e) => (
            <tr key={e.family} className={tableCls.tr}>
              <td className={cx(tableCls.td, "font-mono text-xs")}>{e.family}</td>
              <td className={cx(tableCls.td, "font-mono text-xs")}>{e.source_key}</td>
              <td className={cx(tableCls.td, "font-mono")}>{e.reliability}</td>
              <td className={cx(tableCls.td, "font-mono text-xs tabular-nums")}>{confidencePercent(e.p)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ReviewPanel({ incident, onReviewed }: { incident: RegionalIncidentDetail; onReviewed: (d: RegionalIncidentDetail) => void }) {
  const { client, can } = useAuth();
  const { attempt, busy } = useAction();
  const [note, setNote] = useState("");
  const review = async (action: RegionalReviewAction) => {
    const trimmed = note.trim();
    const body: RegionalIncidentReview = { action, ...(trimmed ? { note: trimmed } : {}) };
    const done = await attempt(
      action,
      () => client.post<RegionalIncidentDetail>(`/regional/incidents/${encodeURIComponent(incident.id)}/review`, body),
      action === "relevant" ? "Incident marked relevant" : "Incident marked irrelevant (hidden from the default feed)",
    );
    if (done) {
      onReviewed(done);
      setNote("");
    }
  };
  return (
    <Section title="Review">
      <KeyValue
        items={[
          ["Status", <StatusBadge key="s" status={incident.review_status} />],
          ["Note", incident.review_note],
          ["Reviewed", incident.reviewed_at ? formatDateTime(incident.reviewed_at) : "—"],
        ]}
      />
      {can("regional:review") ? (
        <div className="mt-3 space-y-2">
          <Field label="Review note (optional)" hint={`Up to ${REVIEW_NOTE_MAX} characters. Marking irrelevant hides the incident from the default feed; nothing is deleted.`}>
            <textarea className="input w-full" rows={2} maxLength={REVIEW_NOTE_MAX} value={note} onChange={(e) => setNote(e.target.value)} />
          </Field>
          <div className="flex gap-2">
            <Button variant="primary" busy={busy === "relevant"} disabled={busy !== null} onClick={() => void review("relevant")}>Mark relevant</Button>
            <Button busy={busy === "irrelevant"} disabled={busy !== null} onClick={() => void review("irrelevant")}>Mark irrelevant</Button>
          </div>
        </div>
      ) : null}
    </Section>
  );
}

function Detail({ incident, onReviewed }: { incident: RegionalIncidentDetail; onReviewed: (d: RegionalIncidentDetail) => void }) {
  return (
    <div>
      <PageHeader
        title={incident.title}
        actions={<Link href="/regional" className="text-sm text-sky-300 hover:underline">← Incident feed</Link>}
      />
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <SeverityBadge severity={incident.severity} />
        <ConfidenceBadge incident={incident} />
        <IncidentFlags incident={incident} />
        <StatusBadge status={incident.review_status} />
        <span className="text-xs text-muted">{humanize(incident.category)} · {incidentCountries(incident)}</span>
      </div>
      <div className="grid gap-x-6 lg:grid-cols-2">
        <div>
          <Section title="Summary (Uzbek)" actions={incident.summary_uz ? <Badge title="Who wrote this summary">{summarySourceLabel(incident.summary_source)}</Badge> : null}>
            {incident.summary_uz ? (
              <p lang="uz-Latn" className="whitespace-pre-line text-sm text-slate-200">{incident.summary_uz}</p>
            ) : (
              <p className="text-sm text-muted">No summary yet.</p>
            )}
          </Section>
          <Section title="Facts">
            <KeyValue
              items={[
                ["Category", humanize(incident.category)],
                ["Severity", <SeverityBadge key="s" severity={incident.severity} />],
                ["Countries", incidentCountries(incident)],
                ["Sectors", list(incident.sectors)],
                ["Actors", list(incident.actors)],
                ...(incident.claimed_victim
                  ? ([["Claimed victim (masked)", <Mono key="v">{incident.claimed_victim}</Mono>]] as Array<[string, ReactNode]>)
                  : []),
                ["Victim disclosure", humanize(incident.victim_disclosure)],
                ["Sources", incidentSources(incident)],
                ["Confidence", confidencePercent(incident.confidence)],
                ["First seen", formatDateTime(incident.first_seen_at)],
                ["Last seen", formatDateTime(incident.last_seen_at)],
              ]}
            />
          </Section>
          <Section title="Confidence breakdown">
            <Breakdown incident={incident} />
          </Section>
        </div>
        <div>
          <ReviewPanel incident={incident} onReviewed={onReviewed} />
          <Section title={`CVEs (${incident.cve_links.length})`}>
            {incident.cve_links.length === 0 ? (
              <p className="text-sm text-muted">No CVEs mentioned.</p>
            ) : (
              <ul className="space-y-1 text-sm">
                {incident.cve_links.map((c) => (
                  <li key={c.cve_id} className="flex flex-wrap items-center gap-2">
                    <Link href={vulnHref(c.cve_id)} className="font-mono text-sky-300 hover:underline">{c.cve_id}</Link>
                    {c.kev ? <Badge className="border-orange-500/50 bg-orange-500/15 text-orange-300">KEV</Badge> : null}
                    {c.known ? null : <span className="text-xs text-muted">not in local catalogue</span>}
                  </li>
                ))}
              </ul>
            )}
          </Section>
          <Section title={`Indicators (${incident.iocs.length})`}>
            {incident.iocs.length === 0 ? (
              <p className="text-sm text-muted">No indicators extracted.</p>
            ) : (
              <ul className="space-y-1">
                {incident.iocs.map((i) => (
                  <li key={`${i.type}:${i.value}`} className="flex items-center gap-2">
                    <span className="w-16 shrink-0 text-xs text-muted">{i.type}</span>
                    <IocValue value={i.value} type={i.type} />
                  </li>
                ))}
              </ul>
            )}
          </Section>
          <Section title={`Mentions (${incident.mentions.length})`}>
            {incident.mentions.length === 0 ? (
              <p className="text-sm text-muted">None.</p>
            ) : (
              <>
                <p className="mb-1 text-xs text-muted">Names and handles from the reports, for context only. They are not indicators.</p>
                <div className="flex flex-wrap gap-1">{incident.mentions.map((m) => <Chip key={m}>{m}</Chip>)}</div>
              </>
            )}
          </Section>
        </div>
      </div>
      <Section title={`Reports (${incident.items.length})`}>
        {incident.items.length === 0 ? (
          <p className="text-sm text-muted">No regional reports (this incident comes from the CISA KEV catalogue).</p>
        ) : (
          <div className={tableCls.wrap}>
            <table className={tableCls.table} aria-label="Reports">
              <thead>
                <tr>{["Fetched", "Source", "Report", "Status", "Classifier"].map((h) => <th key={h} className={tableCls.th} scope="col">{h}</th>)}</tr>
              </thead>
              <tbody>
                {incident.items.map((it) => (
                  <tr key={it.id} className={tableCls.tr}>
                    <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>{formatDateTime(it.fetched_at)}</td>
                    <td className={cx(tableCls.td, "font-mono text-xs")}>{it.source_key}</td>
                    <td className={cx(tableCls.td, "max-w-xl")}>
                      <div className="font-medium">{it.title}</div>
                      {it.snippet ? <div className="line-clamp-2 text-xs text-muted">{it.snippet}</div> : null}
                      <div className="mt-0.5 flex flex-wrap gap-2 text-xs text-muted">
                        {it.canonical_url && !isOnion(it.connector) ? <span className="max-w-md truncate font-mono" title={it.canonical_url}>{it.canonical_url}</span> : null}
                        {isTelegram(it.connector) ? <><TelegramBadge /><TelegramLink url={it.canonical_url} /></> : null}
                        {isOnion(it.connector) ? <OnionBadge /> : null}
                        {it.is_claim ? <Badge title="Unverified claim by a threat actor">claim</Badge> : null}
                        {it.contains_personal_data ? <Badge title="Personal data was masked before storage">masked</Badge> : null}
                      </div>
                      <MediaList media={it.media ?? []} label={`Images of report ${it.source_key}`} />
                    </td>
                    <td className={tableCls.td}><StatusBadge status={it.status} /></td>
                    <td className={cx(tableCls.td, "whitespace-nowrap font-mono text-xs")}>{classifierLabel(it.classifier)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>
      <Section title={`Sources (${incident.sources.length})`}>
        {incident.sources.length === 0 ? (
          <p className="text-sm text-muted">No regional sources.</p>
        ) : (
          <div className={tableCls.wrap}>
            <table className={tableCls.table} aria-label="Sources">
              <thead>
                <tr>{["Source", "Connector", "Reliability", "Type", "Family", "Policy"].map((h) => <th key={h} className={tableCls.th} scope="col">{h}</th>)}</tr>
              </thead>
              <tbody>
                {incident.sources.map((s) => (
                  <tr key={s.key} className={tableCls.tr}>
                    <td className={tableCls.td}>
                      <div className="font-medium">{s.name}</div>
                      <div className="font-mono text-xs text-muted">{s.key}</div>
                    </td>
                    <td className={cx(tableCls.td, "text-xs")}>{humanize(s.connector)}</td>
                    <td className={cx(tableCls.td, "font-mono")}>{s.reliability}</td>
                    <td className={cx(tableCls.td, "text-xs")}>{humanize(s.source_type)}</td>
                    <td className={cx(tableCls.td, "font-mono text-xs")}>{s.source_family ?? "—"}</td>
                    <td className={cx(tableCls.td, "text-xs")}>{humanize(s.publication_policy)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>
    </div>
  );
}

export default function RegionalIncidentPage() {
  const params = useParams<{ id: string }>();
  const id = typeof params?.id === "string" ? params.id : "";
  const { can } = useAuth();
  const allowed = can("regional:read");
  const incident = useApiQuery<RegionalIncidentDetail>(allowed && id ? `/regional/incidents/${encodeURIComponent(id)}` : null);
  if (!allowed) return <NotPermitted />;
  if (incident.error) return <ErrorState error={incident.error} onRetry={incident.reload} />;
  if (!incident.data) return <TableSkeleton rows={8} cols={3} />;
  return <Detail incident={incident.data} onReviewed={incident.setData} />;
}
