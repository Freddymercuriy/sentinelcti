"use client";

import Link from "next/link";
import { useState } from "react";
import { Badge, SeverityBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { PageHeader } from "@/components/ui/Display";
import { Field } from "@/components/ui/Form";
import { Modal, useToast } from "@/components/ui/Overlay";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { ConfidenceBadge, IncidentFlags } from "@/components/regional/IncidentBadges";
import { useAuth } from "@/lib/auth";
import { formatDateTime, humanize } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { REVIEW_NOTE_MAX, SUMMARY_MAX, decisionLabel, incidentCountries, scheduledMessage, summaryError } from "@/lib/regional";
import type { Page, RegionalPublishInput, RegionalPublishResult, RegionalReviewItem, RegionalSettings, VictimDisclosure } from "@/lib/types";
import { useAction } from "@/lib/useAction";

type Dialog = { kind: "approve" | "reject" | "summary"; item: RegionalReviewItem } | null;

function ReviewDialog({ dialog, onClose, onDone }: { dialog: Dialog; onClose: () => void; onDone: () => void }) {
  const { client } = useAuth();
  const { attempt, busy } = useAction();
  const toast = useToast();
  const [note, setNote] = useState("");
  const [disclosure, setDisclosure] = useState<VictimDisclosure>("sector_only");
  const [summary, setSummary] = useState("");
  const [lastId, setLastId] = useState<string | null>(null);
  const key = dialog ? `${dialog.kind}-${dialog.item.id}` : null;
  if (key !== lastId) {
    setLastId(key);
    setNote("");
    // "named" is offered only when the sources allow it (the renderer checks the same rule again)
    setDisclosure(dialog?.item.victim_may_be_named ? dialog.item.victim_disclosure : "sector_only");
    setSummary(dialog?.item.summary_uz ?? "");
  }
  if (!dialog) return null;
  const { item, kind } = dialog;
  const base = `/regional/incidents/${encodeURIComponent(item.id)}`;
  const noteError = note.trim().length > REVIEW_NOTE_MAX ? `At most ${REVIEW_NOTE_MAX} characters` : null;
  const summaryErr = kind === "summary" ? summaryError(summary) : null;
  const submit = async () => {
    const trimmed = note.trim();
    let result: RegionalPublishResult | undefined;
    if (kind === "approve") {
      const body: RegionalPublishInput = { ...(trimmed ? { note: trimmed } : {}), ...(item.claimed_victim ? { victim_disclosure: disclosure } : {}) };
      result = await attempt("submit", () => client.post<RegionalPublishResult>(`${base}/publish`, body));
    } else if (kind === "reject") {
      result = await attempt("submit", () => client.post<RegionalPublishResult>(`${base}/reject`, trimmed ? { note: trimmed } : {}), "Publication rejected");
    } else {
      result = await attempt("submit", () => client.post<RegionalPublishResult>(`${base}/edit-summary`, { summary_uz: summary.trim() }), "Summary saved");
    }
    if (result) {
      if (kind === "approve") toast("success", scheduledMessage(result.scheduled));
      onDone();
    }
  };
  const title = kind === "approve" ? "Approve publication" : kind === "reject" ? "Reject publication" : "Edit the Uzbek summary";
  return (
    <Modal
      open
      onClose={onClose}
      title={title}
      size="max-w-xl"
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant={kind === "reject" ? "danger" : "primary"} disabled={!!noteError || !!summaryErr} busy={busy === "submit"} onClick={() => void submit()}>
            {kind === "approve" ? "Approve" : kind === "reject" ? "Reject" : "Save summary"}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        {kind === "summary" ? (
          <Field label="Summary (Uzbek, Latin script)" error={summaryErr} hint="Personal data is masked when it is saved; the pipeline keeps the analyst text.">
            <textarea className="input min-h-32" maxLength={SUMMARY_MAX} value={summary} onChange={(e) => setSummary(e.target.value)} />
          </Field>
        ) : (
          <>
            {kind === "approve" && item.claimed_victim ? (
              <Field
                label="Victim in the post"
                hint={item.victim_may_be_named ? `Masked victim: ${item.claimed_victim}` : "Naming needs a reliability A–B source or two independent source families; the post will say sector + country."}
              >
                <select className="input" value={disclosure} onChange={(e) => setDisclosure(e.target.value as VictimDisclosure)}>
                  <option value="sector_only">Sector + country only</option>
                  <option value="named" disabled={!item.victim_may_be_named}>Name the organization</option>
                </select>
              </Field>
            ) : null}
            <Field label="Note (optional)" error={noteError}>
              <input className="input" maxLength={REVIEW_NOTE_MAX} value={note} onChange={(e) => setNote(e.target.value)} />
            </Field>
          </>
        )}
      </div>
    </Modal>
  );
}

export default function RegionalReviewPage() {
  const { can } = useAuth();
  const allowed = can("regional:review");
  const [cursor, setCursor] = useState<string | null>(null);
  const [dialog, setDialog] = useState<Dialog>(null);
  const queue = useApiQuery<Page<RegionalReviewItem>>(allowed ? "/regional/review" : null, { limit: 25, cursor: cursor ?? undefined });
  const settings = useApiQuery<RegionalSettings>(allowed ? "/regional/settings" : null);
  if (!allowed) return <NotPermitted />;
  const publishing = settings.data?.publishing.enabled;
  return (
    <div className="space-y-4">
      <PageHeader
        title="Publication review"
        description={
          <>
            Incidents whose Telegram post needs an analyst: Telegram-sourced reports, attacker claims, weakly sourced or
            uncorroborated incidents. Approved high/critical incidents are posted; the rest go into the daily digest.
          </>
        }
      />
      {settings.data && !publishing ? (
        <div role="note" className="rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-sm text-amber-200">
          Publishing is off: decisions are recorded, but nothing is sent until an admin turns it on in Regional settings.
        </div>
      ) : null}
      {queue.error ? (
        <ErrorState error={queue.error} onRetry={queue.reload} />
      ) : !queue.data ? (
        <TableSkeleton rows={5} cols={3} />
      ) : queue.data.items.length === 0 ? (
        <EmptyState title="Nothing to review">Incidents that need a publication decision appear here.</EmptyState>
      ) : (
        <ul className="space-y-3" aria-label="Review queue">
          {queue.data.items.map((item) => (
            <li key={item.id} className="card space-y-2 p-3">
              <div className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={item.severity} />
                <Badge>{humanize(item.category)}</Badge>
                <span className="text-xs text-muted">{incidentCountries(item)}</span>
                <ConfidenceBadge incident={item} />
                <IncidentFlags incident={item} />
                {item.pending_kind === "update" ? <Badge title="A post was already sent; approving sends a reply to it">update</Badge> : null}
                <Badge title="Publication policy decision">{decisionLabel(item.publish_decision)}</Badge>
                <span className="ml-auto text-xs text-muted">last seen {formatDateTime(item.last_seen_at)}</span>
              </div>
              <Link href={`/regional/incidents/${encodeURIComponent(item.id)}`} className="font-medium text-sky-300 hover:underline">
                {item.title}
              </Link>
              {item.claimed_victim ? <div className="text-xs text-muted">Claimed victim (masked): {item.claimed_victim}</div> : null}
              <pre aria-label="Post preview" className="max-h-64 overflow-auto whitespace-pre-wrap rounded-md border border-line bg-black/20 p-2 text-xs">
                {item.preview}
              </pre>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="primary" onClick={() => setDialog({ kind: "approve", item })}>Approve</Button>
                <Button size="sm" onClick={() => setDialog({ kind: "summary", item })}>Edit summary</Button>
                <Button size="sm" variant="danger" onClick={() => setDialog({ kind: "reject", item })}>Reject</Button>
              </div>
            </li>
          ))}
        </ul>
      )}
      <div className="flex gap-2">
        {cursor ? <Button size="sm" onClick={() => setCursor(null)}>Newest</Button> : null}
        {queue.data?.next_cursor ? <Button size="sm" onClick={() => setCursor(queue.data?.next_cursor ?? null)}>Older</Button> : null}
      </div>
      <ReviewDialog
        dialog={dialog}
        onClose={() => setDialog(null)}
        onDone={() => {
          setDialog(null);
          queue.reload();
        }}
      />
    </div>
  );
}
