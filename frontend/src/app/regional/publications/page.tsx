"use client";

import Link from "next/link";
import { useState } from "react";
import { Badge, StatusBadge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { PageHeader, tableCls } from "@/components/ui/Display";
import { Field } from "@/components/ui/Form";
import { EmptyState, ErrorState, NotPermitted, TableSkeleton } from "@/components/ui/States";
import { SortHead, TableToolbar, useSort, type Column } from "@/components/ui/Table";
import { useAuth } from "@/lib/auth";
import { cx, formatDateTime, humanize } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { decisionLabel } from "@/lib/regional";
import { PUBLICATION_KINDS, PUBLICATION_STATUSES, type Page, type PublicationKind, type PublicationStatus, type RegionalPublication } from "@/lib/types";

const COLUMNS: Column<RegionalPublication>[] = [
  { label: "Created", sort: (p) => p.created_at },
  { label: "Kind", sort: (p) => p.kind },
  { label: "Status", sort: (p) => p.status },
  { label: "Channel", sort: (p) => p.channel_name },
  { label: "Incident" },
  { label: "Decision", sort: (p) => p.decision },
  { label: "Attempts", sort: (p) => p.attempts },
  { label: "Message", sort: (p) => p.telegram_message_id },
  { label: "Error", sort: (p) => p.last_error },
];

export default function RegionalPublicationsPage() {
  const { can } = useAuth();
  const allowed = can("regional:read");
  const [status, setStatus] = useState<PublicationStatus | "">("");
  const [kind, setKind] = useState<PublicationKind | "">("");
  const [cursor, setCursor] = useState<string | null>(null);
  const log = useApiQuery<Page<RegionalPublication>>(allowed ? "/regional/publications" : null, {
    status: status || undefined,
    kind: kind || undefined,
    limit: 50,
    cursor: cursor ?? undefined,
  });
  const { sorted, sort, toggle } = useSort(log.data?.items, COLUMNS);
  if (!allowed) return <NotPermitted />;
  const reset = () => setCursor(null);
  return (
    <div className="space-y-4">
      <PageHeader
        title="Publications"
        description="Every post, update (a reply to the original post) and daily digest sent to the Telegram channel, with retries. Kept 730 days."
      />
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Status">
          <select className="input" value={status} onChange={(e) => { setStatus(e.target.value as PublicationStatus | ""); reset(); }}>
            <option value="">All</option>
            {PUBLICATION_STATUSES.map((s) => <option key={s} value={s}>{humanize(s)}</option>)}
          </select>
        </Field>
        <Field label="Kind">
          <select className="input" value={kind} onChange={(e) => { setKind(e.target.value as PublicationKind | ""); reset(); }}>
            <option value="">All</option>
            {PUBLICATION_KINDS.map((k) => <option key={k} value={k}>{humanize(k)}</option>)}
          </select>
        </Field>
      </div>
      {log.error ? (
        <ErrorState error={log.error} onRetry={log.reload} />
      ) : !log.data ? (
        <TableSkeleton rows={8} cols={7} />
      ) : log.data.items.length === 0 ? (
        status || kind ? (
          <EmptyState title="No publications match">No publication matches these filters.</EmptyState>
        ) : (
          <EmptyState title="Nothing published yet">Publishing is off by default; posts appear here once an admin turns it on.</EmptyState>
        )
      ) : (
        <div>
          <TableToolbar>{`${log.data.items.length} publications on this page${cursor ? " · older page" : " · newest first"}`}</TableToolbar>
        <div className={tableCls.wrap}>
          <table className={tableCls.table}>
            <SortHead columns={COLUMNS} sort={sort} onSort={toggle} />
            <tbody>
              {sorted.map((p) => (
                <tr key={p.id} className={tableCls.tr}>
                  <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>{formatDateTime(p.created_at)}</td>
                  <td className={tableCls.td}>
                    <Badge>{p.kind}</Badge>
                    {p.digest_date ? <div className="text-xs text-muted">{p.digest_date}</div> : null}
                  </td>
                  <td className={tableCls.td}>
                    <StatusBadge status={p.status} />
                    {p.status === "retrying" && p.next_attempt_at ? <div className="text-xs text-muted">next {formatDateTime(p.next_attempt_at)}</div> : null}
                  </td>
                  <td className={cx(tableCls.td, "text-xs")}>{p.channel_name ?? "—"}</td>
                  <td className={cx(tableCls.td, "whitespace-nowrap text-xs")}>
                    {p.kind === "digest" ? (
                      `${p.incident_count} incidents`
                    ) : p.incident_id ? (
                      <Link href={`/regional/incidents/${encodeURIComponent(p.incident_id)}`} className="text-accent hover:underline">Open incident</Link>
                    ) : (
                      <span className="text-muted">deleted</span>
                    )}
                  </td>
                  <td className={cx(tableCls.td, "text-xs")}>{p.kind === "digest" ? "—" : decisionLabel(p.decision)}</td>
                  <td className={cx(tableCls.td, "text-xs")}>{p.attempts}</td>
                  <td className={cx(tableCls.td, "font-mono text-xs")}>
                    {p.telegram_message_id ?? "—"}
                    {p.reply_to_message_id ? <div className="text-muted">reply to {p.reply_to_message_id}</div> : null}
                  </td>
                  <td className={cx(tableCls.td, "max-w-xs text-xs text-danger")}>{p.last_error ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        </div>
      )}
      <div className="flex gap-2">
        {cursor ? <Button size="sm" onClick={reset}>Newest</Button> : null}
        {log.data?.next_cursor ? <Button size="sm" onClick={() => setCursor(log.data?.next_cursor ?? null)}>Older</Button> : null}
      </div>
    </div>
  );
}
