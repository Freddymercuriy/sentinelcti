"use client";

import { useState } from "react";
import { Badge, Chip } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { ErrorState, TableSkeleton } from "@/components/ui/States";
import { formatDateTime, humanize } from "@/lib/format";
import { useApiQuery } from "@/lib/hooks";
import { imageKindLabel, imageSummary } from "@/lib/regional";
import type { RegionalItemDetail, RegionalMedia } from "@/lib/types";

const PERSONAL_TONE = "border-red-500/40 bg-red-500/10 text-red-300";

function Names({ label, values }: { label: string; values: string[] }) {
  if (values.length === 0) return null;
  return (
    <div className="mt-1 flex flex-wrap items-center gap-1">
      <span className="text-muted">{label}:</span>
      {values.map((v) => <Chip key={v} mono>{v}</Chip>)}
    </div>
  );
}

/** One analysed image: what was derived from it. The image itself is never shown or linked (stage 5). */
function MediaRow({ media: m }: { media: RegionalMedia }) {
  return (
    <li className="rounded border border-line bg-panel-2/40 p-2 text-xs" aria-label={`Image ${m.sha256.slice(0, 12)}`}>
      <div className="flex flex-wrap items-center gap-2">
        <Badge title="What the image shows (vision model, or OCR rules when the model was not used)">{imageKindLabel(m.image_kind)}</Badge>
        {m.contains_personal_data ? (
          <Badge className={PERSONAL_TONE} title="OCR found an ID document, a passport MRZ or a list of people: the file was deleted, no LLM saw it, and the report waits for review">
            personal data
          </Badge>
        ) : null}
        <span className="text-muted">{imageSummary(m)}</span>
        <span className="text-muted" title="Processing status">{humanize(m.status)}</span>
        {m.note ? <span className="font-mono text-muted" title="Reason code">{m.note}</span> : null}
        {m.quarantined ? (
          <span className="text-muted" title="A metadata-free copy is kept in the media worker's quarantine, never served">
            quarantined until {formatDateTime(m.stored_until)}
          </span>
        ) : null}
      </div>
      {m.description_uz ? (
        <p lang="uz-Latn" className="mt-1 text-sm text-slate-200" title={m.vision_model ? `Vision summary by ${m.vision_model}` : "Vision summary"}>
          {m.description_uz}
        </p>
      ) : null}
      <Names label="Domains" values={m.visible_domains} />
      <Names label="Organizations" values={m.visible_orgs} />
      <Names label="Actors" values={m.visible_actors} />
      {m.ocr_text ? (
        <div className="mt-1">
          <div className="text-muted">OCR text (masked{m.ocr_langs ? `; ${m.ocr_langs}` : ""})</div>
          <pre className="mt-0.5 max-h-32 overflow-auto whitespace-pre-wrap break-words font-mono text-[11px] text-slate-300">{m.ocr_text}</pre>
        </div>
      ) : m.contains_personal_data ? (
        <p className="mt-1 text-muted">OCR text hidden: the image showed personal data (shown masked to reviewers only).</p>
      ) : null}
    </li>
  );
}

/** Derived fields of a report's analysed images (kind, masked OCR text, vision summary, personal-data flag). */
export function MediaList({ media, label = "Images" }: { media: RegionalMedia[]; label?: string }) {
  if (media.length === 0) return null;
  return (
    <ul aria-label={label} className="mt-2 space-y-1.5">
      {media.map((m) => <MediaRow key={m.sha256} media={m} />)}
    </ul>
  );
}

/** Items list: "Images (n)" opens the item's analysed images (GET /regional/items/{id}) in place. */
export function ItemMedia({ itemId, count }: { itemId: string; count: number }) {
  const [open, setOpen] = useState(false);
  const detail = useApiQuery<RegionalItemDetail>(open ? `/regional/items/${encodeURIComponent(itemId)}` : null);
  if (count <= 0) return null;
  return (
    <div className="mt-1">
      <Button size="sm" variant="ghost" aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? "Hide images" : `Images (${count})`}
      </Button>
      {open ? (
        detail.error ? (
          <ErrorState error={detail.error} onRetry={detail.reload} compact />
        ) : !detail.data ? (
          <TableSkeleton rows={1} cols={2} />
        ) : detail.data.media.length === 0 ? (
          <p className="mt-1 text-xs text-muted">No analysed images left (rows expire after 180 days).</p>
        ) : (
          <MediaList media={detail.data.media} label={`Images of ${detail.data.title}`} />
        )
      ) : null}
    </div>
  );
}
