import { Badge } from "@/components/ui/Badge";
import { confidencePercent, telegramMessageLink } from "@/lib/regional";
import type { RegionalIncident } from "@/lib/types";

const CONFIDENCE_TONE = (c: number) =>
  c >= 0.75
    ? "border-ok-line bg-ok-soft text-ok"
    : c >= 0.5
      ? "border-accent-line bg-accent-soft text-accent"
      : "border-neutral-line bg-neutral-soft text-fg-2";

export function ConfidenceBadge({ incident }: { incident: Pick<RegionalIncident, "confidence" | "independent_source_count"> }) {
  return (
    <Badge
      className={CONFIDENCE_TONE(incident.confidence)}
      title={`Confidence from ${incident.independent_source_count} independent source ${incident.independent_source_count === 1 ? "family" : "families"}`}
    >
      {confidencePercent(incident.confidence)}
    </Badge>
  );
}

const TELEGRAM_TONE = "border-cyan-line bg-cyan-soft text-cyan";

/** Marks content read from Telegram (never sent to an LLM unless a lawyer approved it). */
export function TelegramBadge() {
  return (
    <Badge className={TELEGRAM_TONE} title="Read from a public Telegram channel; kept away from the LLM unless legally approved">
      Telegram
    </Badge>
  );
}

const ONION_TONE = "border-violet-line bg-violet-soft text-violet";

/** Marks content read from an onion leak-site listing over Tor (no link is ever shown for it). */
export function OnionBadge() {
  return (
    <Badge className={ONION_TONE} title="Read from an onion leak-site listing over Tor; never published and never sent to an LLM">
      Onion
    </Badge>
  );
}

/** "Open in Telegram" for a t.me message URL; nothing for any other URL. */
export function TelegramLink({ url }: { url: string | null | undefined }) {
  const link = telegramMessageLink(url);
  if (!link) return null;
  return (
    <a href={link} target="_blank" rel="noopener noreferrer nofollow" className="text-accent hover:underline">
      Open in Telegram
    </a>
  );
}

/** Claim, global-critical, Telegram, onion and confidence badges shared by the feed and the incident page. */
export function IncidentFlags({ incident }: { incident: Pick<RegionalIncident, "is_claim" | "global_critical"> & { telegram?: boolean; onion?: boolean } }) {
  return (
    <>
      {incident.onion ? <OnionBadge /> : null}
      {incident.telegram ? <TelegramBadge /> : null}
      {incident.is_claim ? (
        <Badge className="border-magenta-line bg-magenta-soft text-magenta" title="Unverified claim by a threat actor">
          Claim
        </Badge>
      ) : null}
      {incident.global_critical ? (
        <Badge className="border-danger-line bg-danger-soft text-danger" title="Critical worldwide (CISA KEV), shown even without a regional mention">
          Global critical
        </Badge>
      ) : null}
    </>
  );
}
