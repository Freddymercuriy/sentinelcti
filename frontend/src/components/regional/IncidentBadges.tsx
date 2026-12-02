import { Badge } from "@/components/ui/Badge";
import { confidencePercent } from "@/lib/regional";
import type { RegionalIncident } from "@/lib/types";

const CONFIDENCE_TONE = (c: number) =>
  c >= 0.75
    ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
    : c >= 0.5
      ? "border-sky-500/40 bg-sky-500/10 text-sky-300"
      : "border-slate-500/40 bg-slate-500/10 text-slate-300";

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

/** Claim, global-critical and confidence badges shared by the feed and the incident page. */
export function IncidentFlags({ incident }: { incident: Pick<RegionalIncident, "is_claim" | "global_critical"> }) {
  return (
    <>
      {incident.is_claim ? (
        <Badge className="border-fuchsia-500/40 bg-fuchsia-500/10 text-fuchsia-300" title="Unverified claim by a threat actor">
          Claim
        </Badge>
      ) : null}
      {incident.global_critical ? (
        <Badge className="border-red-500/50 bg-red-500/15 text-red-300" title="Critical worldwide (CISA KEV), shown even without a regional mention">
          Global critical
        </Badge>
      ) : null}
    </>
  );
}
