import type { Permission } from "./permissions";
import type { AlertStatus, ExposureStatus } from "./types";

export interface WorkflowCtx {
  can: (p: Permission) => boolean;
  isAdmin: boolean;
}

/** backend/app/alerting/lifecycle.py:35-41 (not in API.md; the code is authoritative). */
export const ALERT_TRANSITIONS: Record<AlertStatus, AlertStatus[]> = {
  new: ["acknowledged", "in_progress", "resolved", "false_positive", "suppressed"],
  acknowledged: ["in_progress", "resolved", "false_positive", "suppressed"],
  in_progress: ["resolved", "false_positive", "suppressed"],
  resolved: ["new"],
  false_positive: ["new"],
  suppressed: ["new"],
};

const ALERT_LABELS: Record<AlertStatus, string> = {
  new: "Reopen",
  acknowledged: "Acknowledge",
  in_progress: "Start work",
  resolved: "Resolve",
  false_positive: "False positive",
  suppressed: "Suppress",
};

export interface AlertAction {
  to: AlertStatus;
  label: string;
  confirm: boolean;
}

export function alertActions(status: AlertStatus, ctx: WorkflowCtx): AlertAction[] {
  if (!ctx.can("alerts:write")) return [];
  return (ALERT_TRANSITIONS[status] ?? []).map((to) => ({
    to,
    label: ALERT_LABELS[to],
    confirm: to === "false_positive" || to === "suppressed",
  }));
}

/** API.md "State machine" table (matches exposure/workflow.py:36-44). */
export const EXPOSURE_TRANSITIONS: Record<ExposureStatus, ExposureStatus[]> = {
  new: ["triaged", "false_positive"],
  triaged: ["reset_requested", "accepted_risk", "false_positive"],
  reset_requested: ["reset_completed", "triaged"],
  reset_completed: ["closed"],
  accepted_risk: ["triaged", "closed"],
  false_positive: ["triaged"],
  closed: [],
};

export type ExposureActionKind = "transition" | "reset" | "reset_complete";

export interface ExposureAction {
  kind: ExposureActionKind;
  to: ExposureStatus;
  label: string;
  confirm: boolean;
  /** accepted_risk requires `accepted_until` (timezone-aware, ≤ 365 days ahead). */
  needsAcceptedUntil?: boolean;
}

const EXPOSURE_LABELS: Record<ExposureStatus, string> = {
  new: "Back to new",
  triaged: "Triage",
  reset_requested: "Request password reset",
  reset_completed: "Mark reset completed",
  closed: "Close",
  false_positive: "False positive",
  accepted_risk: "Accept risk",
};

/**
 * Workflow buttons for an exposure. `reset_requested` is only reachable through POST /reset (the transition
 * endpoint answers 409 use_reset) and `reset_completed` through POST /reset/complete.
 */
export function exposureActions(status: ExposureStatus, ctx: WorkflowCtx): ExposureAction[] {
  const out: ExposureAction[] = [];
  for (const to of EXPOSURE_TRANSITIONS[status] ?? []) {
    if (to === "reset_requested") {
      if (ctx.can("exposures:reset")) out.push({ kind: "reset", to, label: EXPOSURE_LABELS[to], confirm: false });
      continue;
    }
    if (!ctx.can("exposures:workflow")) continue;
    if (to === "reset_completed") {
      out.push({ kind: "reset_complete", to, label: EXPOSURE_LABELS[to], confirm: false });
      continue;
    }
    if (to === "accepted_risk" && !ctx.can("exposures:accept_risk")) continue;
    if (status === "false_positive" && !ctx.isAdmin) continue;
    if (status === "false_positive" && to === "triaged") {
      out.push({ kind: "transition", to, label: "Reopen (triage)", confirm: false });
      continue;
    }
    out.push({
      kind: "transition",
      to,
      label: status === "reset_requested" && to === "triaged" ? "Cancel reset (back to triaged)" : EXPOSURE_LABELS[to],
      confirm: to === "false_positive" || to === "closed",
      ...(to === "accepted_risk" ? { needsAcceptedUntil: true } : {}),
    });
  }
  return out;
}
