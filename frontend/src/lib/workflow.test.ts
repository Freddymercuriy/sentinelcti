import { describe, expect, it } from "vitest";
import type { Permission } from "./permissions";
import { ALERT_TRANSITIONS, EXPOSURE_TRANSITIONS, alertActions, exposureActions } from "./workflow";

const ANALYST: Permission[] = ["alerts:read", "alerts:write", "exposures:read", "exposures:workflow", "exposures:reset"];
const ADMIN: Permission[] = [...ANALYST, "exposures:accept_risk", "exposures:reset_bulk"];
const VIEWER: Permission[] = ["alerts:read", "exposures:read"];

const ctx = (perms: Permission[], isAdmin = false) => ({ can: (p: Permission) => perms.includes(p), isAdmin });
const targets = (actions: { to: string }[]) => actions.map((a) => a.to);

describe("alert state machine (backend alerting/lifecycle.py)", () => {
  it("encodes the transition table", () => {
    expect(ALERT_TRANSITIONS.new).toEqual(["acknowledged", "in_progress", "resolved", "false_positive", "suppressed"]);
    expect(ALERT_TRANSITIONS.acknowledged).toEqual(["in_progress", "resolved", "false_positive", "suppressed"]);
    expect(ALERT_TRANSITIONS.in_progress).toEqual(["resolved", "false_positive", "suppressed"]);
    for (const closed of ["resolved", "false_positive", "suppressed"] as const) expect(ALERT_TRANSITIONS[closed]).toEqual(["new"]);
  });

  it("offers the allowed moves to a writer, with reopen labelled", () => {
    expect(targets(alertActions("acknowledged", ctx(ANALYST)))).toEqual(["in_progress", "resolved", "false_positive", "suppressed"]);
    const reopen = alertActions("resolved", ctx(ANALYST));
    expect(reopen).toEqual([expect.objectContaining({ to: "new", label: "Reopen" })]);
  });

  it("offers nothing without alerts:write", () => {
    expect(alertActions("new", ctx(VIEWER))).toEqual([]);
  });

  it("never offers a move to the same status", () => {
    for (const [from, tos] of Object.entries(ALERT_TRANSITIONS)) expect(tos).not.toContain(from);
  });
});

describe("exposure state machine (API.md + exposure/workflow.py)", () => {
  it("encodes the API.md table", () => {
    expect(EXPOSURE_TRANSITIONS).toEqual({
      new: ["triaged", "false_positive"],
      triaged: ["reset_requested", "accepted_risk", "false_positive"],
      reset_requested: ["reset_completed", "triaged"],
      reset_completed: ["closed"],
      accepted_risk: ["triaged", "closed"],
      false_positive: ["triaged"],
      closed: [],
    });
  });

  it("new → triage or false positive for an analyst", () => {
    const a = exposureActions("new", ctx(ANALYST));
    expect(a.map((x) => [x.kind, x.to])).toEqual([
      ["transition", "triaged"],
      ["transition", "false_positive"],
    ]);
  });

  it("triaged: reset uses the reset endpoint; accept risk needs accept_risk and an expiry", () => {
    const analyst = exposureActions("triaged", ctx(ANALYST));
    expect(analyst.map((x) => [x.kind, x.to])).toEqual([
      ["reset", "reset_requested"],
      ["transition", "false_positive"],
    ]);
    const admin = exposureActions("triaged", ctx(ADMIN, true));
    const accept = admin.find((x) => x.to === "accepted_risk");
    expect(accept).toMatchObject({ kind: "transition", needsAcceptedUntil: true });
  });

  it("reset_requested: complete via the reset/complete endpoint, or back to triaged", () => {
    const a = exposureActions("reset_requested", ctx(ANALYST));
    expect(a.map((x) => [x.kind, x.to])).toEqual([
      ["reset_complete", "reset_completed"],
      ["transition", "triaged"],
    ]);
  });

  it("reset needs exposures:reset even with workflow permission", () => {
    const perms: Permission[] = ["exposures:read", "exposures:workflow"];
    expect(exposureActions("triaged", ctx(perms)).some((x) => x.kind === "reset")).toBe(false);
  });

  it("leaving false_positive is admin-only (role check in the backend)", () => {
    expect(exposureActions("false_positive", ctx(ANALYST, false))).toEqual([]);
    expect(targets(exposureActions("false_positive", ctx(ADMIN, true)))).toEqual(["triaged"]);
  });

  it("closed is terminal; viewers get nothing anywhere", () => {
    expect(exposureActions("closed", ctx(ADMIN, true))).toEqual([]);
    for (const s of Object.keys(EXPOSURE_TRANSITIONS)) {
      expect(exposureActions(s as keyof typeof EXPOSURE_TRANSITIONS, ctx(VIEWER))).toEqual([]);
    }
  });

  it("marks destructive moves for confirmation", () => {
    const fp = exposureActions("new", ctx(ANALYST)).find((x) => x.to === "false_positive");
    expect(fp?.confirm).toBe(true);
    const close = exposureActions("reset_completed", ctx(ANALYST)).find((x) => x.to === "closed");
    expect(close?.confirm).toBe(true);
  });
});
