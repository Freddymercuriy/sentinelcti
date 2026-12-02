import cronstrue from "cronstrue";

export type CronPreview = { ok: true; text: string } | { ok: false; error: string };

/** Preview + client-side check mirroring reports/schedule.py: 5 fields, at most hourly. */
export function describeCron(expr: string): CronPreview {
  const e = expr.trim();
  if (!e) return { ok: true, text: "No schedule: generate on demand" };
  const parts = e.split(/\s+/);
  if (parts.length !== 5) return { ok: false, error: "Use 5 fields: minute hour day-of-month month day-of-week" };
  if (!/^\d{1,2}$/.test(parts[0] ?? "")) return { ok: false, error: "Schedules more frequent than hourly are not allowed: use a single minute value" };
  try {
    return { ok: true, text: cronstrue.toString(e, { use24HourTimeFormat: true, verbose: false }) };
  } catch (err) {
    return { ok: false, error: typeof err === "string" ? err : "Invalid cron expression" };
  }
}
