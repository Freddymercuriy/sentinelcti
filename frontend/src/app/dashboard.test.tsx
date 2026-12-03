import { render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { createApiClient } from "@/lib/api";
import { AuthProvider } from "@/lib/auth";
import type { Me, Permission } from "@/lib/permissions";
import type { AlertSummary, DashboardSummary, RegionalIncident, Timeseries, VulnSummary } from "@/lib/types";
import DashboardPage from "./page";

const me = (permissions: Permission[]): Me => ({
  user: { id: "u1", kind: "user", display_name: "Example Analyst", email: null },
  roles: ["analyst"],
  permissions,
  csrf_token: "csrf-1",
  session_expires_at: null,
  idle_timeout_seconds: null,
});
const ALL: Permission[] = ["dashboard:read", "alerts:read", "vulns:read", "regional:read"];

const summary: DashboardSummary = {
  alerts: { open_by_severity: { critical: 3, high: 5, medium: 4, low: 8, info: 0 }, new_24h: 7 },
  iocs: { active: 1690, new_24h: 31, by_type: {} as DashboardSummary["iocs"]["by_type"] },
  vulns: { kev_total: 15, kev_added_7d: 3, open_matches: 12, critical_open_matches: 7 },
  exposures: { open: 22, new_7d: 24 },
  feeds: [
    { key: "nvd", name: "NIST NVD", status: "ok", last_success_at: "2026-12-04T09:00:00+00:00" },
    { key: "otx", name: "AlienVault OTX", status: "failing", last_success_at: "2026-12-04T06:00:00+00:00" },
    { key: "misp", name: "MISP", status: "missing_key", last_success_at: null },
  ] as DashboardSummary["feeds"],
  generated_at: new Date().toISOString(),
};
const alert = (id: string, severity: AlertSummary["severity"], risk: number, title: string): AlertSummary => ({
  id,
  title,
  severity,
  risk_score: risk,
  status: "new",
  event_type: "vuln.asset_match",
  rule: null,
  asset: { id: "as-1", value: "vpn.example.com", criticality: 5 },
  attack_techniques: [],
  tags: [],
  occurrences: 1,
  first_seen_at: "2026-12-04T08:00:00+00:00",
  last_seen_at: "2026-12-04T09:00:00+00:00",
  assignee: null,
  created_at: "2026-12-04T08:00:00+00:00",
});
const vuln = (cve: string, matches: number, ransomware: string | null): VulnSummary => ({
  cve_id: cve,
  description: `${cve} example description`,
  cvss_score: 9.8,
  cvss_severity: "critical",
  cvss_version: "3.1",
  kev: true,
  kev_date_added: "2026-12-01",
  kev_due_date: "2026-12-22",
  kev_ransomware: ransomware,
  published: null,
  last_modified: null,
  open_matches: matches,
});
const incident: RegionalIncident = {
  id: "inc-1",
  title: "Example logistics firm listed on a leak site",
  category: "ransomware",
  severity: "high",
  countries: ["KZ"],
  sectors: [],
  actors: [],
  cves: [],
  is_claim: true,
  global_critical: false,
  confidence: 0.6,
  source_count: 2,
  independent_source_count: 1,
  review_status: "unreviewed",
  victim_disclosure: "sector_only",
  summary_uz: null,
  summary_source: null,
  first_seen_at: "2026-12-04T08:00:00+00:00",
  last_seen_at: "2026-12-04T09:00:00+00:00",
  telegram: false,
};
const series = (metric: Timeseries["metric"]): Timeseries => ({
  metric,
  days: 14,
  points: Array.from({ length: 14 }, (_, i) => ({ date: `2026-11-${String(i + 1).padStart(2, "0")}`, total: i < 7 ? 1 : 2, breakdown: { critical: i < 7 ? 1 : 2 } })),
});

function setup(who: Me, overrides: Record<string, unknown> = {}) {
  const fetchImpl = vi.fn(async (url: RequestInfo | URL) => {
    const u = new URL(String(url), "http://web.example");
    const path = u.pathname.replace("/api/v1", "");
    const routes: Record<string, unknown> = {
      "/dashboard/summary": summary,
      "/dashboard/timeseries": series((u.searchParams.get("metric") ?? "alerts") as Timeseries["metric"]),
      "/alerts": { items: [alert("a1", "high", 70, "High one"), alert("a2", "critical", 80, "Critical lower risk"), alert("a3", "critical", 100, "Critical top risk")], next_cursor: null },
      "/vulnerabilities": { items: [vuln("CVE-2024-0001", 0, null), vuln("CVE-2024-3400", 2, "Known")], next_cursor: null },
      "/regional/incidents": { items: [incident], next_cursor: null },
      ...overrides,
    };
    const body = routes[path];
    if (body instanceof Response) return body.clone();
    return body === undefined
      ? new Response(JSON.stringify({ error: { code: "not_found", message: path } }), { status: 404, headers: { "content-type": "application/json" } })
      : new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
  });
  const client = createApiClient({ fetch: fetchImpl as unknown as typeof fetch, redirect: vi.fn(), currentPath: () => "/" });
  render(
    <AuthProvider client={client} initialMe={who}>
      <DashboardPage />
    </AuthProvider>,
  );
  return fetchImpl;
}
const paths = (fetchImpl: ReturnType<typeof vi.fn>) => fetchImpl.mock.calls.map(([u]) => new URL(String(u), "http://web.example"));
const card = (name: string) => screen.getByRole("region", { name });

describe("dashboard", () => {
  it("is gated by dashboard:read", () => {
    const fetchImpl = setup(me(["alerts:read"]));
    expect(screen.getByText("Not permitted")).toBeInTheDocument();
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("shows the KPI tiles with links, trends and the open-alert breakdown", async () => {
    setup(me(ALL));
    const open = await screen.findByRole("img", { name: "Open alerts by severity: 3 critical, 5 high, 4 medium, 8 low, 0 info" });
    expect(open).toBeInTheDocument();
    expect(screen.getByText("20")).toBeInTheDocument(); // 3 + 5 + 4 + 8 open alerts
    expect(screen.getByRole("link", { name: /Open critical alerts|3\s*critical/i })).toHaveAttribute("href", "/alerts?severity=critical");
    const tile = (label: string) => screen.getByText(label).closest("a")!;
    expect(tile("New alerts, 24 h")).toHaveAttribute("href", "/alerts");
    expect(tile("New alerts, 24 h")).toHaveTextContent("7");
    await waitFor(() => expect(tile("New alerts, 24 h")).toHaveTextContent("+100% vs prior 7 days"));
    expect(tile("Active IOCs")).toHaveTextContent("1,690");
    expect(tile("Active IOCs")).toHaveTextContent("+31 in 24 h");
    expect(tile("KEV added, 7 days")).toHaveAttribute("href", "/vulnerabilities?kev=true");
    expect(tile("Vulnerable assets")).toHaveTextContent("7 critical · open matches");
    expect(tile("Vulnerable assets")).toHaveAttribute("href", "/vulnerabilities?matched=true");
    expect(tile("Open exposures")).toHaveTextContent("+24 in 7 days");
    expect(tile("Feeds healthy")).toHaveTextContent("1 / 3");
    expect(tile("Feeds healthy")).toHaveTextContent("2 need attention");
    expect(tile("Feeds healthy")).toHaveAttribute("href", "/feeds");
  });

  it("ranks the alerts that need attention by severity, then risk", async () => {
    const fetchImpl = setup(me(ALL));
    const top = card("Top open alerts");
    await within(top).findByText("Critical top risk");
    expect(within(top).getAllByRole("listitem").map((li) => within(li).getAllByRole("link")[0]!.textContent)).toEqual(["Critical top risk", "Critical lower risk", "High one"]);
    expect(within(top).getByRole("link", { name: "Critical top risk" })).toHaveAttribute("href", "/alerts?open=a3");
    const q = paths(fetchImpl).find((u) => u.pathname.endsWith("/alerts"))!;
    expect(q.searchParams.getAll("severity")).toEqual(["critical", "high"]);
    expect(q.searchParams.getAll("status")).toEqual(["new", "acknowledged", "in_progress"]);
  });

  it("lists exploited vulnerabilities with affected assets first, feed health with failures first, and regional incidents", async () => {
    setup(me(ALL));
    const kev = card("Exploited vulnerabilities (KEV)");
    await within(kev).findByText("CVE-2024-3400");
    const rows = within(kev).getAllByRole("listitem");
    expect(within(rows[0]!).getByRole("link", { name: "CVE-2024-3400" })).toHaveAttribute("href", "/vulnerabilities?cve=CVE-2024-3400");
    expect(within(rows[0]!).getByText("2 assets affected")).toBeInTheDocument();
    expect(within(rows[0]!).getByText("Ransomware")).toBeInTheDocument();
    expect(within(rows[1]!).queryByText(/affected/)).toBeNull();

    const feeds = card("Feed health");
    expect(within(feeds).getByText("2 need attention")).toBeInTheDocument();
    expect(within(feeds).getAllByRole("listitem").map((li) => li.textContent)).toEqual([expect.stringContaining("AlienVault OTX"), expect.stringContaining("MISP"), expect.stringContaining("NIST NVD")]);
    expect(within(feeds).getByText("failing")).toBeInTheDocument();

    const regional = card("Regional incidents");
    expect(await within(regional).findByRole("link", { name: incident.title })).toHaveAttribute("href", "/regional/incidents/inc-1");
    expect(within(regional).getByText("2 sources")).toBeInTheDocument();
    expect(within(regional).getByText("unreviewed")).toBeInTheDocument();
  });

  it("asks only for what the role may read", async () => {
    const fetchImpl = setup(me(["dashboard:read"]));
    await screen.findByText("Feed health");
    expect(screen.queryByText("Needs attention")).toBeNull();
    expect(screen.queryByText("Exploited vulnerabilities (KEV)")).toBeNull();
    expect(screen.queryByText("Regional incidents")).toBeNull();
    const asked = paths(fetchImpl).map((u) => u.pathname.replace("/api/v1", ""));
    expect(new Set(asked)).toEqual(new Set(["/dashboard/summary", "/dashboard/timeseries"]));
  });

  it("keeps the rest of the page when one block fails or is empty", async () => {
    setup(me(ALL), {
      "/alerts": { items: [], next_cursor: null },
      "/vulnerabilities": new Response(JSON.stringify({ error: { code: "internal_error", message: "Internal server error", request_id: "9f2c" } }), { status: 500, headers: { "content-type": "application/json" } }),
      "/regional/incidents": { items: [], next_cursor: null },
    });
    expect(await screen.findByText("No open critical or high alerts")).toBeInTheDocument();
    expect(await within(card("Exploited vulnerabilities (KEV)")).findByText("Request failed")).toBeInTheDocument();
    expect(within(card("Exploited vulnerabilities (KEV)")).getByRole("button", { name: "Retry" })).toBeInTheDocument();
    const regional = card("Regional incidents");
    expect(await within(regional).findByText("No regional incidents yet")).toBeInTheDocument();
    expect(within(regional).getByRole("link", { name: "Regional sources" })).toHaveAttribute("href", "/regional/sources");
    expect(screen.getByText("Feeds healthy")).toBeInTheDocument();
  });

  it("gives every chart a text alternative", async () => {
    setup(me(ALL));
    // each chart is a figure: the drawing is hidden from assistive technology and a captioned table carries the numbers
    const table = await screen.findByRole("table", { name: "Alerts per day by severity, last 14 days" });
    expect((table as HTMLTableElement).caption).toHaveTextContent("Alerts per day by severity, last 14 days");
    expect(within(table).getAllByRole("row")).toHaveLength(15);
    expect(within(table).getAllByRole("columnheader").map((h) => h.textContent)).toEqual(["Date", "info", "low", "medium", "high", "critical"]);
    expect(table.closest("figure")!.querySelector("[aria-hidden]")).not.toBeNull();
    expect(within(table.closest("figure") as HTMLElement).getByRole("list", { name: "Legend" })).toHaveTextContent("critical");
    for (const text of ["Indicators ingested per day by type, last 14 days", "KEV entries added per day, last 14 days", "Exposures detected per day by severity, last 14 days"]) {
      expect(screen.getByText(text).closest("table")).not.toBeNull();
    }
  });
});
