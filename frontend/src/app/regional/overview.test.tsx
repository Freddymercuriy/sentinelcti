import { render, screen, within } from "@testing-library/react";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";
import { NAV, activeHref } from "@/components/layout/nav";
import { ConfirmProvider, ToastProvider } from "@/components/ui/Overlay";
import { createApiClient } from "@/lib/api";
import { AuthProvider } from "@/lib/auth";
import { can, type Me, type Permission } from "@/lib/permissions";
import type { RegionalOverview, RegionalOverviewWindow, RegionalPipeline, RegionalSource } from "@/lib/types";
import RegionalOverviewPage from "./overview/page";

const me = (role: string, permissions: Permission[]): Me => ({
  user: { id: "u1", kind: "user", display_name: `Example ${role}`, email: null },
  roles: [role],
  permissions,
  csrf_token: "csrf-1",
  session_expires_at: null,
  idle_timeout_seconds: null,
});
const viewer = me("viewer", ["regional:read"]);
const admin = me("admin", ["regional:read", "regional:review", "regional:dictionary", "regional:configure"]);

const zeros = (keys: readonly string[]) => Object.fromEntries(keys.map((k) => [k, 0]));
const CATEGORIES = ["ransomware", "data_leak", "phishing_fraud", "ddos_hacktivism", "defacement", "apt_espionage", "malware_campaign", "vulnerability", "access_sale", "other"];
const window = (days: number, patch: Partial<RegionalOverviewWindow> = {}): RegionalOverviewWindow => ({
  days,
  since: "2026-11-26T08:00:00+00:00",
  total: 0,
  without_country: 0,
  by_country: zeros(["UZ", "KZ", "KG", "TJ", "TM"]),
  by_category: zeros(CATEGORIES),
  by_severity: zeros(["info", "low", "medium", "high", "critical"]),
  ...patch,
});
const OFF: RegionalPipeline = {
  llm_enabled: false,
  media_enabled: false,
  vision_enabled: false,
  publishing_enabled: false,
  telegram_sources_enabled: 0,
  onion_sources_enabled: 0,
};
const overview = (windows: RegionalOverviewWindow[], pipeline: RegionalPipeline = OFF): RegionalOverview => ({
  generated_at: "2026-12-03T08:00:00+00:00",
  windows,
  pipeline,
});
const busy = overview([
  window(7, {
    total: 3,
    without_country: 1,
    by_country: { UZ: 2, KZ: 1, KG: 0, TJ: 0, TM: 0 },
    by_category: { ...zeros(CATEGORIES), ransomware: 1, phishing_fraud: 1, vulnerability: 1 },
    by_severity: { info: 0, low: 0, medium: 0, high: 1, critical: 2 },
  }),
  window(30, {
    total: 5,
    without_country: 1,
    by_country: { UZ: 3, KZ: 1, KG: 0, TJ: 1, TM: 0 },
    by_category: { ...zeros(CATEGORIES), ransomware: 2, phishing_fraud: 1, vulnerability: 1, defacement: 1 },
    by_severity: { info: 0, low: 1, medium: 1, high: 1, critical: 2 },
  }),
]);
const source = (key: string, patch: Partial<RegionalSource> = {}): RegionalSource => ({
  key,
  name: `Example ${key}`,
  connector: "rss",
  connector_available: true,
  enabled: true,
  status: "ok",
  reliability: "B",
  interval_seconds: 3600,
  config: {},
  lawful_basis: "legitimate_interests",
  purpose: "Network and information security",
  lia_ref: "LIA-SENTINEL-001",
  last_run_at: "2026-12-03T07:00:00+00:00",
  last_success_at: "2026-12-03T07:00:00+00:00",
  consecutive_failures: 0,
  profile: null,
  last_run: null,
  connection: "online",
  connection_error: null,
  ...patch,
});
const SOURCES = [
  source("example_cert_rss"),
  source("example_news_html", { connector: "html", status: "failing", consecutive_failures: 4, last_success_at: "2026-12-01T07:00:00+00:00" }),
  source("example_leak_monitor", { connector: "ransomwarelive", status: "missing_key", last_success_at: null }),
  source("example_off_rss", { enabled: false, status: "disabled" }),
];

function jsonRes(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

function setup(user: Me, routes: Record<string, unknown>) {
  const fetchImpl = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
    const path = (String(url).split("?")[0] ?? "").replace("/api/v1", "");
    const key = `${init?.method ?? "GET"} ${path}`;
    return key in routes ? jsonRes(routes[key]) : jsonRes({ error: { code: "not_found", message: key } }, 404);
  });
  const client = createApiClient({ fetch: fetchImpl as unknown as typeof fetch, redirect: vi.fn(), currentPath: () => "/" });
  const wrap = (ui: ReactNode) =>
    render(
      <AuthProvider client={client} initialMe={user}>
        <ToastProvider>
          <ConfirmProvider>{ui}</ConfirmProvider>
        </ToastProvider>
      </AuthProvider>,
    );
  return { fetchImpl, wrap };
}

const cells = (table: HTMLElement, rowName: string | RegExp) =>
  within(within(table).getByRole("row", { name: rowName })).getAllByRole("cell").map((c) => c.textContent);

describe("regional overview", () => {
  it("is the first regional nav entry, for regional:read", () => {
    const regional = NAV.find((g) => g.label === "Regional")!;
    expect(regional.items[0]).toMatchObject({ href: "/regional/overview", label: "Regional overview", perm: "regional:read" });
    expect(regional.items.filter((i) => can(viewer, i.perm)).map((i) => i.href)).toContain("/regional/overview");
    expect(activeHref("/regional/overview")).toBe("/regional/overview");
    expect(activeHref("/regional")).toBe("/regional");
  });

  it("shows incident counts per country, category and severity for 7 and 30 days", async () => {
    const { wrap } = setup(viewer, { "GET /regional/overview": busy, "GET /regional/sources": SOURCES });
    wrap(<RegionalOverviewPage />);
    const countries = await screen.findByRole("table", { name: "Incidents by country" });
    expect(cells(countries, /^UZ/)).toEqual(["UZ", "2", "3"]);
    expect(cells(countries, /^TJ/)).toEqual(["TJ", "0", "1"]);
    expect(cells(countries, /No country/)).toEqual(["No country (global)", "1", "1"]);
    const categories = screen.getByRole("table", { name: "Incidents by category" });
    expect(cells(categories, /^ransomware/)).toEqual(["ransomware", "1", "2"]);
    expect(cells(categories, /^defacement/)).toEqual(["defacement", "0", "1"]);
    const severities = screen.getByRole("table", { name: "Incidents by severity" });
    expect(cells(severities, /^critical/)).toEqual(["critical", "2", "2"]);
    expect(within(severities).getAllByRole("row").slice(1).map((r) => r.textContent?.split(/\d/)[0])).toEqual(["critical", "high", "medium", "low", "info"]);
    expect(screen.getByText("Incidents · 7 days").nextSibling?.textContent).toBe("3");
    expect(screen.getByText("Incidents · 30 days").nextSibling?.textContent).toBe("5");
  });

  it("summarises source health and lists the sources that need attention", async () => {
    const { wrap } = setup(viewer, { "GET /regional/overview": busy, "GET /regional/sources": SOURCES });
    wrap(<RegionalOverviewPage />);
    const health = await screen.findByRole("region", { name: "Source health" });
    expect(await within(health).findByText("Example example_news_html")).toBeInTheDocument();
    expect(within(health).getByText("Example example_leak_monitor")).toBeInTheDocument();
    expect(within(health).queryByText("Example example_cert_rss")).not.toBeInTheDocument();
    expect(within(health).getByText(/^4 failures in a row · last success/)).toBeInTheDocument();
    expect(within(health).getByText(/^API key missing · last success never/)).toBeInTheDocument();
    expect(screen.getByText("Enabled sources").nextSibling?.textContent).toBe("3 / 4");
    expect(screen.getByText("Need attention").nextSibling?.textContent).toBe("2");
    expect(within(health).getByRole("link", { name: "Manage sources" })).toHaveAttribute("href", "/regional/sources");
  });

  it("shows every pipeline switch as off on a fresh install", async () => {
    const { wrap } = setup(viewer, { "GET /regional/overview": overview([window(7), window(30)]), "GET /regional/sources": [] });
    wrap(<RegionalOverviewPage />);
    const pipeline = await screen.findByRole("table", { name: "Pipeline" });
    for (const name of ["Local LLM", "Image analysis", "Publishing", "Telegram reading", "Onion listings"]) {
      expect(cells(pipeline, new RegExp(`^${name}`))[1]).toBe("off");
    }
    expect(screen.queryByRole("link", { name: "Open regional settings" })).not.toBeInTheDocument();
    expect(screen.getByText("No incidents in the last 30 days")).toBeInTheDocument();
    expect(screen.getByText("No regional sources yet")).toBeInTheDocument();
  });

  it("shows the switches that are on, with the counts behind Telegram and onion", async () => {
    const on: RegionalPipeline = { llm_enabled: true, media_enabled: true, vision_enabled: false, publishing_enabled: true, telegram_sources_enabled: 2, onion_sources_enabled: 1 };
    const { wrap } = setup(admin, { "GET /regional/overview": overview([window(7), window(30)], on), "GET /regional/sources": SOURCES });
    wrap(<RegionalOverviewPage />);
    const pipeline = await screen.findByRole("table", { name: "Pipeline" });
    expect(cells(pipeline, /^Local LLM/)[1]).toBe("on");
    expect(cells(pipeline, /^Image analysis/)).toEqual(["Image analysis", "on", "Vision step off"]);
    expect(cells(pipeline, /^Telegram reading/)).toEqual(["Telegram reading", "on", "2 enabled Telegram sources"]);
    expect(cells(pipeline, /^Onion listings/)).toEqual(["Onion listings", "on", "1 enabled onion source"]);
    expect(screen.getByRole("link", { name: "Open regional settings" })).toHaveAttribute("href", "/regional/settings");
  });

  it("asks for regional:read and fetches nothing without it", () => {
    const { fetchImpl, wrap } = setup(me("other", ["alerts:read"]), {});
    wrap(<RegionalOverviewPage />);
    expect(screen.getByText("Not permitted")).toBeInTheDocument();
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  it("shows an error with a retry when the overview fails", async () => {
    const { wrap } = setup(viewer, { "GET /regional/sources": SOURCES });
    wrap(<RegionalOverviewPage />);
    expect(await screen.findByRole("button", { name: /retry/i })).toBeInTheDocument();
  });
});
