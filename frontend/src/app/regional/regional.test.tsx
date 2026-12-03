import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";
import { NAV, activeHref } from "@/components/layout/nav";
import { TermForm } from "@/components/regional/TermForm";
import { ConfirmProvider, ToastProvider } from "@/components/ui/Overlay";
import { createApiClient } from "@/lib/api";
import { AuthProvider } from "@/lib/auth";
import { can, type Me, type Permission } from "@/lib/permissions";
import type {
  RegionalCandidate,
  RegionalIncident,
  RegionalIncidentDetail,
  RegionalItem,
  RegionalLlmStatus,
  RegionalSettings,
  RegionalSource,
  RegionalTelegramStatus,
} from "@/lib/types";
import RegionalIncidentPage from "./incidents/[id]/page";
import RegionalItemsPage from "./items/page";
import RegionalIncidentsPage from "./page";
import RegionalSettingsPage from "./settings/page";
import RegionalSourcesPage from "./sources/page";

const nav = vi.hoisted(() => ({ search: "" }));
vi.mock("next/navigation", () => ({ useParams: () => ({ id: "inc-1" }), useSearchParams: () => new URLSearchParams(nav.search) }));

const READ: Permission[] = ["regional:read"];
const me = (role: string, permissions: Permission[]): Me => ({
  user: { id: "u1", kind: "user", display_name: `Example ${role}`, email: null },
  roles: [role],
  permissions,
  csrf_token: "csrf-1",
  session_expires_at: null,
  idle_timeout_seconds: null,
});
const viewer = me("viewer", READ);
const analyst = me("analyst", [...READ, "regional:review", "regional:dictionary"]);
const admin = me("admin", [...READ, "regional:review", "regional:dictionary", "regional:configure"]);

const candidate: RegionalCandidate = {
  id: "c1",
  key: "example_cert_rss",
  name: "Example CERT",
  url: "https://cert.example/feed/",
  connector: "rss",
  source_type: "cert",
  country_focus: ["UZ"],
  language: "uz",
  suggested_reliability: "A",
  evidence_url: null,
  rationale: null,
  status: "proposed",
  decided_by: null,
  decided_at: null,
  decision_note: null,
  source_key: null,
};
const settings: RegionalSettings = {
  publication_policy_by_reliability: { A: "auto", B: "auto", C: "auto_labeled", D: "auto_labeled", E: "review", F: "review" },
  thresholds: { immediate_min_severity: "high", region_min_score: 40, region_borderline_score: 20 },
  digest: { time: "09:00", timezone: "Asia/Tashkent", enabled: true },
  global_critical_enabled: true,
  llm: { enabled: false, telegram_content_allowed: false, daily_budget_usd: 0, telegram_legal_ref: null, provider: "ollama", model: null, max_daily_calls: 500 },
  publishing: { enabled: false, enabled_at: null, auto_llm_summary: false },
  media: { enabled: false, vision_enabled: false },
  updated_by: null,
  updated_at: "2026-12-02T09:00:00+00:00",
};
const llmStatus: RegionalLlmStatus = {
  enabled: true,
  provider: "ollama",
  model: "example-model:7b",
  configured: true,
  reachable: true,
  model_present: false,
  version: "0.0.0-example",
  error: "model_missing",
  today: { calls: 500, prompt_tokens: 51234, output_tokens: 8120, errors: 3, cache_hits: 9 },
  max_daily_calls: 500,
  cap_reached: true,
  telegram_content_allowed: false,
};
const incident: RegionalIncident = {
  id: "inc-1",
  title: "Ransomware group claims data theft from a logistics company",
  category: "ransomware",
  severity: "critical",
  countries: ["KZ"],
  sectors: ["transport"],
  actors: ["Example Locker"],
  cves: ["CVE-2025-0282", "CVE-2026-99999"],
  is_claim: true,
  global_critical: false,
  confidence: 0.6,
  source_count: 2,
  independent_source_count: 1,
  review_status: "unreviewed",
  victim_disclosure: "sector_only",
  summary_uz: "Ransomware guruhi logistika kompaniyasidan ma'lumot o'g'irlanganini da'vo qilmoqda.",
  summary_source: "llm",
  first_seen_at: "2026-12-01T08:00:00+00:00",
  last_seen_at: "2026-12-02T08:00:00+00:00",
  telegram: false,
};
const globalIncident: RegionalIncident = {
  ...incident,
  id: "inc-2",
  title: "CISA KEV: example appliance buffer overflow",
  category: "vulnerability",
  countries: [],
  is_claim: false,
  global_critical: true,
  confidence: 0.9,
  source_count: 1,
};
const detail: RegionalIncidentDetail = {
  ...incident,
  iocs: [{ type: "domain", value: "leak-blog.example.net" }],
  mentions: ["@example_handle"],
  confidence_breakdown: [{ family: "leakwatch.example", source_key: "example_leaksite_monitor", reliability: "D", p: 0.4 }],
  cve_links: [
    { cve_id: "CVE-2025-0282", known: true, kev: true },
    { cve_id: "CVE-2026-99999", known: false, kev: false },
  ],
  claimed_victim: "[ORG] Example Logistics",
  review_note: null,
  reviewed_by: null,
  reviewed_at: null,
  items: [
    {
      id: "item-1",
      source_key: "example_leaksite_monitor",
      title: "Example Locker lists a new victim",
      snippet: "The post names [ORG] and gives a contact [EMAIL].",
      canonical_url: "https://leakwatch.example/posts/1",
      language: "en",
      published_at: null,
      fetched_at: "2026-12-02T08:00:00+00:00",
      status: "needs_review",
      countries: ["KZ"],
      category: "ransomware",
      severity: "critical",
      is_claim: true,
      classifier: "llm:example-model:7b",
      contains_personal_data: true,
      connector: "ransomwarelive",
      has_media: false,
      media: [],
    },
  ],
  sources: [
    { key: "example_leaksite_monitor", name: "Example Leak-Site Monitor", connector: "ransomwarelive", reliability: "D", source_type: "aggregator", source_family: "leakwatch.example", publication_policy: "review" },
  ],
};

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

function bodiesOf(fetchImpl: ReturnType<typeof vi.fn>, method: string, path: string) {
  return fetchImpl.mock.calls
    .filter(([u, i]) => String(u).includes(path) && (i as RequestInit | undefined)?.method === method)
    .map(([, i]) => JSON.parse(String((i as RequestInit).body)));
}

function bodyOf(fetchImpl: ReturnType<typeof vi.fn>, method: string, path: string) {
  const call = fetchImpl.mock.calls.find(([u, i]) => String(u).includes(path) && (i as RequestInit | undefined)?.method === method);
  return call ? JSON.parse(String((call[1] as RequestInit).body)) : undefined;
}

describe("regional navigation", () => {
  const regional = NAV.find((g) => g.label === "Regional");
  it("is gated by regional:read and keeps settings for admins", () => {
    expect(regional).toBeDefined();
    const visible = (user: Me) => regional!.items.filter((i) => can(user, i.perm)).map((i) => i.href);
    expect(visible(me("other", ["alerts:read"]))).toEqual([]);
    expect(visible(viewer)).toEqual(["/regional/overview", "/regional", "/regional/items", "/regional/publications", "/regional/sources", "/regional/dictionary"]);
    expect(visible(analyst)).toContain("/regional/review");
    expect(visible(admin)).toContain("/regional/settings");
  });

  it("highlights only the most specific entry", () => {
    expect(activeHref("/regional")).toBe("/regional");
    expect(activeHref("/regional/incidents/inc-1")).toBe("/regional");
    expect(activeHref("/regional/sources")).toBe("/regional/sources");
    expect(activeHref("/regional/items")).toBe("/regional/items");
    expect(activeHref("/")).toBe("/");
    expect(activeHref("/alerts")).toBe("/alerts");
  });
});

describe("regional incident feed", () => {
  const incidentUrls = (fetchImpl: ReturnType<typeof vi.fn>) =>
    fetchImpl.mock.calls.map(([u]) => String(u)).filter((u) => u.includes("/regional/incidents"));

  it("renders the incident badges", async () => {
    const { wrap } = setup(viewer, { "GET /regional/incidents": { items: [incident, globalIncident], next_cursor: null } });
    wrap(<RegionalIncidentsPage />);
    const link = await screen.findByRole("link", { name: incident.title });
    expect(link).toHaveAttribute("href", "/regional/incidents/inc-1");
    const [row, globalRow] = screen.getAllByRole("row").slice(1);
    expect(within(row!).getByText("Claim")).toHaveAttribute("title", "Unverified claim by a threat actor");
    expect(within(row!).getByText("60%")).toBeInTheDocument();
    expect(within(row!).getByText("2 (1 independent)")).toBeInTheDocument();
    expect(within(row!).getByText("KZ")).toBeInTheDocument();
    expect(within(row!).getByText("unreviewed")).toBeInTheDocument();
    expect(within(row!).queryByText("Global critical")).not.toBeInTheDocument();
    expect(within(globalRow!).getByText("Global")).toBeInTheDocument();
    expect(within(globalRow!).getByText("Global critical")).toBeInTheDocument();
    expect(within(globalRow!).getByText("90%")).toBeInTheDocument();
    expect(within(globalRow!).queryByText("Claim")).not.toBeInTheDocument();
  });

  it("sends the filters to the backend", async () => {
    const { wrap, fetchImpl } = setup(viewer, { "GET /regional/incidents": { items: [], next_cursor: null } });
    wrap(<RegionalIncidentsPage />);
    expect(await screen.findByText("No incidents yet")).toBeInTheDocument();
    expect(incidentUrls(fetchImpl)[0]).not.toContain("review_status");
    await userEvent.selectOptions(screen.getByLabelText("Country"), "KZ");
    await userEvent.selectOptions(screen.getByLabelText("Category"), "ransomware");
    await userEvent.selectOptions(screen.getByLabelText("Severity"), "critical");
    await userEvent.selectOptions(screen.getByLabelText("Review status"), "irrelevant");
    await userEvent.selectOptions(screen.getByLabelText("Scope"), "true");
    await userEvent.type(screen.getByLabelText("Source key"), "example_leaksite_monitor");
    await userEvent.type(screen.getByLabelText("Search title"), "logistics");
    await waitFor(() => {
      const last = new URL(incidentUrls(fetchImpl).at(-1)!, "http://web.example");
      expect(Object.fromEntries(last.searchParams)).toEqual({
        country: "KZ",
        category: "ransomware",
        severity: "critical",
        review_status: "irrelevant",
        global_critical: "true",
        source: "example_leaksite_monitor",
        q: "logistics",
        limit: "50",
      });
    });
    expect(screen.getByText("No incidents match")).toBeInTheDocument();
  });

  it("takes the title search from the address (command palette) and sorts the loaded rows", async () => {
    nav.search = "q=logistics";
    try {
      const { wrap, fetchImpl } = setup(viewer, { "GET /regional/incidents": { items: [incident, globalIncident], next_cursor: null } });
      wrap(<RegionalIncidentsPage />);
      await screen.findByRole("link", { name: incident.title });
      expect(screen.getByLabelText("Search title")).toHaveValue("logistics");
      expect(new URL(incidentUrls(fetchImpl)[0]!, "http://web.example").searchParams.get("q")).toBe("logistics");
      const titles = () => screen.getAllByRole("row").slice(1).map((r) => within(r).getAllByRole("link")[0]!.textContent);
      const before = titles();
      const header = screen.getByRole("columnheader", { name: /Incident/ });
      await userEvent.click(within(header).getByRole("button"));
      expect(header).toHaveAttribute("aria-sort", "ascending");
      expect(titles()).toEqual([...before].sort((a, b) => a!.localeCompare(b!)));
      await userEvent.click(within(header).getByRole("button"));
      expect(header).toHaveAttribute("aria-sort", "descending");
      expect(titles()).toEqual([...before].sort((a, b) => b!.localeCompare(a!)));
      await userEvent.click(within(header).getByRole("button"));
      expect(header).not.toHaveAttribute("aria-sort", "ascending");
      expect(titles()).toEqual(before);
    } finally {
      nav.search = "";
    }
  });

  it("is gated by regional:read", () => {
    const { wrap, fetchImpl } = setup(me("other", ["alerts:read"]), {});
    wrap(<RegionalIncidentsPage />);
    expect(screen.getByText("Not permitted")).toBeInTheDocument();
    expect(fetchImpl).not.toHaveBeenCalled();
  });
});

describe("regional incident page", () => {
  it("shows the facts without review actions to a viewer", async () => {
    const { wrap } = setup(viewer, { "GET /regional/incidents/inc-1": { ...detail, claimed_victim: null } });
    wrap(<RegionalIncidentPage />);
    expect(await screen.findByRole("heading", { name: incident.title })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Mark relevant" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Mark irrelevant" })).not.toBeInTheDocument();
    expect(screen.queryByText("Claimed victim (masked)")).not.toBeInTheDocument();
    expect(screen.getByText(detail.summary_uz!)).toBeInTheDocument();
    expect(screen.getByTitle("Who wrote this summary")).toHaveTextContent("LLM");
    expect(screen.getByRole("link", { name: "CVE-2025-0282" })).toHaveAttribute("href", "/vulnerabilities?cve=CVE-2025-0282");
    expect(screen.getByRole("link", { name: "CVE-2026-99999" })).toHaveAttribute("href", "/vulnerabilities?cve=CVE-2026-99999");
    expect(screen.getAllByText("not in local catalogue")).toHaveLength(1);
    expect(screen.getByText("leak-blog[.]example[.]net")).toBeInTheDocument();
    expect(screen.getByText("@example_handle")).toBeInTheDocument();
    const breakdown = screen.getByRole("table", { name: "Confidence breakdown" });
    expect(within(breakdown).getByText("leakwatch.example")).toBeInTheDocument();
    expect(within(breakdown).getByText("40%")).toBeInTheDocument();
    const reports = screen.getByRole("table", { name: "Reports" });
    expect(within(reports).getByText("masked")).toBeInTheDocument();
    expect(within(reports).getByText("LLM example-model:7b")).toBeInTheDocument();
    expect(within(screen.getByRole("table", { name: "Sources" })).getByText("Example Leak-Site Monitor")).toBeInTheDocument();
  });

  it("lets an analyst review and replaces the data with the response", async () => {
    const reviewed: RegionalIncidentDetail = {
      ...detail,
      review_status: "irrelevant",
      review_note: "duplicate of an older claim",
      reviewed_at: "2026-12-02T10:00:00+00:00",
    };
    const { wrap, fetchImpl } = setup(analyst, {
      "GET /regional/incidents/inc-1": detail,
      "POST /regional/incidents/inc-1/review": reviewed,
    });
    wrap(<RegionalIncidentPage />);
    expect(await screen.findByText("Claimed victim (masked)")).toBeInTheDocument();
    expect(screen.getByText("[ORG] Example Logistics")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Mark relevant" }));
    await waitFor(() => expect(bodiesOf(fetchImpl, "POST", "/regional/incidents/inc-1/review")).toEqual([{ action: "relevant" }]));
    await userEvent.type(screen.getByLabelText("Review note (optional)"), "  duplicate of an older claim ");
    await userEvent.click(screen.getByRole("button", { name: "Mark irrelevant" }));
    await waitFor(() =>
      expect(bodiesOf(fetchImpl, "POST", "/regional/incidents/inc-1/review")[1]).toEqual({ action: "irrelevant", note: "duplicate of an older claim" }),
    );
    expect(await screen.findByText("duplicate of an older claim")).toBeInTheDocument();
    expect(screen.getAllByText("irrelevant").length).toBeGreaterThan(0);
    expect(screen.getByLabelText("Review note (optional)")).toHaveValue("");
  });

  it("shows a not-found error", async () => {
    const { wrap } = setup(viewer, {});
    wrap(<RegionalIncidentPage />);
    expect(await screen.findByText("Not found")).toBeInTheDocument();
  });
});

describe("regional sources page", () => {
  it("shows no registry actions to a viewer", async () => {
    const { wrap } = setup(viewer, { "GET /regional/sources": [], "GET /regional/candidates": [candidate] });
    wrap(<RegionalSourcesPage />);
    expect(await screen.findByText("No regional sources yet")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "New source" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("tab", { name: "Candidates" }));
    expect(await screen.findByText("Example CERT")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve" })).not.toBeInTheDocument();
  });

  it("requires a legal reference before an admin can approve a candidate", async () => {
    const { wrap, fetchImpl } = setup(admin, {
      "GET /regional/sources": [],
      "GET /regional/candidates": [candidate],
      "POST /regional/candidates/c1/approve": { ...candidate, status: "approved", source_key: "example_cert_rss" },
    });
    wrap(<RegionalSourcesPage />);
    await userEvent.click(await screen.findByRole("tab", { name: "Candidates" }));
    await userEvent.click(await screen.findByRole("button", { name: "Approve" }));
    const dialog = screen.getByRole("dialog");
    const submit = within(dialog).getByRole("button", { name: "Approve" });
    expect(submit).toBeDisabled();
    await userEvent.type(within(dialog).getByLabelText("Legal reference"), "x");
    expect(submit).toBeDisabled();
    await userEvent.type(within(dialog).getByLabelText("Legal reference"), "-LIA-01");
    expect(submit).toBeEnabled();
    await userEvent.click(submit);
    await waitFor(() => expect(bodyOf(fetchImpl, "POST", "/regional/candidates/c1/approve")).toEqual({ legal_ref: "x-LIA-01" }));
  });

  it("asks for a reason before rejecting", async () => {
    const { wrap, fetchImpl } = setup(admin, {
      "GET /regional/sources": [],
      "GET /regional/candidates": [candidate],
      "POST /regional/candidates/c1/reject": { ...candidate, status: "rejected" },
    });
    wrap(<RegionalSourcesPage />);
    await userEvent.click(await screen.findByRole("tab", { name: "Candidates" }));
    await userEvent.click(await screen.findByRole("button", { name: "Reject" }));
    const dialog = screen.getByRole("dialog");
    expect(within(dialog).getByRole("button", { name: "Reject" })).toBeDisabled();
    await userEvent.type(within(dialog).getByLabelText("Reason"), "duplicate of another feed");
    await userEvent.click(within(dialog).getByRole("button", { name: "Reject" }));
    await waitFor(() => expect(bodyOf(fetchImpl, "POST", "/regional/candidates/c1/reject")).toEqual({ note: "duplicate of another feed" }));
  });
});

describe("regional sources: connection, check and delete", () => {
  const base = {
    connector_available: true,
    reliability: "E",
    interval_seconds: 3600,
    lawful_basis: "legitimate_interests",
    purpose: "Network and information security",
    lia_ref: "LIA-SENTINEL-001",
    last_run_at: "2026-12-03T07:00:00+00:00",
    last_success_at: "2026-12-03T07:00:00+00:00",
    consecutive_failures: 0,
    profile: null,
    last_run: null,
  } as const;
  const tg = { ...base, key: "example_tg", name: "Example TG", connector: "telegram_mtproto", enabled: true, status: "ok", config: { username: "example_channel" }, connection: "online", connection_error: null } as RegionalSource;
  const down = { ...base, key: "example_down", name: "Example Down", connector: "rss", enabled: true, status: "failing", consecutive_failures: 2, config: { url: "https://down.example/feed" }, connection: "offline", connection_error: "ConnectError: timed out" } as RegionalSource;
  const off = { ...base, key: "example_off", name: "Example Off", connector: "rss", enabled: false, status: "disabled", config: { url: "https://off.example/feed" }, connection: "paused", connection_error: null } as RegionalSource;
  const withRun = me("admin", [...(admin.permissions as Permission[]), "feeds:run"]);

  it("shows whether each source is active, offline or paused", async () => {
    const { wrap } = setup(viewer, { "GET /regional/sources": [tg, down, off] });
    wrap(<RegionalSourcesPage />);
    expect(await screen.findByLabelText("Connection: Active")).toBeInTheDocument();
    expect(screen.getByLabelText("Connection: Offline")).toHaveAttribute("title", expect.stringContaining("ConnectError: timed out"));
    expect(screen.getByLabelText("Connection: Paused")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Delete" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Check" })).not.toBeInTheDocument();
  });

  it("queues a check run for an enabled source", async () => {
    const { wrap, fetchImpl } = setup(withRun, { "GET /regional/sources": [tg, off], "POST /feeds/example_tg/run": { queued: true } });
    wrap(<RegionalSourcesPage />);
    await screen.findByText("Example TG");
    expect(screen.getAllByRole("button", { name: "Check" })).toHaveLength(1); // not offered for the paused source
    await userEvent.click(screen.getByRole("button", { name: "Check" }));
    await waitFor(() => expect(fetchImpl.mock.calls.some(([u, i]) => String(u).includes("/feeds/example_tg/run") && (i as RequestInit).method === "POST")).toBe(true));
  });

  it("deletes a source only after confirmation", async () => {
    const { wrap, fetchImpl } = setup(admin, { "GET /regional/sources": [tg, off], "DELETE /regional/sources/example_off": null });
    wrap(<RegionalSourcesPage />);
    await screen.findByText("Example Off");
    const deletes = () => fetchImpl.mock.calls.filter(([, i]) => (i as RequestInit | undefined)?.method === "DELETE");
    await userEvent.click(screen.getAllByRole("button", { name: "Delete" })[1]!);
    let dialog = await screen.findByRole("dialog");
    expect(dialog).toHaveTextContent("Delete Example Off?");
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(deletes()).toHaveLength(0);
    await userEvent.click(screen.getAllByRole("button", { name: "Delete" })[1]!);
    dialog = await screen.findByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(screen.queryByText("Example Off")).not.toBeInTheDocument());
    expect(String(deletes()[0]![0])).toContain("/regional/sources/example_off");
    expect(screen.getByText("Example TG")).toBeInTheDocument();
  });

  it("sends the onion group, paths and selectors from the form", async () => {
    const ONION = `http://${"b".repeat(56)}.onion`;
    const { wrap, fetchImpl } = setup(admin, { "GET /regional/sources": [], "POST /regional/sources": off });
    wrap(<RegionalSourcesPage />);
    await userEvent.click(await screen.findByRole("button", { name: "New source" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Key"), "example_onion2");
    await userEvent.type(within(dialog).getByLabelText("Name"), "Example leak site 2");
    await userEvent.selectOptions(within(dialog).getByLabelText("Connector"), "onion");
    await userEvent.type(within(dialog).getByLabelText("Onion address"), ONION);
    await userEvent.type(within(dialog).getByLabelText("Legal reference"), "LEGAL-ONION-02");
    await userEvent.type(within(dialog).getByLabelText("Group"), "ExampleLocker");
    await userEvent.type(within(dialog).getByLabelText("List paths"), "nopath");
    expect(within(dialog).getByRole("button", { name: "Register" })).toBeDisabled();
    await userEvent.clear(within(dialog).getByLabelText("List paths"));
    await userEvent.type(within(dialog).getByLabelText("List paths"), "/, /page/2");
    await userEvent.type(within(dialog).getByLabelText("Item selector"), "div.post");
    await userEvent.type(within(dialog).getByLabelText("Victim selector"), "h2");
    await userEvent.click(within(dialog).getByRole("button", { name: "Register" }));
    await waitFor(() => expect(bodyOf(fetchImpl, "POST", "/regional/sources")).toBeDefined());
    expect(bodyOf(fetchImpl, "POST", "/regional/sources").config).toEqual({
      base_url: ONION,
      list_paths: ["/", "/page/2"],
      group: "ExampleLocker",
      item_selector: "div.post",
      victim_selector: "h2",
    });
  });
});

describe("regional settings page", () => {
  it("shows the LLM status and sends the Stage 2 fields", async () => {
    const { wrap, fetchImpl } = setup(admin, {
      "GET /regional/settings": settings,
      "PUT /regional/settings": settings,
      "GET /regional/llm/status": llmStatus,
    });
    wrap(<RegionalSettingsPage />);
    const card = await screen.findByLabelText("LLM status");
    expect(within(card).getByRole("alert")).toHaveTextContent("Daily call cap reached");
    expect(within(card).getByText("example-model:7b")).toBeInTheDocument();
    expect(within(card).getByText("model_missing")).toBeInTheDocument();
    expect(within(card).getByText("500 / 500")).toBeInTheDocument();
    expect(within(card).getByText("51,234 prompt / 8,120 output")).toBeInTheDocument();

    const save = screen.getByRole("button", { name: "Save" });
    const borderline = screen.getByLabelText("Borderline region score");
    expect(borderline).toHaveValue(20);
    await userEvent.clear(borderline);
    await userEvent.type(borderline, "41");
    expect(screen.getByText("Must not exceed the region score threshold")).toBeInTheDocument();
    expect(save).toBeDisabled();
    await userEvent.clear(borderline);
    await userEvent.type(borderline, "30");
    expect(save).toBeEnabled();

    const calls = screen.getByLabelText("Max daily calls");
    await userEvent.clear(calls);
    await userEvent.type(calls, "20001");
    expect(save).toBeDisabled();
    await userEvent.clear(calls);
    await userEvent.type(calls, "1000");
    await userEvent.type(screen.getByLabelText("Model"), "bad model!");
    expect(save).toBeDisabled();
    await userEvent.clear(screen.getByLabelText("Model"));
    expect(save).toBeEnabled();
    await userEvent.click(save);
    await waitFor(() => expect(bodyOf(fetchImpl, "PUT", "/regional/settings")).toBeDefined());
    const body = bodyOf(fetchImpl, "PUT", "/regional/settings");
    expect(body.thresholds).toEqual({ immediate_min_severity: "high", region_min_score: 40, region_borderline_score: 30 });
    expect(body.llm).toEqual({ enabled: false, telegram_content_allowed: false, daily_budget_usd: 0, provider: "ollama", model: null, max_daily_calls: 1000 });
    expect(body).not.toHaveProperty("legal_ref");
  });

  it("is admin only", () => {
    const { wrap } = setup(analyst, {});
    wrap(<RegionalSettingsPage />);
    expect(screen.getByText("Not permitted")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save" })).not.toBeInTheDocument();
  });

  it("needs a legal reference to allow Telegram content into the LLM", async () => {
    const { wrap, fetchImpl } = setup(admin, { "GET /regional/settings": settings, "PUT /regional/settings": settings, "GET /regional/llm/status": llmStatus });
    wrap(<RegionalSettingsPage />);
    await userEvent.click(await screen.findByRole("switch", { name: "Send Telegram content to the LLM" }));
    const save = screen.getByRole("button", { name: "Save" });
    expect(save).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Legal reference approving Telegram content"), "LEGAL-TG-01");
    expect(save).toBeEnabled();
    await userEvent.click(save);
    await waitFor(() => expect(bodyOf(fetchImpl, "PUT", "/regional/settings")?.legal_ref).toBe("LEGAL-TG-01"));
    expect(bodyOf(fetchImpl, "PUT", "/regional/settings").llm.telegram_content_allowed).toBe(true);
  });
});

describe("dictionary term form", () => {
  it("requires a source reference for actors", async () => {
    const { wrap, fetchImpl } = setup(analyst, { "POST /regional/dictionary": { id: "t1" } });
    const onSaved = vi.fn();
    wrap(<TermForm open term={null} onClose={vi.fn()} onSaved={onSaved} />);
    await userEvent.selectOptions(screen.getByLabelText("Kind"), "actor");
    await userEvent.type(screen.getByLabelText("Value"), "Example Panda");
    const save = screen.getByRole("button", { name: "Save" });
    expect(save).toBeDisabled();
    await userEvent.type(screen.getByLabelText("Source reference"), "https://vendor.example/report");
    expect(save).toBeEnabled();
    await userEvent.click(save);
    await waitFor(() => expect(onSaved).toHaveBeenCalled());
    expect(bodyOf(fetchImpl, "POST", "/regional/dictionary")).toMatchObject({
      kind: "actor",
      value: "Example Panda",
      source_ref: "https://vendor.example/report",
    });
  });
});

describe("Telegram reading (stage 4)", () => {
  const telegramItem: RegionalItem = {
    id: "item-tg",
    source_key: "example_tg",
    title: "Toshkentda fishing hujumi",
    snippet: "Bank mijozlariga soxta SMS yuborilmoqda.",
    canonical_url: "https://t.me/example_channel/101",
    language: null,
    published_at: "2026-12-01T08:00:00+00:00",
    fetched_at: "2026-12-01T08:05:00+00:00",
    last_seen_at: "2026-12-01T08:05:00+00:00",
    status: "relevant",
    countries: ["UZ"],
    category: "phishing_fraud",
    severity: "medium",
    contains_personal_data: false,
    redaction_counts: {},
    incident_id: "inc-tg",
    is_claim: null,
    classifier: "rules",
    classify_note: "telegram_gate",
    connector: "telegram_web",
    has_media: true,
    media_count: 0,
  };
  const telegramStatus: RegionalTelegramStatus = {
    api_credentials_present: true,
    session_present: false,
    account_first_name: null,
    logged_in_at: null,
    last_flood_wait: { seconds: 42, at: "2026-12-02T09:00:00+00:00", source_key: "example_mt" },
    web_sources_enabled: 2,
    mtproto_sources_enabled: 0,
    login_command: "make telegram-login",
  };

  it("badges Telegram items, links the message and explains the gate", async () => {
    const rss: RegionalItem = { ...telegramItem, id: "item-rss", source_key: "example_rss", canonical_url: "https://news.example/a", connector: "rss", has_media: false, classify_note: null, title: "RSS item" };
    const { wrap } = setup(viewer, { "GET /regional/items": { items: [telegramItem, rss], next_cursor: null } });
    wrap(<RegionalItemsPage />);
    expect(await screen.findByText(telegramItem.title)).toBeInTheDocument();
    const [tgRow, rssRow] = screen.getAllByRole("row").slice(1);
    expect(within(tgRow!).getByText("Telegram")).toBeInTheDocument();
    expect(within(tgRow!).getByRole("link", { name: "Open in Telegram" })).toHaveAttribute("href", "https://t.me/example_channel/101");
    expect(within(tgRow!).getByText("media")).toBeInTheDocument();
    expect(within(tgRow!).getByText("telegram gate")).toBeInTheDocument();
    expect(within(rssRow!).queryByText("Telegram")).not.toBeInTheDocument();
    expect(within(rssRow!).queryByRole("link", { name: "Open in Telegram" })).not.toBeInTheDocument();
  });

  it("tells an empty item list apart from filters that match nothing", async () => {
    const { wrap } = setup(viewer, { "GET /regional/items": { items: [], next_cursor: null } });
    wrap(<RegionalItemsPage />);
    expect(await screen.findByText("No items yet")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Status"), "published");
    expect(await screen.findByText("No items match")).toBeInTheDocument();
  });

  it("marks Telegram incidents in the feed and on the incident page", async () => {
    const tgIncident: RegionalIncident = { ...incident, id: "inc-tg", title: "Phishing wave against bank customers", is_claim: false, telegram: true };
    const feed = setup(viewer, { "GET /regional/incidents": { items: [tgIncident, globalIncident], next_cursor: null } });
    feed.wrap(<RegionalIncidentsPage />);
    await screen.findByRole("link", { name: tgIncident.title });
    const [row, other] = screen.getAllByRole("row").slice(1);
    expect(within(row!).getByText("Telegram")).toBeInTheDocument();
    expect(within(other!).queryByText("Telegram")).not.toBeInTheDocument();
  });

  it("shows the message link in an incident's reports", async () => {
    const tgDetail: RegionalIncidentDetail = {
      ...detail,
      telegram: true,
      items: [{ ...detail.items[0]!, id: "item-tg", canonical_url: "https://t.me/example_channel/101", connector: "telegram_mtproto" }],
    };
    const { wrap } = setup(viewer, { "GET /regional/incidents/inc-1": tgDetail });
    wrap(<RegionalIncidentPage />);
    const reports = await screen.findByRole("table", { name: "Reports" });
    expect(within(reports).getByText("Telegram")).toBeInTheDocument();
    expect(within(reports).getByRole("link", { name: "Open in Telegram" })).toHaveAttribute("href", "https://t.me/example_channel/101");
  });

  it("creates telegram_web and telegram_mtproto sources with the channel username", async () => {
    const created = { key: "example_tg" } as RegionalSource;
    const { wrap, fetchImpl } = setup(admin, { "GET /regional/sources": [], "POST /regional/sources": created });
    wrap(<RegionalSourcesPage />);
    await userEvent.click(await screen.findByRole("button", { name: "New source" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Key"), "example_tg");
    await userEvent.type(within(dialog).getByLabelText("Name"), "Example channel");
    await userEvent.selectOptions(within(dialog).getByLabelText("Connector"), "telegram_web");
    expect(within(dialog).getByLabelText("Source type")).toHaveValue("telegram_channel");
    expect(within(dialog).getByLabelText("Source type")).toBeDisabled();
    expect(within(dialog).getByRole("note")).toHaveTextContent("no account needed");
    await userEvent.type(within(dialog).getByLabelText("Channel username"), "bad-name");
    expect(within(dialog).getByText(/5-32 characters/)).toBeInTheDocument();
    await userEvent.clear(within(dialog).getByLabelText("Channel username"));
    await userEvent.type(within(dialog).getByLabelText("Channel username"), "@example_channel");
    await userEvent.type(within(dialog).getByLabelText("Legal reference"), "LIA-REG-07");
    await userEvent.click(within(dialog).getByRole("button", { name: "Register" }));
    await waitFor(() => expect(bodyOf(fetchImpl, "POST", "/regional/sources")).toBeDefined());
    expect(bodyOf(fetchImpl, "POST", "/regional/sources")).toMatchObject({
      connector: "telegram_web",
      config: { username: "example_channel" },
      source_type: "telegram_channel",
      publication_policy: null,
    });

    await userEvent.click(await screen.findByRole("button", { name: "New source" }));
    const second = screen.getByRole("dialog");
    await userEvent.selectOptions(within(second).getByLabelText("Connector"), "telegram_mtproto");
    expect(within(second).getByRole("note")).toHaveTextContent("make telegram-login");
  });

  it("shows the Telegram reader status with login instructions and no secrets", async () => {
    const { wrap } = setup(admin, {
      "GET /regional/settings": settings,
      "GET /regional/llm/status": llmStatus,
      "GET /regional/telegram/status": telegramStatus,
    });
    wrap(<RegionalSettingsPage />);
    const card = await screen.findByLabelText("Telegram status");
    expect(within(card).getByRole("note")).toHaveTextContent("run make telegram-login on the host");
    expect(within(card).getByText("2 web preview / 0 MTProto")).toBeInTheDocument();
    expect(within(card).getByText(/^42 s at/)).toHaveTextContent("(example_mt)");
    expect(within(card).getByText("make telegram-logout")).toBeInTheDocument();
  });

  it("hides the login note once a session is stored", async () => {
    const { wrap } = setup(admin, {
      "GET /regional/settings": settings,
      "GET /regional/llm/status": llmStatus,
      "GET /regional/telegram/status": { ...telegramStatus, session_present: true, account_first_name: "Reader", logged_in_at: "2026-12-02T08:00:00+00:00", last_flood_wait: null },
    });
    wrap(<RegionalSettingsPage />);
    const card = await screen.findByLabelText("Telegram status");
    expect(within(card).queryByRole("note")).not.toBeInTheDocument();
    expect(within(card).getByText("Reader")).toBeInTheDocument();
    expect(within(card).getByText("none")).toBeInTheDocument();
  });
});

describe("onion listings (stage 6)", () => {
  const ONION = `http://${"a".repeat(56)}.onion`;
  const onionSource = {
    key: "example_onion",
    name: "Example leak site",
    connector: "onion",
    connector_available: true,
    enabled: false,
    status: "disabled",
    reliability: "D",
    interval_seconds: 3600,
    config: { base_url: ONION, list_paths: ["/"], group: "ExampleLocker", item_selector: "article", victim_selector: "h2" },
    lawful_basis: "legitimate_interests",
    purpose: "Network and information security: regional threat intelligence from published leak-site listings",
    lia_ref: "LIA-SENTINEL-001",
    last_run_at: null,
    last_success_at: null,
    consecutive_failures: 0,
    profile: null,
    last_run: null,
    connection: "paused",
    connection_error: null,
  } as RegionalSource;
  const onionItem: RegionalItem = {
    id: "item-onion",
    source_key: "example_onion",
    title: "ExampleLocker leak site claims an attack on an organisation",
    snippet: "ExampleLocker leak site claims an attack on an organisation. This is an unverified claim.",
    canonical_url: null,
    language: null,
    published_at: "2026-11-30T08:00:00+00:00",
    fetched_at: "2026-12-01T08:05:00+00:00",
    last_seen_at: "2026-12-01T08:05:00+00:00",
    status: "relevant",
    countries: ["UZ"],
    category: "ransomware",
    severity: "high",
    contains_personal_data: false,
    redaction_counts: {},
    incident_id: "inc-onion",
    is_claim: true,
    classifier: "rules",
    classify_note: "onion_gate",
    connector: "onion",
    has_media: false,
    media_count: 0,
  };

  it("registers an onion source only with the owner warning, the onion_site type and the locked policy", async () => {
    const { wrap, fetchImpl } = setup(admin, { "GET /regional/sources": [], "POST /regional/sources": onionSource });
    wrap(<RegionalSourcesPage />);
    await userEvent.click(await screen.findByRole("button", { name: "New source" }));
    const dialog = screen.getByRole("dialog");
    await userEvent.type(within(dialog).getByLabelText("Key"), "example_onion");
    await userEvent.type(within(dialog).getByLabelText("Name"), "Example leak site");
    await userEvent.selectOptions(within(dialog).getByLabelText("Publication policy"), "auto");
    await userEvent.selectOptions(within(dialog).getByLabelText("Connector"), "onion");
    expect(within(dialog).getByRole("note", { name: "Onion source warning" })).toHaveTextContent("Owner approval required");
    expect(within(dialog).getByLabelText("Source type")).toHaveValue("onion_site");
    expect(within(dialog).getByLabelText("Source type")).toBeDisabled();
    expect(within(dialog).getByLabelText("Publication policy")).toHaveValue("never");
    expect(within(dialog).getByLabelText("Publication policy")).toBeDisabled();
    await userEvent.type(within(dialog).getByLabelText("Onion address"), "http://short.onion");
    expect(within(dialog).getByRole("button", { name: "Register" })).toBeDisabled();
    await userEvent.clear(within(dialog).getByLabelText("Onion address"));
    await userEvent.type(within(dialog).getByLabelText("Onion address"), ONION);
    await userEvent.type(within(dialog).getByLabelText("Legal reference"), "LEGAL-ONION-01");
    await userEvent.click(within(dialog).getByRole("button", { name: "Register" }));
    await waitFor(() => expect(bodyOf(fetchImpl, "POST", "/regional/sources")).toBeDefined());
    expect(bodyOf(fetchImpl, "POST", "/regional/sources")).toMatchObject({
      connector: "onion",
      config: { base_url: ONION, list_paths: ["/"] },
      source_type: "onion_site",
      publication_policy: "never",
    });

    await userEvent.click(await screen.findByRole("button", { name: "New source" }));
    const second = screen.getByRole("dialog");
    await userEvent.selectOptions(within(second).getByLabelText("Connector"), "onion");
    await userEvent.selectOptions(within(second).getByLabelText("Connector"), "rss");
    expect(within(second).getByLabelText("Source type")).toHaveValue("news");
    expect(within(second).getByLabelText("Source type")).toBeEnabled();
    expect(within(second).queryByRole("note", { name: "Onion source warning" })).not.toBeInTheDocument();
  });

  it("is not offered to analysts", async () => {
    const { wrap } = setup(analyst, { "GET /regional/sources": [onionSource] });
    wrap(<RegionalSourcesPage />);
    expect(await screen.findByText("Example leak site")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "New source" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Enable" })).not.toBeInTheDocument();
  });

  it("shows the ransomware.live overlap warning after enabling", async () => {
    const warning = "The enabled ransomware.live source (rl_central_asia) already reports claims of ExampleLocker.";
    const { wrap } = setup(admin, {
      "GET /regional/sources": [onionSource],
      "POST /regional/sources/example_onion/enable": { ...onionSource, enabled: true, status: "never_run", warnings: [warning] },
    });
    wrap(<RegionalSourcesPage />);
    await userEvent.click(await screen.findByRole("button", { name: "Enable" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Example leak site is enabled, with a warning");
    expect(alert).toHaveTextContent(warning);
    await userEvent.click(within(alert).getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("badges onion items and incidents and never links them", async () => {
    const items = setup(viewer, { "GET /regional/items": { items: [onionItem], next_cursor: null } });
    const { unmount } = items.wrap(<RegionalItemsPage />);
    const [row] = (await screen.findAllByRole("row")).slice(1);
    expect(within(row!).getByText("Onion")).toBeInTheDocument();
    expect(within(row!).getByText("onion gate")).toBeInTheDocument();
    // only the app's own incident link: nothing points off the platform
    expect(within(row!).getAllByRole("link").map((a) => a.getAttribute("href"))).toEqual(["/regional/incidents/inc-onion"]);
    unmount();

    const onionIncident: RegionalIncident = { ...incident, id: "inc-onion", onion: true };
    const feed = setup(viewer, { "GET /regional/incidents": { items: [onionIncident, globalIncident], next_cursor: null } });
    const second = feed.wrap(<RegionalIncidentsPage />);
    await screen.findByRole("link", { name: onionIncident.title });
    const [onionRow, other] = screen.getAllByRole("row").slice(1);
    expect(within(onionRow!).getByText("Onion")).toBeInTheDocument();
    expect(within(other!).queryByText("Onion")).not.toBeInTheDocument();
    second.unmount();

    const onionDetail: RegionalIncidentDetail = {
      ...detail,
      onion: true,
      items: [{ ...detail.items[0]!, id: "item-onion", canonical_url: null, connector: "onion" }],
    };
    const page = setup(viewer, { "GET /regional/incidents/inc-1": onionDetail });
    page.wrap(<RegionalIncidentPage />);
    const reports = await screen.findByRole("table", { name: "Reports" });
    expect(within(reports).getByText("Onion")).toBeInTheDocument();
    expect(within(reports).queryAllByRole("link").filter((a) => !a.getAttribute("href")?.startsWith("/"))).toEqual([]);
  });
});
