import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";
import { NAV } from "@/components/layout/nav";
import { TermForm } from "@/components/regional/TermForm";
import { ConfirmProvider, ToastProvider } from "@/components/ui/Overlay";
import { createApiClient } from "@/lib/api";
import { AuthProvider } from "@/lib/auth";
import { can, type Me, type Permission } from "@/lib/permissions";
import type { RegionalCandidate, RegionalSettings } from "@/lib/types";
import RegionalSettingsPage from "./settings/page";
import RegionalSourcesPage from "./sources/page";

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
  thresholds: { immediate_min_severity: "high", region_min_score: 40 },
  digest: { time: "09:00", timezone: "Asia/Tashkent", enabled: true },
  global_critical_enabled: true,
  llm: { enabled: false, telegram_content_allowed: false, daily_budget_usd: 0, telegram_legal_ref: null },
  updated_by: null,
  updated_at: "2026-12-02T09:00:00+00:00",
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
    expect(visible(viewer)).toEqual(["/regional/items", "/regional/sources", "/regional/dictionary"]);
    expect(visible(admin)).toContain("/regional/settings");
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

describe("regional settings page", () => {
  it("is admin only", () => {
    const { wrap } = setup(analyst, {});
    wrap(<RegionalSettingsPage />);
    expect(screen.getByText("Not permitted")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Save" })).not.toBeInTheDocument();
  });

  it("needs a legal reference to allow Telegram content into the LLM", async () => {
    const { wrap, fetchImpl } = setup(admin, { "GET /regional/settings": settings, "PUT /regional/settings": settings });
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
