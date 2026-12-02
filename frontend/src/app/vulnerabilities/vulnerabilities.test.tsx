import { render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { ConfirmProvider, ToastProvider } from "@/components/ui/Overlay";
import { createApiClient } from "@/lib/api";
import { AuthProvider } from "@/lib/auth";
import type { Me } from "@/lib/permissions";
import type { VulnDetail } from "@/lib/types";
import VulnerabilitiesPage from "./page";

const nav = vi.hoisted(() => ({ search: "" }));
vi.mock("next/navigation", () => ({ useSearchParams: () => new URLSearchParams(nav.search) }));

const viewer: Me = {
  user: { id: "u1", kind: "user", display_name: "Example viewer", email: null },
  roles: ["viewer"],
  permissions: ["vulns:read"],
  csrf_token: "csrf-1",
  session_expires_at: null,
  idle_timeout_seconds: null,
};
const detail: VulnDetail = {
  cve_id: "CVE-2025-0282",
  description: "Example appliance stack-based buffer overflow.",
  cvss_score: 9.0,
  cvss_severity: "critical",
  cvss_version: "3.1",
  kev: true,
  kev_date_added: "2026-11-30",
  kev_due_date: "2026-12-21",
  kev_ransomware: "Unknown",
  published: "2026-11-27T00:00:00+00:00",
  last_modified: "2026-11-30T00:00:00+00:00",
  open_matches: 0,
  cvss_vector: null,
  cwe_ids: [],
  cpe_criteria: [],
  reference_urls: [],
  kev_required_action: null,
  kev_vendor: "example",
  kev_product: "appliance",
  kev_name: "Example appliance overflow",
  matches: [],
};

function setup(search: string) {
  nav.search = search;
  const routes: Record<string, unknown> = {
    "/vulnerabilities": { items: [], next_cursor: null },
    "/vulnerabilities/stats": { kev_total: 1, kev_added_7d: 1, open_matches: 0, critical_open_matches: 0 },
    "/vulnerabilities/CVE-2025-0282": detail,
  };
  const fetchImpl = vi.fn(async (url: RequestInfo | URL) => {
    const path = (String(url).split("?")[0] ?? "").replace("/api/v1", "");
    return path in routes
      ? new Response(JSON.stringify(routes[path]), { status: 200, headers: { "content-type": "application/json" } })
      : new Response(JSON.stringify({ error: { code: "not_found", message: path } }), { status: 404, headers: { "content-type": "application/json" } });
  });
  const client = createApiClient({ fetch: fetchImpl as unknown as typeof fetch, redirect: vi.fn(), currentPath: () => "/" });
  render(
    <AuthProvider client={client} initialMe={viewer}>
      <ToastProvider>
        <ConfirmProvider>
          <VulnerabilitiesPage />
        </ConfirmProvider>
      </ToastProvider>
    </AuthProvider>,
  );
  return fetchImpl;
}

const listUrls = (fetchImpl: ReturnType<typeof vi.fn>) => fetchImpl.mock.calls.map(([u]) => String(u)).filter((u) => /\/vulnerabilities(\?|$)/.test(u));

describe("vulnerabilities ?cve= links", () => {
  it("prefills the search and opens the CVE drawer", async () => {
    const fetchImpl = setup("cve=CVE-2025-0282");
    expect(screen.getByLabelText("Search CVE / description")).toHaveValue("CVE-2025-0282");
    const drawer = await screen.findByRole("dialog");
    expect(await within(drawer).findByText("Example appliance stack-based buffer overflow.")).toBeInTheDocument();
    await waitFor(() => expect(listUrls(fetchImpl)[0]).toContain("q=CVE-2025-0282"));
  });

  it("ignores a malformed parameter", async () => {
    const fetchImpl = setup("cve=CVE-2025-0282%3Cscript%3E");
    expect(screen.getByLabelText("Search CVE / description")).toHaveValue("");
    await waitFor(() => expect(listUrls(fetchImpl)).toHaveLength(1));
    expect(listUrls(fetchImpl)[0]).not.toContain("q=");
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });
});
