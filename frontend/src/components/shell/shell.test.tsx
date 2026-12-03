import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AppShell } from "@/components/layout/AppShell";
import { breadcrumbs } from "@/components/layout/nav";
import { createApiClient } from "@/lib/api";
import { AuthProvider } from "@/lib/auth";
import type { Me, Permission } from "@/lib/permissions";
import { PrefsProvider } from "@/lib/usePrefs";
import { CommandPalette, matches } from "./CommandPalette";
import { UserMenu, initials, sessionLeft } from "./UserMenu";

const nav = vi.hoisted(() => ({ push: vi.fn(), pathname: "/" }));
vi.mock("next/navigation", () => ({ useRouter: () => ({ push: nav.push }), usePathname: () => nav.pathname }));

const me = (permissions: Permission[], extra: Partial<Me> = {}): Me => ({
  user: { id: "u1", kind: "user", display_name: "Example Analyst", email: "analyst@example.com" },
  roles: ["analyst"],
  permissions,
  csrf_token: "csrf-1",
  session_expires_at: null,
  idle_timeout_seconds: null,
  ...extra,
});
const ANALYST: Permission[] = ["dashboard:read", "alerts:read", "iocs:read", "vulns:read", "feeds:read", "regional:read"];

function wrap(ui: React.ReactNode, who: Me = me(ANALYST)) {
  const fetchImpl = vi.fn(async (_url: RequestInfo | URL) => new Response(JSON.stringify({ logout_url: null }), { status: 200, headers: { "content-type": "application/json" } }));
  const redirect = vi.fn();
  const client = createApiClient({ fetch: fetchImpl as unknown as typeof fetch, redirect, currentPath: () => "/" });
  render(
    <AuthProvider client={client} initialMe={who}>
      <PrefsProvider>{ui}</PrefsProvider>
    </AuthProvider>,
  );
  return { fetchImpl, redirect };
}
const options = () => screen.getAllByRole("option").map((o) => o.textContent);

beforeEach(() => {
  nav.push.mockClear();
  nav.pathname = "/";
});
afterEach(() => {
  for (const a of ["data-theme", "data-density", "data-nav"]) document.documentElement.removeAttribute(a);
  for (const c of ["sentinel_theme", "sentinel_density", "sentinel_nav"]) document.cookie = `${c}=; Max-Age=0; Path=/`;
  localStorage.clear();
});

describe("breadcrumbs", () => {
  it("names the group and the page, and shortens what is deeper", () => {
    expect(breadcrumbs("/")).toEqual([{ label: "Overview" }, { label: "Dashboard", href: "/" }]);
    expect(breadcrumbs("/admin/audit")).toEqual([{ label: "Admin" }, { label: "Audit log", href: "/admin/audit" }]);
    expect(breadcrumbs("/regional/sources")).toEqual([{ label: "Regional" }, { label: "Sources", href: "/regional/sources" }]);
    expect(breadcrumbs("/regional/incidents/inc-1")).toEqual([{ label: "Regional" }, { label: "Incidents", href: "/regional" }, { label: "inc-1" }]);
    expect(breadcrumbs("/regional/incidents/0b1c2d3e-aaaa-bbbb-cccc-000000000001").at(-1)).toEqual({ label: "0b1c2d3e…" });
    expect(breadcrumbs("/nowhere")).toEqual([{ label: "SentinelCTI", href: "/" }]);
  });
});

describe("command palette", () => {
  it("matches every word in any order, without case", () => {
    expect(matches("log audit", "Audit log Admin history verify")).toBe(true);
    expect(matches("  KEV ", "Vulnerabilities Intelligence cve kev cvss")).toBe(true);
    expect(matches("audit users", "Audit log Admin history verify")).toBe(false);
    expect(matches("", "anything")).toBe(true);
  });

  it("renders nothing while closed", () => {
    wrap(<CommandPalette open={false} onClose={() => {}} />);
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("lists only the pages the user may open, plus preferences and the session", () => {
    wrap(<CommandPalette open onClose={() => {}} />, me(["dashboard:read", "alerts:read"]));
    expect(screen.getByRole("dialog", { name: "Command palette" })).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Search or jump to" })).toHaveFocus();
    const all = options();
    expect(all.slice(0, 2)).toEqual(["DashboardOverview", "AlertsOverview"]);
    expect(all).not.toContain("IOCsIntelligence");
    expect(all.join("|")).not.toMatch(/Audit log|Users|Regional/);
    expect(all).toEqual(expect.arrayContaining(["Theme: dark", "Theme: light", "Theme: follow the system", "Tables: compact rows", "Log out"]));
  });

  it("filters by label, group and keywords and says when nothing matches", async () => {
    wrap(<CommandPalette open onClose={() => {}} />);
    const input = screen.getByRole("combobox");
    await userEvent.type(input, "hibp");
    // no exposures:read here, so the keyword finds no page: only the searches are offered
    expect(options().every((o) => o!.startsWith("Search "))).toBe(true);
    await userEvent.clear(input);
    await userEvent.type(input, "kev");
    expect(options()).toEqual(expect.arrayContaining(["VulnerabilitiesIntelligence", "FeedsIntelligence"]));
    await userEvent.clear(input);
    await userEvent.type(input, "night");
    expect(options().at(-1)).toBe("Theme: dark");
  });

  it("says when nothing matches at all", async () => {
    wrap(<CommandPalette open onClose={() => {}} />, me([]));
    await userEvent.type(screen.getByRole("combobox"), "zzz");
    expect(screen.queryAllByRole("option")).toHaveLength(0);
    expect(screen.getByText("Nothing matches “zzz”.")).toBeInTheDocument();
  });

  it("opens a page with the keyboard", async () => {
    const onClose = vi.fn();
    wrap(<CommandPalette open onClose={onClose} />);
    const input = screen.getByRole("combobox");
    expect(screen.getAllByRole("option")[0]).toHaveAttribute("aria-selected", "true");
    await userEvent.keyboard("{ArrowDown}");
    const second = screen.getAllByRole("option")[1]!;
    expect(second).toHaveAttribute("aria-selected", "true");
    expect(input).toHaveAttribute("aria-activedescendant", second.id);
    await userEvent.keyboard("{ArrowUp}{ArrowUp}");
    expect(screen.getAllByRole("option").at(-1)).toHaveAttribute("aria-selected", "true"); // wraps round
    await userEvent.keyboard("{ArrowDown}{ArrowDown}{Enter}");
    expect(nav.push).toHaveBeenCalledWith("/alerts");
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("searches the lists the user may read with the typed text", async () => {
    wrap(<CommandPalette open onClose={() => {}} />, me(["alerts:read", "regional:read"]));
    await userEvent.type(screen.getByRole("combobox"), "fortinet & vpn");
    expect(options().slice(0, 2)).toEqual(["Search alerts for “fortinet & vpn”", "Search regional incidents for “fortinet & vpn”"]);
    await userEvent.click(screen.getByRole("option", { name: /Search regional incidents/ }));
    expect(nav.push).toHaveBeenCalledWith("/regional?q=fortinet%20%26%20vpn");
  });

  it("jumps straight to a CVE, only with vulns:read", async () => {
    wrap(<CommandPalette open onClose={() => {}} />);
    await userEvent.type(screen.getByRole("combobox"), "cve-2024-3400");
    expect(options()[0]).toBe("Open CVE-2024-3400Vulnerability");
    await userEvent.keyboard("{Enter}");
    expect(nav.push).toHaveBeenCalledWith("/vulnerabilities?cve=CVE-2024-3400");
  });

  it("offers no CVE jump without vulns:read", async () => {
    wrap(<CommandPalette open onClose={() => {}} />, me(["alerts:read"]));
    await userEvent.type(screen.getByRole("combobox"), "CVE-2024-3400");
    expect(options()).toEqual(["Search alerts for “CVE-2024-3400”"]);
  });

  it("changes the theme and the density, and closes on Escape", async () => {
    const onClose = vi.fn();
    wrap(<CommandPalette open onClose={onClose} />);
    await userEvent.click(screen.getByRole("option", { name: "Theme: light" }));
    expect(document.documentElement).toHaveAttribute("data-theme", "light");
    await userEvent.click(screen.getByRole("option", { name: "Tables: compact rows" }));
    expect(document.documentElement).toHaveAttribute("data-density", "compact");
    expect(screen.getByRole("option", { name: "Tables: comfortable rows" })).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");
    expect(onClose).toHaveBeenCalledTimes(3);
  });
});

describe("user menu", () => {
  it("makes initials and a session countdown", () => {
    expect(initials("Example Analyst")).toBe("EA");
    expect(initials("  solo ")).toBe("S");
    expect(initials("Ana Maria de Souza")).toBe("AS");
    expect(initials(null)).toBe("?");
    const now = Date.parse("2026-12-04T10:00:00Z");
    expect(sessionLeft("2026-12-04T12:30:00Z", now)).toEqual({ text: "2h 30m", soon: false });
    expect(sessionLeft("2026-12-04T10:09:30Z", now)).toEqual({ text: "9m", soon: true });
    expect(sessionLeft("2026-12-04T09:00:00Z", now)).toEqual({ text: "0m", soon: true });
    expect(sessionLeft(null, now)).toBeNull();
    expect(sessionLeft("not a date", now)).toBeNull();
  });

  it("shows who is signed in, the roles and the display settings", async () => {
    wrap(<UserMenu />, me(ANALYST, { roles: ["analyst", "admin"] }));
    const button = screen.getByRole("button", { name: "Account: Example Analyst" });
    expect(button).toHaveAttribute("aria-expanded", "false");
    expect(screen.queryByRole("group", { name: "Account menu" })).toBeNull();
    await userEvent.click(button);
    const menu = screen.getByRole("group", { name: "Account menu" });
    expect(button).toHaveAttribute("aria-expanded", "true");
    expect(within(menu).getByText("analyst@example.com")).toBeInTheDocument();
    expect(within(menu).getByText("admin")).toBeInTheDocument();
    const theme = within(menu).getByRole("radiogroup", { name: "Theme" });
    expect(within(theme).getByRole("radio", { name: "System" })).toBeChecked();
    await userEvent.click(within(theme).getByRole("radio", { name: "Dark" }));
    expect(document.documentElement).toHaveAttribute("data-theme", "dark");
    expect(within(theme).getByRole("radio", { name: "Dark" })).toBeChecked();
    await userEvent.click(within(within(menu).getByRole("radiogroup", { name: "Table rows" })).getByRole("radio", { name: "compact" }));
    expect(document.documentElement).toHaveAttribute("data-density", "compact");
  });

  it("closes on Escape (focus returns to the button) and on a click outside", async () => {
    wrap(
      <>
        <UserMenu />
        <p>elsewhere</p>
      </>,
    );
    const button = screen.getByRole("button", { name: "Account: Example Analyst" });
    await userEvent.click(button);
    await userEvent.keyboard("{Escape}");
    expect(screen.queryByRole("group", { name: "Account menu" })).toBeNull();
    expect(button).toHaveFocus();
    await userEvent.click(button);
    await userEvent.click(screen.getByText("elsewhere"));
    expect(screen.queryByRole("group", { name: "Account menu" })).toBeNull();
  });

  it("warns when the session is about to end and logs out", async () => {
    const soon = new Date(Date.now() + 5 * 60000 + 5000).toISOString();
    const { fetchImpl } = wrap(<UserMenu />, me(ANALYST, { session_expires_at: soon }));
    expect(screen.getByText("5m left")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /Account: Example Analyst/ }));
    await userEvent.click(screen.getByRole("button", { name: "Log out" }));
    await waitFor(() => expect(fetchImpl.mock.calls.some(([u]) => String(u).includes("/api/auth/logout"))).toBe(true));
  });
});

describe("app shell", () => {
  it("groups the navigation, hides what the user may not open and marks the current page", () => {
    nav.pathname = "/alerts";
    wrap(<AppShell>content</AppShell>, me(["dashboard:read", "alerts:read", "audit:read"]));
    const main = screen.getByRole("navigation", { name: "Main" });
    expect(within(main).getAllByRole("link").map((l) => l.textContent)).toEqual(["SentinelCTI", "Dashboard", "Alerts", "Audit log"]);
    expect(within(main).getByRole("link", { name: "Alerts" })).toHaveAttribute("aria-current", "page");
    expect(within(main).getByRole("link", { name: "Dashboard" })).not.toHaveAttribute("aria-current");
    expect(within(main).queryByText("Intelligence")).toBeNull();
    expect(within(screen.getByRole("navigation", { name: "Breadcrumb" })).getByText("Alerts")).toHaveAttribute("aria-current", "page");
    expect(document.title).toBe("Alerts · SentinelCTI");
    expect(screen.getByRole("main")).toHaveTextContent("content");
    expect(screen.getByRole("link", { name: "Skip to content" })).toHaveAttribute("href", "#main");
  });

  it("opens the command palette from the header, with Ctrl+K and with /, but not while typing", async () => {
    wrap(
      <AppShell>
        <input aria-label="field" />
      </AppShell>,
    );
    expect(screen.queryByRole("dialog", { name: "Command palette" })).toBeNull();
    await userEvent.click(screen.getByRole("button", { name: "Search or jump to…" }));
    expect(screen.getByRole("dialog", { name: "Command palette" })).toBeInTheDocument();
    await userEvent.keyboard("{Escape}");
    expect(screen.queryByRole("dialog", { name: "Command palette" })).toBeNull();
    await userEvent.keyboard("{Control>}k{/Control}");
    expect(screen.getByRole("dialog", { name: "Command palette" })).toBeInTheDocument();
    await userEvent.keyboard("{Control>}k{/Control}");
    expect(screen.queryByRole("dialog", { name: "Command palette" })).toBeNull();
    await userEvent.type(screen.getByLabelText("field"), "a/b");
    expect(screen.getByLabelText("field")).toHaveValue("a/b");
    expect(screen.queryByRole("dialog", { name: "Command palette" })).toBeNull();
    screen.getByLabelText("field").blur();
    await userEvent.keyboard("/");
    expect(screen.getByRole("dialog", { name: "Command palette" })).toBeInTheDocument();
  });

  it("folds the sidebar to icons and remembers it", async () => {
    wrap(<AppShell>content</AppShell>);
    await userEvent.click(screen.getByRole("button", { name: "Collapse sidebar" }));
    expect(document.documentElement).toHaveAttribute("data-nav", "rail");
    expect(document.cookie).toContain("sentinel_nav=rail");
    // the links keep their names for screen readers and as tooltips
    expect(screen.getByRole("link", { name: "Alerts" })).toHaveAttribute("title", "Alerts");
    await userEvent.click(screen.getByRole("button", { name: "Expand sidebar" }));
    expect(document.documentElement).not.toHaveAttribute("data-nav");
  });

  it("switches the theme from the header", async () => {
    wrap(<AppShell>content</AppShell>);
    const toggle = screen.getByRole("button", { name: "Switch between the light and dark theme" });
    await userEvent.click(toggle);
    const first = document.documentElement.getAttribute("data-theme");
    expect(["light", "dark"]).toContain(first);
    await userEvent.click(toggle);
    expect(document.documentElement.getAttribute("data-theme")).toBe(first === "light" ? "dark" : "light");
  });
});
