import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { createApiClient } from "./api";
import { AuthProvider, Can, useAuth } from "./auth";
import { can, canAll, canAny, type Me } from "./permissions";

const base: Me = {
  user: { id: "u1", kind: "user", display_name: "Vera Viewer", email: "v***@example.com" },
  roles: ["viewer"],
  permissions: ["alerts:read", "iocs:read", "exposures:read", "dashboard:read"],
  csrf_token: "csrf-1",
  session_expires_at: "2026-12-02T18:00:00Z",
  idle_timeout_seconds: 1800,
};
const analyst: Me = { ...base, roles: ["analyst"], permissions: [...base.permissions, "alerts:write", "exposures:read_pii"] };

describe("permission helpers", () => {
  it("checks single, all and any permissions; null user has none", () => {
    expect(can(analyst, "alerts:write")).toBe(true);
    expect(can(base, "alerts:write")).toBe(false);
    expect(can(null, "alerts:read")).toBe(false);
    expect(canAll(analyst, ["alerts:read", "alerts:write"])).toBe(true);
    expect(canAll(base, ["alerts:read", "alerts:write"])).toBe(false);
    expect(canAny(base, ["alerts:write", "iocs:read"])).toBe(true);
    expect(canAny(base, [])).toBe(false);
  });
});

function Probe() {
  const { me, can: allowed } = useAuth();
  return (
    <div>
      <span data-testid="who">{me?.user.display_name ?? "none"}</span>
      <span data-testid="pii">{String(allowed("exposures:read_pii"))}</span>
    </div>
  );
}

describe("<Can>", () => {
  it("hides gated actions from a viewer and shows the fallback", () => {
    render(
      <AuthProvider initialMe={base}>
        <Can perm="alerts:write" fallback={<span>read only</span>}>
          <button>Acknowledge</button>
        </Can>
      </AuthProvider>,
    );
    expect(screen.queryByRole("button", { name: "Acknowledge" })).not.toBeInTheDocument();
    expect(screen.getByText("read only")).toBeInTheDocument();
  });

  it("shows gated actions to an analyst", () => {
    render(
      <AuthProvider initialMe={analyst}>
        <Can perm="alerts:write">
          <button>Acknowledge</button>
        </Can>
      </AuthProvider>,
    );
    expect(screen.getByRole("button", { name: "Acknowledge" })).toBeInTheDocument();
  });

  it("requires every permission when given a list", () => {
    render(
      <AuthProvider initialMe={analyst}>
        <Can perm={["exposures:workflow", "exposures:accept_risk"]}>
          <button>Accept risk</button>
        </Can>
      </AuthProvider>,
    );
    expect(screen.queryByRole("button", { name: "Accept risk" })).not.toBeInTheDocument();
  });
});

describe("AuthProvider", () => {
  function jsonRes(body: unknown, status = 200) {
    return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  }

  it("loads /api/auth/me once, exposes it and primes the client's CSRF token", async () => {
    const fetchImpl = vi.fn(async (url: RequestInfo | URL) =>
      String(url) === "/api/auth/me" ? jsonRes(analyst) : jsonRes({ ok: true }),
    );
    const client = createApiClient({ fetch: fetchImpl as unknown as typeof fetch, redirect: vi.fn(), currentPath: () => "/" });
    render(
      <AuthProvider client={client}>
        <Probe />
      </AuthProvider>,
    );
    await waitFor(() => expect(screen.getByTestId("who")).toHaveTextContent("Vera Viewer"));
    expect(screen.getByTestId("pii")).toHaveTextContent("true");
    await client.post("/alerts/a/assign", { assignee_id: null });
    const meCalls = fetchImpl.mock.calls.filter((c) => String(c[0]) === "/api/auth/me");
    expect(meCalls).toHaveLength(1);
    const postInit = (fetchImpl.mock.calls[1] as unknown as [string, RequestInit])[1];
    expect(new Headers(postInit.headers).get("X-CSRF-Token")).toBe("csrf-1");
  });

  it("logs out via POST then navigates to logout_url (or /)", async () => {
    const navigate = vi.fn();
    const fetchImpl = vi.fn(async () => jsonRes({ logout_url: "https://idp.example.com/logout?x=1" }));
    const client = createApiClient({ fetch: fetchImpl as unknown as typeof fetch, redirect: vi.fn(), currentPath: () => "/" });
    function LogoutButton() {
      const { logout } = useAuth();
      return <button onClick={() => void logout()}>Log out</button>;
    }
    render(
      <AuthProvider client={client} initialMe={analyst} navigate={navigate}>
        <LogoutButton />
      </AuthProvider>,
    );
    await act(async () => {
      await userEvent.click(screen.getByRole("button", { name: "Log out" }));
    });
    const [url, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/auth/logout");
    expect(init.method).toBe("POST");
    expect(new Headers(init.headers).get("X-CSRF-Token")).toBe("csrf-1");
    expect(navigate).toHaveBeenCalledWith("https://idp.example.com/logout?x=1");

    fetchImpl.mockImplementationOnce(async () => jsonRes({ logout_url: null }));
    await act(async () => {
      await userEvent.click(screen.getByRole("button", { name: "Log out" }));
    });
    expect(navigate).toHaveBeenLastCalledWith("/");
  });

  it("refuses to navigate to a non-http(s) logout_url", async () => {
    const navigate = vi.fn();
    const fetchImpl = vi.fn(async () => jsonRes({ logout_url: "javascript:alert(1)" }));
    const client = createApiClient({ fetch: fetchImpl as unknown as typeof fetch, redirect: vi.fn(), currentPath: () => "/" });
    function LogoutButton() {
      const { logout } = useAuth();
      return <button onClick={() => void logout()}>Log out</button>;
    }
    render(
      <AuthProvider client={client} initialMe={analyst} navigate={navigate}>
        <LogoutButton />
      </AuthProvider>,
    );
    await act(async () => {
      await userEvent.click(screen.getByRole("button", { name: "Log out" }));
    });
    expect(navigate).toHaveBeenCalledWith("/");
  });
});
