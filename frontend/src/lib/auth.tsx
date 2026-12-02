"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api as defaultClient, type ApiClient, ApiError } from "./api";
import { can as canFn, canAll, isAdmin as isAdminFn, type Me, type Permission } from "./permissions";

interface AuthState {
  me: Me | null;
  loading: boolean;
  error: ApiError | null;
  can: (perm: Permission | readonly Permission[]) => boolean;
  isAdmin: boolean;
  logout: () => Promise<void>;
  refresh: () => Promise<void>;
  client: ApiClient;
}

const AuthContext = createContext<AuthState | null>(null);

function isSafeExternalUrl(url: string): boolean {
  try {
    const u = new URL(url, window.location.origin);
    return u.protocol === "https:" || u.protocol === "http:";
  } catch {
    return false;
  }
}

export function AuthProvider({
  children,
  client = defaultClient,
  initialMe,
  navigate = (url: string) => window.location.assign(url),
}: {
  children: ReactNode;
  client?: ApiClient;
  /** Skip the initial fetch (tests, storybook). */
  initialMe?: Me;
  navigate?: (url: string) => void;
}) {
  const [me, setMe] = useState<Me | null>(() => {
    if (initialMe) client.setCsrfToken(initialMe.csrf_token);
    return initialMe ?? null;
  });
  const [loading, setLoading] = useState(!initialMe);
  const [error, setError] = useState<ApiError | null>(null);

  const refresh = useCallback(async () => {
    try {
      const data = await client.get<Me>("/api/auth/me");
      client.setCsrfToken(data.csrf_token);
      setMe(data);
      setError(null);
    } catch (e) {
      setError(e instanceof ApiError ? e : new ApiError({ status: 0, code: "network", message: String(e) }));
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    if (!initialMe) void refresh();
  }, [initialMe, refresh]);

  const logout = useCallback(async () => {
    let target = "/";
    try {
      const res = await client.post<{ logout_url: string | null }>("/api/auth/logout");
      if (res?.logout_url && isSafeExternalUrl(res.logout_url)) target = res.logout_url;
    } catch {
      /* the session may already be gone; still leave the app */
    }
    navigate(target);
  }, [client, navigate]);

  const value = useMemo<AuthState>(
    () => ({
      me,
      loading,
      error,
      client,
      isAdmin: isAdminFn(me),
      can: (perm) => (typeof perm === "string" ? canFn(me, perm as Permission) : canAll(me, perm as readonly Permission[])),
      logout,
      refresh,
    }),
    [me, loading, error, client, logout, refresh],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthState {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside <AuthProvider>");
  return ctx;
}

export function useCan(perm: Permission | readonly Permission[]): boolean {
  return useAuth().can(perm);
}

/** Renders children only when the user holds the permission(s); otherwise the optional fallback. */
export function Can({
  perm,
  children,
  fallback = null,
}: {
  perm: Permission | readonly Permission[];
  children: ReactNode;
  fallback?: ReactNode;
}) {
  return <>{useCan(perm) ? children : fallback}</>;
}
