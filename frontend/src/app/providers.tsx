"use client";

import type { ReactNode } from "react";
import { AppShell } from "@/components/layout/AppShell";
import { ConfirmProvider, ToastProvider } from "@/components/ui/Overlay";
import { AuthProvider } from "@/lib/auth";
import { LiveProvider } from "@/lib/live";
import type { Prefs } from "@/lib/prefs";
import { PrefsProvider } from "@/lib/usePrefs";

export function Providers({ children, prefs }: { children: ReactNode; prefs?: Prefs }) {
  return (
    <PrefsProvider initial={prefs}>
      <AuthProvider>
        <ToastProvider>
          <ConfirmProvider>
            <LiveProvider>
              <AppShell>{children}</AppShell>
            </LiveProvider>
          </ConfirmProvider>
        </ToastProvider>
      </AuthProvider>
    </PrefsProvider>
  );
}
