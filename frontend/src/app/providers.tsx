"use client";

import type { ReactNode } from "react";
import { AppShell } from "@/components/layout/AppShell";
import { ConfirmProvider, ToastProvider } from "@/components/ui/Overlay";
import { AuthProvider } from "@/lib/auth";
import { LiveProvider } from "@/lib/live";

export function Providers({ children }: { children: ReactNode }) {
  return (
    <AuthProvider>
      <ToastProvider>
        <ConfirmProvider>
          <LiveProvider>
            <AppShell>{children}</AppShell>
          </LiveProvider>
        </ConfirmProvider>
      </ToastProvider>
    </AuthProvider>
  );
}
