import type { Metadata } from "next";
import { cookies, headers } from "next/headers";
import "./globals.css";
import { htmlAttributes, parsePrefs } from "@/lib/prefs";
import { Providers } from "./providers";

export const metadata: Metadata = {
  title: { default: "SentinelCTI", template: "%s · SentinelCTI" },
  description: "SentinelCTI SOC console",
  robots: { index: false, follow: false },
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  // Reading the request headers opts every page into dynamic rendering, which is what lets Next.js
  // stamp the per-request CSP nonce (set in middleware.ts) on its own <script> tags.
  await headers();
  // Theme, density and sidebar width come from preference cookies, so the first paint is already right
  // (no inline script: the CSP would refuse one).
  const jar = await cookies();
  const prefs = parsePrefs((name) => jar.get(name)?.value);
  return (
    <html lang="en" {...htmlAttributes(prefs)}>
      <body className="h-screen overflow-hidden bg-bg text-fg">
        <Providers prefs={prefs}>{children}</Providers>
      </body>
    </html>
  );
}
