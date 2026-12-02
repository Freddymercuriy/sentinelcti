import type { Metadata } from "next";
import { headers } from "next/headers";
import "./globals.css";
import { Providers } from "./providers";

export const metadata: Metadata = {
  title: "SentinelCTI",
  description: "SentinelCTI SOC console",
  robots: { index: false, follow: false },
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  // Reading the request headers opts every page into dynamic rendering, which is what lets Next.js
  // stamp the per-request CSP nonce (set in middleware.ts) on its own <script> tags.
  await headers();
  return (
    <html lang="en" className="dark">
      <body className="h-screen overflow-hidden bg-bg text-fg">
        <Providers>{children}</Providers>
      </body>
    </html>
  );
}
