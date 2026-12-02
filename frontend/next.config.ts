import type { NextConfig } from "next";

// Read at build time: `next build` bakes rewrites into the standalone server, so the container image
// must be built with SENTINEL_API_ORIGIN set to the backend's internal URL.
const apiOrigin = process.env.SENTINEL_API_ORIGIN ?? "http://localhost:8000";

const nextConfig: NextConfig = {
  output: "standalone",
  // Pin tracing to this package so .next/standalone/server.js sits at the root of the standalone output
  // (a stray lockfile higher up the tree would otherwise nest it under that directory).
  outputFileTracingRoot: __dirname,
  poweredByHeader: false,
  reactStrictMode: true,
  // The browser only ever talks to its own origin; /api is proxied to the FastAPI backend,
  // so the session cookie stays first-party and no token is held in JS.
  async rewrites() {
    return [{ source: "/api/:path*", destination: `${apiOrigin}/api/:path*` }];
  },
};

export default nextConfig;
