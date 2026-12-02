import type { NextConfig } from "next";

const apiOrigin = process.env.SENTINEL_API_ORIGIN ?? "http://localhost:8000";

const nextConfig: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  reactStrictMode: true,
  // The browser only ever talks to its own origin; /api is proxied to the FastAPI backend,
  // so the session cookie stays first-party and no token is held in JS.
  async rewrites() {
    return [{ source: "/api/:path*", destination: `${apiOrigin}/api/:path*` }];
  },
};

export default nextConfig;
