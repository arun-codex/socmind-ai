import type { NextConfig } from "next";

const apiProxyTarget =
  process.env.API_INTERNAL_URL || (process.env.VERCEL ? "" : "http://127.0.0.1:8000");

const nextConfig: NextConfig = {
  output: "standalone",
  reactStrictMode: true,
  poweredByHeader: false,
  async rewrites() {
    if (!apiProxyTarget) {
      // On Vercel Services, top-level vercel.json rewrites route /api/v1/* directly to `service`.
      return [];
    }
    return [
      {
        source: "/api/v1/:path*",
        destination: `${apiProxyTarget}/api/v1/:path*`,
      },
    ];
  },
  async headers() {
    return [
      {
        source: "/sw.js",
        headers: [
          { key: "Cache-Control", value: "no-cache, no-store, must-revalidate" },
          { key: "Service-Worker-Allowed", value: "/" },
        ],
      },
    ];
  },
};

export default nextConfig;
