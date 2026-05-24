/** @type {import('next').NextConfig} */
const nextConfig = {
  // The dashboard talks to the FastAPI control-plane API. The URL is
  // read at build time from NEXT_PUBLIC_API_URL (see .env.example). Any
  // NEXT_PUBLIC_* variable is automatically inlined into the client bundle
  // by Next, so an explicit `env:` block here would be redundant.
  reactStrictMode: true,
};

export default nextConfig;
