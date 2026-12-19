import path from 'node:path';
import { fileURLToPath } from 'node:url';

const packageRoot = path.dirname(fileURLToPath(import.meta.url));

/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  // Traces are relative to the pnpm workspace root (where pnpm-lock.yaml
  // lives), not to whichever lockfile happens to sit above the user's home.
  outputFileTracingRoot: path.join(packageRoot, '..', '..'),
  // No ESLint configuration ships with this package; type checking stays on
  // so `next build` still fails on a real type error.
  eslint: { ignoreDuringBuilds: true },
};

export default nextConfig;
