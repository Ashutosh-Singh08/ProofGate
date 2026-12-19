import type { Metadata } from 'next';
import Link from 'next/link';
import './globals.css';

export const metadata: Metadata = {
  title: 'ProofGate — deterministic security gate',
  description:
    'ProofGate proves a vulnerability with a failing exploit test and proves the fix with a passing one. Deterministic analysis for JavaScript/TypeScript backends.',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <a className="pg-skip" href="#main">
          Skip to main content
        </a>
        <header className="pg-header">
          <Link className="pg-brand" href="/">
            ProofGate
          </Link>
          <nav className="pg-nav" aria-label="Main">
            <Link href="/">Home</Link>
            <Link href="/dashboard">Dashboard</Link>
            <Link href="/dashboard/memory">Memory</Link>
            <Link href="/dashboard/trends">Trends</Link>
            <Link href="/login">Sign in</Link>
          </nav>
        </header>
        <main id="main" className="pg-main">
          {children}
        </main>
        <footer className="pg-footer">
          <p>
            ProofGate — the AI advises, the deterministic engine decides. Pages reading committed
            sample data always carry a visible banner.
          </p>
        </footer>
      </body>
    </html>
  );
}
