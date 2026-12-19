'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useRef } from 'react';

const TABS = [
  { href: '/dashboard', label: 'Scans' },
  { href: '/dashboard/memory', label: 'Decision memory' },
  { href: '/dashboard/trends', label: 'Trends' },
] as const;

function isActive(pathname: string, href: string): boolean {
  if (href === '/dashboard') return pathname === '/dashboard';
  return pathname === href || pathname.startsWith(`${href}/`);
}

function slug(label: string): string {
  return label.toLowerCase().replace(/\s+/g, '-');
}

/**
 * The three dashboard tabs. They are real links (each tab is a route), exposed
 * as a tablist with `aria-selected`, and the arrow keys move between them.
 */
export default function TabNav() {
  const pathname = usePathname() ?? '/dashboard';
  const refs = useRef<Array<HTMLAnchorElement | null>>([]);

  const onKeyDown = (index: number) => (event: React.KeyboardEvent<HTMLAnchorElement>) => {
    if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return;
    event.preventDefault();
    const delta = event.key === 'ArrowRight' ? 1 : -1;
    const next = (index + delta + TABS.length) % TABS.length;
    refs.current[next]?.focus();
  };

  return (
    <div className="pg-tabs" role="tablist" aria-label="Dashboard sections">
      {TABS.map((tab, index) => {
        const active = isActive(pathname, tab.href);
        return (
          <Link
            key={tab.href}
            href={tab.href}
            id={`tab-${slug(tab.label)}`}
            role="tab"
            aria-selected={active}
            aria-controls={`tabpanel-${slug(tab.label)}`}
            tabIndex={active ? 0 : -1}
            ref={(element) => {
              refs.current[index] = element;
            }}
            onKeyDown={onKeyDown(index)}
            className={`pg-tab${active ? ' pg-tab--active' : ''}`}
          >
            {tab.label}
          </Link>
        );
      })}
    </div>
  );
}

/** Tab panel wrapper that stays in sync with the active tab. */
export function TabPanel({ children }: { children: React.ReactNode }) {
  const pathname = usePathname() ?? '/dashboard';
  const tab = TABS.find((entry) => isActive(pathname, entry.href)) ?? TABS[0];
  return (
    <div
      id={`tabpanel-${slug(tab.label)}`}
      role="tabpanel"
      aria-labelledby={`tab-${slug(tab.label)}`}
      tabIndex={0}
      className="pg-tabpanel"
    >
      {children}
    </div>
  );
}
