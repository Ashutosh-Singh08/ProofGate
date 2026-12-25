import { NextResponse, type NextRequest } from 'next/server';

/**
 * The public site is the hosted console.
 *
 * With `PROOFGATE_CONSOLE_URL` set, the front page sends visitors to that
 * console (a temporary redirect, so the landing page comes back the moment the
 * variable is unset). Nothing else changes: `/dashboard`, `/login` and the
 * `/api/**` forward to the API exactly as before, and the landing page itself
 * stays reachable at `/?home`.
 */
export function middleware(request: NextRequest): NextResponse {
  const consoleUrl = (process.env.PROOFGATE_CONSOLE_URL ?? '').trim();
  if (consoleUrl.length === 0) return NextResponse.next();
  if (request.nextUrl.pathname !== '/') return NextResponse.next();
  if (request.nextUrl.searchParams.has('home')) return NextResponse.next();
  return NextResponse.redirect(consoleUrl, 307);
}

export const config = {
  /** Only the front page is redirected, so no other route pays for the check. */
  matcher: ['/'],
};
