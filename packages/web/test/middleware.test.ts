import { NextRequest } from 'next/server';
import { afterEach, describe, expect, it } from 'vitest';
import { middleware } from '../src/middleware';

const CONSOLE = 'https://proofgate-console-ashutosh-4vkj.onrender.com';
const ORIGINAL = process.env.PROOFGATE_CONSOLE_URL;

afterEach(() => {
  if (ORIGINAL === undefined) delete process.env.PROOFGATE_CONSOLE_URL;
  else process.env.PROOFGATE_CONSOLE_URL = ORIGINAL;
});

function ask(url: string): Response {
  return middleware(new NextRequest(url)) as unknown as Response;
}

/** `NextResponse.next()` is the "carry on" answer; a redirect carries a location. */
function isRedirect(response: Response): boolean {
  return response.headers.get('location') !== null;
}

describe('the front page points at the hosted console', () => {
  it('redirects / to the console when one is configured', () => {
    process.env.PROOFGATE_CONSOLE_URL = CONSOLE;
    const response = ask('https://proofgate-pi.vercel.app/');
    expect(response.status).toBe(307);
    const location = response.headers.get('location') ?? '';
    expect(new URL(location).href).toBe(new URL(CONSOLE).href);
  });

  it('leaves the landing page alone when no console is configured', () => {
    delete process.env.PROOFGATE_CONSOLE_URL;
    expect(isRedirect(ask('https://proofgate-pi.vercel.app/'))).toBe(false);
  });

  it('leaves the dashboard, the sign-in page and the API alone', () => {
    process.env.PROOFGATE_CONSOLE_URL = CONSOLE;
    for (const path of ['/dashboard', '/login', '/api/health', '/dashboard/memory']) {
      expect(isRedirect(ask(`https://proofgate-pi.vercel.app${path}`))).toBe(false);
    }
  });

  it('keeps the landing page reachable at /?home', () => {
    process.env.PROOFGATE_CONSOLE_URL = CONSOLE;
    expect(isRedirect(ask('https://proofgate-pi.vercel.app/?home'))).toBe(false);
  });

  it('ignores an empty or whitespace-only value', () => {
    process.env.PROOFGATE_CONSOLE_URL = '   ';
    expect(isRedirect(ask('https://proofgate-pi.vercel.app/'))).toBe(false);
  });
});
