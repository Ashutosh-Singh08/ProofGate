import type { FastifyReply, FastifyRequest } from 'fastify';
import { unauthorized } from '../errors';
import { clearCookie, parseCookies, setCookie } from '../util/cookies';

export const SESSION_COOKIE = 'pg_session';
export const OAUTH_STATE_COOKIE = 'pg_oauth_state';

/** `pg_session` cookie first, then `Authorization: Bearer <jwt>`. */
export function readSessionToken(request: FastifyRequest): string {
  const header = request.headers.authorization;
  if (typeof header === 'string' && header.toLowerCase().startsWith('bearer ')) {
    const token = header.slice(7).trim();
    if (token.length > 0) return token;
  }

  const token = parseCookies(request.headers.cookie)[SESSION_COOKIE];
  if (token) return token;

  throw unauthorized('no session cookie or bearer token');
}

export function readOAuthState(request: FastifyRequest): string | undefined {
  return parseCookies(request.headers.cookie)[OAUTH_STATE_COOKIE];
}

export function setSessionCookie(reply: FastifyReply, token: string, maxAgeSeconds: number, secure: boolean): void {
  setCookie(reply, SESSION_COOKIE, token, { httpOnly: true, sameSite: 'Lax', secure, maxAgeSeconds });
}

export function clearSessionCookie(reply: FastifyReply, secure: boolean): void {
  clearCookie(reply, SESSION_COOKIE, { httpOnly: true, sameSite: 'Lax', secure });
}

export function setStateCookie(reply: FastifyReply, state: string, maxAgeSeconds: number, secure: boolean): void {
  setCookie(reply, OAUTH_STATE_COOKIE, state, { httpOnly: true, sameSite: 'Lax', secure, maxAgeSeconds });
}

export function clearStateCookie(reply: FastifyReply, secure: boolean): void {
  clearCookie(reply, OAUTH_STATE_COOKIE, { httpOnly: true, sameSite: 'Lax', secure });
}
