import type { Role } from '../stores/types';
import type { SSEProgressEvent } from '@proofgate/types';

/** Session payload carried by the `pg_session` JWT. */
export interface SessionPayload {
  sub: string;
  username: string;
  avatarUrl: string | null;
}

export interface AuthenticatedUser {
  id: string;
  username: string;
  avatarUrl: string | null;
}

declare module 'fastify' {
  interface FastifyRequest {
    /** Correlation id: the incoming `x-request-id` header or a fresh uuid. */
    traceId: string;
    authUser?: AuthenticatedUser;
    repoRole?: Role;
    /** Raw request body (needed for webhook HMAC verification). */
    rawBody?: Buffer;
  }
}

declare module '@fastify/jwt' {
  interface FastifyJWT {
    payload: SessionPayload;
    user: SessionPayload;
  }
}

export type ScanSseEvent = SSEProgressEvent;
