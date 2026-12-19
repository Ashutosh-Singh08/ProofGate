import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import type { Logger } from './logger';

/**
 * The single error shape from `docs/API.md`:
 *
 * ```json
 * { "error": { "code": "unauthorized|forbidden|not_found|validation|rate_limited|internal", "message": "…" } }
 * ```
 */
export type ErrorCode = 'unauthorized' | 'forbidden' | 'not_found' | 'validation' | 'rate_limited' | 'internal';

export interface ErrorBody {
  error: { code: ErrorCode; message: string };
}

export class ApiError extends Error {
  readonly statusCode: number;
  readonly code: ErrorCode;

  constructor(statusCode: number, code: ErrorCode, message: string) {
    super(message);
    this.name = 'ApiError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

export const unauthorized = (message = 'authentication required'): ApiError => new ApiError(401, 'unauthorized', message);
export const forbidden = (message = 'insufficient permissions for this repository'): ApiError =>
  new ApiError(403, 'forbidden', message);
export const notFound = (message = 'not found'): ApiError => new ApiError(404, 'not_found', message);
export const validationError = (message: string): ApiError => new ApiError(400, 'validation', message);
export const rateLimited = (message = 'rate limit exceeded'): ApiError => new ApiError(429, 'rate_limited', message);
export const internal = (message = 'internal server error'): ApiError => new ApiError(500, 'internal', message);

export function errorBody(code: ErrorCode, message: string): ErrorBody {
  return { error: { code, message } };
}

function codeForStatus(status: number): ErrorCode {
  switch (status) {
    case 400:
      return 'validation';
    case 401:
      return 'unauthorized';
    case 403:
      return 'forbidden';
    case 404:
      return 'not_found';
    case 429:
      return 'rate_limited';
    default:
      return 'internal';
  }
}

interface FastifyLikeError {
  statusCode?: number;
  validation?: unknown;
  code?: string;
  message?: string;
}

/** Install the documented error + not-found handlers. */
export function installErrorHandlers(app: FastifyInstance, logger: Logger): void {
  app.setErrorHandler((error: unknown, request: FastifyRequest, reply: FastifyReply) => {
    if (error instanceof ApiError) {
      reply.code(error.statusCode).send(errorBody(error.code, error.message));
      return;
    }

    const fastifyError = error as FastifyLikeError;
    const status = typeof fastifyError.statusCode === 'number' ? fastifyError.statusCode : 500;

    // Payload / content-type problems are client errors and use the
    // documented `validation` code.
    const isClientError = status >= 400 && status < 500;
    const code = codeForStatus(status);
    const message = isClientError
      ? (fastifyError.message ?? 'invalid request')
      : 'internal server error';

    if (status >= 500) {
      logger.error({ err: error, traceId: request.traceId, url: request.url }, 'request failed');
    } else {
      logger.warn({ err: error, traceId: request.traceId, url: request.url, status }, 'request rejected');
    }

    reply.code(status).send(errorBody(code, message));
  });

  app.setNotFoundHandler((request: FastifyRequest, reply: FastifyReply) => {
    reply.code(404).send(errorBody('not_found', `no route for ${request.method} ${request.url}`));
  });
}
