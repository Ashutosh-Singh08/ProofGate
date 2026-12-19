import pino from 'pino';

export type Logger = pino.Logger;

export interface LoggerOptions {
  level?: string;
  /** Set to `false` in tests to avoid a second pino instance binding stdout. */
  enabled?: boolean;
}

/**
 * Structured logging.
 *
 * Every log line carries the service name; request-scoped child loggers add
 * `traceId`, and scan/verification workers add `scanId` / `jobId`.
 */
export function createLogger(options: LoggerOptions = {}): Logger {
  return pino({
    level: options.level ?? process.env.LOG_LEVEL ?? 'info',
    enabled: options.enabled ?? true,
    base: { service: 'proofgate-server' },
    timestamp: pino.stdTimeFunctions.isoTime,
    redact: {
      paths: [
        'req.headers.authorization',
        'req.headers.cookie',
        'headers.authorization',
        'headers.cookie',
        '*.password',
        '*.privateKey',
        '*.secret',
      ],
      censor: '[redacted]',
    },
  });
}

/** A child logger scoped to one scan. */
export function scanLogger(parent: Logger, bindings: { traceId?: string; scanId: string; jobId?: string }): Logger {
  return parent.child(bindings);
}
