import type { Logger } from '../logger';
import type { Metrics } from '../metrics';
import type { OutboxRecord, Store } from '../stores/types';

export type OutboxDispatcher = (event: OutboxRecord) => Promise<void>;

export interface OutboxRelayDeps {
  store: Store;
  logger: Logger;
  dispatch: OutboxDispatcher;
  metrics?: Metrics;
  batchSize?: number;
  maxAttempts?: number;
  baseBackoffMs?: number;
  maxBackoffMs?: number;
  lockTimeoutMs?: number;
  now?: () => Date;
}

export interface RelaySummary {
  claimed: number;
  done: number;
  retried: number;
  dead: number;
}

/** Exponential backoff, capped. */
export function backoffMs(attempts: number, baseMs: number, maxMs: number): number {
  const exponent = Math.max(0, attempts - 1);
  return Math.min(maxMs, baseMs * 2 ** exponent);
}

/**
 * Drain one batch of outbox events.
 *
 * Claiming uses `SELECT … FOR UPDATE SKIP LOCKED` (see
 * `src/queries/outbox.ts`), so several relays can run concurrently without
 * delivering an event twice. A failed delivery is retried with exponential
 * backoff until `maxAttempts`, then marked `dead`.
 */
export async function relayOnce(deps: OutboxRelayDeps): Promise<RelaySummary> {
  const batchSize = deps.batchSize ?? 20;
  const maxAttempts = deps.maxAttempts ?? 5;
  const baseBackoffMs = deps.baseBackoffMs ?? 1_000;
  const maxBackoffMs = deps.maxBackoffMs ?? 5 * 60_000;
  const lockTimeoutMs = deps.lockTimeoutMs ?? 60_000;
  const now = deps.now ?? ((): Date => new Date());

  const claimed = await deps.store.outbox.claim(batchSize, { lockTimeoutMs });
  const summary: RelaySummary = { claimed: claimed.length, done: 0, retried: 0, dead: 0 };

  for (const event of claimed) {
    const attempts = event.attempts + 1;
    try {
      await deps.dispatch(event);
      await deps.store.outbox.markDone(event.id);
      summary.done += 1;
      deps.metrics?.outboxTotal.inc({ event_type: event.eventType, outcome: 'done' });
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (attempts >= maxAttempts) {
        await deps.store.outbox.markDead(event.id, { error: message, attempts });
        summary.dead += 1;
        deps.metrics?.outboxTotal.inc({ event_type: event.eventType, outcome: 'dead' });
        deps.logger.error({ eventId: event.id, eventType: event.eventType, attempts, err: error }, 'outbox event moved to dead');
        continue;
      }

      const delay = backoffMs(attempts, baseBackoffMs, maxBackoffMs);
      const nextRetryAt = new Date(now().getTime() + delay).toISOString();
      await deps.store.outbox.markRetry(event.id, { error: message, attempts, nextRetryAt });
      summary.retried += 1;
      deps.metrics?.outboxTotal.inc({ event_type: event.eventType, outcome: 'retry' });
      deps.logger.warn(
        { eventId: event.id, eventType: event.eventType, attempts, nextRetryAt, err: error },
        'outbox delivery failed; scheduled a retry',
      );
    }
  }

  return summary;
}

export interface OutboxRelay {
  start(): void;
  stop(): Promise<void>;
  runOnce(): Promise<RelaySummary>;
}

/** Long-running relay: `relayOnce` every `pollMs`, never overlapping itself. */
export function createOutboxRelay(deps: OutboxRelayDeps & { pollMs?: number }): OutboxRelay {
  const pollMs = deps.pollMs ?? 1_000;
  let timer: NodeJS.Timeout | null = null;
  let running: Promise<RelaySummary> | null = null;
  let stopped = false;

  async function tick(): Promise<void> {
    if (stopped) return;
    if (running) return;
    running = relayOnce(deps)
      .catch((error) => {
        deps.logger.error({ err: error }, 'outbox relay iteration failed');
        return { claimed: 0, done: 0, retried: 0, dead: 0 };
      })
      .finally(() => {
        running = null;
      });
    await running;
  }

  return {
    start() {
      if (timer) return;
      stopped = false;
      timer = setInterval(() => {
        void tick();
      }, pollMs);
      timer.unref?.();
    },
    async stop() {
      stopped = true;
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
      if (running) await running;
    },
    runOnce: () => relayOnce(deps),
  };
}
