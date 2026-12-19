import type { FastifyReply, FastifyRequest } from 'fastify';
import type { SSEProgressEvent } from '@proofgate/types';
import type { EventBus } from '../redis/types';

export interface SseOptions {
  request: FastifyRequest;
  reply: FastifyReply;
  events: EventBus;
  channel: string;
  /** Emitted immediately after the stream opens (derived from the database). */
  initial: SSEProgressEvent;
  /** Hard limit so a stream can never leak; defaults to 10 minutes. */
  maxDurationMs?: number;
  /** Heartbeat comment interval; defaults to 15 s. */
  heartbeatMs?: number;
}

function isTerminal(event: SSEProgressEvent): boolean {
  return event.phase === 'done' || event.phase === 'error';
}

/**
 * Stream `SSEProgressEvent`s as `text/event-stream`.
 *
 * The response is hijacked so Fastify never buffers it. The stream closes on
 * the first `done`/`error` event, on client disconnect, or after
 * `maxDurationMs`.
 */
export async function streamEvents(options: SseOptions): Promise<void> {
  const { request, reply, events, channel } = options;
  const maxDurationMs = options.maxDurationMs ?? 10 * 60_000;
  const heartbeatMs = options.heartbeatMs ?? 15_000;

  reply.hijack();
  const res = reply.raw;

  let closed = false;
  let unsubscribe: (() => Promise<void>) | null = null;
  let heartbeat: NodeJS.Timeout | null = null;
  let deadline: NodeJS.Timeout | null = null;

  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    if (heartbeat) clearInterval(heartbeat);
    if (deadline) clearTimeout(deadline);
    if (unsubscribe) {
      try {
        await unsubscribe();
      } catch {
        /* connection already gone */
      }
      unsubscribe = null;
    }
    if (!res.writableEnded) res.end();
  };

  const send = (event: SSEProgressEvent): void => {
    if (closed || res.writableEnded) return;
    res.write(`data: ${JSON.stringify(event)}\n\n`);
    if (isTerminal(event)) void close();
  };

  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache, no-transform',
    connection: 'keep-alive',
    'x-accel-buffering': 'no',
  });

  // Subscribe before the snapshot so no event published in between is lost.
  unsubscribe = await events.subscribe(channel, (event) => send(event));
  if (closed) {
    // A terminal event arrived while subscribing (replay buffer or a very
    // fast worker): the stream is already finished, so drop the subscription.
    try {
      await unsubscribe();
    } catch {
      /* connection already gone */
    }
    unsubscribe = null;
    return;
  }

  request.raw.on('close', () => {
    void close();
  });

  if (!closed) {
    heartbeat = setInterval(() => {
      if (!closed && !res.writableEnded) res.write(': keep-alive\n\n');
    }, heartbeatMs);
    heartbeat.unref?.();

    deadline = setTimeout(() => {
      void close();
    }, maxDurationMs);
    deadline.unref?.();

    send(options.initial);
  }
}
