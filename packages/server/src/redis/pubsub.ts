import { randomUUID } from 'node:crypto';
import type { SSEProgressEvent } from '@proofgate/types';
import type Redis from 'ioredis';
import type { EventBus, EventBusStats, EventHandler } from './types';

/** How long the bus waits for its own ping to come back before declaring the socket unhealthy. */
const VERIFY_TIMEOUT_MS = 750;
/** Minimum gap between two forced reconnects, so a broken server cannot spin the process. */
const RECONNECT_COOLDOWN_MS = 2_000;
/** A fresh successful check is trusted for this long, so a burst of SSE streams costs one ping. */
const VERIFY_MIN_INTERVAL_MS = 1_000;
/** Attempts for a single SUBSCRIBE before the caller sees a failure. */
const SUBSCRIBE_ATTEMPTS = 3;

/**
 * Redis Pub/Sub fan-out.
 *
 * One connection stays in subscriber mode and multiplexes every channel, so an
 * SSE stream costs a subscription rather than a connection. SSE routes are
 * usually opened after the first event was published, which is why every route
 * also emits a snapshot event derived from the database.
 *
 * ## Why this file re-subscribes and verifies instead of trusting ioredis
 *
 * Measured against a real Redis 7 under CPU load, a subscriber connection that
 * failed its ready check while a subscription was in flight came back `ready`
 * and then received nothing, forever, even though `PUBSUB NUMSUB` still counted
 * it (see `docs/STATUS.md`). Command replies are therefore not treated as
 * proof of delivery:
 *
 * 1. Command replies are serialised through one chain, so no two SUBSCRIBE
 *    commands can interleave. ioredis' own `autoResubscribe` is switched off
 *    for this connection in `client.ts` for the same reason.
 * 2. Every channel is re-subscribed on `ready`.
 * 3. After subscribing, the bus publishes a ping on a private control channel
 *    and waits for it to come back on the subscriber socket. If it does not,
 *    the socket is forced to reconnect and the cycle repeats — the delivery
 *    path is proven with an actual round trip, not inferred from a reply.
 *
 * Messages published while the socket is down are still lost: Pub/Sub has no
 * replay. That is why SSE routes always open with a database snapshot.
 */
export function createRedisEventBus(client: Redis, subscriber: Redis): EventBus {
  const handlers = new Map<string, Set<EventHandler>>();
  const controlChannel = `proofgate:bus:ping:${randomUUID()}`;
  const pendingPings = new Map<string, () => void>();

  let wired = false;
  let closing = false;
  let resubscribes = 0;
  let verifications = 0;
  let unhealthy = 0;
  let lastForcedReconnect = 0;
  let verifying = false;
  /** A forced check asked for while one was in flight must still run afterwards. */
  let verifyQueued = false;
  let lastVerifiedAt = 0;
  /** Bumped whenever the socket goes away, so a stale check cannot report on a new socket. */
  let epoch = 0;
  /** Whether the current socket has acknowledged the control channel. */
  let controlSubscribed = false;
  /** Result of the most recent round-trip check; `null` before the first one. */
  let healthy: boolean | null = null;
  /** All SUBSCRIBE / UNSUBSCRIBE commands go through this chain. */
  let chain: Promise<unknown> = Promise.resolve();

  function enqueue<T>(task: () => Promise<T>): Promise<T> {
    const run = chain.then(task, task);
    chain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  function dispatch(channel: string, message: string): void {
    if (channel === controlChannel) {
      const resolve = pendingPings.get(message);
      if (resolve) {
        pendingPings.delete(message);
        resolve();
      }
      return;
    }
    const set = handlers.get(channel);
    if (!set || set.size === 0) return;
    let event: SSEProgressEvent;
    try {
      event = JSON.parse(message) as SSEProgressEvent;
    } catch {
      return;
    }
    for (const handler of [...set]) {
      try {
        handler(event);
      } catch {
        /* a broken subscriber must never take the bus down */
      }
    }
  }

  function wire(): void {
    if (wired) return;
    wired = true;
    subscriber.on('message', (channel: string, message: string) => dispatch(channel, message));
    subscriber.on('ready', () => {
      void resubscribe();
    });
    subscriber.on('close', () => {
      // The socket is gone: whatever it had acknowledged is no longer true, and
      // a check that is still in flight describes the old socket.
      controlSubscribed = false;
      healthy = null;
      lastVerifiedAt = 0;
      epoch += 1;
      pendingPings.clear();
    });
  }

  function liveChannels(): string[] {
    return [...handlers.keys()];
  }

  /**
   * Issue one SUBSCRIBE, adding the control channel whenever this socket has
   * not acknowledged it yet. Redis treats a repeated SUBSCRIBE as idempotent,
   * so a duplicate is harmless.
   */
  async function subscribeCommand(channels: string[]): Promise<void> {
    await enqueue(async () => {
      const list = controlSubscribed ? channels : [controlChannel, ...channels];
      await subscriber.subscribe(...list);
      controlSubscribed = true;
    });
  }

  /** Subscribe the control channel plus every channel that still has handlers. */
  async function subscribeAll(): Promise<void> {
    if (closing) return;
    controlSubscribed = false;
    await subscribeCommand(liveChannels());
  }

  async function resubscribe(): Promise<void> {
    if (closing) return;
    try {
      await subscribeAll();
      resubscribes += 1;
    } catch {
      // The connection went down again; the next `ready` retries.
      return;
    }
    // A new socket is never covered by an earlier successful check.
    void verify(true);
  }

  /**
   * Prove that the subscriber socket actually delivers, by publishing a ping on
   * the control channel and waiting for it to arrive on that same socket.
   */
  async function verify(force = false): Promise<void> {
    if (closing) return;
    if (verifying) {
      if (force) verifyQueued = true;
      return;
    }
    if (!force && healthy === true && Date.now() - lastVerifiedAt < VERIFY_MIN_INTERVAL_MS) return;
    verifying = true;
    const startedAt = epoch;
    try {
      const payload = randomUUID();
      const echo = new Promise<boolean>((resolve) => {
        const timer = setTimeout(() => {
          pendingPings.delete(payload);
          resolve(false);
        }, VERIFY_TIMEOUT_MS);
        pendingPings.set(payload, () => {
          clearTimeout(timer);
          resolve(true);
        });
      });
      // Never await the publish: a command connection that is itself down would
      // otherwise park the verification forever.
      void client.publish(controlChannel, payload).catch(() => 0);
      verifications += 1;
      const delivered = await echo;
      if (startedAt !== epoch || closing) return; // the socket changed under us
      healthy = delivered;
      if (delivered) {
        lastVerifiedAt = Date.now();
        return;
      }
      if (closing) return;

      unhealthy += 1;
      if (Date.now() - lastForcedReconnect < RECONNECT_COOLDOWN_MS) return;
      lastForcedReconnect = Date.now();
      // Dropping the socket forces a fresh connection; `ready` re-subscribes
      // and verifies again.
      subscriber.disconnect(true);
    } finally {
      verifying = false;
      if (verifyQueued) {
        verifyQueued = false;
        void verify(true);
      }
    }
  }

  return {
    async publish(channel, event) {
      await client.publish(channel, JSON.stringify(event));
    },

    async subscribe(channel, handler) {
      wire();
      let set = handlers.get(channel);
      if (!set) {
        set = new Set<EventHandler>();
        handlers.set(channel, set);
      }
      set.add(handler);

      let lastError: unknown;
      for (let attempt = 1; attempt <= SUBSCRIBE_ATTEMPTS; attempt += 1) {
        try {
          await subscribeCommand([channel]);
          lastError = undefined;
          break;
        } catch (error) {
          lastError = error;
        }
      }
      if (lastError) {
        set.delete(handler);
        if (set.size === 0) handlers.delete(channel);
        throw lastError;
      }
      void verify();

      let released = false;
      return async () => {
        if (released) return;
        released = true;
        const current = handlers.get(channel);
        if (!current) return;
        current.delete(handler);
        if (current.size === 0) {
          handlers.delete(channel);
          try {
            await enqueue(() => subscriber.unsubscribe(channel));
          } catch {
            /* connection is closing */
          }
        }
      };
    },

    stats(): EventBusStats {
      return { channels: handlers.size, resubscribes, verifications, unhealthy, healthy };
    },

    async close() {
      closing = true;
      handlers.clear();
      pendingPings.clear();
      if (subscriber.status !== 'end') {
        try {
          await enqueue(() => subscriber.unsubscribe());
        } catch {
          /* already gone */
        }
      }
    },
  };
}
