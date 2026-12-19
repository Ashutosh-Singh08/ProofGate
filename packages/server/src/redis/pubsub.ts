import type { SSEProgressEvent } from '@proofgate/types';
import type Redis from 'ioredis';
import type { EventBus, EventHandler } from './types';

/**
 * Redis Pub/Sub fan-out.
 *
 * One connection stays in subscriber mode and multiplexes every channel, so an
 * SSE stream costs a subscription rather than a connection. SSE routes are
 * usually opened after the first event was published, which is why every route
 * also emits a snapshot event derived from the database.
 */
export function createRedisEventBus(client: Redis, subscriber: Redis): EventBus {
  const handlers = new Map<string, Set<EventHandler>>();
  let wired = false;

  function wire(): void {
    if (wired) return;
    wired = true;
    subscriber.on('message', (channel: string, message: string) => {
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
    });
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
        await subscriber.subscribe(channel);
      }
      set.add(handler);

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
            await subscriber.unsubscribe(channel);
          } catch {
            /* connection is closing */
          }
        }
      };
    },
    async close() {
      handlers.clear();
      if (subscriber.status !== 'end') {
        try {
          await subscriber.unsubscribe();
        } catch {
          /* already gone */
        }
      }
    },
  };
}
