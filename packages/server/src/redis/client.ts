import Redis from 'ioredis';
import type { Logger } from '../logger';

export interface RedisConnections {
  /** Command connection (dedup, rate limit, policy cache, BullMQ producers). */
  client: Redis;
  /** Connection pinned to subscriber mode for Pub/Sub fan-out. */
  subscriber: Redis;
  health(): Promise<boolean>;
  close(): Promise<void>;
}

export function createRedisConnections(url: string, logger?: Logger): RedisConnections {
  const options = {
    maxRetriesPerRequest: null as unknown as number,
    enableOfflineQueue: true,
    lazyConnect: false,
  };

  // `autoResubscribe` is off for the subscriber connection: `pubsub.ts` owns
  // re-subscription and serialises its commands, and two concurrent SUBSCRIBE
  // commands on one socket are how delivery silently breaks after a reconnect.
  const client = new Redis(url, options);
  const subscriber = new Redis(url, { ...options, autoResubscribe: false });

  client.on('error', (error) => logger?.warn({ err: error }, 'redis command connection error'));
  subscriber.on('error', (error) => logger?.warn({ err: error }, 'redis subscriber connection error'));

  let closed = false;

  return {
    client,
    subscriber,
    async health(): Promise<boolean> {
      try {
        const pong = await client.ping();
        return pong === 'PONG';
      } catch (error) {
        logger?.warn({ err: error }, 'redis health check failed');
        return false;
      }
    },
    async close(): Promise<void> {
      if (closed) return;
      closed = true;
      await Promise.allSettled([
        subscriber.status === 'end' ? Promise.resolve() : subscriber.quit(),
        client.status === 'end' ? Promise.resolve() : client.quit(),
      ]);
    },
  };
}
