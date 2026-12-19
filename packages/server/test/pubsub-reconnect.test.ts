import { EventEmitter } from 'node:events';
import type { SSEProgressEvent } from '@proofgate/types';
import type Redis from 'ioredis';
import { describe, expect, it } from 'vitest';
import { createRedisEventBus } from '../src/redis/pubsub';

/* eslint-disable @typescript-eslint/no-explicit-any */

interface FakeSubscriber extends EventEmitter {
  status: string;
  calls: Array<[string, ...string[]]>;
  inFlight: number;
  maxInFlight: number;
  disconnect(reconnect?: boolean): void;
  subscribe(...channels: string[]): Promise<number>;
  unsubscribe(...channels: string[]): Promise<number>;
}

interface FakeWorld {
  subscriber: FakeSubscriber;
  client: Redis;
  /** Server-side view of the channels this connection is subscribed to. */
  subscribed: Set<string>;
  /** When false the server "forgets" to deliver, i.e. the broken path. */
  deliver: boolean;
  /** How many of the next SUBSCRIBE commands must fail (socket down). */
  failSubscribes: number;
  disconnectCalls: number;
  published: Array<{ channel: string; message: string }>;
}

function fakeWorld(): FakeWorld {
  const world: FakeWorld = {
    subscriber: new EventEmitter() as FakeSubscriber,
    client: undefined as unknown as Redis,
    subscribed: new Set<string>(),
    deliver: true,
    failSubscribes: 0,
    disconnectCalls: 0,
    published: [],
  };

  const sub = world.subscriber;
  sub.status = 'ready';
  sub.calls = [];
  sub.inFlight = 0;
  sub.maxInFlight = 0;

  sub.subscribe = async (...channels: string[]): Promise<number> => {
    sub.calls.push(['subscribe', ...channels]);
    sub.inFlight += 1;
    sub.maxInFlight = Math.max(sub.maxInFlight, sub.inFlight);
    await new Promise((resolve) => setImmediate(resolve));
    if (world.failSubscribes > 0 || sub.status !== 'ready') {
      world.failSubscribes = Math.max(0, world.failSubscribes - 1);
      sub.inFlight -= 1;
      throw new Error('Connection is closed.');
    }
    for (const channel of channels) world.subscribed.add(channel);
    sub.inFlight -= 1;
    return channels.length;
  };

  sub.unsubscribe = async (...channels: string[]): Promise<number> => {
    sub.calls.push(['unsubscribe', ...channels]);
    if (channels.length === 0) {
      world.subscribed.clear();
    } else {
      for (const channel of channels) world.subscribed.delete(channel);
    }
    return channels.length;
  };

  sub.disconnect = (reconnect = true): void => {
    world.disconnectCalls += 1;
    sub.status = 'close';
    sub.emit('close');
    if (!reconnect) {
      sub.status = 'end';
      return;
    }
    setImmediate(() => {
      // A fresh socket: nothing is subscribed any more.
      world.subscribed.clear();
      sub.status = 'ready';
      sub.emit('ready');
    });
  };

  world.client = {
    publish: async (channel: string, message: string): Promise<number> => {
      world.published.push({ channel, message });
      if (world.deliver && world.subscribed.has(channel)) {
        setImmediate(() => sub.emit('message', channel, message));
      }
      return 1;
    },
  } as unknown as Redis;

  return world;
}

function event(message: string): SSEProgressEvent {
  return { scanId: 'scan-1', phase: 'scanning', progress: 5, message, ts: '2026-01-01T00:00:00.000Z' };
}

const settle = (): Promise<void> => new Promise((resolve) => setImmediate(resolve));

/** Wait for the verification ping that the bus sends after subscribing. */
async function waitForVerification(): Promise<void> {
  for (let i = 0; i < 20; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 5));
    await settle();
  }
}

/** Wait until a condition holds, on the microtask/short-timer queue. */
async function until(condition: () => boolean, timeoutMs = 500): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (condition()) return;
    await new Promise((resolve) => setTimeout(resolve, 5));
    await settle();
  }
  throw new Error('condition never became true');
}

describe('createRedisEventBus', () => {
  it('re-subscribes every live channel, plus its control channel, when the connection is ready again', async () => {
    const world = fakeWorld();
    const bus = createRedisEventBus(world.client, world.subscriber as unknown as Redis);

    const seenA: SSEProgressEvent[] = [];
    const seenB: SSEProgressEvent[] = [];
    await bus.subscribe('pg:scan:1', (e) => seenA.push(e));
    await bus.subscribe('pg:scan:2', (e) => seenB.push(e));
    world.subscriber.calls.length = 0;

    world.subscriber.emit('ready');
    await settle();
    await settle();

    const subscribeCalls = world.subscriber.calls.filter(([name]) => name === 'subscribe');
    expect(subscribeCalls).toHaveLength(1);
    const flattened = subscribeCalls[0]!.slice(1);
    expect(flattened).toContain('pg:scan:1');
    expect(flattened).toContain('pg:scan:2');
    expect(flattened).toHaveLength(3); // two channels + the private control channel
    expect(bus.stats?.()).toMatchObject({ channels: 2, resubscribes: 1 });

    world.subscriber.emit('message', 'pg:scan:1', JSON.stringify(event('after reconnect')));
    expect(seenA).toEqual([event('after reconnect')]);
    expect(seenB).toEqual([]);
  });

  it('serialises SUBSCRIBE so two commands never share one socket at once', async () => {
    const world = fakeWorld();
    const bus = createRedisEventBus(world.client, world.subscriber as unknown as Redis);

    await Promise.all([
      bus.subscribe('pg:scan:1', () => undefined),
      bus.subscribe('pg:scan:2', () => undefined),
      bus.subscribe('pg:scan:3', () => undefined),
    ]);

    expect(world.subscriber.maxInFlight).toBe(1);
    expect(world.subscribed.has('pg:scan:1')).toBe(true);
    expect(world.subscribed.has('pg:scan:2')).toBe(true);
    expect(world.subscribed.has('pg:scan:3')).toBe(true);
  });

  it('proves delivery with a round trip on its private control channel', async () => {
    const world = fakeWorld();
    const bus = createRedisEventBus(world.client, world.subscriber as unknown as Redis);

    await bus.subscribe('pg:scan:1', () => undefined);
    expect(bus.stats?.().verifications).toBe(1);
    expect(world.published).toHaveLength(1);
    expect(world.published[0]!.channel).toMatch(/^proofgate:bus:ping:/u);
    expect(world.disconnectCalls).toBe(0);
    expect(bus.stats?.().unhealthy).toBe(0);
  });

  it('packs the control channel into the first SUBSCRIBE so the very first check can succeed', async () => {
    const world = fakeWorld();
    const bus = createRedisEventBus(world.client, world.subscriber as unknown as Redis);

    await bus.subscribe('pg:scan:1', () => undefined);
    await until(() => bus.stats?.().healthy !== null);

    expect(world.subscriber.calls[0]![0]).toBe('subscribe');
    expect(world.subscriber.calls[0]!.slice(1)).toHaveLength(2);
    expect(world.subscriber.calls[0]!.slice(1)).toContain('pg:scan:1');
    expect(world.disconnectCalls).toBe(0);
    expect(bus.stats?.().healthy).toBe(true);
  });

  it('trusts a fresh successful check, so a burst of streams costs one ping', async () => {
    const world = fakeWorld();
    const bus = createRedisEventBus(world.client, world.subscriber as unknown as Redis);

    await bus.subscribe('pg:scan:1', () => undefined);
    await until(() => bus.stats?.().healthy === true);
    await bus.subscribe('pg:scan:2', () => undefined);
    await bus.subscribe('pg:scan:3', () => undefined);

    expect(bus.stats?.().verifications).toBe(1);
    expect(world.published).toHaveLength(1);
  });

  it('forces a reconnect when the round trip never comes back, and recovers once it does', async () => {
    const world = fakeWorld();
    const bus = createRedisEventBus(world.client, world.subscriber as unknown as Redis);

    // The server "knows" the subscription but nothing is delivered.
    world.deliver = false;
    await bus.subscribe('pg:scan:1', () => undefined);
    await new Promise((resolve) => setTimeout(resolve, 900));

    expect(bus.stats?.().unhealthy).toBeGreaterThanOrEqual(1);
    expect(world.disconnectCalls).toBeGreaterThanOrEqual(1);

    // The fresh socket (ready) re-subscribed; delivery works again.
    world.deliver = true;
    await new Promise((resolve) => setTimeout(resolve, 900));
    expect(world.subscribed.has('pg:scan:1')).toBe(true);
    expect(bus.stats?.().resubscribes).toBeGreaterThanOrEqual(1);
  });

  it('forgets its healthy flag as soon as the socket goes away', async () => {
    const world = fakeWorld();
    const bus = createRedisEventBus(world.client, world.subscriber as unknown as Redis);

    await bus.subscribe('pg:scan:1', () => undefined);
    await until(() => bus.stats?.().healthy === true);
    const verifications = bus.stats?.().verifications ?? 0;

    world.subscriber.status = 'close';
    world.subscriber.emit('close');
    expect(bus.stats?.().healthy).toBeNull();

    // A new subscription must be proven again, not covered by the old check.
    world.subscriber.status = 'ready';
    world.subscribed.clear();
    await bus.subscribe('pg:scan:2', () => undefined);
    await until(() => bus.stats?.().healthy === true);

    expect(bus.stats?.().verifications).toBeGreaterThan(verifications);
    expect(world.subscribed.has('pg:scan:2')).toBe(true);
  });

  it('verifies again after a reconnect, even inside the window where a check would be skipped', async () => {
    const world = fakeWorld();
    const bus = createRedisEventBus(world.client, world.subscriber as unknown as Redis);

    await bus.subscribe('pg:scan:1', () => undefined);
    await until(() => bus.stats?.().healthy === true);
    const verifications = bus.stats?.().verifications ?? 0;

    // Immediately reconnect: without forcing, the bus would skip the check.
    world.subscriber.disconnect(true);
    await until(() => (bus.stats?.().verifications ?? 0) > verifications);

    expect(bus.stats?.().resubscribes).toBeGreaterThanOrEqual(1);
    expect(world.subscribed.has('pg:scan:1')).toBe(true);
    expect(world.subscribed.has('pg:scan:2')).toBe(false);
  });

  it('does not re-subscribe channels whose last handler unsubscribed', async () => {
    const world = fakeWorld();
    const bus = createRedisEventBus(world.client, world.subscriber as unknown as Redis);

    const stop = await bus.subscribe('pg:scan:1', () => undefined);
    await stop();
    world.subscriber.calls.length = 0;

    world.subscriber.emit('ready');
    await settle();
    await settle();

    const channels = world.subscriber.calls.flatMap(([name, ...args]) => (name === 'subscribe' ? args : []));
    expect(channels).toHaveLength(1); // the control channel only
    expect(bus.stats?.()).toMatchObject({ channels: 0, resubscribes: 1 });
  });

  it('retries a SUBSCRIBE that failed because the socket was down', async () => {
    const world = fakeWorld();
    const bus = createRedisEventBus(world.client, world.subscriber as unknown as Redis);

    world.failSubscribes = 2;
    await bus.subscribe('pg:scan:1', () => undefined);

    expect(world.subscribed.has('pg:scan:1')).toBe(true);
    expect(world.subscriber.calls.filter(([name]) => name === 'subscribe')).toHaveLength(3);
    expect(bus.stats?.().channels).toBe(1);
  });

  it('gives up after three failed SUBSCRIBE attempts and leaves no handler behind', async () => {
    const world = fakeWorld();
    const bus = createRedisEventBus(world.client, world.subscriber as unknown as Redis);

    world.failSubscribes = 5;
    await expect(bus.subscribe('pg:scan:1', () => undefined)).rejects.toThrow('Connection is closed.');
    expect(bus.stats?.().channels).toBe(0);
  });

  it('ignores malformed payloads and a throwing handler', async () => {
    const world = fakeWorld();
    const bus = createRedisEventBus(world.client, world.subscriber as unknown as Redis);
    const seen: SSEProgressEvent[] = [];

    await bus.subscribe('pg:scan:1', (e) => {
      seen.push(e);
      throw new Error('handler exploded');
    });

    expect(() => world.subscriber.emit('message', 'pg:scan:1', 'not json')).not.toThrow();
    expect(() => world.subscriber.emit('message', 'pg:scan:1', JSON.stringify(event('ok')))).not.toThrow();
    expect(seen).toEqual([event('ok')]);
  });

  it('never leaves verification pending after close', async () => {
    const world = fakeWorld();
    const bus = createRedisEventBus(world.client, world.subscriber as unknown as Redis);
    await bus.subscribe('pg:scan:1', () => undefined);
    await bus.close();

    expect(world.subscribed.size).toBe(0);
    await waitForVerification();
    expect(world.disconnectCalls).toBe(0);
  });
});
