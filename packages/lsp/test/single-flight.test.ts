import { describe, expect, it } from 'vitest';
import { SupersededError, createSingleFlight, type FlightContext } from '../src/single-flight';

function deferred<T>(): { promise: Promise<T>; resolve(value: T): void; reject(error: Error): void } {
  let resolve!: (value: T) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe('createSingleFlight', () => {
  it('completes a lone task', async () => {
    const published: string[] = [];
    const flight = createSingleFlight<string>();

    const outcome = await flight.run(async () => {
      published.push('a');
      return 'a';
    });

    expect(outcome).toEqual({ status: 'completed', value: 'a' });
    expect(published).toEqual(['a']);
    expect(flight.activeId).toBeNull();
  });

  it('only lets the newest task publish', async () => {
    const published: string[] = [];
    const flight = createSingleFlight<string>();
    const slow = deferred<string>();

    const first = flight.run(async (ctx: FlightContext) => {
      const value = await slow.promise;
      // A superseded task must never publish, whatever it computed.
      if (!ctx.cancelled) published.push(value);
      return value;
    });

    const second = await flight.run(async () => {
      published.push('newest');
      return 'newest';
    });

    slow.resolve('stale');
    const firstOutcome = await first;

    expect(second).toEqual({ status: 'completed', value: 'newest' });
    expect(firstOutcome).toEqual({ status: 'superseded' });
    expect(published).toEqual(['newest']);
  });

  it('cancels the running context as soon as a new task starts', async () => {
    const flight = createSingleFlight<string>();
    const slow = deferred<string>();
    const cancelEvents: string[] = [];

    const first = flight.run(async (ctx) => {
      ctx.onCancel(() => cancelEvents.push(`cancelled:${ctx.id}`));
      expect(ctx.cancelled).toBe(false);
      const value = await slow.promise;
      expect(ctx.cancelled).toBe(true);
      return value;
    });

    const second = flight.run(async () => 'second');
    expect(cancelEvents).toEqual(['cancelled:1']);

    slow.resolve('first');
    expect(await first).toEqual({ status: 'superseded' });
    expect(await second).toEqual({ status: 'completed', value: 'second' });
  });

  it('maps SupersededError to a superseded outcome', async () => {
    const flight = createSingleFlight<string>();
    const outcome = await flight.run(() => {
      throw new SupersededError();
    });
    expect(outcome).toEqual({ status: 'superseded' });
  });

  it('reports real failures as failed', async () => {
    const flight = createSingleFlight<string>();
    const outcome = await flight.run(() => {
      throw new Error('scan exploded');
    });
    expect(outcome.status).toBe('failed');
    if (outcome.status === 'failed') expect(outcome.error.message).toBe('scan exploded');
  });

  it('keeps sequential tasks independent', async () => {
    const flight = createSingleFlight<number>();
    const first = await flight.run(async () => 1);
    const second = await flight.run(async () => 2);
    expect(first).toEqual({ status: 'completed', value: 1 });
    expect(second).toEqual({ status: 'completed', value: 2 });
  });

  it('cancel() supersedes the running task without starting a new one', async () => {
    const flight = createSingleFlight<string>();
    const slow = deferred<string>();
    const running = flight.run(async (ctx) => {
      const value = await slow.promise;
      return ctx.cancelled ? `${value}-cancelled` : value;
    });

    flight.cancel();
    slow.resolve('value');

    expect(await running).toEqual({ status: 'superseded' });
  });
});
