import { describe, expect, it } from 'vitest';
import { createCrashWatchdog } from '../src/watchdog';

describe('createCrashWatchdog', () => {
  it('restarts a crashed server within the budget', () => {
    let now = 0;
    const watchdog = createCrashWatchdog({ maxRestarts: 2, windowMs: 10_000, baseDelayMs: 100, now: () => now });

    const first = watchdog.onCrash();
    expect(first).toEqual({ restart: true, attempt: 1, reason: 'restart 1/2', delayMs: 100 });

    now += 1_000;
    const second = watchdog.onCrash();
    expect(second.restart).toBe(true);
    expect(second.attempt).toBe(2);
    expect(second.delayMs).toBe(200);
  });

  it('gives up once the budget is exhausted and says why', () => {
    const watchdog = createCrashWatchdog({ maxRestarts: 1, windowMs: 10_000, now: () => 0 });

    expect(watchdog.onCrash().restart).toBe(true);
    const second = watchdog.onCrash();

    expect(second.restart).toBe(false);
    expect(second.reason).toContain('restart budget exhausted');
    expect(second.delayMs).toBe(0);
    expect(watchdog.exhausted).toBe(true);
  });

  it('forgets crashes that fell out of the window', () => {
    let now = 0;
    const watchdog = createCrashWatchdog({ maxRestarts: 1, windowMs: 5_000, now: () => now });

    expect(watchdog.onCrash().restart).toBe(true);
    now += 6_000;
    expect(watchdog.crashes).toBe(0);
    expect(watchdog.onCrash().restart).toBe(true);
  });

  it('reset() clears the budget after a clean start', () => {
    const watchdog = createCrashWatchdog({ maxRestarts: 1, windowMs: 10_000, now: () => 0 });

    watchdog.onCrash();
    expect(watchdog.onCrash().restart).toBe(false);

    watchdog.reset();
    expect(watchdog.crashes).toBe(0);
    expect(watchdog.onCrash().restart).toBe(true);
  });

  it('backs off exponentially and caps the delay', () => {
    let now = 0;
    const watchdog = createCrashWatchdog({ maxRestarts: 10, windowMs: 60_000, baseDelayMs: 1_000, now: () => now });

    const delays = [1, 2, 3, 4, 5, 6, 7].map((step) => {
      now += 1;
      return watchdog.onCrash().delayMs;
    });

    expect(delays).toEqual([1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000]);
  });
});
