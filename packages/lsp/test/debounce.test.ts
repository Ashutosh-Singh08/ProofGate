import { describe, expect, it } from 'vitest';
import { createDebouncer } from '../src/debounce';

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe('createDebouncer', () => {
  it('fires once, after the delay, with the newest arguments', async () => {
    const calls: string[] = [];
    const debouncer = createDebouncer(150, (uri: string) => calls.push(uri));

    debouncer.schedule('a');
    debouncer.schedule('b');
    debouncer.schedule('c');

    expect(debouncer.pending).toBe(true);
    expect(calls).toEqual([]);

    await sleep(300);

    expect(calls).toEqual(['c']);
    expect(debouncer.pending).toBe(false);
  });

  it('coalesces a burst of saves spread over less than the window', async () => {
    const calls: string[] = [];
    const debouncer = createDebouncer(200, (uri: string) => calls.push(uri));

    for (let index = 0; index < 5; index += 1) {
      debouncer.schedule(`save-${index}`);
      await sleep(20);
    }
    // 100 ms of scheduling inside a 200 ms window: still nothing.
    expect(calls).toEqual([]);

    await sleep(300);
    expect(calls).toEqual(['save-4']);
  });

  it('fires again for a new burst after the previous one drained', async () => {
    const calls: string[] = [];
    const debouncer = createDebouncer(60, (uri: string) => calls.push(uri));

    debouncer.schedule('first');
    await sleep(150);
    debouncer.schedule('second');
    await sleep(150);

    expect(calls).toEqual(['first', 'second']);
  });

  it('cancel() drops the pending call', async () => {
    const calls: string[] = [];
    const debouncer = createDebouncer(80, (uri: string) => calls.push(uri));

    debouncer.schedule('dropped');
    debouncer.cancel();
    expect(debouncer.pending).toBe(false);

    await sleep(200);
    expect(calls).toEqual([]);
  });

  it('treats a zero delay as "next tick", still coalescing', async () => {
    const calls: string[] = [];
    const debouncer = createDebouncer(0, (uri: string) => calls.push(uri));

    debouncer.schedule('one');
    debouncer.schedule('two');
    await sleep(50);

    expect(calls).toEqual(['two']);
  });
});
