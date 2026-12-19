/**
 * Trailing-edge debounce.
 *
 * A save schedules a scan `delayMs` later; every new schedule inside that
 * window pushes the deadline back and replaces the pending arguments, so a burst
 * of saves produces exactly one scan. Real timers are used on purpose — the
 * behaviour under test *is* the timing.
 */

export interface Debouncer<Args extends unknown[]> {
  /** (Re)start the timer with the newest arguments. */
  schedule(...args: Args): void;
  /** Drop the pending call, if any. */
  cancel(): void;
  /** True while a call is waiting for its timer. */
  readonly pending: boolean;
}

export function createDebouncer<Args extends unknown[]>(
  delayMs: number,
  fire: (...args: Args) => void,
): Debouncer<Args> {
  const delay = Math.max(0, delayMs);
  let timer: NodeJS.Timeout | null = null;
  let pendingArgs: Args | null = null;

  return {
    schedule(...args: Args): void {
      pendingArgs = args;
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        timer = null;
        const call = pendingArgs;
        pendingArgs = null;
        if (call) fire(...call);
      }, delay);
    },
    cancel(): void {
      if (timer) {
        clearTimeout(timer);
        timer = null;
      }
      pendingArgs = null;
    },
    get pending(): boolean {
      return timer !== null;
    },
  };
}
