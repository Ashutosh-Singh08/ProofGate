/**
 * Single-flight cancellation.
 *
 * Starting a new task immediately cancels the one that is still running: its
 * context flips to `cancelled`, its cancel handlers fire, and whatever it
 * eventually returns is reported as `superseded` — never as a completed result.
 * Callers therefore publish only the newest outcome.
 *
 * `analyze()` is synchronous CPU work, so "cancellation" is cooperative: the
 * task checks `ctx.cancelled` (or throws {@link SupersededError}) at the phase
 * boundaries the engine reports through `onProgress`.
 */

export class SupersededError extends Error {
  constructor(message = 'the scan was superseded by a newer request') {
    super(message);
    this.name = 'SupersededError';
  }
}

export interface FlightContext {
  readonly id: number;
  readonly cancelled: boolean;
  /** Runs when this task is superseded (immediately if that already happened). */
  onCancel(handler: () => void): void;
}

export type FlightOutcome<T> =
  | { status: 'completed'; value: T }
  | { status: 'superseded' }
  | { status: 'failed'; error: Error };

export interface SingleFlight<T> {
  /** Cancel the running task (if any) and start a new one. */
  run(task: (ctx: FlightContext) => Promise<T> | T): Promise<FlightOutcome<T>>;
  /** Cancel the running task without starting a new one. */
  cancel(): void;
  /** Id of the task that owns the flight, or `null`. */
  readonly activeId: number | null;
}

export function createSingleFlight<T>(): SingleFlight<T> {
  let counter = 0;
  let active: { id: number; cancel: () => void } | null = null;

  return {
    async run(task: (ctx: FlightContext) => Promise<T> | T): Promise<FlightOutcome<T>> {
      const id = (counter += 1);
      const handlers: Array<() => void> = [];
      let cancelled = false;

      const ctx: FlightContext = {
        id,
        get cancelled(): boolean {
          return cancelled;
        },
        onCancel(handler: () => void): void {
          if (cancelled) {
            handler();
            return;
          }
          handlers.push(handler);
        },
      };

      // Supersede whatever is still running *before* the new task starts.
      active?.cancel();

      const cancel = (): void => {
        if (cancelled) return;
        cancelled = true;
        for (const handler of handlers.splice(0)) {
          try {
            handler();
          } catch {
            /* a cancel handler must never break the flight */
          }
        }
      };
      active = { id, cancel };

      try {
        const value = await task(ctx);
        if (cancelled) return { status: 'superseded' };
        return { status: 'completed', value };
      } catch (error) {
        if (cancelled || error instanceof SupersededError) return { status: 'superseded' };
        return { status: 'failed', error: error instanceof Error ? error : new Error(String(error)) };
      } finally {
        if (active && active.id === id) active = null;
      }
    },

    cancel(): void {
      active?.cancel();
      active = null;
    },

    get activeId(): number | null {
      return active ? active.id : null;
    },
  };
}
