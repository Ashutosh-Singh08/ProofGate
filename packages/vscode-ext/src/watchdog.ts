/**
 * Crash watchdog (pure — no `vscode` import).
 *
 * Restarting forever would hide a real crash loop, so restarts are budgeted
 * inside a sliding window. Every decision is returned to the caller, which
 * surfaces it in the status bar instead of restarting silently.
 */

export interface WatchdogOptions {
  /** Automatic restarts allowed inside the window. */
  maxRestarts: number;
  /** Sliding window; older crashes stop counting. */
  windowMs: number;
  /** Base delay for the exponential backoff. */
  baseDelayMs?: number;
  now?: () => number;
}

export interface WatchdogDecision {
  restart: boolean;
  /** Restart attempts used after this decision (1-based when restarting). */
  attempt: number;
  reason: string;
  /** Backoff before the restart; 0 when not restarting. */
  delayMs: number;
}

export interface CrashWatchdog {
  onCrash(): WatchdogDecision;
  /** Call when the server comes up cleanly again. */
  reset(): void;
  readonly crashes: number;
  readonly exhausted: boolean;
}

const MAX_DELAY_MS = 30_000;

export function createCrashWatchdog(options: WatchdogOptions): CrashWatchdog {
  const now = options.now ?? ((): number => Date.now());
  const baseDelay = options.baseDelayMs ?? 1_000;
  let crashes: number[] = [];

  const recent = (): number[] => {
    const cutoff = now() - options.windowMs;
    crashes = crashes.filter((stamp) => stamp >= cutoff);
    return crashes;
  };

  return {
    onCrash(): WatchdogDecision {
      const window = recent();
      if (window.length >= options.maxRestarts) {
        return {
          restart: false,
          attempt: window.length,
          reason: `restart budget exhausted (${window.length}/${options.maxRestarts} within ${Math.round(options.windowMs / 1000)}s)`,
          delayMs: 0,
        };
      }

      const attempt = window.length + 1;
      crashes.push(now());
      return {
        restart: true,
        attempt,
        reason: `restart ${attempt}/${options.maxRestarts}`,
        delayMs: Math.min(baseDelay * 2 ** (attempt - 1), MAX_DELAY_MS),
      };
    },

    reset(): void {
      crashes = [];
    },

    get crashes(): number {
      return recent().length;
    },

    get exhausted(): boolean {
      return recent().length >= options.maxRestarts;
    },
  };
}
