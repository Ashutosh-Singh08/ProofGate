/**
 * Server-sent-event helpers for the live verification runner.
 *
 * Pure: parsing and state reduction are separated from the `EventSource`
 * wiring in the component so both can be unit-tested.
 */

import type { SSEPhase, SSEProgressEvent } from '@proofgate/types';

export const SSE_PHASES: readonly SSEPhase[] = [
  'queued',
  'scanning',
  'exploit',
  'patch',
  'verify',
  'done',
  'error',
];

export function isSSEPhase(value: unknown): value is SSEPhase {
  return typeof value === 'string' && (SSE_PHASES as readonly string[]).includes(value);
}

export function isTerminalPhase(phase: SSEPhase): boolean {
  return phase === 'done' || phase === 'error';
}

/**
 * Parse one `data:` payload into a validated `SSEProgressEvent`.
 * Returns `null` for anything that is not the documented shape — the runner
 * shows unknown payloads instead of inventing progress.
 */
export function parseSSEProgressEvent(data: string | null | undefined): SSEProgressEvent | null {
  if (!data) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(data);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object') return null;
  const record = parsed as Record<string, unknown>;
  if (typeof record.scanId !== 'string' || record.scanId.length === 0) return null;
  if (!isSSEPhase(record.phase)) return null;
  const progress = record.progress;
  if (typeof progress !== 'number' || !Number.isFinite(progress) || progress < 0 || progress > 100) {
    return null;
  }
  if (typeof record.message !== 'string') return null;
  if (typeof record.ts !== 'string') return null;
  return {
    scanId: record.scanId,
    ...(typeof record.findingId === 'string' ? { findingId: record.findingId } : {}),
    phase: record.phase,
    progress,
    message: record.message,
    ts: record.ts,
  };
}

export interface VerificationStreamState {
  events: SSEProgressEvent[];
  phase: SSEPhase | null;
  progress: number;
  message: string;
  terminal: boolean;
  /** Payloads that were not valid `SSEProgressEvent`s, kept for display. */
  unparsed: string[];
}

export function initialVerificationStreamState(): VerificationStreamState {
  return { events: [], phase: null, progress: 0, message: '', terminal: false, unparsed: [] };
}

export function reduceVerificationEvent(
  state: VerificationStreamState,
  event: SSEProgressEvent,
): VerificationStreamState {
  const events = [...state.events, event];
  return {
    events,
    phase: event.phase,
    progress: Math.max(state.progress, event.progress),
    message: event.message,
    terminal: isTerminalPhase(event.phase),
    unparsed: state.unparsed,
  };
}

export function reduceRawSSEData(
  state: VerificationStreamState,
  data: string | null | undefined,
): VerificationStreamState {
  const event = parseSSEProgressEvent(data);
  if (!event) {
    return { ...state, unparsed: [...state.unparsed, data ?? ''] };
  }
  return reduceVerificationEvent(state, event);
}

/**
 * Split a raw SSE frame into `{ event, data }`. Multi-line `data:` fields are
 * joined with newlines, comments (`:`) and other fields are ignored.
 */
export function parseSSEFrame(frame: string): { event: string; data: string } | null {
  const lines = frame.split(/\r?\n/);
  const dataLines: string[] = [];
  let event = 'message';
  let sawField = false;
  for (const line of lines) {
    if (line === '' || line.startsWith(':')) continue;
    const separator = line.indexOf(':');
    const field = separator === -1 ? line : line.slice(0, separator);
    const value = separator === -1 ? '' : line.slice(separator + 1).replace(/^ /, '');
    sawField = true;
    if (field === 'data') dataLines.push(value);
    else if (field === 'event') event = value || 'message';
  }
  if (!sawField) return null;
  return { event, data: dataLines.join('\n') };
}
