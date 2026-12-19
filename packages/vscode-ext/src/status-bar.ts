/**
 * Status-bar view model (pure — no `vscode` import).
 *
 * Renders exactly the four documented states:
 * `ProofGate: BLOCK (2)`, `ProofGate: WARN`, `ProofGate: PASS`,
 * `ProofGate: starting…`, plus the crash states the watchdog needs to surface.
 */

import type { GateStatusPayload } from './protocol';

export type ClientState = 'starting' | 'running' | 'stopped' | 'crashed';
export type StatusSeverity = 'error' | 'warning' | 'info' | 'idle';

export interface StatusBarInput {
  state: ClientState;
  /** `null` before the first gate status has been received. */
  gate: GateStatusPayload | null;
  /** Automatic restarts already used (crash watchdog). */
  restarts?: number;
  maxRestarts?: number;
}

export interface StatusBarModel {
  text: string;
  tooltip: string;
  severity: StatusSeverity;
}

export const STARTING_TEXT = 'ProofGate: starting…';

/** `BLOCK` shows its blocking count; `WARN` and `PASS` stay clean. */
export function formatGateText(gate: GateStatusPayload | null): string {
  if (!gate || !gate.scanned || gate.gateStatus === null) return STARTING_TEXT;
  switch (gate.gateStatus) {
    case 'BLOCK':
      return `ProofGate: BLOCK (${gate.counts.block})`;
    case 'WARN':
      return 'ProofGate: WARN';
    case 'PASS':
      return 'ProofGate: PASS';
    default:
      return `ProofGate: ${gate.gateStatus}`;
  }
}

function gateTooltip(gate: GateStatusPayload | null): string {
  if (!gate || !gate.scanned) return 'No scan has completed yet — save a file to run ProofGate.';
  return [
    `Gate: ${gate.gateStatus} (${gate.gateReason})`,
    `blocking ${gate.counts.block} · warning ${gate.counts.warn} · pass ${gate.counts.pass}`,
    `scan ${gate.durationMs} ms · cache ${gate.cacheHits} hit / ${gate.cacheMisses} miss`,
  ].join('\n');
}

export function statusBarModel(input: StatusBarInput): StatusBarModel {
  const restarts = input.restarts ?? 0;
  const maxRestarts = input.maxRestarts ?? 0;

  switch (input.state) {
    case 'starting':
      return {
        text: STARTING_TEXT,
        tooltip: restarts > 0 ? `Restarting the language server (${restarts}/${maxRestarts}).` : 'Starting the ProofGate language server…',
        severity: 'idle',
      };
    case 'stopped':
      return { text: 'ProofGate: stopped', tooltip: 'Run "ProofGate: Restart Server" to start it again.', severity: 'idle' };
    case 'crashed':
      return {
        text: maxRestarts > 0 ? `ProofGate: crashed (${restarts}/${maxRestarts})` : 'ProofGate: crashed',
        tooltip: 'The language server crashed. Restart it from the command palette.',
        severity: 'error',
      };
    case 'running':
    default:
      return {
        text: formatGateText(input.gate),
        tooltip: gateTooltip(input.gate),
        severity:
          !input.gate || !input.gate.scanned
            ? 'idle'
            : input.gate.gateStatus === 'BLOCK'
              ? 'error'
              : input.gate.gateStatus === 'WARN'
                ? 'warning'
                : 'info',
      };
  }
}
