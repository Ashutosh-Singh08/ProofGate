import { describe, expect, it } from 'vitest';
import type { GateStatusPayload } from '../src/protocol';
import { STARTING_TEXT, formatGateText, statusBarModel } from '../src/status-bar';

function gate(overrides: Partial<GateStatusPayload> = {}): GateStatusPayload {
  return {
    gateStatus: 'BLOCK',
    counts: { block: 2, warn: 1, pass: 0 },
    durationMs: 120,
    cacheHits: 0,
    cacheMisses: 12,
    scanned: true,
    gateReason: '2 blocking finding(s)',
    ...overrides,
  };
}

describe('formatGateText', () => {
  it('renders the documented states', () => {
    expect(formatGateText(gate())).toBe('ProofGate: BLOCK (2)');
    expect(formatGateText(gate({ gateStatus: 'WARN', counts: { block: 0, warn: 3, pass: 0 } }))).toBe('ProofGate: WARN');
    expect(formatGateText(gate({ gateStatus: 'PASS', counts: { block: 0, warn: 0, pass: 4 } }))).toBe('ProofGate: PASS');
  });

  it('shows "starting…" until a scan has completed', () => {
    expect(formatGateText(null)).toBe(STARTING_TEXT);
    expect(formatGateText(gate({ scanned: false, gateStatus: null }))).toBe(STARTING_TEXT);
  });
});

describe('statusBarModel', () => {
  it('is idle while the client starts or stops', () => {
    expect(statusBarModel({ state: 'starting', gate: null }).text).toBe(STARTING_TEXT);
    expect(statusBarModel({ state: 'starting', gate: null }).severity).toBe('idle');
    expect(statusBarModel({ state: 'stopped', gate: null }).text).toBe('ProofGate: stopped');
  });

  it('maps the gate onto the severity', () => {
    expect(statusBarModel({ state: 'running', gate: gate() }).severity).toBe('error');
    expect(statusBarModel({ state: 'running', gate: gate({ gateStatus: 'WARN' }) }).severity).toBe('warning');
    expect(statusBarModel({ state: 'running', gate: gate({ gateStatus: 'PASS' }) }).severity).toBe('info');
    expect(statusBarModel({ state: 'running', gate: null }).severity).toBe('idle');
  });

  it('puts the real scan numbers into the tooltip', () => {
    const model = statusBarModel({ state: 'running', gate: gate() });
    expect(model.tooltip).toContain('2 blocking finding(s)');
    expect(model.tooltip).toContain('blocking 2');
    expect(model.tooltip).toContain('scan 120 ms');
    expect(model.tooltip).toContain('0 hit / 12 miss');
  });

  it('surfaces the crash watchdog', () => {
    const model = statusBarModel({ state: 'crashed', gate: null, restarts: 2, maxRestarts: 3 });
    expect(model.text).toBe('ProofGate: crashed (2/3)');
    expect(model.severity).toBe('error');
  });

  it('mentions a restart while the client is coming back up', () => {
    const model = statusBarModel({ state: 'starting', gate: null, restarts: 1, maxRestarts: 3 });
    expect(model.tooltip).toContain('1/3');
  });
});
