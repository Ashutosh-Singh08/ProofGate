import type { Severity } from '@proofgate/types';

/**
 * Deterministic CVSS 3.1 base score calculator (no external dependency, no
 * heuristics — the same vector always produces the same score).
 */

export type Av = 'N' | 'A' | 'L' | 'P';
export type Ac = 'L' | 'H';
export type Pr = 'N' | 'L' | 'H';
export type Ui = 'N' | 'R';
export type Scope = 'U' | 'C';
export type Cia = 'H' | 'L' | 'N';

export interface CvssMetrics {
  AV: Av;
  AC: Ac;
  PR: Pr;
  UI: Ui;
  S: Scope;
  C: Cia;
  I: Cia;
  A: Cia;
}

const AV_WEIGHTS: Record<Av, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
const AC_WEIGHTS: Record<Ac, number> = { L: 0.77, H: 0.44 };
const PR_WEIGHTS_UNCHANGED: Record<Pr, number> = { N: 0.85, L: 0.62, H: 0.27 };
const PR_WEIGHTS_CHANGED: Record<Pr, number> = { N: 0.85, L: 0.68, H: 0.5 };
const UI_WEIGHTS: Record<Ui, number> = { N: 0.85, R: 0.62 };
const CIA_WEIGHTS: Record<Cia, number> = { H: 0.56, L: 0.22, N: 0 };

function roundUp(input: number): number {
  const intInput = Math.round(input * 100000);
  if (intInput % 10000 === 0) return intInput / 100000;
  return (Math.floor(intInput / 10000) + 1) / 10;
}

export function vectorString(metrics: CvssMetrics): string {
  return `CVSS:3.1/AV:${metrics.AV}/AC:${metrics.AC}/PR:${metrics.PR}/UI:${metrics.UI}/S:${metrics.S}/C:${metrics.C}/I:${metrics.I}/A:${metrics.A}`;
}

export function baseScore(metrics: CvssMetrics): number {
  const confidentiality = CIA_WEIGHTS[metrics.C];
  const integrity = CIA_WEIGHTS[metrics.I];
  const availability = CIA_WEIGHTS[metrics.A];

  const iss = 1 - (1 - confidentiality) * (1 - integrity) * (1 - availability);
  const impact =
    metrics.S === 'U'
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);

  const prWeights = metrics.S === 'U' ? PR_WEIGHTS_UNCHANGED : PR_WEIGHTS_CHANGED;
  const exploitability =
    8.22 * AV_WEIGHTS[metrics.AV] * AC_WEIGHTS[metrics.AC] * prWeights[metrics.PR] * UI_WEIGHTS[metrics.UI];

  if (impact <= 0) return 0;
  const raw = metrics.S === 'U' ? impact + exploitability : 1.08 * (impact + exploitability);
  return roundUp(Math.min(raw, 10));
}

export function severityFromScore(score: number): Severity {
  if (score === 0) return 'INFO';
  if (score < 4) return 'LOW';
  if (score < 7) return 'MEDIUM';
  if (score < 9) return 'HIGH';
  return 'CRITICAL';
}

export interface CvssResult {
  vector: string;
  score: number;
  severity: Severity;
}

export function scoreCvss(metrics: CvssMetrics): CvssResult {
  const score = baseScore(metrics);
  return { vector: vectorString(metrics), score, severity: severityFromScore(score) };
}
