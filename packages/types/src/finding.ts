/**
 * Finding + reporting contracts.
 *
 * FROZEN CONTRACT — milestone 1. Additive changes only.
 */

import type { SinkType } from './ir';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export const SEVERITY_RANK: Readonly<Record<Severity, number>> = {
  INFO: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

export function maxSeverity(a: Severity, b: Severity): Severity {
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

/** What the gate decided to do with this single finding. */
export type GateAction = 'BLOCK' | 'WARN' | 'PASS';

/** Overall verdict of a scan. */
export type GateStatus = 'BLOCK' | 'WARN' | 'PASS' | 'ERROR';

export type FindingStatus =
  | 'newly_introduced'
  | 'pre_existing_relevant'
  | 'pre_existing_unrelated'
  | 'needs_human_review';

export type AttackPathStepKind = 'source' | 'route' | 'guard' | 'call' | 'sanitizer' | 'sink';

export interface AttackPathStep {
  /** 1-based order of the step in the chain. */
  step: number;
  kind: AttackPathStepKind;
  /** Short label, e.g. `GET /api/orders/:id`. */
  label: string;
  /** One line of explanation. */
  detail: string;
  filePath: string;
  line: number;
  symbol?: string;
}

/** Why a file was pulled into the bounded context window. */
export interface ContextItem {
  filePath: string;
  reason: string;
  /** BFS distance from the changed file (0 = directly changed). */
  distance: number;
  direction: 'seed' | 'up' | 'down';
}

export interface CvssVector {
  /** Full CVSS 3.1 vector string. */
  vectorString: string;
  baseScore: number;
  severity: Severity;
}

export interface Finding {
  /** Deterministic id: stable for the same rule + location + astHash. */
  id: string;
  /** Rule that produced it, e.g. `sqli`. */
  ruleId: string;
  /** e.g. `CWE-89`. */
  cwe: string;
  title: string;
  severity: Severity;
  cvssScore: number;
  cvssVector: string;
  status: FindingStatus;
  /** Repo-relative POSIX path. */
  filePath: string;
  startLine: number;
  endLine: number;
  /** Enclosing route/function name — part of the decision-memory key. */
  symbolName: string;
  /** Structural hash of the vulnerable subtree. */
  astHash: string;
  attackPath: AttackPathStep[];
  /** Short factual statements backing the finding. */
  evidence: string[];
  /** Files included in the bounded context window, with reasons. */
  contextTrace: ContextItem[];
  gateAction: GateAction;
  sinkType?: SinkType;
  /** Route id when the finding is reachable from a route. */
  routeId?: string;
  /** Human-oriented remediation hint (deterministic template, never AI). */
  remediation: string;
  /** Deterministic decision that produced this status, if any. */
  decisionId?: string;
}

/** Stable sorting key: BLOCK first, then severity, then file/line. */
export function compareFindings(a: Finding, b: Finding): number {
  const gateRank: Record<GateAction, number> = { BLOCK: 0, WARN: 1, PASS: 2 };
  if (gateRank[a.gateAction] !== gateRank[b.gateAction]) {
    return gateRank[a.gateAction] - gateRank[b.gateAction];
  }
  if (SEVERITY_RANK[a.severity] !== SEVERITY_RANK[b.severity]) {
    return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
  }
  if (a.filePath !== b.filePath) return a.filePath < b.filePath ? -1 : 1;
  return a.startLine - b.startLine;
}
