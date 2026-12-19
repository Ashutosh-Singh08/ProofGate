import type {
  AttackPathStep,
  Finding,
  FindingStatus,
  GateAction,
  RouteNode,
  Severity,
  SinkType,
} from '@proofgate/types';
import { hashFunction } from '../../memory/ast-normalizer';
import { sha256, shortHash } from '../../util/hash';
import { scoreCvss, type CvssMetrics } from '../cvss';
import type { SinkHit } from '../types';
import type { CoreRuleContext } from './rule-context';

export interface FindingDraft {
  ruleId: string;
  cwe: string;
  title: string;
  metrics: CvssMetrics;
  evidence: string[];
  remediation: string;
  hit?: SinkHit;
  route?: RouteNode;
  filePath?: string;
  startLine?: number;
  endLine?: number;
  symbolName?: string;
  status?: FindingStatus;
  sinkType?: SinkType;
  astHash?: string;
  /** Extra attack-path steps inserted before the sink. */
  extraSteps?: AttackPathStep[];
}

export function gateActionFor(severity: Severity, status: FindingStatus): GateAction {
  if (status === 'needs_human_review') return 'WARN';
  if (severity === 'CRITICAL' || severity === 'HIGH') return 'BLOCK';
  if (severity === 'MEDIUM') return 'WARN';
  return 'PASS';
}

export function statusFor(ctx: CoreRuleContext, filePath: string): FindingStatus {
  if (ctx.mode === 'full') return 'pre_existing_relevant';
  if (ctx.changedSet.has(filePath)) return 'newly_introduced';
  if (ctx.inContext.has(filePath)) return 'pre_existing_relevant';
  return 'pre_existing_unrelated';
}

function buildAttackPath(route: RouteNode | undefined, hit: SinkHit | undefined, extra: AttackPathStep[]): AttackPathStep[] {
  const steps: AttackPathStep[] = [];
  let index = 1;

  if (route) {
    const guardNames = route.guards.map((guard) => guard.name);
    steps.push({
      step: index++,
      kind: 'route',
      label: `${route.method} ${route.path}`,
      detail: route.authGuarded
        ? `authentication guard: ${guardNames.join(', ')}`
        : 'no authentication guard applies to this route',
      filePath: route.filePath,
      line: route.startLine,
      symbol: route.routerName,
    });
  }

  for (const step of extra) {
    steps.push({ ...step, step: index++ });
  }

  if (hit?.origin) {
    steps.push({
      step: index++,
      kind: 'source',
      label: hit.origin.label,
      detail: 'attacker-controlled request data',
      filePath: hit.origin.filePath || route?.filePath || hit.filePath,
      line: hit.origin.line || route?.startLine || hit.line,
    });
  }

  for (const via of hit?.via ?? []) {
    steps.push({
      step: index++,
      kind: 'call',
      label: `call to ${via.calleeName}`,
      detail: `argument ${via.argIndex} is passed into another function`,
      filePath: via.filePath,
      line: via.line,
      symbol: via.functionId,
    });
  }

  if (hit) {
    steps.push({
      step: index++,
      kind: 'sink',
      label: hit.callee,
      detail: `argument ${hit.argIndex} reaches the sink as ${hit.taint}${hit.containerArg ? ' (whole request object)' : ''}`,
      filePath: hit.filePath,
      line: hit.line,
    });
  }

  return steps;
}

export function makeFinding(ctx: CoreRuleContext, draft: FindingDraft): Finding {
  const hit = draft.hit;
  const filePath = draft.filePath ?? hit?.filePath ?? draft.route?.filePath ?? '';
  const startLine = draft.startLine ?? hit?.line ?? draft.route?.startLine ?? 1;
  const endLine = draft.endLine ?? startLine;

  const sinkRef = hit?.sinkFunctionId ? ctx.env.functions.get(hit.sinkFunctionId) : undefined;
  const symbolName =
    draft.symbolName ??
    sinkRef?.name ??
    (draft.route ? `${draft.route.method} ${draft.route.path}` : '');

  const astHash = draft.astHash ?? (sinkRef ? hashFunction(sinkRef.node) : sha256(`${filePath}:${startLine}:${symbolName}`));

  const status = draft.status ?? statusFor(ctx, filePath);
  const cvss = scoreCvss(draft.metrics);

  const override = ctx.config.severityOverrides[draft.ruleId];
  const severity = override ?? cvss.severity;
  const gateAction = gateActionFor(severity, status);

  const id = `${draft.cwe}:${shortHash(
    [draft.ruleId, filePath, startLine, symbolName, astHash].join('|'),
    12,
  )}`;

  const evidence = [...draft.evidence];
  if (hit) {
    evidence.push(`${hit.callee} is called with ${hit.taint} data from ${hit.origin?.label ?? 'an unknown source'}`);
    if (hit.via.length > 0) {
      evidence.push(`reached through ${hit.via.length} function call(s): ${hit.via.map((step) => step.calleeName).join(' -> ')}`);
    }
  }

  return {
    id,
    ruleId: draft.ruleId,
    cwe: draft.cwe,
    title: draft.title,
    severity,
    cvssScore: cvss.score,
    cvssVector: cvss.vector,
    status,
    filePath,
    startLine,
    endLine,
    symbolName,
    astHash,
    attackPath: buildAttackPath(draft.route, hit, draft.extraSteps ?? []),
    evidence,
    contextTrace: ctx.contextTrace,
    gateAction,
    sinkType: draft.sinkType ?? hit?.sinkType,
    routeId: draft.route?.id,
    remediation: draft.remediation,
  };
}

/** Privileges required to reach the route: unauthenticated => PR:N. */
export function privilegesFor(route: RouteNode | undefined): 'N' | 'L' {
  return route?.authGuarded ? 'L' : 'N';
}
