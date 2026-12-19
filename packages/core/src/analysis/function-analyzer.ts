import ts from 'typescript';
import { TAINT_RANK, type TaintState } from '@proofgate/types';
import type { Env } from '../indexers/env';
import { buildCFG } from './cfg-builder';
import { describeCall, type CallInfo } from './call-info';
import { classifyNewExpression, classifySink, type SinkMatch } from './sinks';
import { isNumericUnary, matchSanitizer, producesBoolean } from './sanitizers';
import {
  AnalysisState,
  UNTAINTED_VALUE,
  applySanitizer,
  exprKey,
  joinStates,
  joinValue,
  joinValues,
  lookupValue,
  unknownValue,
  widenState,
  withStep,
} from './taint-state';
import type { CallSite, FunctionRef, FunctionRunResult, SinkHit, SourceSpec, TaintValue } from './types';

/** PRD: cap intra-SCC / loop fixpoint iteration at K = 10, then widen. */
const MAX_BLOCK_VISITS = 10;
const MAX_CALLBACK_DEPTH = 3;

const ARRAY_CALLBACK_METHODS = new Set([
  'map',
  'forEach',
  'filter',
  'reduce',
  'reduceRight',
  'find',
  'findIndex',
  'some',
  'every',
  'sort',
  'flatMap',
]);

const ARRAY_RESULT_METHODS = new Set(['map', 'filter', 'reduce', 'reduceRight', 'flatMap', 'sort', 'concat']);

const REQUEST_LIKE_ROOT_RE = /^(req|request|event|e|r|ctx|context)$/i;

interface RunContext {
  ref: FunctionRef;
  relPath: string;
  sourceFile: ts.SourceFile;
  attribution: number | null;
  depth: number;
  hits: SinkHit[];
  seenHits: Set<string>;
  returnTaint: TaintState;
  unknownReason?: string;
  widened: boolean;
  maxVisits: number;
}

function joinState(a: TaintState, b: TaintState): TaintState {
  return TAINT_RANK[a] >= TAINT_RANK[b] ? a : b;
}

function isComparison(kind: ts.SyntaxKind): boolean {
  return (
    kind === ts.SyntaxKind.EqualsEqualsToken ||
    kind === ts.SyntaxKind.ExclamationEqualsToken ||
    kind === ts.SyntaxKind.EqualsEqualsEqualsToken ||
    kind === ts.SyntaxKind.ExclamationEqualsEqualsToken ||
    kind === ts.SyntaxKind.LessThanToken ||
    kind === ts.SyntaxKind.LessThanEqualsToken ||
    kind === ts.SyntaxKind.GreaterThanToken ||
    kind === ts.SyntaxKind.GreaterThanEqualsToken ||
    kind === ts.SyntaxKind.InstanceOfKeyword ||
    kind === ts.SyntaxKind.InKeyword
  );
}

function isAssignment(kind: ts.SyntaxKind): boolean {
  return (
    kind === ts.SyntaxKind.EqualsToken ||
    kind === ts.SyntaxKind.PlusEqualsToken ||
    kind === ts.SyntaxKind.MinusEqualsToken ||
    kind === ts.SyntaxKind.AsteriskEqualsToken ||
    kind === ts.SyntaxKind.SlashEqualsToken ||
    kind === ts.SyntaxKind.PercentEqualsToken ||
    kind === ts.SyntaxKind.AmpersandEqualsToken ||
    kind === ts.SyntaxKind.BarEqualsToken ||
    kind === ts.SyntaxKind.CaretEqualsToken ||
    kind === ts.SyntaxKind.LessThanLessThanEqualsToken ||
    kind === ts.SyntaxKind.GreaterThanGreaterThanEqualsToken ||
    kind === ts.SyntaxKind.GreaterThanGreaterThanGreaterThanEqualsToken ||
    kind === ts.SyntaxKind.QuestionQuestionEqualsToken ||
    kind === ts.SyntaxKind.AsteriskAsteriskEqualsToken
  );
}

/**
 * Flow-sensitive, field-sensitive taint analysis over one function CFG.
 *
 * - entry state is seeded from the caller's source specification
 * - a worklist iterates blocks until the state stabilises (K = 10 visits, then
 *   widening towards UNKNOWN guarantees termination)
 * - interprocedural flow uses pre-computed bottom-up summaries
 */
export class FunctionAnalyzer {
  constructor(private readonly env: Env) {}

  analyze(ref: FunctionRef, sources: SourceSpec[], attribution: number | null, depth = 0): FunctionRunResult {
    const sourceFile = ref.node.getSourceFile();
    const ctx: RunContext = {
      ref,
      relPath: ref.relPath,
      sourceFile,
      attribution,
      depth,
      hits: [],
      seenHits: new Set<string>(),
      returnTaint: 'UNTAINTED',
      widened: false,
      maxVisits: 0,
    };

    const cfg = buildCFG(ref.node, { sanitizerCalls: this.env.config.sanitizerCalls });
    const entryState = new AnalysisState();
    this.seed(entryState, ref, sources);

    const inStates = new Map<number, AnalysisState>();
    const visits = new Map<number, number>();
    inStates.set(cfg.entry, entryState);

    const queue: number[] = [cfg.entry];
    const queued = new Set<number>([cfg.entry]);

    while (queue.length > 0) {
      const id = queue.shift()!;
      queued.delete(id);
      const block = cfg.blocks[id]!;
      const state = (inStates.get(id) ?? new AnalysisState()).clone();

      const visitCount = (visits.get(id) ?? 0) + 1;
      visits.set(id, visitCount);
      ctx.maxVisits = Math.max(ctx.maxVisits, visitCount);

      for (const expression of block.pre) {
        this.evalExpr(expression, state, ctx);
      }
      for (const statement of block.statements) {
        this.execStatement(statement, state, ctx);
      }
      if (cfg.conciseReturn && id === cfg.entry) {
        const value = this.evalExpr(cfg.conciseReturn, state, ctx);
        ctx.returnTaint = joinState(ctx.returnTaint, value.state);
      }

      for (const edge of block.edges) {
        const next = state.clone();
        if (edge.flags?.authGuarded) next.authGuarded = true;
        if (edge.flags?.sanitized) {
          for (const key of edge.flags.sanitized) {
            const existing = next.values.get(key);
            if (existing) next.values.set(key, applySanitizer(existing));
          }
        }

        const target = inStates.get(edge.to);
        if (!target) {
          inStates.set(edge.to, next);
          if (!queued.has(edge.to)) {
            queue.push(edge.to);
            queued.add(edge.to);
          }
          continue;
        }

        const changed = joinStates(target, next);
        if (!changed) continue;

        if ((visits.get(edge.to) ?? 0) >= MAX_BLOCK_VISITS) {
          // Widening: stop iterating, accept UNKNOWN instead of looping forever.
          widenState(target);
          ctx.widened = true;
          continue;
        }

        if (!queued.has(edge.to)) {
          queue.push(edge.to);
          queued.add(edge.to);
        }
      }
    }

    return {
      sinkHits: ctx.hits,
      returnsTainted: ctx.returnTaint === 'TAINTED' || ctx.returnTaint === 'UNKNOWN',
      returnTaint: ctx.returnTaint,
      unknownReason: ctx.unknownReason,
      iterations: ctx.maxVisits,
      widened: ctx.widened,
    };
  }

  /* ------------------------------------------------------------ seeding */

  private seed(state: AnalysisState, ref: FunctionRef, sources: SourceSpec[]): void {
    for (const source of sources) {
      const origin = {
        kind: source.kind === 'param' ? ('function-param' as const) : ('route-param' as const),
        label: source.label,
        filePath: ref.relPath,
        line: ref.startLine,
        steps: [],
      };

      if (source.kind === 'param') {
        const parameter = ref.node.parameters[source.index];
        if (!parameter) continue;
        const value: TaintValue = {
          state: 'TAINTED',
          isContainer: source.container,
          containerKind: source.container ? 'source' : undefined,
          origin,
        };
        this.bindName(parameter.name, value, undefined, state);
        continue;
      }

      state.values.set(source.key, {
        state: 'TAINTED',
        isContainer: source.container,
        containerKind: source.container ? 'source' : undefined,
        origin,
      });
    }
  }

  /* --------------------------------------------------------- statements */

  private execStatement(statement: ts.Statement, state: AnalysisState, ctx: RunContext): void {
    if (ts.isVariableStatement(statement)) {
      this.execDeclarationList(statement.declarationList, state, ctx);
      return;
    }
    if (ts.isVariableDeclarationList(statement)) {
      this.execDeclarationList(statement, state, ctx);
      return;
    }
    if (ts.isExpressionStatement(statement)) {
      this.evalExpr(statement.expression, state, ctx);
      return;
    }
    if (ts.isReturnStatement(statement)) {
      if (statement.expression) {
        const value = this.evalExpr(statement.expression, state, ctx);
        ctx.returnTaint = joinState(ctx.returnTaint, value.state);
      }
      return;
    }
    if (ts.isThrowStatement(statement)) {
      if (statement.expression) this.evalExpr(statement.expression, state, ctx);
      return;
    }
    if (ts.isBreakStatement(statement) || ts.isContinueStatement(statement) || ts.isEmptyStatement(statement)) {
      return;
    }
    if (ts.isBlock(statement)) {
      for (const inner of statement.statements) this.execStatement(inner, state, ctx);
      return;
    }
    this.scanChildren(statement, state, ctx);
  }

  private execDeclarationList(list: ts.VariableDeclarationList, state: AnalysisState, ctx: RunContext): void {
    for (const declaration of list.declarations) {
      const value = declaration.initializer
        ? this.evalExpr(declaration.initializer, state, ctx)
        : UNTAINTED_VALUE;
      this.bindName(declaration.name, value, declaration.initializer, state);
    }
  }

  private bindName(
    name: ts.BindingName,
    value: TaintValue,
    initializer: ts.Expression | undefined,
    state: AnalysisState,
  ): void {
    if (ts.isIdentifier(name)) {
      state.values.set(name.text, value);
      return;
    }

    if (ts.isObjectBindingPattern(name)) {
      for (const element of name.elements) {
        if (element.dotDotDotToken) {
          this.bindName(element.name, value, initializer, state);
          continue;
        }
        const propertyName = element.propertyName
          ? ts.isIdentifier(element.propertyName) || ts.isStringLiteralLike(element.propertyName)
            ? element.propertyName.text
            : null
          : ts.isIdentifier(element.name)
            ? element.name.text
            : null;

        if (propertyName === null) {
          state.values.set(name.getText().slice(0, 40), unknownValue('computed destructuring'));
          continue;
        }

        let elementValue: TaintValue;
        const baseKey = initializer ? exprKey(initializer) : null;
        if (baseKey) {
          elementValue = lookupValue(state, `${baseKey}.${propertyName}`);
        } else {
          elementValue = { state: value.state, isContainer: false, origin: value.origin };
        }
        this.bindName(element.name, elementValue, undefined, state);
      }
      return;
    }

    if (ts.isArrayBindingPattern(name)) {
      for (const element of name.elements) {
        if (ts.isBindingElement(element)) {
          const elementValue: TaintValue = { state: value.state, isContainer: false, origin: value.origin };
          this.bindName(element.name, elementValue, undefined, state);
        }
      }
    }
  }

  /* -------------------------------------------------------- expressions */

  private evalExpr(node: ts.Expression, state: AnalysisState, ctx: RunContext): TaintValue {
    if (ts.isIdentifier(node) || ts.isPropertyAccessExpression(node)) {
      const key = exprKey(node);
      if (key) return lookupValue(state, key);
      if (ts.isPropertyAccessExpression(node)) {
        const base = this.evalExpr(node.expression, state, ctx);
        return { state: base.state, isContainer: false, origin: base.origin };
      }
      return UNTAINTED_VALUE;
    }

    if (ts.isElementAccessExpression(node)) {
      const receiver = this.evalExpr(node.expression, state, ctx);
      const index = this.evalExpr(node.argumentExpression, state, ctx);
      if (index.state !== 'UNTAINTED') {
        ctx.unknownReason ??= `dynamic property access with tainted key (${node.getText().slice(0, 60)})`;
        return unknownValue('dynamic property access', index.origin);
      }
      return { state: receiver.state, isContainer: false, origin: receiver.origin };
    }

    if (ts.isCallExpression(node)) return this.evalCall(node, state, ctx);
    if (ts.isNewExpression(node)) return this.evalNew(node, state, ctx);
    if (ts.isTaggedTemplateExpression(node)) return this.evalTaggedTemplate(node, state, ctx);

    if (ts.isBinaryExpression(node)) {
      if (isAssignment(node.operatorToken.kind)) return this.execAssignment(node, state, ctx);
      const left = this.evalExpr(node.left, state, ctx);
      const right = this.evalExpr(node.right, state, ctx);
      if (isComparison(node.operatorToken.kind)) return UNTAINTED_VALUE;
      return joinValue(left, right);
    }

    if (ts.isPrefixUnaryExpression(node)) {
      const operand = this.evalExpr(node.operand, state, ctx);
      if (node.operator === ts.SyntaxKind.ExclamationToken) return UNTAINTED_VALUE;
      if (isNumericUnary(node)) return applySanitizer(operand);
      return operand;
    }

    if (ts.isPostfixUnaryExpression(node)) {
      const operand = this.evalExpr(node.operand, state, ctx);
      return applySanitizer(operand);
    }

    if (ts.isConditionalExpression(node)) {
      this.evalExpr(node.condition, state, ctx);
      const whenTrue = this.evalExpr(node.whenTrue, state, ctx);
      const whenFalse = this.evalExpr(node.whenFalse, state, ctx);
      return joinValue(whenTrue, whenFalse);
    }

    if (ts.isAwaitExpression(node) || ts.isYieldExpression(node)) {
      const inner = node.expression;
      return inner ? this.evalExpr(inner, state, ctx) : UNTAINTED_VALUE;
    }

    if (
      ts.isParenthesizedExpression(node) ||
      ts.isNonNullExpression(node) ||
      ts.isAsExpression(node) ||
      ts.isTypeAssertionExpression(node) ||
      ts.isSatisfiesExpression(node)
    ) {
      return this.evalExpr(node.expression, state, ctx);
    }

    if (ts.isTemplateExpression(node)) {
      let result = UNTAINTED_VALUE;
      for (const span of node.templateSpans) {
        result = joinValue(result, this.evalExpr(span.expression, state, ctx));
      }
      return result;
    }

    if (ts.isObjectLiteralExpression(node)) {
      let result = UNTAINTED_VALUE;
      let embedsContainer = false;
      for (const property of node.properties) {
        let propertyValue: TaintValue | null = null;
        if (ts.isPropertyAssignment(property)) {
          propertyValue = this.evalExpr(property.initializer, state, ctx);
        } else if (ts.isShorthandPropertyAssignment(property)) {
          propertyValue = lookupValue(state, property.name.text);
        } else if (ts.isSpreadAssignment(property)) {
          propertyValue = this.evalExpr(property.expression, state, ctx);
        }
        if (!propertyValue) continue;
        result = joinValue(result, propertyValue);
        if (propertyValue.isContainer) embedsContainer = true;
      }
      return {
        state: result.state,
        isContainer: true,
        containerKind: 'literal',
        embedsContainer,
        origin: result.origin,
      };
    }

    if (ts.isArrayLiteralExpression(node)) {
      let result = UNTAINTED_VALUE;
      let embedsContainer = false;
      for (const element of node.elements) {
        const elementValue = ts.isSpreadElement(element)
          ? this.evalExpr(element.expression, state, ctx)
          : this.evalExpr(element, state, ctx);
        result = joinValue(result, elementValue);
        if (elementValue.isContainer) embedsContainer = true;
      }
      return {
        state: result.state,
        isContainer: true,
        containerKind: 'literal',
        embedsContainer,
        origin: result.origin,
      };
    }

    if (ts.isSpreadElement(node)) return this.evalExpr(node.expression, state, ctx);

    if (ts.isArrowFunction(node) || ts.isFunctionExpression(node)) {
      // Analysed separately as a callback / handler.
      return UNTAINTED_VALUE;
    }

    if (
      ts.isStringLiteralLike(node) ||
      ts.isNumericLiteral(node) ||
      ts.isBigIntLiteral(node) ||
      ts.isRegularExpressionLiteral(node) ||
      ts.isNoSubstitutionTemplateLiteral(node) ||
      node.kind === ts.SyntaxKind.TrueKeyword ||
      node.kind === ts.SyntaxKind.FalseKeyword ||
      node.kind === ts.SyntaxKind.NullKeyword ||
      node.kind === ts.SyntaxKind.ThisKeyword ||
      ts.isTypeOfExpression(node) ||
      ts.isDeleteExpression(node) ||
      ts.isVoidExpression(node)
    ) {
      return UNTAINTED_VALUE;
    }

    this.scanChildren(node, state, ctx);
    return UNTAINTED_VALUE;
  }

  private execAssignment(node: ts.BinaryExpression, state: AnalysisState, ctx: RunContext): TaintValue {
    const right = this.evalExpr(node.right, state, ctx);
    const target = node.left;

    const key = exprKey(target);
    if (key) {
      const compound = node.operatorToken.kind !== ts.SyntaxKind.EqualsToken;
      const existing = compound ? lookupValue(state, key) : UNTAINTED_VALUE;
      const value = compound ? joinValue(existing, right) : right;
      state.values.set(key, value);
      return value;
    }

    if (ts.isElementAccessExpression(target)) {
      const receiverKey = exprKey(target.expression);
      const indexValue = this.evalExpr(target.argumentExpression, state, ctx);
      ctx.unknownReason ??= `dynamic property assignment (${target.getText().slice(0, 60)})`;
      if (receiverKey) {
        state.values.set(receiverKey, unknownValue('dynamic property assignment', indexValue.origin));
      }
      return right;
    }

    this.evalExpr(target, state, ctx);
    return right;
  }

  private evalNew(node: ts.NewExpression, state: AnalysisState, ctx: RunContext): TaintValue {
    const argValues: TaintValue[] = [];
    for (const argument of node.arguments ?? []) {
      argValues.push(this.evalExpr(argument, state, ctx));
    }

    const sink = classifyNewExpression(node);
    if (sink) {
      this.recordSink(node, sink, argValues, state, ctx, 'new Function');
    }

    return joinValues(argValues);
  }

  private evalTaggedTemplate(node: ts.TaggedTemplateExpression, state: AnalysisState, ctx: RunContext): TaintValue {
    let result = UNTAINTED_VALUE;
    if (ts.isTemplateExpression(node.template)) {
      for (const span of node.template.templateSpans) {
        result = joinValue(result, this.evalExpr(span.expression, state, ctx));
      }
    }

    const tagPath = ts.isPropertyAccessExpression(node.tag)
      ? [exprKey(node.tag.expression) ?? '', node.tag.name.text].filter(Boolean)
      : ts.isIdentifier(node.tag)
        ? [node.tag.text]
        : [];
    const name = tagPath[tagPath.length - 1] ?? '';

    const sink = classifySink(
      {
        path: tagPath,
        full: tagPath.join('.'),
        name,
        root: tagPath[0] ?? '',
        receiver: tagPath.length > 1 ? tagPath.slice(0, -1).join('.') : null,
        receiverPath: tagPath.slice(0, -1),
        module: null,
        importedName: null,
        dynamic: false,
      },
      [],
    );

    if (sink && !sink.safe) {
      this.recordSink(node, sink, [result], state, ctx, `${tagPath.join('.')}\`…\``);
    }

    return result;
  }

  /* --------------------------------------------------------------- calls */

  private evalCall(node: ts.CallExpression, state: AnalysisState, ctx: RunContext): TaintValue {
    const info = describeCall(this.env, node);

    const argValues: TaintValue[] = [];
    for (const argument of node.arguments) {
      argValues.push(this.evalExpr(argument, state, ctx));
    }

    let receiverValue = UNTAINTED_VALUE;
    if (ts.isPropertyAccessExpression(node.expression)) {
      receiverValue = this.evalExpr(node.expression.expression, state, ctx);
    }

    if (info.dynamic && ts.isElementAccessExpression(node.expression)) {
      const keyValue = this.evalExpr(node.expression.argumentExpression, state, ctx);
      if (keyValue.state !== 'UNTAINTED') {
        ctx.unknownReason ??= `dynamic dispatch (${node.expression.getText().slice(0, 60)})`;
        return unknownValue('dynamic dispatch', keyValue.origin);
      }
    }

    const sanitizer = matchSanitizer(this.env, node, info);
    const sink = classifySink(info, node.arguments);
    if (sink && !sink.safe) {
      this.recordSink(node, sink, argValues, state, ctx, info.full);
    }

    const calleeId = this.env.resolveFunctionId(node.expression);
    if (calleeId) {
      const summary = this.env.summaries.get(calleeId);
      if (!summary) {
        ctx.unknownReason ??= `call to ${info.full} could not be summarised`;
        return unknownValue(`unsummarised call ${info.full}`);
      }

      let result = UNTAINTED_VALUE;
      const line = this.lineOf(node, ctx);

      for (let index = 0; index < argValues.length; index += 1) {
        const value = argValues[index]!;
        if (value.state === 'UNTAINTED') continue;

        if (value.state !== 'SANITIZED') {
          for (const hit of summary.paramToSinkHits[index] ?? []) {
            this.pushHit(ctx, {
              ...hit,
              taint: value.state,
              // The callee's own record of the sink argument wins: it knows
              // whether the value reaching the sink is a container.
              authGuarded: state.authGuarded && hit.authGuarded,
              fromParam: ctx.attribution,
              origin: value.origin ?? hit.origin,
              via: [
                {
                  functionId: ctx.ref.id,
                  calleeName: info.full,
                  filePath: ctx.relPath,
                  line,
                  argIndex: index,
                } satisfies CallSite,
                ...hit.via,
              ],
            });
          }
        }

        if (summary.paramToReturn[index]) {
          result = joinValue(result, { state: value.state, isContainer: false, origin: value.origin });
        }
      }

      if (summary.unknownReason) ctx.unknownReason ??= summary.unknownReason;
      return result;
    }

    const callbackValue = this.analyzeCallbacks(node, info, argValues, receiverValue, state, ctx);

    const dynamicSource = this.matchDynamicSource(node, info, argValues, ctx);
    if (dynamicSource) return dynamicSource;

    if (sanitizer) {
      return applySanitizer(joinValues(argValues));
    }

    if (producesBoolean(info)) return UNTAINTED_VALUE;

    const parts = [...argValues];
    if (ts.isPropertyAccessExpression(node.expression)) parts.push(receiverValue);
    if (callbackValue.state !== 'UNTAINTED') parts.push(callbackValue);
    return joinValues(parts);
  }

  private matchDynamicSource(
    node: ts.CallExpression,
    info: CallInfo,
    argValues: TaintValue[],
    ctx: RunContext,
  ): TaintValue | null {
    const origin = {
      kind: 'route-param' as const,
      label: info.full,
      filePath: ctx.relPath,
      line: this.lineOf(node, ctx),
      steps: [],
    };

    const bodyProducing = new Set(['json', 'text', 'formData', 'arrayBuffer', 'blob']);
    if (bodyProducing.has(info.name) && REQUEST_LIKE_ROOT_RE.test(info.root)) {
      return { state: 'TAINTED', isContainer: true, origin };
    }

    if (info.name === 'get' && info.receiver && /(searchParams|formData|cookies|headers|params|query)/i.test(info.receiver)) {
      return { state: 'TAINTED', isContainer: false, origin };
    }

    if ((info.name === 'headers' || info.name === 'cookies') && info.module === 'next/headers') {
      return { state: 'TAINTED', isContainer: true, origin };
    }

    if (argValues.length === 0) return null;
    return null;
  }

  private analyzeCallbacks(
    node: ts.CallExpression,
    info: CallInfo,
    argValues: TaintValue[],
    receiverValue: TaintValue,
    state: AnalysisState,
    ctx: RunContext,
  ): TaintValue {
    if (ctx.depth >= MAX_CALLBACK_DEPTH) return UNTAINTED_VALUE;

    const isArrayMethod = ARRAY_CALLBACK_METHODS.has(info.name);
    const isPromiseMethod = info.name === 'then' || info.name === 'catch' || info.name === 'finally';

    const functionArgs = node.arguments.filter((argument) => this.functionRefFor(argument) !== null);
    if (functionArgs.length === 0) return UNTAINTED_VALUE;

    const nonFunctionValues = argValues.filter((_, index) => this.functionRefFor(node.arguments[index]!) === null);
    const dataTaint = isArrayMethod || isPromiseMethod ? receiverValue : joinValues(nonFunctionValues);
    if (dataTaint.state === 'UNTAINTED') return UNTAINTED_VALUE;

    let callbackReturn = UNTAINTED_VALUE;
    const line = this.lineOf(node, ctx);

    for (let index = 0; index < node.arguments.length; index += 1) {
      const ref = this.functionRefFor(node.arguments[index]!);
      if (!ref) continue;

      const specs: SourceSpec[] = ref.params.map((name, paramIndex) => ({
        kind: 'param',
        index: paramIndex,
        name,
        container: true,
        label: `${info.full} callback parameter`,
      }));

      const sub = this.analyze(ref, specs, ctx.attribution, ctx.depth + 1);
      for (const hit of sub.sinkHits) {
        this.pushHit(ctx, {
          ...hit,
          fromParam: ctx.attribution,
          via: [
            { functionId: ctx.ref.id, calleeName: info.full, filePath: ctx.relPath, line, argIndex: index },
            ...hit.via,
          ],
        });
      }
      if (sub.unknownReason) ctx.unknownReason ??= sub.unknownReason;
      callbackReturn = joinValue(callbackReturn, { state: sub.returnTaint, isContainer: false });
    }

    if (ARRAY_RESULT_METHODS.has(info.name) || isPromiseMethod) {
      return joinValue(receiverValue, callbackReturn);
    }
    return UNTAINTED_VALUE;
  }

  private functionRefFor(expression: ts.Expression): FunctionRef | null {
    if (ts.isArrowFunction(expression) || ts.isFunctionExpression(expression)) {
      const id = this.env.functionIdByNode.get(expression);
      return id ? this.env.functions.get(id) ?? null : null;
    }
    const id = this.env.resolveFunctionId(expression);
    return id ? this.env.functions.get(id) ?? null : null;
  }

  /* ---------------------------------------------------------------- hits */

  private recordSink(
    node: ts.Node,
    sink: SinkMatch,
    argValues: TaintValue[],
    state: AnalysisState,
    ctx: RunContext,
    callee: string,
  ): void {
    const line = this.lineOf(node, ctx);
    const column = ctx.sourceFile.getLineAndCharacterOfPosition(node.getStart(ctx.sourceFile)).character + 1;

    for (const index of sink.argIndexes) {
      const value = argValues[index] ?? UNTAINTED_VALUE;
      if (value.state === 'UNTAINTED' || value.state === 'SANITIZED') continue;

      this.pushHit(ctx, {
        sinkType: sink.type,
        callee,
        filePath: ctx.relPath,
        line,
        column,
        argIndexes: sink.argIndexes,
        argIndex: index,
        taint: value.state,
        containerArg: value.isContainer,
        argIsSourceContainer: value.containerKind === 'source',
        argContainsContainer: value.embedsContainer === true,
        authGuarded: state.authGuarded,
        sinkFunctionId: ctx.ref.id,
        fromParam: ctx.attribution,
        via: [],
        origin: value.origin,
      });
    }
  }

  private pushHit(ctx: RunContext, hit: SinkHit): void {
    const key = [
      hit.sinkType,
      hit.filePath,
      hit.line,
      hit.column ?? 0,
      hit.argIndex,
      hit.fromParam ?? 'x',
      hit.via.map((step) => `${step.filePath}:${step.line}`).join('>'),
    ].join('|');
    if (ctx.seenHits.has(key)) return;
    ctx.seenHits.add(key);
    ctx.hits.push(hit);
  }

  private lineOf(node: ts.Node, ctx: RunContext): number {
    return ctx.sourceFile.getLineAndCharacterOfPosition(node.getStart(ctx.sourceFile)).line + 1;
  }

  private scanChildren(node: ts.Node, state: AnalysisState, ctx: RunContext): void {
    ts.forEachChild(node, (child) => {
      if (ts.isCallExpression(child)) {
        this.evalExpr(child, state, ctx);
        return;
      }
      if (ts.isNewExpression(child)) {
        this.evalExpr(child, state, ctx);
        return;
      }
      this.scanChildren(child, state, ctx);
    });
  }
}

/** Wrap a value with an extra provenance step (used by rules/attack paths). */
export function appendStep(value: TaintValue, step: { label: string; filePath: string; line: number }): TaintValue {
  if (!value.origin) return value;
  return { ...value, origin: withStep(value.origin, step) };
}
