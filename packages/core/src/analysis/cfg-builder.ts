import ts from 'typescript';
import { guardEdgeFlags, type EdgeFlags } from './guards';

export interface CFGEdge {
  to: number;
  kind: 'fallthrough' | 'true' | 'false' | 'back' | 'exception' | 'return' | 'throw';
  flags?: EdgeFlags;
}

export interface CFGBlock {
  id: number;
  kind: 'entry' | 'exit' | 'normal' | 'branch' | 'loop';
  /** Expressions evaluated when the block is entered (conditions, initialisers). */
  pre: ts.Expression[];
  statements: ts.Statement[];
  edges: CFGEdge[];
  /** Condition for branch/loop blocks. */
  condition?: ts.Expression;
  /** True when the block was terminated by return/throw. */
  terminated: boolean;
}

export interface FunctionCFG {
  blocks: CFGBlock[];
  /** Always 0. */
  entry: number;
  /** Always 1. */
  exit: number;
  /** Set for concise arrow bodies: `async (req) => res.send(req.query.x)`. */
  conciseReturn?: ts.Expression;
}

interface Open {
  block: CFGBlock;
  flags?: EdgeFlags;
}

interface LoopContext {
  header: CFGBlock;
  after: CFGBlock;
}

export interface BuildCFGOptions {
  /** Extra validator call names treated as early-return sanitizers. */
  sanitizerCalls?: string[];
}

class Builder {
  blocks: CFGBlock[] = [];

  constructor(public readonly options: BuildCFGOptions = {}) {}

  newBlock(kind: CFGBlock['kind'] = 'normal'): CFGBlock {
    const block: CFGBlock = {
      id: this.blocks.length,
      kind,
      pre: [],
      statements: [],
      edges: [],
      terminated: false,
    };
    this.blocks.push(block);
    return block;
  }

  link(open: Open[], to: number, kind: CFGEdge['kind'] = 'fallthrough'): void {
    for (const entry of open) {
      entry.block.edges.push({ to, kind, flags: entry.flags });
      if (kind === 'return' || kind === 'throw') entry.block.terminated = true;
    }
  }

  append(open: Open[], statement: ts.Statement): void {
    for (const entry of open) entry.block.statements.push(statement);
  }

  appendPre(open: Open[], expression: ts.Expression): void {
    for (const entry of open) entry.block.pre.push(expression);
  }
}

function emitList(
  builder: Builder,
  statements: ts.NodeArray<ts.Statement> | ts.Statement[],
  entry: CFGBlock,
  loops: LoopContext[],
  exit: CFGBlock,
): Open[] {
  return emitListInto(builder, statements, [{ block: entry }], loops, exit);
}

function emitListInto(
  builder: Builder,
  statements: ts.NodeArray<ts.Statement> | ts.Statement[],
  open: Open[],
  loops: LoopContext[],
  exit: CFGBlock,
): Open[] {
  let current = open;
  for (const statement of statements) {
    if (current.length === 0) break;
    current = emitStatement(builder, statement, current, loops, exit);
  }
  return current;
}

function emitStatement(
  builder: Builder,
  statement: ts.Statement,
  open: Open[],
  loops: LoopContext[],
  exit: CFGBlock,
): Open[] {
  if (ts.isBlock(statement)) {
    return emitListInto(builder, statement.statements, open, loops, exit);
  }

  if (ts.isReturnStatement(statement)) {
    builder.append(open, statement);
    builder.link(open, exit.id, 'return');
    return [];
  }

  if (ts.isThrowStatement(statement)) {
    builder.append(open, statement);
    builder.link(open, exit.id, 'throw');
    return [];
  }

  if (ts.isBreakStatement(statement)) {
    builder.append(open, statement);
    const loop = loops[loops.length - 1];
    if (loop) builder.link(open, loop.after.id, 'fallthrough');
    return [];
  }

  if (ts.isContinueStatement(statement)) {
    builder.append(open, statement);
    const loop = loops[loops.length - 1];
    if (loop) builder.link(open, loop.header.id, 'back');
    return [];
  }

  if (ts.isIfStatement(statement)) {
    return emitIf(builder, statement, open, loops, exit);
  }

  if (
    ts.isForStatement(statement) ||
    ts.isForOfStatement(statement) ||
    ts.isForInStatement(statement) ||
    ts.isWhileStatement(statement) ||
    ts.isDoStatement(statement)
  ) {
    return emitLoop(builder, statement, open, loops, exit);
  }

  if (ts.isTryStatement(statement)) {
    return emitTry(builder, statement, open, loops, exit);
  }

  if (ts.isSwitchStatement(statement)) {
    return emitSwitch(builder, statement, open, loops, exit);
  }

  if (ts.isLabeledStatement(statement)) {
    return emitStatement(builder, statement.statement, open, loops, exit);
  }

  // Plain statement: keep it in the current block.
  builder.append(open, statement);
  return open;
}

function emitIf(
  builder: Builder,
  statement: ts.IfStatement,
  open: Open[],
  loops: LoopContext[],
  exit: CFGBlock,
): Open[] {
  const branch = builder.newBlock('branch');
  branch.condition = statement.expression;
  branch.pre.push(statement.expression);
  builder.link(open, branch.id, 'fallthrough');

  const thenEntry = builder.newBlock('normal');
  const elseEntry = builder.newBlock('normal');

  const thenOpen = emitStatement(builder, statement.thenStatement, [{ block: thenEntry }], loops, exit);
  const elseOpen = statement.elseStatement
    ? emitStatement(builder, statement.elseStatement, [{ block: elseEntry }], loops, exit)
    : [{ block: elseEntry }];

  const thenTerminates = thenOpen.length === 0;
  const elseTerminates = elseOpen.length === 0;
  const flags = guardEdgeFlags(
    statement.expression,
    thenTerminates,
    elseTerminates,
    builder.options.sanitizerCalls ?? [],
  );

  branch.edges.push({ to: thenEntry.id, kind: 'true', flags: flags.onTrue });
  branch.edges.push({ to: elseEntry.id, kind: 'false', flags: flags.onFalse });

  if (thenTerminates && elseTerminates) return [];

  const merge = builder.newBlock('normal');
  if (!thenTerminates) builder.link(thenOpen, merge.id, 'fallthrough');
  if (!elseTerminates) builder.link(elseOpen, merge.id, 'fallthrough');
  return [{ block: merge }];
}

function emitLoop(
  builder: Builder,
  statement: ts.ForStatement | ts.ForOfStatement | ts.ForInStatement | ts.WhileStatement | ts.DoStatement,
  open: Open[],
  loops: LoopContext[],
  exit: CFGBlock,
): Open[] {
  const after = builder.newBlock('normal');
  const header = builder.newBlock('loop');
  const body = builder.newBlock('normal');
  const loopContext: LoopContext = { header, after };

  if (ts.isForStatement(statement) && statement.initializer) {
    if (ts.isVariableDeclarationList(statement.initializer)) {
      builder.append(open, statement.initializer as unknown as ts.Statement);
    } else {
      builder.appendPre(open, statement.initializer);
    }
  }

  if (ts.isDoStatement(statement)) {
    builder.link(open, body.id, 'fallthrough');
    const bodyOpen = emitStatement(builder, statement.statement, [{ block: body }], [...loops, loopContext], exit);
    header.condition = statement.expression;
    header.pre.push(statement.expression);
    builder.link(bodyOpen, header.id, 'fallthrough');
    header.edges.push({ to: body.id, kind: 'back' });
    header.edges.push({ to: after.id, kind: 'false' });
    return [{ block: after }];
  }

  if (ts.isForOfStatement(statement) || ts.isForInStatement(statement)) {
    header.pre.push(statement.expression);
    header.condition = statement.expression;
  } else {
    const condition = ts.isForStatement(statement) ? statement.condition : statement.expression;
    if (condition) {
      header.condition = condition;
      header.pre.push(condition);
    }
  }

  builder.link(open, header.id, 'fallthrough');
  const bodyOpen = emitStatement(builder, statement.statement, [{ block: body }], [...loops, loopContext], exit);

  const incrementor = ts.isForStatement(statement) ? statement.incrementor : undefined;
  if (incrementor) {
    const incrementBlock = builder.newBlock('normal');
    incrementBlock.pre.push(incrementor);
    builder.link(bodyOpen, incrementBlock.id, 'fallthrough');
    incrementBlock.edges.push({ to: header.id, kind: 'back' });
  } else {
    builder.link(bodyOpen, header.id, 'back');
  }

  header.edges.push({ to: body.id, kind: 'true' });
  header.edges.push({ to: after.id, kind: 'false' });

  return [{ block: after }];
}

function emitTry(
  builder: Builder,
  statement: ts.TryStatement,
  open: Open[],
  loops: LoopContext[],
  exit: CFGBlock,
): Open[] {
  // Every block created from here on belongs to the protected region, so each
  // one gets an exception edge to the catch clause.
  const regionStart = builder.blocks.length;
  const tryEntry = builder.newBlock('normal');
  builder.link(open, tryEntry.id, 'fallthrough');

  const tryOpen = emitStatement(builder, statement.tryBlock, [{ block: tryEntry }], loops, exit);
  const tryBlocks = builder.blocks.slice(regionStart);

  let catchOpen: Open[] = [];
  if (statement.catchClause) {
    const catchEntry = builder.newBlock('normal');
    for (const block of tryBlocks) {
      block.edges.push({ to: catchEntry.id, kind: 'exception' });
    }
    catchOpen = emitStatement(builder, statement.catchClause.block, [{ block: catchEntry }], loops, exit);
  }

  let combined = [...tryOpen, ...catchOpen];
  if (statement.finallyBlock) {
    const finallyEntry = builder.newBlock('normal');
    for (const block of tryBlocks) {
      block.edges.push({ to: finallyEntry.id, kind: 'exception' });
    }
    builder.link(combined, finallyEntry.id, 'fallthrough');
    combined = emitStatement(builder, statement.finallyBlock, [{ block: finallyEntry }], loops, exit);
  }

  if (combined.length === 0) return [];
  const merge = builder.newBlock('normal');
  builder.link(combined, merge.id, 'fallthrough');
  return [{ block: merge }];
}

function emitSwitch(
  builder: Builder,
  statement: ts.SwitchStatement,
  open: Open[],
  loops: LoopContext[],
  exit: CFGBlock,
): Open[] {
  const dispatch = builder.newBlock('branch');
  dispatch.pre.push(statement.expression);
  dispatch.condition = statement.expression;
  builder.link(open, dispatch.id, 'fallthrough');

  const merge = builder.newBlock('normal');
  const openAfter: Open[] = [];

  for (const clause of statement.caseBlock.clauses) {
    const clauseEntry = builder.newBlock('normal');
    dispatch.edges.push({ to: clauseEntry.id, kind: 'fallthrough' });
    const clauseOpen = emitList(builder, clause.statements, clauseEntry, loops, exit);
    openAfter.push(...clauseOpen);
  }

  if (openAfter.length === 0) return [];
  builder.link(openAfter, merge.id, 'fallthrough');
  return [{ block: merge }];
}

/**
 * Build a basic-block CFG for a function body.
 *
 * Entry is always block 0 and exit block 1, so the analyser can seed and
 * collect state without searching. Early-return dominance is encoded as edge
 * flags (`authGuarded`, `sanitized`) rather than a separate dominance pass.
 */
export function buildCFG(fn: ts.FunctionLikeDeclaration, options: BuildCFGOptions = {}): FunctionCFG {
  const builder = new Builder(options);
  const entry = builder.newBlock('entry');
  const exit = builder.newBlock('exit');

  const body = fn.body;
  if (!body) {
    entry.edges.push({ to: exit.id, kind: 'fallthrough' });
    return { blocks: builder.blocks, entry: entry.id, exit: exit.id };
  }

  if (!ts.isBlock(body)) {
    entry.edges.push({ to: exit.id, kind: 'return' });
    entry.terminated = true;
    return { blocks: builder.blocks, entry: entry.id, exit: exit.id, conciseReturn: body };
  }

  const open = emitList(builder, body.statements, entry, [], exit);
  if (open.length > 0) {
    builder.link(open, exit.id, 'fallthrough');
  }

  return { blocks: builder.blocks, entry: entry.id, exit: exit.id };
}
