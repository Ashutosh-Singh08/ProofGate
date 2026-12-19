import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import type { CallGraph, FileIR, FunctionNode, ProofGateConfig, RepoIR, RouteNode, SinkNode } from '@proofgate/types';
import { createProgramContext, type ProgramContext } from '../adapters/ts-program';
import { describeCall } from '../analysis/call-info';
import { classifyNewExpression, classifySink } from '../analysis/sinks';
import type { FunctionRef } from '../analysis/types';
import { sha256 } from '../util/hash';
import { buildCallGraph } from './call-graph';
import { createEnv, type Env } from './env';
import { recognizeExpress } from './express-recognizer';
import { buildFunctionRegistry } from './function-registry';
import { buildImportMap } from './import-map';
import { recognizeNext } from './nextjs-recognizer';
import { scanConfigIssues, scanDockerfile } from './config-scanner';
import { scanSecrets } from './secret-scanner';

/** Dockerfiles are plain text, so they are found and read separately. */
function findDockerfiles(rootDir: string): Array<{ absPath: string; relPath: string }> {
  const found: Array<{ absPath: string; relPath: string }> = [];
  const skip = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'coverage']);
  const stack: string[] = [rootDir];
  let depth = 0;

  while (stack.length > 0 && depth < 4000) {
    const dir = stack.pop()!;
    depth += 1;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (skip.has(entry.name) || entry.name.startsWith('.')) continue;
        stack.push(path.join(dir, entry.name));
        continue;
      }
      if (entry.isFile() && /^Dockerfile(\..+)?$/i.test(entry.name)) {
        const absPath = path.join(dir, entry.name);
        found.push({ absPath, relPath: path.relative(rootDir, absPath).split(path.sep).join('/') });
      }
    }
  }

  return found;
}

export interface IndexOptions {
  rootDir: string;
  config: ProofGateConfig;
  tsconfigPath?: string | null;
  /** Restrict indexing to these repo-relative POSIX paths. */
  include?: string[];
}

export interface IndexResult {
  env: Env;
  program: ProgramContext;
  repo: RepoIR;
  routes: RouteNode[];
}

function toFunctionNode(ref: FunctionRef): FunctionNode {
  return {
    id: ref.id,
    name: ref.name,
    filePath: ref.relPath,
    startLine: ref.startLine,
    endLine: ref.endLine,
    params: ref.params,
    isExported: ref.isExported,
    isAsync: ref.isAsync,
    isServerAction: ref.isServerAction,
    isRouteHandler: ref.isRouteHandler,
  };
}

function collectSinks(env: Env, sourceFile: ts.SourceFile, relPath: string): SinkNode[] {
  const sinks: SinkNode[] = [];

  const push = (node: ts.Node, type: SinkNode['type'], callee: string, argIndexes: number[], safe: boolean, safeReason?: string): void => {
    const position = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
    sinks.push({
      id: `${relPath}:${position.line + 1}:${position.character + 1}:${callee}`,
      type,
      callee,
      filePath: relPath,
      line: position.line + 1,
      column: position.character + 1,
      argIndexes,
      safe,
      safeReason,
    });
  };

  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const match = classifySink(describeCall(env, node), node.arguments);
      if (match) push(node, match.type, match.callee, match.argIndexes, match.safe, match.safeReason);
    } else if (ts.isNewExpression(node)) {
      const match = classifyNewExpression(node);
      if (match) push(node, match.type, match.callee, match.argIndexes, match.safe, match.safeReason);
    }
    ts.forEachChild(node, visit);
  };

  ts.forEachChild(sourceFile, visit);
  return sinks;
}

function collectRoutes(env: Env): RouteNode[] {
  const express = recognizeExpress(env);
  const next = recognizeNext(env);
  env.warnings.push(...express.warnings, ...next.warnings);
  return [...express.routes, ...next.routes];
}

function buildRepo(env: Env, program: ProgramContext, routes: RouteNode[], callGraph: CallGraph): RepoIR {
  const routesByFile = new Map<string, RouteNode[]>();
  for (const route of routes) {
    const list = routesByFile.get(route.filePath) ?? [];
    list.push(route);
    routesByFile.set(route.filePath, list);
  }

  const functionsByFile = new Map<string, FunctionNode[]>();
  for (const ref of env.functions.values()) {
    const list = functionsByFile.get(ref.relPath) ?? [];
    list.push(toFunctionNode(ref));
    functionsByFile.set(ref.relPath, list);
  }

  const fileIRs: FileIR[] = [];
  for (const [relPath, sourceFile] of env.sourceFiles) {
    const functions = functionsByFile.get(relPath) ?? [];
    const importMap = env.importMaps.get(relPath);
    const syntaxErrors = program.syntaxErrorCount(relPath);

    fileIRs.push({
      filePath: relPath,
      contentHash: sha256(sourceFile.text),
      routes: routesByFile.get(relPath) ?? [],
      serverActions: functions.filter((fn) => fn.isServerAction),
      functions,
      imports: importMap?.edges ?? [],
      sinks: collectSinks(env, sourceFile, relPath),
      secrets: scanSecrets(sourceFile, relPath),
      configIssues: scanConfigIssues(sourceFile, relPath),
      partial: syntaxErrors > 0,
      warnings: syntaxErrors > 0 ? [`${syntaxErrors} syntax error(s); analysed with partial AST recovery`] : [],
    });
  }

  for (const dockerfile of findDockerfiles(env.rootDir)) {
    const text = fs.readFileSync(dockerfile.absPath, 'utf8');
    fileIRs.push({
      filePath: dockerfile.relPath,
      contentHash: sha256(text),
      routes: [],
      serverActions: [],
      functions: [],
      imports: [],
      sinks: [],
      secrets: [],
      configIssues: scanDockerfile(text, dockerfile.relPath),
      warnings: [],
    });
  }

  fileIRs.sort((a, b) => a.filePath.localeCompare(b.filePath));

  return {
    rootDir: env.rootDir,
    usedTsconfig: program.usedTsconfig,
    fileIRs,
    functions: [...env.functions.values()].map(toFunctionNode),
    callGraph,
    warnings: [...env.warnings],
  };
}

/**
 * Index a repository into the shared IR.
 *
 * Order matters: import maps first (sink classification needs them), then the
 * function registry (recognizers resolve handlers through it), then routes,
 * then the call graph.
 */
export function indexRepository(options: IndexOptions): IndexResult {
  const program = createProgramContext({
    rootDir: options.rootDir,
    tsconfigPath: options.tsconfigPath,
    ignore: options.config.ignore,
    include: options.include,
  });

  const env = createEnv(program, options.config);

  const knownFiles = new Set(program.sourceFiles.keys());
  for (const [relPath, sourceFile] of program.sourceFiles) {
    env.importMaps.set(relPath, buildImportMap(sourceFile, relPath, knownFiles));
  }

  buildFunctionRegistry(env);

  const routes = collectRoutes(env);
  const callGraph = buildCallGraph(env);
  const repo = buildRepo(env, program, routes, callGraph);

  return { env, program, repo, routes };
}
