import ts from 'typescript';
import type { FileIR, ProofGateConfig } from '@proofgate/types';
import type { ProgramContext } from '../adapters/ts-program';
import type { FunctionRef, SummaryEntry } from '../analysis/types';
import type { ImportMap } from '../indexers/import-map';

/**
 * Shared analysis environment: the program, the checker and every lookup the
 * indexers, the CFG builder, the taint engine and the rules need.
 */
export interface Env {
  rootDir: string;
  program: ts.Program;
  checker: ts.TypeChecker;
  config: ProofGateConfig;
  sourceFiles: Map<string, ts.SourceFile>;
  relPath(sourceFile: ts.SourceFile): string;
  fileIRs: Map<string, FileIR>;
  functions: Map<string, FunctionRef>;
  /** Node (function, or the variable/property declaration holding it) -> id. */
  functionIdByNode: Map<ts.Node, string>;
  importMaps: Map<string, ImportMap>;
  summaries: Map<string, SummaryEntry>;
  warnings: string[];
  note(message: string): void;
  functionRef(id: string | undefined | null): FunctionRef | undefined;
  /** Resolve any expression/identifier to a known function id, across files. */
  resolveFunctionId(node: ts.Node | undefined): string | null;
}

export function createEnv(ctx: ProgramContext, config: ProofGateConfig): Env {
  const functions = new Map<string, FunctionRef>();
  const functionIdByNode = new Map<ts.Node, string>();

  const env: Env = {
    rootDir: ctx.rootDir,
    program: ctx.program,
    checker: ctx.checker,
    config,
    sourceFiles: ctx.sourceFiles,
    relPath(sourceFile: ts.SourceFile): string {
      for (const [rel, candidate] of ctx.sourceFiles) {
        if (candidate === sourceFile) return rel;
      }
      return sourceFile.fileName;
    },
    fileIRs: new Map(),
    functions,
    functionIdByNode,
    importMaps: new Map(),
    summaries: new Map(),
    warnings: [...ctx.warnings],
    note(message: string): void {
      env.warnings.push(message);
    },
    functionRef(id: string | undefined | null): FunctionRef | undefined {
      if (!id) return undefined;
      return functions.get(id);
    },
    resolveFunctionId(node: ts.Node | undefined): string | null {
      if (!node) return null;
      const direct = functionIdByNode.get(node);
      if (direct) return direct;

      const symbol = ctx.checker.getSymbolAtLocation(node);
      if (!symbol) return null;
      const target = symbol.flags & ts.SymbolFlags.Alias ? ctx.checker.getAliasedSymbol(symbol) : symbol;
      for (const declaration of target.declarations ?? []) {
        const id = functionIdByNode.get(declaration);
        if (id) return id;
        if (ts.isVariableDeclaration(declaration) && declaration.initializer) {
          const viaInit = functionIdByNode.get(declaration.initializer);
          if (viaInit) return viaInit;
        }
        if (ts.isPropertyAssignment(declaration) && declaration.initializer) {
          const viaInit = functionIdByNode.get(declaration.initializer);
          if (viaInit) return viaInit;
        }
        if (ts.isExportAssignment(declaration) && declaration.expression) {
          const viaInit = functionIdByNode.get(declaration.expression);
          if (viaInit) return viaInit;
        }
      }
      return null;
    },
  };

  return env;
}
