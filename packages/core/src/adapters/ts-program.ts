import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import { discoverSourceFiles, type DiscoveredFile } from '../util/file-discovery';
import { isInside, relPosix } from '../util/paths';

export interface ProgramContextOptions {
  rootDir: string;
  /** Explicit tsconfig path; when absent `tsconfig.json` in the root is used. */
  tsconfigPath?: string | null;
  /** Extra ignore globs (from `.proofgate/config.json`). */
  ignore?: string[];
  /** Restrict analysis to these repo-relative POSIX paths. */
  include?: string[];
}

export interface ProgramContext {
  rootDir: string;
  program: ts.Program;
  checker: ts.TypeChecker;
  options: ts.CompilerOptions;
  /** `tsconfig.json` was found, parsed and used. */
  usedTsconfig: boolean;
  /** Repo-relative POSIX path -> SourceFile. */
  sourceFiles: Map<string, ts.SourceFile>;
  /** Absolute path -> repo-relative POSIX path. */
  relByAbs: Map<string, string>;
  discovered: DiscoveredFile[];
  warnings: string[];
  /** Number of syntactic errors in a file (0 when clean). */
  syntaxErrorCount(filePath: string): number;
  sourceFile(filePath: string): ts.SourceFile | undefined;
}

/** Zero-config fallback used when a repo has no (or a broken) tsconfig. */
export function fallbackCompilerOptions(): ts.CompilerOptions {
  return {
    allowJs: true,
    checkJs: false,
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.NodeNext,
    noEmit: true,
    skipLibCheck: true,
    resolveJsonModule: true,
    strict: false,
  };
}

function readTsconfig(tsconfigPath: string): { options: ts.CompilerOptions; warnings: string[] } | null {
  if (!fs.existsSync(tsconfigPath)) return null;
  const read = ts.readConfigFile(tsconfigPath, ts.sys.readFile);
  if (read.error) {
    return {
      options: fallbackCompilerOptions(),
      warnings: [`invalid ${path.basename(tsconfigPath)}: ${ts.flattenDiagnosticMessageText(read.error.messageText, ' ')}`],
    };
  }
  const parsed = ts.parseJsonConfigFileContent(read.config, ts.sys, path.dirname(tsconfigPath));
  const warnings = parsed.errors
    .slice(0, 3)
    .map((error) => `tsconfig: ${ts.flattenDiagnosticMessageText(error.messageText, ' ')}`);
  return { options: parsed.options, warnings };
}

/**
 * Build a `ts.Program` for any JS/TS repository without ever throwing.
 *
 * - uses `tsconfig.json` when it parses, otherwise an in-memory fallback
 * - discovers files itself (so a strict tsconfig `include` cannot hide code)
 * - forces `allowJs` + `noEmit` so plain `.js` repos analyse and nothing is written
 */
export function createProgramContext(opts: ProgramContextOptions): ProgramContext {
  const warnings: string[] = [];
  const rootDir = path.resolve(opts.rootDir);

  const tsconfigPath = opts.tsconfigPath === undefined ? path.join(rootDir, 'tsconfig.json') : opts.tsconfigPath;
  let options = fallbackCompilerOptions();
  let usedTsconfig = false;

  if (tsconfigPath) {
    const loaded = readTsconfig(tsconfigPath);
    if (loaded) {
      options = { ...options, ...loaded.options };
      usedTsconfig = loaded.warnings.length === 0;
      warnings.push(...loaded.warnings);
      if (!usedTsconfig) {
        // Broken config: fall back to safe defaults entirely.
        options = fallbackCompilerOptions();
        usedTsconfig = false;
      }
    }
  }

  options = {
    ...options,
    allowJs: true,
    checkJs: false,
    noEmit: true,
    skipLibCheck: true,
    // ProofGate resolves symbols (imports, declarations), it does not type-check
    // application code. Skipping the default libraries removes ~2 MB of parsing
    // and binding work per run, which is the difference between a 2 s and a
    // sub-second cold start.
    noLib: true,
    types: [],
    declaration: false,
    declarationMap: false,
    sourceMap: false,
    incremental: false,
    composite: false,
  };
  if (!options.moduleResolution) options.moduleResolution = ts.ModuleResolutionKind.NodeNext;
  if (!options.target) options.target = ts.ScriptTarget.ES2022;

  const discovery = discoverSourceFiles(rootDir, opts.ignore ?? []);
  warnings.push(...discovery.warnings);

  const include = opts.include ? new Set(opts.include) : null;
  const discovered = include ? discovery.files.filter((file) => include.has(file.relPath)) : discovery.files;

  const program = ts.createProgram({
    rootNames: discovered.map((file) => file.absPath),
    options,
    host: undefined,
  });

  const sourceFiles = new Map<string, ts.SourceFile>();
  const relByAbs = new Map<string, string>();
  for (const file of discovered) {
    relByAbs.set(path.normalize(file.absPath), file.relPath);
  }

  for (const sourceFile of program.getSourceFiles()) {
    if (sourceFile.isDeclarationFile) continue;
    const abs = path.normalize(sourceFile.fileName);
    if (!isInside(rootDir, abs)) continue;
    const rel = relByAbs.get(abs) ?? relPosix(rootDir, abs);
    sourceFiles.set(rel, sourceFile);
  }

  const syntaxCache = new Map<string, number>();
  const checker = program.getTypeChecker();

  const context: ProgramContext = {
    rootDir,
    program,
    checker,
    options,
    usedTsconfig,
    sourceFiles,
    relByAbs,
    discovered,
    warnings,
    syntaxErrorCount(filePath: string): number {
      const cached = syntaxCache.get(filePath);
      if (cached !== undefined) return cached;
      const sourceFile = sourceFiles.get(filePath);
      if (!sourceFile) {
        syntaxCache.set(filePath, 0);
        return 0;
      }
      // Partial AST recovery: a file with syntax errors still produces a usable
      // tree, we only flag it so findings can be reported as lower confidence.
      const count = program.getSyntacticDiagnostics(sourceFile).length;
      syntaxCache.set(filePath, count);
      return count;
    },
    sourceFile(filePath: string): ts.SourceFile | undefined {
      return sourceFiles.get(filePath);
    },
  };

  return context;
}
