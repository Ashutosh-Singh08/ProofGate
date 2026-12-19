import { Command, CommanderError } from 'commander';
import { runDecide } from './commands/decide';
import { runDecisions } from './commands/decisions';
import { runFix } from './commands/fix';
import { runHook } from './commands/hook';
import { runInit } from './commands/init';
import { runPullDecisions } from './commands/pull-decisions';
import { runScan } from './commands/scan';
import { runUi } from './commands/ui';
import { processIO, type CliDeps } from './io';
import { CLI_VERSION } from './version';

export interface CliRunResult {
  exitCode: number;
  /** Closes anything the command left running (the `ui` server); null otherwise. */
  cleanup: (() => Promise<void>) | null;
}

export function createProgram(deps: CliDeps, state: { exitCode: number; cleanup: Array<() => Promise<void>> }): Command {
  const program = new Command();

  program
    .name('proofgate')
    .description('Deterministic security gate for JavaScript/TypeScript backends.')
    .version(CLI_VERSION)
    .exitOverride()
    .configureOutput({
      writeOut: (text) => deps.io.out(text.replace(/\n$/, '')),
      writeErr: (text) => deps.io.err(text.replace(/\n$/, '')),
    });

  program
    .command('init')
    .description('create .proofgate/config.json, an empty decision store and .gitignore entries')
    .option('--force', 'overwrite existing .proofgate files')
    .action((options: { force?: boolean }) => {
      state.exitCode = runInit(deps, options).exitCode;
    });

  program
    .command('scan')
    .description('analyse the repository and apply the gate')
    .option('--staged', 'analyse the staged diff (pre-commit default)')
    .option('--full', 'analyse every file (default)')
    .option('--range', 'analyse git diff <base>...<head>')
    .option('--base <ref>', 'base ref for --range', 'HEAD~1')
    .option('--head <ref>', 'head ref for --range', 'HEAD')
    .option('--rules <ids>', 'comma-separated rule ids to run')
    .option('--max-files <n>', 'bounded context window size', (value) => Number(value))
    .option('--max-depth <n>', 'bounded context BFS depth', (value) => Number(value))
    .option('--no-cache', 'ignore the summary cache')
    .option('--no-decisions', 'ignore .proofgate/decisions.json')
    .option('--json', 'print the raw ScanResult')
    .option('--sarif <file>', 'write a SARIF 2.1.0 report to <file>')
    .option('--pr-comment', 'print the idempotent PR comment Markdown')
    .option('--pr-comment-file <file>', 'write the PR comment Markdown to <file>')
    .option('--verbose', 'include attack paths and evidence for every finding')
    .option('--quiet', 'print only the gate verdict')
    .option('--fail-on <mode>', 'block | warn | never', 'block')
    .action(
      (options: {
        staged?: boolean;
        range?: boolean;
        base?: string;
        head?: string;
        rules?: string;
        maxFiles?: number;
        maxDepth?: number;
        cache?: boolean;
        decisions?: boolean;
        json?: boolean;
        sarif?: string;
        prComment?: boolean;
        prCommentFile?: string;
        verbose?: boolean;
        quiet?: boolean;
        failOn?: string;
      }) => {
        const failOn = options.failOn === 'warn' || options.failOn === 'never' ? options.failOn : 'block';
        state.exitCode = runScan(deps, {
          ...options,
          noCache: options.cache === false,
          noDecisions: options.decisions === false,
          failOn,
        }).exitCode;
      },
    );

  program
    .command('fix')
    .description('prove a fix for one finding (FAIL -> PATCH -> PASS) and write the patch')
    .argument('<finding-id>', 'finding id or a unique suffix, from `proofgate scan --json`')
    .option('--provider <kind>', 'disabled | ollama | gemini (default: $PROOFGATE_LLM or disabled)')
    .option('--model <name>', 'model name for the provider')
    .option('--apply', 'apply the accepted patch to the working tree')
    .option('--out <file>', 'write the accepted patch here instead of .proofgate/verify/')
    .option('--staged', 'verify on top of the staged diff rather than HEAD')
    .option('--retries <n>', 'extra attempts after the first one (default 2)', (value) => Number(value))
    .option('--timeout <ms>', 'per-command timeout in milliseconds (default 15000)', (value) => Number(value))
    .option('--no-link-node-modules', 'do not link node_modules into the sandbox')
    .option('--sandbox <kind>', 'git (ephemeral worktree, default) | docker (hardened, network-less container)')
    .option('--keep-sandbox', 'keep the sandbox directory for debugging')
    .option('--explain', 'also print the bounded AI advisory (it can never change the gate)')
    .option('--json', 'print the verification result as JSON')
    .action(
      async (
        findingId: string,
        options: {
          provider?: string;
          model?: string;
          apply?: boolean;
          out?: string;
          staged?: boolean;
          retries?: number;
          timeout?: number;
          linkNodeModules?: boolean;
          keepSandbox?: boolean;
          sandbox?: string;
          explain?: boolean;
          json?: boolean;
        },
      ) => {
        const result = await runFix(deps, findingId, {
          provider: options.provider,
          model: options.model,
          apply: options.apply,
          out: options.out,
          staged: options.staged,
          retries: options.retries,
          timeout: options.timeout,
          noLinkNodeModules: options.linkNodeModules === false,
          keepSandbox: options.keepSandbox,
          sandbox: options.sandbox,
          explain: options.explain,
          json: options.json,
        });
        state.exitCode = result.exitCode;
      },
    );

  program
    .command('decide')
    .description('record a decision about a finding (suppress / false_positive / accepted_risk / fixed)')
    .argument('<finding-id>', 'finding id or a unique suffix, from `proofgate scan --json`')
    .option('--type <type>', 'decision type', 'accepted_risk')
    .option('--rationale <text>', 'why this decision is safe (required)')
    .option('--expires <when>', '2026-12-31, "in 90d" or "never"', 'never')
    .option('--by <name>', 'who decided (defaults to $PROOFGATE_USER or the OS user)')
    .option('--json', 'print the stored decision')
    .action((findingId: string, options) => {
      state.exitCode = runDecide(deps, findingId, options).exitCode;
    });

  program
    .command('decisions')
    .description('list recorded decisions, or revoke one')
    .option('--revoke <id>', 'revoke a decision so its finding resurfaces')
    .option('--json', 'print the decision store as JSON')
    .action((options) => {
      state.exitCode = runDecisions(deps, options);
    });

  program
    .command('hook')
    .description('manage the git pre-commit hook')
    .argument('<action>', 'install | uninstall | status')
    .action((action: string) => {
      if (action !== 'install' && action !== 'uninstall' && action !== 'status') {
        deps.io.err('hook action must be install, uninstall or status');
        state.exitCode = 2;
        return;
      }
      state.exitCode = runHook(deps, action);
    });

  program
    .command('pull-decisions')
    .description('merge decisions from a file or an HTTP endpoint into .proofgate/decisions.json')
    .option('--from <source>', 'file path or http(s) URL (or $PROOFGATE_DECISIONS_URL)')
    .option('--dry-run', 'report what would change without writing')
    .option('--json', 'print the import summary as JSON')
    .action(async (options) => {
      const result = await runPullDecisions(deps, options);
      state.exitCode = result.exitCode;
    });

  program
    .command('ui')
    .description('start the local console in this repository')
    .option('--port <port>', 'port to listen on', (value) => Number(value), 4173)
    .option('--host <host>', 'interface to bind', '127.0.0.1')
    .option('--root <dir>', 'repository shown by default', '.')
    .action(async (options) => {
      const result = await runUi(deps, options);
      state.exitCode = result.exitCode;
      if (result.started) {
        state.cleanup.push(async () => {
          await result.started!.close();
        });
      }
    });

  return program;
}

/** Run the CLI. `argv` is a full process argv (`['node', 'proofgate', ...]`). */
export async function runCli(argv: string[], overrides: Partial<CliDeps> = {}): Promise<CliRunResult> {
  const deps: CliDeps = {
    io: overrides.io ?? processIO,
    cwd: overrides.cwd ?? process.cwd(),
    now: overrides.now ?? (() => new Date()),
    env: overrides.env ?? process.env,
  };

  const state = { exitCode: 0, cleanup: [] as Array<() => Promise<void>> };

  const cleanup = (): (() => Promise<void>) | null =>
    state.cleanup.length === 0
      ? null
      : async () => {
          for (const close of state.cleanup) await close();
        };

  if (argv.slice(2).length === 0) {
    const program = createProgram(deps, state);
    program.outputHelp();
    return { exitCode: 0, cleanup: null };
  }

  const program = createProgram(deps, state);
  try {
    await program.parseAsync(argv);
  } catch (error) {
    if (error instanceof CommanderError) {
      // `--help` and `--version` land here with exitCode 0.
      return { exitCode: error.exitCode, cleanup: cleanup() };
    }
    deps.io.err(`proofgate failed: ${(error as Error).message}`);
    state.exitCode = 2;
  }

  return { exitCode: state.exitCode, cleanup: cleanup() };
}
