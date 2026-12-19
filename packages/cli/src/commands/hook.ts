import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type { CliDeps } from '../io';

export const HOOK_MARKER = '# proofgate:hook';
export const HOOK_BACKUP = 'pre-commit.proofgate-backup';

const HOOK_BODY = `#!/bin/sh
${HOOK_MARKER}
# Installed by \`proofgate hook install\`. Remove with \`proofgate hook uninstall\`.
HOOK_DIR=$(dirname "$0")

if command -v proofgate >/dev/null 2>&1; then
  PROOFGATE="proofgate"
elif [ -x "./node_modules/.bin/proofgate" ]; then
  PROOFGATE="./node_modules/.bin/proofgate"
else
  PROOFGATE="npx --no-install proofgate"
fi

# Scan the staged diff; a BLOCK decision fails the commit.
$PROOFGATE scan --staged --quiet || exit 1

if [ -x "$HOOK_DIR/${HOOK_BACKUP}" ]; then
  "$HOOK_DIR/${HOOK_BACKUP}" || exit 1
fi
`;

export function hooksDir(rootDir: string): string {
  try {
    const relative = execFileSync('git', ['rev-parse', '--git-path', 'hooks'], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    }).trim();
    return path.resolve(rootDir, relative);
  } catch {
    return path.join(rootDir, '.git', 'hooks');
  }
}

function readHook(filePath: string): string | null {
  try {
    return fs.existsSync(filePath) ? fs.readFileSync(filePath, 'utf8') : null;
  } catch {
    return null;
  }
}

export interface HookStatus {
  dir: string;
  installed: boolean;
  foreign: boolean;
  chained: boolean;
}

export function hookStatus(rootDir: string): HookStatus {
  const dir = hooksDir(rootDir);
  const hookPath = path.join(dir, 'pre-commit');
  const existing = readHook(hookPath);
  const backup = path.join(dir, HOOK_BACKUP);
  return {
    dir,
    installed: existing !== null && existing.includes(HOOK_MARKER),
    foreign: existing !== null && !existing.includes(HOOK_MARKER),
    chained: fs.existsSync(backup),
  };
}

export function runHook(deps: CliDeps, action: 'install' | 'uninstall' | 'status'): number {
  const { io, cwd } = deps;
  const rootDir = path.resolve(cwd);
  const status = hookStatus(rootDir);
  const hookPath = path.join(status.dir, 'pre-commit');
  const backupPath = path.join(status.dir, HOOK_BACKUP);

  if (action === 'status') {
    if (status.installed) {
      io.out(`ProofGate pre-commit hook installed${status.chained ? ` (chaining ${HOOK_BACKUP})` : ''} in ${status.dir}`);
    } else if (status.foreign) {
      io.out(`A different pre-commit hook exists in ${status.dir}; run \`proofgate hook install\` to chain it.`);
    } else {
      io.out(`No pre-commit hook in ${status.dir}.`);
    }
    return 0;
  }

  if (action === 'install') {
    if (status.installed) {
      io.out('ProofGate pre-commit hook is already installed.');
      return 0;
    }
    if (status.foreign) {
      // Keep the existing hook: back it up and run it after our scan.
      fs.copyFileSync(hookPath, backupPath);
      io.out(`Existing pre-commit hook copied to ${HOOK_BACKUP} and will run after the ProofGate scan.`);
    }
    fs.mkdirSync(status.dir, { recursive: true });
    fs.writeFileSync(hookPath, HOOK_BODY, { encoding: 'utf8', mode: 0o755 });
    try {
      fs.chmodSync(hookPath, 0o755);
    } catch {
      /* Windows: the mode bit is advisory, git runs the hook through sh */
    }
    io.out(`Installed pre-commit hook at ${hookPath}`);
    io.out('Every commit now scans the staged diff; BLOCK findings fail the commit.');
    return 0;
  }

  // uninstall
  if (!status.installed) {
    io.out('No ProofGate pre-commit hook to remove.');
    return 0;
  }
  if (status.chained) {
    fs.copyFileSync(backupPath, hookPath);
    fs.rmSync(backupPath, { force: true });
    io.out(`Restored the previous pre-commit hook from ${HOOK_BACKUP}.`);
    return 0;
  }
  fs.rmSync(hookPath, { force: true });
  io.out(`Removed ${hookPath}`);
  return 0;
}
