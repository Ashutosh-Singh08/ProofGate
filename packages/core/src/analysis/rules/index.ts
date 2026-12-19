import type { CoreRule } from './rule-context';
import { authRule } from './auth';
import { cmdExecRule } from './cmd-exec';
import { configRule } from './config';
import { idorRule } from './idor';
import { nosqliRule } from './nosqli';
import { pathTraversalRule } from './path-traversal';
import { redirectRule } from './redirect';
import { secretsRule } from './secrets';
import { sqliRule } from './sqli';
import { ssrfRule } from './ssrf';

/** All ten PRD rules. */
export const ALL_RULES: CoreRule[] = [
  sqliRule,
  nosqliRule,
  authRule,
  cmdExecRule,
  ssrfRule,
  pathTraversalRule,
  redirectRule,
  idorRule,
  secretsRule,
  configRule,
];

export { authRule, cmdExecRule, configRule, idorRule, nosqliRule, pathTraversalRule, redirectRule, secretsRule, sqliRule, ssrfRule };
