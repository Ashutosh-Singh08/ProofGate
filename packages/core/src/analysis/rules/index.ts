import type { CoreRule } from './rule-context';
import { authRule } from './auth';
import { cmdExecRule } from './cmd-exec';
import { nosqliRule } from './nosqli';
import { sqliRule } from './sqli';

/** Milestone 2 rule set (milestone 3 adds the remaining six). */
export const ALL_RULES: CoreRule[] = [sqliRule, nosqliRule, authRule, cmdExecRule];

export { authRule, cmdExecRule, nosqliRule, sqliRule };
