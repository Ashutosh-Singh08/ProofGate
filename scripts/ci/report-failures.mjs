#!/usr/bin/env node
/**
 * Turn a saved unit-test log into GitHub Actions annotations.
 *
 * Usage: node scripts/ci/report-failures.mjs <log-file>
 *
 * The failing step already failed the job; this only makes the reason visible
 * on the run page (and to anyone reading the checks through the API) without
 * opening the raw log.
 */

import { appendFileSync, existsSync, readFileSync } from 'node:fs';

const logPath = process.argv[2];
if (!logPath || !existsSync(logPath)) {
  console.log('no unit-test log to report');
  process.exit(0);
}

const WANTED =
  /(\bFAIL\b|✕|×|\s→\s|AssertionError|TypeError|ReferenceError|SyntaxError|RangeError|Error:|Test Files|Tests\s+\d|ERR_PNPM|ELIFECYCLE)/;

const lines = readFileSync(logPath, 'utf8')
  // eslint-disable-next-line no-control-regex
  .replace(/\u001b\[[0-9;]*m/g, '')
  .split(/\r?\n/)
  // `pnpm -r run test` prefixes every line with the package it came from.
  .map((line) => line.replace(/^packages\/[\w.-]+ test:\s?/, ''));

const picked = lines.filter((line) => WANTED.test(line)).slice(0, 60);

if (picked.length > 0) {
  const message = picked.join('\n').replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
  console.log(`::error title=Unit tests::${message}`);

  const summary = process.env.GITHUB_STEP_SUMMARY;
  if (summary) {
    appendFileSync(summary, `## Unit tests failed\n\n\`\`\`\n${picked.join('\n')}\n\`\`\`\n`);
  }
} else {
  console.log('the unit-test log names no failing test');
}
