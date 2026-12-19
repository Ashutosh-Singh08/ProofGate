/* Temporary development smoke script — prints what the engine finds. */
const path = require('node:path');
const { analyzeRepo } = require('../packages/core/dist/index.js');

const target = process.argv[2] ?? 'benchmarks/fixtures/express-vuln';
const rootDir = path.resolve(__dirname, '..', target);

const started = Date.now();
const result = analyzeRepo({ rootDir, onProgress: (line) => console.log(`  · ${line}`) });

console.log(`\n=== ${target} ===`);
console.log(`gate=${result.gateStatus} (${result.gateReason}) in ${result.durationMs}ms (wall ${Date.now() - started}ms)`);
console.log(`files=${result.filesRead}/${result.filesTotal} findings=${result.findings.length}`);

for (const warning of result.warnings) console.log(`  ! ${warning}`);

for (const finding of result.findings) {
  console.log(
    `\n[${finding.gateAction}] ${finding.severity} ${finding.cvssScore} ${finding.cwe} ${finding.title}\n  at ${finding.filePath}:${finding.startLine} (${finding.symbolName}) status=${finding.status}`,
  );
  for (const step of finding.attackPath) {
    console.log(`    ${step.step}. [${step.kind}] ${step.label} — ${step.detail} (${step.filePath}:${step.line})`);
  }
  for (const evidence of finding.evidence) console.log(`    - ${evidence}`);
}
