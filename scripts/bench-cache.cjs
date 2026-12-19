/* Measures what the AST summary cache actually saves on the express fixture. */
const fs = require('node:fs');
const path = require('node:path');
const { analyze } = require('../packages/core/dist/index.js');

const root = path.resolve('benchmarks/fixtures/express-vuln');
const cacheDir = path.resolve('packages/core/test/.tmp/cache-bench');

function run(useCache) {
  const phases = {};
  let last = 0;
  const started = Date.now();
  const result = analyze({
    rootDir: root,
    mode: 'full',
    cacheDir: useCache ? cacheDir : null,
    onProgress: (line) => {
      const match = /\((\+\d+)ms\)$/.exec(line);
      const at = match ? Number(match[1].slice(1)) : Date.now() - started;
      if (/^indexed/.test(line)) phases.index = at - last;
      else if (/^summaries/.test(line)) phases.summaries = at - last;
      else if (/^route taint/.test(line)) phases.routes = at - last;
      last = at;
    },
  });
  return { result, phases };
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)];
}

fs.rmSync(cacheDir, { recursive: true, force: true });

const warm = run(false); // warm the OS file cache for both variants
const without = [];
const withCache = [];

for (let i = 0; i < 8; i += 1) {
  // Interleave, and alternate the order, so warm-up effects hit both variants.
  const order = i % 2 === 0 ? ['cold', 'warm'] : ['warm', 'cold'];
  for (const which of order) {
    if (which === 'cold') {
      const cold = run(false);
      without.push({ total: cold.result.durationMs, ...cold.phases });
    } else {
      const cached = run(true);
      withCache.push({ total: cached.result.durationMs, ...cached.phases });
    }
  }
}

const summary = (rows, key) => median(rows.map((row) => row[key]));

console.log('warm-up findings:', warm.result.findings.length);
console.log('');
console.log('phase median ms      no-cache   cache   delta');
for (const key of ['index', 'summaries', 'routes', 'total']) {
  const a = summary(without, key);
  const b = summary(withCache, key);
  console.log(`${key.padEnd(18)} ${String(a).padStart(9)} ${String(b).padStart(7)} ${String(b - a).padStart(7)}`);
}

const lastCold = run(false);
const lastWarm = run(true);
console.log('');
console.log('findings identical with and without cache:', JSON.stringify(lastCold.result.findings) === JSON.stringify(lastWarm.result.findings));
console.log('cached run hits/misses:', lastWarm.result.cacheHits, '/', lastWarm.result.cacheMisses);
