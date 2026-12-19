import fs from 'node:fs';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { analyzeRepo } from '../src/index';
import { PR_COMMENT_MARKER, toMarkdown } from '../src/reporters/markdown';
import { SARIF_VERSION, toSarif, toSarifJson } from '../src/reporters/sarif';
import { exists, makeRepo, removeRepo, VULNERABLE_APP } from './tmp';

const created: string[] = [];
afterEach(() => {
  while (created.length > 0) removeRepo(created.pop()!);
});

const result = analyzeRepo({ rootDir: path.resolve(__dirname, '..', '..', '..', 'benchmarks', 'fixtures', 'express-vuln') });

describe('SARIF reporter', () => {
  const sarif = toSarif(result);

  it('emits a valid SARIF 2.1.0 envelope', () => {
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.version).toBe(SARIF_VERSION);
    expect(sarif.$schema).toContain('sarif-2.1.0');
    expect(sarif.runs).toHaveLength(1);
    expect(sarif.runs[0]!.tool.driver.name).toBe('ProofGate');
  });

  it('registers every rule once and keeps ruleIndex consistent', () => {
    const driver = sarif.runs[0]!.tool.driver;
    const ids = driver.rules.map((rule) => rule.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(ids).toEqual([...ids].sort());
    expect(ids.sort()).toEqual(
      ['auth', 'cmd-exec', 'config', 'idor', 'nosqli', 'path-traversal', 'redirect', 'secrets', 'sqli', 'ssrf'].sort(),
    );

    for (const sarifResult of sarif.runs[0]!.results) {
      expect(driver.rules[sarifResult.ruleIndex]!.id).toBe(sarifResult.ruleId);
    }
  });

  it('maps gate actions to SARIF levels and carries locations + fingerprints', () => {
    for (const sarifResult of sarif.runs[0]!.results) {
      const expected = sarifResult.properties.gateAction === 'BLOCK' ? 'error' : sarifResult.properties.gateAction === 'WARN' ? 'warning' : 'note';
      expect(sarifResult.level).toBe(expected);

      const location = sarifResult.locations[0]!.physicalLocation;
      expect(location.artifactLocation.uri).not.toContain('\\');
      expect(location.region.startLine).toBeGreaterThan(0);
      expect(sarifResult.partialFingerprints.proofgateFindingId).toBeTruthy();
      expect(sarifResult.partialFingerprints.proofgateAstHash).toBeTruthy();
      expect(typeof sarifResult.properties.cvssVector).toBe('string');
    }
  });

  it('never leaks a raw secret into the SARIF document', () => {
    const json = toSarifJson(result);
    expect(json).not.toContain('AKIAIOSFODNN7EXAMPLE');
    expect(json).not.toContain('f3a9d2c7b1e8456fa90c3d7e2b8a4f16');
  });

  it('marks decision-suppressed findings as external suppressions', () => {
    const root = makeRepo(VULNERABLE_APP);
    created.push(root);

    const baseline = analyzeRepo({ rootDir: root });
    const finding = baseline.findings.find((candidate) => candidate.ruleId === 'sqli')!;
    fs.mkdirSync(path.join(root, '.proofgate'), { recursive: true });
    fs.writeFileSync(
      path.join(root, '.proofgate', 'decisions.json'),
      JSON.stringify({
        schemaVersion: 1,
        decisions: [
          {
            schemaVersion: 1,
            id: 'dec_sarif',
            ruleCwe: finding.cwe,
            filePath: finding.filePath,
            symbolName: finding.symbolName,
            astHash: finding.astHash,
            decisionType: 'accepted_risk',
            rationale: 'sarif test',
            decidedBy: 'vitest',
            createdAt: '2026-01-01T00:00:00.000Z',
            expiresAt: null,
            status: 'active',
          },
        ],
      }),
      'utf8',
    );

    const suppressed = analyzeRepo({ rootDir: root });
    const sarifResult = toSarif(suppressed).runs[0]!.results.find((entry) => entry.ruleId === 'sqli')!;
    expect(sarifResult.level).toBe('note');
    expect(sarifResult.suppressions?.[0]!.kind).toBe('external');
    expect(sarifResult.suppressions?.[0]!.justification).toContain('dec_sarif');
  });

  it('is deterministic for an unchanged repository', () => {
    expect(toSarifJson(result)).toBe(toSarifJson(analyzeRepo({ rootDir: result.rootDir, cacheDir: null, decisionsPath: null })));
  });
});

describe('Markdown reporter', () => {
  it('starts with the idempotency marker and states the gate', () => {
    const markdown = toMarkdown(result);
    expect(markdown.startsWith(PR_COMMENT_MARKER)).toBe(true);
    expect(markdown).toContain('ProofGate security gate');
    expect(markdown).toContain('**BLOCK**');
    expect(markdown).toContain(`${result.counts.block} blocking finding(s)`);
  });

  it('lists every gating finding in the summary table', () => {
    const markdown = toMarkdown(result);
    const gating = result.findings.filter((finding) => finding.gateAction !== 'PASS');
    for (const finding of gating) {
      expect(markdown).toContain(finding.filePath);
    }
    const rows = markdown.split('\n').filter((line) => line.startsWith('| ') && line.includes('`'));
    expect(rows.length).toBeGreaterThanOrEqual(gating.length);
  });

  it('truncates the expanded findings and says how many were left out', () => {
    const markdown = toMarkdown(result, { maxFindings: 2 });
    expect(markdown).toContain('more finding(s) not expanded here');
  });

  it('produces byte-identical output for an unchanged scan', () => {
    const second = analyzeRepo({ rootDir: result.rootDir, cacheDir: null, decisionsPath: null });
    expect(toMarkdown(second)).toBe(toMarkdown(result));
  });

  it('reports a clean repository as passing', () => {
    const root = makeRepo({ 'src/app.js': 'module.exports = {};\n' });
    created.push(root);
    const clean = analyzeRepo({ rootDir: root });
    const markdown = toMarkdown(clean);
    expect(markdown).toContain('**PASS**');
    expect(markdown).toContain('No blocking or warning findings');
    expect(exists(root, '.proofgate')).toBe(false);
  });
});
