import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Ajv } from 'ajv';
import type { ValidateFunction } from 'ajv';
import { describe, expect, it } from 'vitest';
import { sarifLevelFor, toSarif } from '../src/core/report/sarif.js';
import { countBySeverity, type ScanReport } from '../src/core/report/types.js';
import { ASVS_VERSION } from '../src/core/types.js';
import type { Finding } from '../src/core/types.js';

const schema = JSON.parse(
  readFileSync(fileURLToPath(new URL('./fixtures/sarif-2.1.0.schema.json', import.meta.url)), 'utf8'),
);

function finding(over: Partial<Finding> = {}): Finding {
  return {
    ruleId: 'secret/hardcoded-api-key',
    title: 'API key embedded in source',
    severity: 'critical',
    confidence: 'certain',
    evidence: [{ file: 'src/a.ts', line: 3, column: 11, excerpt: "const k = 'sk_live_51***'" }],
    cwe: ['CWE-798'],
    asvs: ['V6.4.1'],
    knowledgeId: 'doctrine/secrets-management',
    remediationHint: 'Move the key to an environment variable.',
    scope: 'shared',
    fingerprint: '0000000000000000',
    ...over,
  };
}

function report(findings: Finding[]): ScanReport {
  return {
    scanId: 'scan_test',
    tool: { name: 'saglitzsecure', version: '0.1.0' },
    startedAt: '2026-08-14T12:00:00.000Z',
    root: '/tmp/project',
    project: { root: '/tmp/project', kinds: ['web'], framework: [] },
    findings,
    counts: countBySeverity(findings),
    coverage: {
      scannedFileCount: 3, skipped: [], rulesNotRun: [], ranRuleIds: [], notes: ['not'],
      excluded: { count: 0, patterns: [] },
    },
  };
}

describe('sarifLevelFor', () => {
  it('maps severities onto SARIF levels', () => {
    expect(sarifLevelFor('critical')).toBe('error');
    expect(sarifLevelFor('high')).toBe('error');
    expect(sarifLevelFor('medium')).toBe('warning');
    expect(sarifLevelFor('low')).toBe('note');
    expect(sarifLevelFor('info')).toBe('note');
  });
});

function compileSarifSchema(): ValidateFunction {
  // The official SARIF 2.1.0 schema carries two root keys from the draft-04 era: `id`
  // (which became `$id` in draft-06) and a `$schema` pointing at the draft-04 meta-schema.
  // Ajv v8 can compile neither.
  //
  // They are stripped from the IN-MEMORY copy only; the fixture on disk stays a
  // byte-for-byte copy of the official file. This was chosen over switching Ajv's
  // schema self-validation off entirely with `validateSchema: false`: because the
  // self-check stays on, if the fixture is one day replaced with a broken version
  // Ajv errors loudly rather than producing a validator that silently checks
  // nothing.
  const { id: _id, $schema: _metaSchema, ...schemaBody } = schema as Record<string, unknown>;
  return new Ajv({ strict: false, allErrors: true }).compile(schemaBody);
}

describe('toSarif', () => {
  it('validates against the official SARIF 2.1.0 schema', () => {
    const validate = compileSarifSchema();
    const doc = JSON.parse(toSarif(report([finding()])));
    const ok = validate(doc);
    if (!ok) console.error(validate.errors);
    expect(ok).toBe(true);
  });

  it('validates when there are no findings', () => {
    const validate = compileSarifSchema();
    expect(validate(JSON.parse(toSarif(report([]))))).toBe(true);
  });

  it('emits one rule descriptor per distinct ruleId, not per finding', () => {
    const doc = JSON.parse(toSarif(report([finding(), finding({ severity: 'high' })])));
    expect(doc.runs[0].tool.driver.rules).toHaveLength(1);
    expect(doc.runs[0].results).toHaveLength(2);
  });

  it('counts distinct ruleIds, not findings, when several rules are involved', () => {
    const doc = JSON.parse(toSarif(report([
      finding(),
      finding({ severity: 'high' }),
      finding({ ruleId: 'header/csp-missing', title: 'No CSP', severity: 'medium' }),
    ])));
    expect(doc.runs[0].tool.driver.rules).toHaveLength(2);
    expect(doc.runs[0].results).toHaveLength(3);
    const ids = doc.runs[0].results.map((r: { ruleId: string }) => r.ruleId);
    expect(new Set(ids).size).toBe(2);
    // Every result's `ruleIndex` must point at a descriptor that actually exists.
    for (const result of doc.runs[0].results) {
      expect(doc.runs[0].tool.driver.rules[result.ruleIndex].id).toBe(result.ruleId);
    }
  });

  it('carries CWE tags and the confidence as a property', () => {
    const doc = JSON.parse(toSarif(report([finding()])));
    expect(doc.runs[0].tool.driver.rules[0].properties.tags).toContain('CWE-798');
    expect(doc.runs[0].results[0].properties.confidence).toBe('certain');
  });

  it('labels the ASVS tag and property with the ASVS version, so a future renumbering cannot silently misattribute it', () => {
    const doc = JSON.parse(toSarif(report([finding()])));
    const props = doc.runs[0].tool.driver.rules[0].properties;
    expect(props.tags).toContain(`ASVS-${ASVS_VERSION}-V6.4.1`);
    expect(props.asvsVersion).toBe(ASVS_VERSION);
  });

  it('uses relative artifact URIs so the report is machine independent', () => {
    const doc = JSON.parse(toSarif(report([finding()])));
    const loc = doc.runs[0].results[0].locations[0].physicalLocation;
    expect(loc.artifactLocation.uri).toBe('src/a.ts');
    expect(loc.region.startLine).toBe(3);
  });

  it('records the coverage notes so they survive the machine-readable format', () => {
    const doc = JSON.parse(toSarif(report([])));
    expect(doc.runs[0].properties.coverage.notes).toContain('not');
  });

  it('carries the finding fingerprint as a SARIF partial fingerprint', () => {
    const doc = JSON.parse(toSarif(report([finding()])));
    expect(doc.runs[0].results[0].partialFingerprints.saglitzsecureFingerprint)
      .toBe(finding().fingerprint);
  });
});
