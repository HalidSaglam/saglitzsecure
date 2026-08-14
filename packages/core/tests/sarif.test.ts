import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import Ajv from 'ajv';
import { describe, expect, it } from 'vitest';
import { sarifLevelFor, toSarif } from '../src/report/sarif.js';
import { countBySeverity, type ScanReport } from '../src/report/types.js';
import type { Finding } from '../src/types.js';

const schema = JSON.parse(
  readFileSync(fileURLToPath(new URL('./fixtures/sarif-2.1.0.schema.json', import.meta.url)), 'utf8'),
);

function finding(over: Partial<Finding> = {}): Finding {
  return {
    ruleId: 'secret/hardcoded-api-key',
    title: 'Kaynakta gömülü API anahtarı',
    severity: 'critical',
    confidence: 'certain',
    evidence: [{ file: 'src/a.ts', line: 3, column: 11, excerpt: "const k = 'sk_live_51***'" }],
    cwe: ['CWE-798'],
    asvs: ['V6.4.1'],
    knowledgeId: 'doctrine/secrets-management',
    remediationHint: 'Anahtarı ortam değişkenine taşıyın.',
    scope: 'shared',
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
    coverage: { scannedFileCount: 3, skipped: [], rulesNotRun: [], notes: ['not'] },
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

// Resmi SARIF 2.1.0 şeması kök seviyede taslak-04 biçiminde `id` anahtar
// sözcüğünü kullanır (`$id` değil); Ajv 8 bu eski biçimi artık desteklemiyor
// ve derleme sırasında hata fırlatıyor. `removeKeyword`/`addKeyword` çifti bu
// anahtar sözcüğü zararsız hale getirir, şemadaki hiçbir doğrulama kuralını
// (definitions, required, $ref) değiştirmez — yalnızca Ajv'nin şemayı
// ayrıştırabilmesini sağlar. `validateSchema: false` de aynı sebeple, Ajv'nin
// şemanın kendisini taslak-04 meta-şemasına göre önceden doğrulamasını
// atlamak için gerekir (o meta-şema Ajv 8 ile birlikte gelmiyor); doğrulanan
// belge (SARIF çıktımız) üzerindeki kurallar bundan etkilenmez.
function compileSarifSchema(): Ajv.ValidateFunction {
  const ajv = new Ajv({ strict: false, allErrors: true, validateSchema: false });
  ajv.removeKeyword('id');
  ajv.addKeyword('id');
  return ajv.compile(schema);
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

  it('carries CWE tags and the confidence as a property', () => {
    const doc = JSON.parse(toSarif(report([finding()])));
    expect(doc.runs[0].tool.driver.rules[0].properties.tags).toContain('CWE-798');
    expect(doc.runs[0].results[0].properties.confidence).toBe('certain');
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
});
