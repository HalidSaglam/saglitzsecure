import { describe, expect, it } from 'vitest';
import {
  countBySeverity, exitCodeFor, hasRuleFailure, STANDING_COVERAGE_NOTES, type ScanReport,
} from '../src/report/types.js';
import { toJson } from '../src/report/json.js';
import { toMarkdown } from '../src/report/markdown.js';
import { ASVS_VERSION } from '../src/types.js';
import type { Finding } from '../src/types.js';

function finding(over: Partial<Finding> = {}): Finding {
  return {
    ruleId: 'secret/hardcoded-api-key',
    title: 'Kaynakta gömülü API anahtarı',
    severity: 'critical',
    confidence: 'certain',
    evidence: [{ file: 'src/a.ts', line: 3, excerpt: "const k = 'sk_live_51***'" }],
    cwe: ['CWE-798'],
    asvs: ['V6.4.1'],
    knowledgeId: 'doctrine/secrets-management',
    remediationHint: 'Anahtarı ortam değişkenine taşıyın.',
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
    project: { root: '/tmp/project', kinds: ['web'], framework: ['next'] },
    findings,
    counts: countBySeverity(findings),
    coverage: {
      scannedFileCount: 12,
      skipped: [{ path: 'big.ts', reason: 'Dosya boyut sınırını aşıyor.' }],
      rulesNotRun: [{ ruleId: 'a/deep', reason: 'missing-capability', message: 'ir yok' }],
      ranRuleIds: ['secret/hardcoded-api-key'],
      notes: ['Bu denetim ağ isteği yapmaz.'],
      excluded: { count: 0, patterns: [] },
    },
  };
}

describe('countBySeverity', () => {
  it('counts every severity, including zeros', () => {
    const counts = countBySeverity([finding(), finding({ severity: 'low' })]);
    expect(counts).toEqual({ critical: 1, high: 0, medium: 0, low: 1, info: 0 });
  });
});

describe('exitCodeFor', () => {
  it('returns 1 when a certain finding meets the threshold', () => {
    expect(exitCodeFor(report([finding()]), { failOn: 'high' })).toBe(1);
  });

  it('returns 0 when the only finding is below the threshold', () => {
    expect(exitCodeFor(report([finding({ severity: 'low' })]), { failOn: 'high' })).toBe(0);
  });

  it('does not fail on a tentative finding by default', () => {
    const f = finding({ confidence: 'tentative' });
    expect(exitCodeFor(report([f]), { failOn: 'high' })).toBe(0);
  });

  it('fails on a tentative finding when explicitly asked', () => {
    const f = finding({ confidence: 'tentative' });
    expect(exitCodeFor(report([f]), { failOn: 'high', includeTentative: true })).toBe(1);
  });

  it('returns 0 for an empty report', () => {
    expect(exitCodeFor(report([]), { failOn: 'low' })).toBe(0);
  });
});

// ── fix round 2, C3: a rule that threw is a tool error, not a clean result ──
describe('hasRuleFailure', () => {
  it('is true when a diagnostic reports a rule that threw', () => {
    const r = report([]);
    r.coverage.rulesNotRun = [{ ruleId: 'a/broken', reason: 'threw', message: 'boom' }];
    expect(hasRuleFailure(r)).toBe(true);
  });

  it('is false when diagnostics are only missing-capability — an honest scope limit, not an error', () => {
    const r = report([]);
    r.coverage.rulesNotRun = [{ ruleId: 'a/deep', reason: 'missing-capability', message: 'ir yok' }];
    expect(hasRuleFailure(r)).toBe(false);
  });

  it('is false when there are no diagnostics at all', () => {
    expect(hasRuleFailure(report([]))).toBe(false);
  });
});

describe('toJson', () => {
  it('round-trips through JSON.parse', () => {
    const parsed = JSON.parse(toJson(report([finding()])));
    expect(parsed.findings[0].ruleId).toBe('secret/hardcoded-api-key');
    expect(parsed.coverage.scannedFileCount).toBe(12);
  });
});

describe('toMarkdown', () => {
  it('ends with a coverage statement naming what was not covered', () => {
    const md = toMarkdown(report([finding()]));
    expect(md).toContain('## Kapsama beyanı');
    expect(md).toContain('big.ts');
    expect(md).toContain('a/deep');
    expect(md).toContain('Bu denetim ağ isteği yapmaz.');
  });

  it('states plainly when nothing was found rather than implying safety', () => {
    const md = toMarkdown(report([]));
    expect(md).toContain('Bulgu yok');
    expect(md).toContain('## Kapsama beyanı');
    expect(md).toContain('kapsanmayan alanlar için aşağıdaki beyanı okuyun');
    // Yalnızca özet bölümü denetlenir. Kapsama beyanındaki "temiz değildir"
    // bir olumsuzlamadır ve tam da bu yüzden orada durmalıdır; güvence
    // iddiası aranacak yer, bulgu sayısının duyurulduğu özettir.
    const summary = md.split('## Kapsama beyanı')[0] ?? '';
    expect(summary).not.toMatch(/güvenlidir|güvendesiniz|temizdir|sorun yok|her şey yolunda/i);
  });

  it('shows severity, confidence and evidence location for each finding', () => {
    const md = toMarkdown(report([finding()]));
    expect(md).toContain('critical');
    expect(md).toContain('certain');
    expect(md).toContain('src/a.ts:3');
  });

  it('labels every ASVS reference with the ASVS version, so a future renumbering cannot silently misattribute it', () => {
    const md = toMarkdown(report([finding()]));
    expect(md).toContain(`ASVS ${ASVS_VERSION} V6.4.1`);
  });

  it('renders every standing coverage note verbatim', () => {
    const r = report([]);
    r.coverage.notes = [...STANDING_COVERAGE_NOTES];
    const md = toMarkdown(r);
    expect(STANDING_COVERAGE_NOTES.length).toBeGreaterThan(0);
    for (const note of STANDING_COVERAGE_NOTES) expect(md).toContain(note);
  });

  it('warns that rules which could not run leave their areas unexamined', () => {
    const md = toMarkdown(report([]));
    expect(md).toContain('Çalıştırılamayan kurallar');
    expect(md).toContain('denetlenmemiştir, temiz değildir');
  });

  // ── fix round 2, I3: the coverage statement must say which rules actually ran ──
  it('renders how many rules ran out of the total registered rules', () => {
    const md = toMarkdown(report([]));
    expect(md).toContain('Çalıştırılan kural sayısı: 1 / 15');
  });

  // ── fix round 2, C2: a zero-file scan must not read as a clean bill of health ──
  it('leads with a "nothing was read" warning when scannedFileCount is zero', () => {
    const r = report([]);
    r.coverage.scannedFileCount = 0;
    r.coverage.ranRuleIds = [];
    const md = toMarkdown(r);
    expect(md).toContain('Hiçbir dosya okunmadı');
  });

  it('does not show the "nothing was read" warning when files were scanned', () => {
    const md = toMarkdown(report([]));
    expect(md).not.toContain('Hiçbir dosya okunmadı');
  });

  // ── user-configured exclusion must be visible, never silent ──
  it('does not mention exclusions when none are configured', () => {
    const md = toMarkdown(report([]));
    expect(md).not.toContain('dışlanan');
  });

  it('reports the count and the patterns when exclusions are configured', () => {
    const r = report([]);
    r.coverage.excluded = { count: 12, patterns: ['tests/**', '*.fixture.ts'] };
    const md = toMarkdown(r);
    expect(md).toContain('12');
    expect(md).toContain('tests/**');
    expect(md).toContain('*.fixture.ts');
  });
});
