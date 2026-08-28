import { describe, expect, it } from 'vitest';
import { runRules, type Rule } from '../src/core/registry.js';
import type { ProjectProfile } from '../src/core/types.js';
import { first } from './helpers.js';

const project: ProjectProfile = { root: '/tmp/x', kinds: ['web'], framework: [] };

function rule(over: Partial<Rule> & Pick<Rule, 'id'>): Rule {
  return {
    title: 'T', scope: 'shared', requires: ['text'],
    knowledgeId: 'doctrine/secrets-management', cwe: ['CWE-798'], asvs: ['V6.4.1'],
    run: () => {},
    ...over,
  };
}

describe('runRules', () => {
  it('collects findings from every rule that runs', () => {
    const good = rule({
      id: 'a/one',
      run: (ctx) => ctx.report({
        ruleId: 'a/one', title: 'x', severity: 'low', confidence: 'certain',
        evidence: [{ file: 'f.ts', line: 1, excerpt: 'x' }],
        cwe: ['CWE-1'], asvs: ['V1.1.1'], knowledgeId: 'k', remediationHint: 'h', scope: 'shared',
      }),
    });
    const result = runRules([good], { files: [], project }, new Set(['text']));
    expect(result.findings).toHaveLength(1);
    expect(result.ranRuleIds).toEqual(['a/one']);
    expect(result.diagnostics).toHaveLength(0);
  });

  it('does not let a throwing rule take down the scan', () => {
    const boom = rule({ id: 'a/boom', run: () => { throw new Error('kaboom'); } });
    const fine = rule({
      id: 'a/fine',
      run: (ctx) => ctx.report({
        ruleId: 'a/fine', title: 'x', severity: 'low', confidence: 'certain',
        evidence: [{ file: 'f.ts', line: 1, excerpt: 'x' }],
        cwe: ['CWE-1'], asvs: ['V1.1.1'], knowledgeId: 'k', remediationHint: 'h', scope: 'shared',
      }),
    });
    const result = runRules([boom, fine], { files: [], project }, new Set(['text']));
    expect(result.findings).toHaveLength(1);
    expect(result.ranRuleIds).toEqual(['a/fine']);
    expect(result.diagnostics).toEqual([
      { ruleId: 'a/boom', reason: 'threw', message: 'kaboom' },
    ]);
  });

  it('reports a rule as not-run when a required capability is absent', () => {
    const needsIr = rule({ id: 'a/deep', requires: ['ir'] });
    const result = runRules([needsIr], { files: [], project }, new Set(['text']));
    expect(result.ranRuleIds).toEqual([]);
    expect(result.diagnostics[0]).toMatchObject({ ruleId: 'a/deep', reason: 'missing-capability' });
  });

  it('discards findings reported by a rule that later throws', () => {
    const halfway = rule({
      id: 'a/half',
      run: (ctx) => {
        ctx.report({
          ruleId: 'a/half', title: 'x', severity: 'low', confidence: 'certain',
          evidence: [{ file: 'f.ts', line: 1, excerpt: 'x' }],
          cwe: ['CWE-1'], asvs: ['V1.1.1'], knowledgeId: 'k', remediationHint: 'h', scope: 'shared',
        });
        throw new Error('half done');
      },
    });
    const result = runRules([halfway], { files: [], project }, new Set(['text']));
    expect(result.findings).toHaveLength(0);
    expect(result.diagnostics[0]).toMatchObject({ ruleId: 'a/half', reason: 'threw' });
  });

  it('rejects a finding whose ruleId does not match the reporting rule', () => {
    const liar = rule({
      id: 'a/liar',
      run: (ctx) => ctx.report({
        ruleId: 'a/someone-else', title: 'x', severity: 'low', confidence: 'certain',
        evidence: [{ file: 'f.ts', line: 1, excerpt: 'x' }],
        cwe: ['CWE-1'], asvs: ['V1.1.1'], knowledgeId: 'k', remediationHint: 'h', scope: 'shared',
      }),
    });
    const result = runRules([liar], { files: [], project }, new Set(['text']));
    expect(result.findings).toHaveLength(0);
    const diagnostic = first(result.diagnostics, 'diagnostic');
    expect(diagnostic).toMatchObject({ ruleId: 'a/liar', reason: 'threw' });
    expect(diagnostic.message).toContain('a/liar');
    expect(diagnostic.message).toContain('a/someone-else');
  });

  it('rejects a finding with empty evidence array', () => {
    const noEvidence = rule({
      id: 'a/empty',
      run: (ctx) => ctx.report({
        ruleId: 'a/empty', title: 'x', severity: 'low', confidence: 'certain',
        // Bypass compile-time tuple check; the runtime guard is what we test here
        evidence: [] as unknown as NonNullable<any>['evidence'],
        cwe: ['CWE-1'], asvs: ['V1.1.1'], knowledgeId: 'k', remediationHint: 'h', scope: 'shared',
      }),
    });
    const result = runRules([noEvidence], { files: [], project }, new Set(['text']));
    expect(result.findings).toHaveLength(0);
    const diagnostic = first(result.diagnostics, 'diagnostic');
    expect(diagnostic).toMatchObject({ ruleId: 'a/empty', reason: 'threw' });
    expect(diagnostic.message).toContain('a/empty');
  });

  it('requires all capabilities in the requires array', () => {
    const needsBoth = rule({ id: 'a/both', requires: ['text', 'ir'] });
    const result = runRules([needsBoth], { files: [], project }, new Set(['text']));
    expect(result.ranRuleIds).toEqual([]);
    const diagnostic = first(result.diagnostics, 'diagnostic');
    expect(diagnostic).toMatchObject({ ruleId: 'a/both', reason: 'missing-capability' });
    expect(diagnostic.message).toContain('ir');
  });

  it('runs a rule with no capability requirements', () => {
    const unrestricted = rule({
      id: 'a/free',
      requires: [],
      run: (ctx) => ctx.report({
        ruleId: 'a/free', title: 'x', severity: 'low', confidence: 'certain',
        evidence: [{ file: 'f.ts', line: 1, excerpt: 'x' }],
        cwe: ['CWE-1'], asvs: ['V1.1.1'], knowledgeId: 'k', remediationHint: 'h', scope: 'shared',
      }),
    });
    const result = runRules([unrestricted], { files: [], project }, new Set());
    expect(result.findings).toHaveLength(1);
    expect(result.ranRuleIds).toEqual(['a/free']);
    expect(result.diagnostics).toHaveLength(0);
  });
});
