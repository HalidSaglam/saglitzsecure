import { describe, expect, it } from 'vitest';
import { allRules, ruleById } from '../src/rules/index.js';

describe('allRules', () => {
  it('contains exactly the fifteen Faz 0 rules', () => {
    expect(allRules).toHaveLength(15);
  });

  it('has unique, stable rule ids in `family/name` form', () => {
    const ids = allRules.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) expect(id).toMatch(/^[a-z]+\/[a-z0-9-]+$/);
  });

  it('gives every rule a knowledge id, a CWE and an ASVS item', () => {
    for (const rule of allRules) {
      expect(rule.knowledgeId, rule.id).toMatch(/^[a-z]+\/[a-z0-9-]+$/);
      expect(rule.cwe.length, rule.id).toBeGreaterThan(0);
      expect(rule.asvs.length, rule.id).toBeGreaterThan(0);
      for (const cwe of rule.cwe) expect(cwe, rule.id).toMatch(/^CWE-\d+$/);
    }
  });

  it('declares only capabilities that exist in this phase', () => {
    for (const rule of allRules) expect(rule.requires, rule.id).toEqual(['text']);
  });

  it('indexes every rule by id', () => {
    expect(ruleById.size).toBe(allRules.length);
    expect(ruleById.get('secret/hardcoded-api-key')?.scope).toBe('shared');
  });

  it('covers both target kinds, so phase 0 is useful to web and Apple projects alike', () => {
    const scopes = new Set(allRules.map((r) => r.scope));
    expect(scopes.has('web')).toBe(true);
    expect(scopes.has('apple')).toBe(true);
    expect(scopes.has('shared')).toBe(true);
  });
});
