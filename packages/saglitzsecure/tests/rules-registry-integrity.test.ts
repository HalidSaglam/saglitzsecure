import { describe, expect, it } from 'vitest';
import { allRules, ruleById } from '../src/core/rules/index.js';

describe('allRules', () => {
  it('contains exactly the fifteen phase 0 rules', () => {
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
      for (const item of rule.asvs) expect(item, rule.id).toMatch(/^V\d+(?:\.\d+)*$/);
    }
  });

  // In phase 0 every rule depends on the text capability alone, and this assertion
  // protects that. It WILL BREAK when phase 1 brings IR-based rules — the right
  // answer then is not to delete it but to turn it into: every rule's `requires`
  // array must be non-empty, every element must be a valid `Capability`, and the
  // registry must supply whatever capabilities a rule asks for in that run.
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

  it('ships exactly the expected fifteen rule ids', () => {
    // Adding a rule to a security tool should be a deliberate act; this list makes
    // the addition visible. When a new rule arrives, this is updated too.
    expect(allRules.map((r) => r.id).sort()).toEqual([
      'apple/ats-arbitrary-loads',
      'apple/missing-usage-description',
      'config/cookie-missing-secure-httponly-samesite',
      'config/cors-wildcard-with-credentials',
      'deps/lockfile-missing',
      'header/csp-missing',
      'header/csp-unsafe-inline',
      'header/frame-ancestors-missing',
      'header/hsts-missing',
      'header/x-content-type-options-missing',
      'secret/env-file-not-ignored',
      'secret/hardcoded-api-key',
      'secret/private-key-file-in-repo',
      'secret/public-prefix-leak',
      'transport/http-url-in-source',
    ]);
  });

  it('keeps an apple-family rule apple-scoped and vice versa', () => {
    for (const rule of allRules) {
      if (rule.id.startsWith('apple/')) expect(rule.scope, rule.id).toBe('apple');
      if (rule.scope === 'apple') expect(rule.id, rule.id).toMatch(/^apple\//);
    }
  });
});
