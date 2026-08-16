import { allRules } from '@saglitz/security-core';
import { describe, expect, it } from 'vitest';
import { KNOWLEDGE_DIR, loadKnowledge } from '../src/knowledge.js';
import { ADVISORY_SECTIONS } from './advisory-sections.js';

/**
 * The directory path is not built by hand here. `resolveKnowledgeDir()` picks
 * `../knowledge` in the published package and the root `knowledge/` in the
 * repository; if the test built its own path it would validate a DIFFERENT
 * directory from the one the CLI and the MCP server read. In that case a stale
 * copy that leaked into the repository after `prepack` could be served to users
 * while all six tests stayed green.
 */
const REQUIRED_HEADINGS = [
  '## Short answer',
  '## Why it matters',
  '## Correct configuration',
  '## Common mistakes',
  '## Limits',
  '## Sources',
];

/**
 * `split(heading)[1]` takes everything after the FIRST match; if the heading text
 * occurs earlier in the body (in an example, in an inline link) the window
 * narrows silently and the source check runs over an incomplete text. Reading
 * from the LAST match matches the intent — "the section at the end of the
 * document" — exactly.
 */
/**
 * `## `-shaped lines inside code fences are not headings. `startsWith` cannot
 * tell the two apart, so fenced regions are stripped before scanning —
 * otherwise a fake heading in the right position would stand in for a missing
 * real one and the assertion meant to notice the structural drift would pass
 * silently.
 */
export function headingsOf(body: string): string[] {
  const withoutFences = body.replace(/^```[\s\S]*?^```/gm, '');
  return withoutFences
    .split('\n')
    .filter((line) => line.startsWith('## '))
    .map((line) => line.trim());
}

function sectionFromLast(body: string, heading: string): string {
  const index = body.lastIndexOf(heading);
  return index === -1 ? '' : body.slice(index + heading.length);
}

describe('knowledge base', () => {
  it('loads without a validation error', async () => {
    await expect(loadKnowledge(KNOWLEDGE_DIR)).resolves.toBeInstanceOf(Map);
  });

  it('has a section for every knowledgeId a rule points at', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    const missing = allRules
      .map((r) => r.knowledgeId)
      .filter((id) => !docs.has(id));
    expect([...new Set(missing)]).toEqual([]);
  });

  it('has no orphan section that no rule and no guide topic uses', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    const used = new Set(allRules.map((r) => r.knowledgeId));
    // In phase 0 every section is tied to at least one rule; if that changes,
    // this test should be relaxed deliberately, not silently.
    for (const id of docs.keys()) {
      expect(used.has(id) || ADVISORY_SECTIONS.has(id), `unused section: ${id}`).toBe(true);
    }
  });

  it('gives every section the required headings, in order', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    for (const doc of docs.values()) {
      // Anchored to the start of a line, with fenced regions stripped:
      // `toContain` would also accept a heading inside a code block and checks
      // the order not at all.
      expect(headingsOf(doc.body), doc.id).toEqual(REQUIRED_HEADINGS);
    }
  });

  it('does not count a heading-shaped line inside a code fence', () => {
    const body = [
      '## Short answer', 'a',
      '## Why it matters', 'b',
      '## Correct configuration',
      '```md',
      '## Common mistakes',
      '```',
      '## Limits', 'c',
      '## Sources', 'd',
    ].join('\n');
    expect(headingsOf(body)).not.toContain('## Common mistakes');
    // A fake heading must not stand in for a missing real one: a fenced line in
    // the right position must NOT make the document equal the full list.
    expect(headingsOf(body)).not.toEqual(REQUIRED_HEADINGS);
  });

  it('states a limit in every section, because unconditional advice misleads', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    for (const doc of docs.values()) {
      const limits = sectionFromLast(doc.body, '## Limits').split('## Sources')[0] ?? '';
      // A 40-character floor would let "This advice may not apply in some
      // cases." through — which is precisely what this section forbids. The real
      // sections run 150–195 words; the floor is set accordingly.
      expect(limits.trim().length, doc.id).toBeGreaterThan(400);
      expect(limits.split(/[.!?]\s/).length, doc.id).toBeGreaterThan(2);
    }
  });

  it('names every frontmatter source inside the Sources section', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    for (const doc of docs.values()) {
      const section = sectionFromLast(doc.body, '## Sources');
      for (const source of doc.sources) {
        expect(section, `${doc.id} → ${source.title}`).toContain(source.url);
      }
    }
  });
});
