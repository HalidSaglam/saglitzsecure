import { fileURLToPath } from 'node:url';
import { allRules } from '@saglitz/security-core';
import { describe, expect, it } from 'vitest';
import { loadKnowledge } from '../src/knowledge.js';

const KNOWLEDGE_DIR = fileURLToPath(new URL('../../../knowledge', import.meta.url));

const REQUIRED_HEADINGS = [
  '## Kısa cevap',
  '## Neden önemli',
  '## Doğru yapılandırma',
  '## Sık yapılan hatalar',
  '## Sınırlar',
  '## Kaynaklar',
];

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
    // Faz 0'da her bölüm en az bir kurala bağlıdır; bu değişirse bu test
    // kasıtlı olarak gevşetilmelidir, sessizce değil.
    for (const id of docs.keys()) expect(used.has(id), `kullanılmayan bölüm: ${id}`).toBe(true);
  });

  it('gives every section the required headings', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    for (const doc of docs.values()) {
      for (const heading of REQUIRED_HEADINGS) {
        expect(doc.body, `${doc.id} → ${heading}`).toContain(heading);
      }
    }
  });

  it('states a limit in every section, because unconditional advice misleads', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    for (const doc of docs.values()) {
      const limits = doc.body.split('## Sınırlar')[1]?.split('## Kaynaklar')[0] ?? '';
      expect(limits.trim().length, doc.id).toBeGreaterThan(40);
    }
  });

  it('names every frontmatter source inside the Kaynaklar section', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    for (const doc of docs.values()) {
      const section = doc.body.split('## Kaynaklar')[1] ?? '';
      for (const source of doc.sources) {
        expect(section, `${doc.id} → ${source.title}`).toContain(source.url);
      }
    }
  });
});
