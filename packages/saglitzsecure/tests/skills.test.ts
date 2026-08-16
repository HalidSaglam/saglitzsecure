import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { allRules } from '@saglitz/security-core';
import { describe, expect, it } from 'vitest';
import { KNOWLEDGE_DIR, loadKnowledge } from '../src/knowledge.js';
import { REVIEW_AREAS } from '../src/advisory.js';

const SKILLS_DIR = fileURLToPath(new URL('../../../skills', import.meta.url));

const MCP_TOOLS = [
  'scan_project', 'explain_finding', 'security_guide', 'knowledge_freshness',
  'remediation_plan', 'verify_fixes', 'threat_model', 'deep_review_protocol',
];

function skillFiles(): Array<{ name: string; text: string }> {
  return readdirSync(SKILLS_DIR, { withFileTypes: true })
    .filter((e) => e.isDirectory())
    .map((e) => ({ name: e.name, text: readFileSync(join(SKILLS_DIR, e.name, 'SKILL.md'), 'utf8') }));
}

/**
 * `apple/` iki ad uzayında birden geçer: kural kimlikleri (`apple/ats-arbitrary-loads`)
 * ve bilgi bölümleri (`apple/ats-and-networking`). Bu yüzden aşağıdaki iki test tek bir
 * ölçüte dayanır: bir kimlik ya kural kaydında ya bilgi tabanında GERÇEKTEN vardır.
 * Yanlış yazılmış bir kimlik ikisinde de bulunmaz, yani testin sıkılığı kaybolmaz;
 * kaybolan yalnızca, meşru bir bilgi bölümünü "olmayan kural" sayan yanlış alarmdır.
 */
function knownIds(docs: ReadonlyMap<string, unknown>): Set<string> {
  return new Set([...allRules.map((r) => r.id), ...docs.keys()]);
}

describe('skills', () => {
  it('ships exactly the four phase 1a skills', () => {
    expect(skillFiles().map((s) => s.name).sort())
      .toEqual(['remediation', 'secure-by-default', 'security-audit', 'threat-modeling']);
  });

  it('gives every skill the frontmatter Claude needs to select it', () => {
    for (const skill of skillFiles()) {
      const match = /^---\r?\n([\s\S]*?)\r?\n---/.exec(skill.text);
      expect(match, skill.name).not.toBeNull();
      expect(match![1], skill.name).toMatch(/^name:\s*\S+/m);
      expect(match![1], skill.name).toMatch(/^description:\s*\S+/m);
    }
  });

  it('names only MCP tools that actually exist', () => {
    const known = new Set(MCP_TOOLS);
    for (const skill of skillFiles()) {
      const mentioned = skill.text.match(/`([a-z_]+)`/g) ?? [];
      for (const raw of mentioned) {
        const name = raw.replaceAll('`', '');
        // Yalnızca araç adına benzeyenleri denetle: snake_case ve alt çizgi içeren.
        if (!name.includes('_')) continue;
        expect(known.has(name), `${skill.name} → ${name}`).toBe(true);
      }
    }
  });

  it('references only rule ids that exist', async () => {
    const known = knownIds(await loadKnowledge(KNOWLEDGE_DIR));
    for (const skill of skillFiles()) {
      const mentioned = skill.text.match(/`([a-z]+\/[a-z0-9-]+)`/g) ?? [];
      for (const raw of mentioned) {
        const id = raw.replaceAll('`', '');
        if (!/^(secret|header|transport|config|apple|deps)\//.test(id)) continue;
        expect(known.has(id), `${skill.name} → ${id}`).toBe(true);
      }
    }
  });

  it('references only knowledge sections that exist', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    const known = knownIds(docs);
    for (const skill of skillFiles()) {
      const mentioned = skill.text.match(/`((?:doctrine|web|apple|research|standards)\/[a-z0-9-]+)`/g) ?? [];
      for (const raw of mentioned) {
        const id = raw.replaceAll('`', '');
        expect(known.has(id), `${skill.name} → ${id}`).toBe(true);
      }
    }
  });

  // `deep_review_protocol` alan adları (`authz`, `tenant`, `business-logic`, `session`) hiçbir
  // mevcut denetimden geçmiyordu: araç-adı denetimi `includes('_')` şartı yüzünden bunları
  // eliyor, kural/bilgi denetimleri ise `/`'lı ya da önekli kimlikler arıyor. Bu yüzden ayrı
  // bir denetim gerekir: `deep_review_protocol`'ün geçtiği paragraftaki alan-biçimli (küçük
  // harf, tireli, alt çizgisiz) backtick'li her belirteç `REVIEW_AREAS`'ta olmalıdır.
  it('references only deep_review_protocol area names that exist', () => {
    const known = new Set<string>(REVIEW_AREAS);
    const areaShaped = /`([a-z]+(?:-[a-z]+)*)`/g;
    for (const skill of skillFiles()) {
      const paragraphs = skill.text.split(/\n\s*\n/).filter((p) => p.includes('deep_review_protocol'));
      for (const paragraph of paragraphs) {
        for (const match of paragraph.matchAll(areaShaped)) {
          const name = match[1]!;
          expect(known.has(name), `${skill.name} → ${name}`).toBe(true);
        }
      }
    }
  });

  it('makes the evidence rule and the coverage statement mandatory in the audit skill', () => {
    const audit = skillFiles().find((s) => s.name === 'security-audit')!;
    expect(audit.text).toContain('kanıt');
    expect(audit.text).toContain('kapsama beyanı');
  });
});
