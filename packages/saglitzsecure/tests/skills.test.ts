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
 * `apple/` occurs in two namespaces at once: rule ids (`apple/ats-arbitrary-loads`) and
 * knowledge sections (`apple/ats-and-networking`). So the two tests below rest on a single
 * criterion: an id REALLY exists either in the rule registry or in the knowledge base. A
 * misspelled id is in neither, so the tests lose no strictness; what is lost is only the
 * false alarm that counted a legitimate knowledge section as a "non-existent rule".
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
        // Only check things shaped like a tool name: snake_case, containing an underscore.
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

  // The `deep_review_protocol` area names (`authz`, `tenant`, `business-logic`, `session`)
  // passed through none of the existing checks: the tool-name check filters them out via its
  // `includes('_')` condition, and the rule/knowledge checks look for ids with a `/` or a
  // prefix. So a separate check is needed: every backticked, area-shaped token (lower case,
  // hyphenated, no underscore) in a paragraph mentioning `deep_review_protocol` must be in
  // `REVIEW_AREAS`.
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

  // The skills under `skills/` are still Turkish — converting them is a separate task.
  // These two assertions read that content, so they stay in Turkish until it lands:
  // `kanıt` = evidence, `kapsama beyanı` = coverage statement. Retarget them in the same
  // commit that translates `skills/security-audit/SKILL.md`.
  it('makes the evidence rule and the coverage statement mandatory in the audit skill', () => {
    const audit = skillFiles().find((s) => s.name === 'security-audit')!;
    expect(audit.text).toContain('kanıt');
    expect(audit.text).toContain('kapsama beyanı');
  });
});
