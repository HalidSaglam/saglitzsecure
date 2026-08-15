import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ALL_KNOWLEDGE_IDS, deepReviewProtocol, REVIEW_AREAS, threatModel } from '../src/advisory.js';
import { KNOWLEDGE_DIR, loadKnowledge } from '../src/knowledge.js';

async function project(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'sgs-adv-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel);
    await mkdir(join(full, '..'), { recursive: true });
    await writeFile(full, content, 'utf8');
  }
  return root;
}

describe('threatModel', () => {
  it('names assets, trust boundaries and a target ASVS level for a web project', async () => {
    const root = await project({ 'package.json': '{"dependencies":{"next":"^16.0.0"}}' });
    const model = await threatModel(root);

    expect(model.kinds).toContain('web');
    expect(model.assets.length).toBeGreaterThan(0);
    expect(model.trustBoundaries.length).toBeGreaterThan(0);
    expect(model.targetLevel).toMatch(/^L[123]$/);
    expect(model.path.length).toBeGreaterThan(0);
  });

  it('produces an Apple-shaped model for an Apple project', async () => {
    const root = await project({ 'MyApp/Info.plist': '<plist><dict><key>A</key><string>b</string></dict></plist>' });
    const model = await threatModel(root);
    expect(model.kinds).toContain('apple');
    expect(model.assets.join(' ')).toMatch(/cihaz|Keychain/i);
  });

  it('grounds every step of the path in a knowledge section that exists', async () => {
    const root = await project({ 'package.json': '{"dependencies":{"next":"^16.0.0"}}' });
    const model = await threatModel(root);
    for (const step of model.path) expect(step.knowledgeId).toMatch(/^[a-z]+\/[a-z0-9-]+$/);
  });

  it('says plainly when it cannot determine the project type', async () => {
    const root = await project({ 'notes.txt': 'hello' });
    const model = await threatModel(root);
    expect(model.kinds).toHaveLength(0);
    expect(model.notes.join(' ')).toContain('tespit edilemedi');
  });

  // ── boşluk 2: "tespit edilemedi" notu teslim etmediği bir model vaat etmemeli ──
  it('gives a genuine generic model when the project type cannot be detected, matching what the note promises', async () => {
    const root = await project({ 'notes.txt': 'hello' });
    const model = await threatModel(root);
    expect(model.assets.length).toBeGreaterThan(0);
    expect(model.trustBoundaries.length).toBeGreaterThan(0);
    expect(model.attacker.length).toBeGreaterThan(0);
    expect(model.path.length).toBeGreaterThan(0);

    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    for (const step of model.path) expect(docs.has(step.knowledgeId)).toBe(true);
  });
});

describe('deepReviewProtocol', () => {
  it('returns a protocol for every covered area', async () => {
    for (const area of REVIEW_AREAS) {
      const protocol = await deepReviewProtocol(area);
      expect(protocol.covered).toBe(true);
      expect(protocol.knowledgeId).toMatch(/^[a-z]+\/[a-z0-9-]+$/);
      expect(protocol.steps.length).toBeGreaterThan(2);
      expect(protocol.evidenceRule).toMatch(/kanıt/i);
    }
  });

  // ── uydurma yasağı ──
  it('refuses an area it does not cover, and lists the ones it does', async () => {
    const protocol = await deepReviewProtocol('kuantum-kriptografi');
    expect(protocol.covered).toBe(false);
    expect(protocol.steps).toHaveLength(0);
    expect(protocol.message).toContain('kapsamda değil');
    expect(protocol.availableAreas).toEqual([...REVIEW_AREAS]);
  });

  it('binds authz to the authorization section, not to a rule', async () => {
    const protocol = await deepReviewProtocol('authz');
    expect(protocol.knowledgeId).toBe('doctrine/authorization');
  });

  it('always forbids writing a finding without evidence', async () => {
    for (const area of REVIEW_AREAS) {
      const protocol = await deepReviewProtocol(area);
      expect(protocol.evidenceRule).toMatch(/dosya.*satır|satır.*dosya/i);
    }
  });
});

// ── boşluk 1: her yol adımının ve her alanın knowledgeId'si çözülmelidir ──
describe('knowledge grounding', () => {
  it('resolves every knowledge id the module can cite against the knowledge base', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);

    // Dolaylı bir yoldan (threatModel/deepReviewProtocol'ün ürettiği değerler
    // üzerinden) değil, doğrudan ALL_KNOWLEDGE_IDS'e karşı doğrulanır: aradaki
    // bir filtreleme adımı, var olmayan bir kimliği dolaylı yoldan görünmez
    // kılabilir ama ALL_KNOWLEDGE_IDS'ten silemez.
    expect(ALL_KNOWLEDGE_IDS.length).toBeGreaterThan(0);
    for (const id of ALL_KNOWLEDGE_IDS) {
      expect(docs.has(id), `bilinmeyen bilgi bölümüne işaret ediyor: ${id}`).toBe(true);
    }
  });
});
