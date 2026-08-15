import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { deepReviewProtocol, REVIEW_AREAS, threatModel } from '../src/advisory.js';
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

  // ── gap 2: the "undetected" note must not promise a model it doesn't deliver ──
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

// ── gap 1: every path step and every area's knowledgeId must resolve ──
describe('knowledge grounding', () => {
  it('resolves every knowledgeId reachable through threatModel and deepReviewProtocol against the knowledge base', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);

    const webRoot = await project({ 'package.json': '{"dependencies":{"next":"^16.0.0"}}' });
    const webModel = await threatModel(webRoot);

    const appleRoot = await project({ 'MyApp/Info.plist': '<plist><dict><key>A</key><string>b</string></dict></plist>' });
    const appleModel = await threatModel(appleRoot);

    // WEB_PATH ve APPLE_PATH'in tamamı, sırasıyla web ve apple projelerinde
    // model.path üzerinden dışarı sızar — iç sabitlere erişmeden her ikisini
    // de kapsamak için iki proje türü de üretilir.
    const pathIds = [...webModel.path, ...appleModel.path].map((step) => step.knowledgeId);

    // AREA_SECTION'ın tamamı, her REVIEW_AREAS üyesi için protocol.knowledgeId
    // üzerinden dışarı sızar.
    const areaIds = await Promise.all(
      REVIEW_AREAS.map(async (area) => (await deepReviewProtocol(area)).knowledgeId),
    );

    for (const id of [...pathIds, ...areaIds]) {
      expect(docs.has(id), `bilinmeyen bilgi bölümüne işaret ediyor: ${id}`).toBe(true);
    }
  });
});
