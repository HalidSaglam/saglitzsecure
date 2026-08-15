import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  ALL_KNOWLEDGE_IDS, AREA_ALIASES, deepReviewProtocol, REVIEW_AREAS, threatModel,
} from '../src/advisory.js';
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

/**
 * Fix round 1: eski alt-dizi sezgisi ('authz' harfleri sırayla geçiyor mu?)
 * gerçek dünya cümlelerinde rastgele ateşleniyordu — bkz. inceleme notu.
 * Yerine, yalnızca ELLE DERLENMİŞ bir eşanlamlı tablosunda tam eşleşme
 * olduğunda ipucu veren `AREA_ALIASES` geldi. Bu blok iki yönü de kilitler:
 * tablodaki HER girdi kendi alanına çözülür (pozitif) ve gerçekçi düz yazı,
 * kısaltmasız ilgisiz güvenlik terimleri ile kenar durumlar asla ipucu
 * üretmez (negatif) — sessizlik, kapsam dışı metnin doğru cevabıdır.
 */
describe('deepReviewProtocol area resolution (fix round 1)', () => {
  it('resolves every alias in the table to its own area, without softening the refusal', async () => {
    for (const [area, aliases] of Object.entries(AREA_ALIASES)) {
      for (const alias of aliases) {
        const protocol = await deepReviewProtocol(alias);
        expect(protocol.covered, `${alias} → ${area}`).toBe(false);
        expect(protocol.steps, alias).toHaveLength(0);
        expect(protocol.message, alias).toContain('kapsamda değil');
        expect(protocol.message, alias).toContain(`\`${area}\` mi demek istediniz?`);
        expect(protocol.availableAreas).toEqual([...REVIEW_AREAS]);
      }
    }
  });

  it('resolves an exact area name typed in the wrong case or padded with whitespace as covered', async () => {
    for (const area of REVIEW_AREAS) {
      for (const variant of [area.toUpperCase(), ` ${area} `, area.replace(/-/g, '_'), area.replace(/-/g, ' ')]) {
        const protocol = await deepReviewProtocol(variant);
        expect(protocol.covered, variant).toBe(true);
        expect(protocol.knowledgeId, variant).toMatch(/^[a-z]+\/[a-z0-9-]+$/);
        expect(protocol.steps.length, variant).toBeGreaterThan(0);
      }
    }
  });

  // Bu cümleler, eski alt-dizi kuralı altında 'tenant' ya da 'authz' için
  // yanlış pozitif üretiyordu; hiçbiri tablodaki eşanlamlılardan birini
  // TAM olarak içermez, o yüzden şimdi sessiz kalmalıdır.
  const REALISTIC_SENTENCES = [
    'please review my authentication flow for issues',
    'can you check if this endpoint has proper permission checks in place',
    "I'm not sure whether our database queries are safe from injection attacks",
    'the payment retry logic seems to run twice when the network is slow',
    'we store user passwords with bcrypt and rotate api keys every quarter',
  ];

  const LOREM_IPSUM =
    'Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ' +
    'ut labore et dolore magna aliqua. Ut enim ad minim veniam, quis nostrud exercitation ' +
    'ullamco laboris nisi ut aliquip ex ea commodo consequat. Duis aute irure dolor in ' +
    'reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla pariatur.';

  const PANGRAM = 'The quick brown fox jumps over the lazy dog';

  const UNRELATED_SECURITY_TERMS = ['sanitization', 'serialization', 'sql', 'xss', 'csrf', 'rate-limit'];

  it('gives no hint for ordinary prose, lorem ipsum or a pangram', async () => {
    for (const text of [...REALISTIC_SENTENCES, LOREM_IPSUM, PANGRAM]) {
      const protocol = await deepReviewProtocol(text);
      expect(protocol.covered, text).toBe(false);
      expect(protocol.message, text).not.toMatch(/mi demek istediniz\?/);
    }
  });

  it('gives no hint for single characters, empty/blank input or bare punctuation', async () => {
    for (const text of ['a', 'x', '', '   ', '???', '---', '___']) {
      const protocol = await deepReviewProtocol(text);
      expect(protocol.covered, JSON.stringify(text)).toBe(false);
      expect(protocol.message, JSON.stringify(text)).not.toMatch(/mi demek istediniz\?/);
    }
  });

  it('gives no hint for unrelated security terms that were correctly silent before', async () => {
    for (const text of UNRELATED_SECURITY_TERMS) {
      const protocol = await deepReviewProtocol(text);
      expect(protocol.covered, text).toBe(false);
      expect(protocol.message, text).not.toMatch(/mi demek istediniz\?/);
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
