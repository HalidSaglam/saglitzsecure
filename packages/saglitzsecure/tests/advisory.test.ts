import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  ALL_KNOWLEDGE_IDS, AREA_ALIASES, deepReviewProtocol, normalizeAreaName, REVIEW_AREAS, threatModel,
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

/**
 * Fix round 2: `toLowerCase()` (yerel ayardan bağımsız) Türkçe büyük noktalı
 * I'yı (`İ`, U+0130) TEK bir `i` (U+0069) değil, AYRIŞMIŞ `i` + birleştirici
 * nokta (U+0069 U+0307) üretir. Bu yüzden `'YETKİLENDİRME'` hiçbir kayıtla
 * eşleşmiyordu — round 1'in ASCII `I` düzeltmesinin AYNASI olan bir hata.
 *
 * Test girdileri `String.fromCodePoint` ile KOD NOKTASINDAN üretilir, harfin
 * kendisi bu dosyaya hiç yazılmaz: `İ` ile görsel olarak ayırt edilemeyecek
 * yanlış bir karakterin (ör. sıradan ASCII `I`) yanlışlıkla teste girmesi bu
 * sayede yapısal olarak imkânsızdır — "gözle" doğrulamaya güvenilmez, bir
 * sonraki test bunu kod noktası düzeyinde ayrıca kanıtlar.
 */
describe('deepReviewProtocol area resolution (fix round 2)', () => {
  const DOTTED_CAPITAL_I = String.fromCodePoint(0x0130); // İ

  const YETKILENDIRME_TR = `YETK${DOTTED_CAPITAL_I}LEND${DOTTED_CAPITAL_I}RME`;
  const BUSINESS_LOGIC_TR = `BUS${DOTTED_CAPITAL_I}NESS-LOG${DOTTED_CAPITAL_I}C`;
  // İkinci harf Türkçe büyük noktalı İ (U+0130), sonuncusu sıradan ASCII
  // büyük I (U+0049) — gerçek 'KİRACI' yazımı tam olarak böyledir, çünkü
  // Türkçede noktasız küçük ı'nın büyüğü sıradan ASCII I'dır.
  const KIRACI_TR = `K${DOTTED_CAPITAL_I}RACI`;

  it('proves its fixtures actually contain U+0130, by codepoint rather than by eye', () => {
    for (const text of [YETKILENDIRME_TR, BUSINESS_LOGIC_TR, KIRACI_TR]) {
      const codePoints = [...text].map((ch) => ch.codePointAt(0));
      expect(codePoints, text).toContain(0x0130);
      // Ayrışık biçimin (i + U+0307) YANLIŞLIKLA teste girmediğini de kanıtla:
      // `String.fromCodePoint(0x0130)` her zaman TEK bir kod noktası üretir.
      expect(codePoints, text).not.toContain(0x0307);
    }
  });

  it('hints authz for YETKİLENDİRME (Turkish dotted capital I), without covering it', async () => {
    const protocol = await deepReviewProtocol(YETKILENDIRME_TR);
    expect(protocol.covered).toBe(false);
    expect(protocol.steps).toHaveLength(0);
    expect(protocol.message).toContain('kapsamda değil');
    expect(protocol.message).toContain('`authz` mi demek istediniz?');
  });

  it('resolves BUSİNESS-LOGİC (caps-lock Turkish spelling of the canonical name) as fully covered', async () => {
    const protocol = await deepReviewProtocol(BUSINESS_LOGIC_TR);
    expect(protocol.covered).toBe(true);
    expect(protocol.knowledgeId).toBe('doctrine/business-logic-abuse');
    expect(protocol.steps.length).toBeGreaterThan(0);
  });

  it('hints tenant for KİRACI (mixed Turkish dotted capital I and ASCII capital I)', async () => {
    const protocol = await deepReviewProtocol(KIRACI_TR);
    expect(protocol.covered).toBe(false);
    expect(protocol.message).toContain('`tenant` mi demek istediniz?');
  });

  // Regresyon kilidi: round 1'in ASCII büyük harf düzeltmesi bu düzeltmeyle
  // BOZULMAMALI — `toLocaleLowerCase('tr')`'e geri dönülmedi.
  it('still resolves plain ASCII-uppercase area names as fully covered', async () => {
    for (const area of REVIEW_AREAS) {
      const protocol = await deepReviewProtocol(area.toUpperCase());
      expect(protocol.covered, area).toBe(true);
      expect(protocol.knowledgeId, area).toMatch(/^[a-z]+\/[a-z0-9-]+$/);
    }
  });

  /**
   * Doğrudan ve açık bir çakışma denetimi (varsayım değil): ne iki farklı
   * takma ad aynı normalize anahtara düşer, ne de bir takma ad BAŞKA bir
   * alanın kanonik adıyla çakışır. Dört alan ve az sayıda takma ad olduğu
   * için bu tam olarak sayılabilir — `normalizeAreaName`'in kendisi
   * çağrılarak doğrudan denetlenir.
   */
  it('has no normalization collisions among canonical area names and aliases', () => {
    const canonicalKeys = new Map(REVIEW_AREAS.map((a) => [normalizeAreaName(a), a]));
    expect(canonicalKeys.size, 'kanonik alan adları kendi aralarında çakıştı').toBe(REVIEW_AREAS.length);

    const seenByKey = new Map<string, string>();
    for (const [area, aliases] of Object.entries(AREA_ALIASES)) {
      for (const alias of aliases) {
        const key = normalizeAreaName(alias);

        const canonicalHit = canonicalKeys.get(key);
        expect(
          canonicalHit === undefined || canonicalHit === area,
          `'${alias}' (${area}) farklı bir alanın kanonik adıyla çakıştı: '${String(canonicalHit)}'`,
        ).toBe(true);

        const priorArea = seenByKey.get(key);
        expect(
          priorArea === undefined || priorArea === area,
          `'${alias}' (${area}) daha önce '${String(priorArea)}' alanı için görülen aynı anahtara düşüyor`,
        ).toBe(true);
        seenByKey.set(key, area);
      }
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
