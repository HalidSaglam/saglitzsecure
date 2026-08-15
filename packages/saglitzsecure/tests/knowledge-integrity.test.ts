import { allRules } from '@saglitz/security-core';
import { describe, expect, it } from 'vitest';
import { KNOWLEDGE_DIR, loadKnowledge } from '../src/knowledge.js';

/**
 * Dizin yolu burada elle kurulmaz. `resolveKnowledgeDir()` yayınlanmış pakette
 * `../knowledge`'ı, depoda ise kökteki `knowledge/`'ı seçer; test kendi yolunu
 * kurarsa CLI ve MCP sunucusunun okuduğu dizinden BAŞKA bir dizini doğrular.
 * O durumda `prepack` sonrası depoya sızmış bayat bir kopya kullanıcıya
 * servis edilirken altı test de yemyeşil kalırdı.
 */
const REQUIRED_HEADINGS = [
  '## Kısa cevap',
  '## Neden önemli',
  '## Doğru yapılandırma',
  '## Sık yapılan hatalar',
  '## Sınırlar',
  '## Kaynaklar',
];

/**
 * `split(başlık)[1]` ilk eşleşmeden sonrasını alır; başlık metni gövdede daha
 * önce (bir örnekte, bir iç bağlantıda) geçerse pencere sessizce daralır ve
 * kaynak denetimi eksik bir metin üzerinde çalışır. Son eşleşmeden itibaren
 * okumak, "belgenin sonundaki bölüm" niyetini birebir karşılar.
 */
/**
 * Kod çitleri içindeki `## `-şeklindeki satırlar başlık değildir. `startsWith`
 * ikisini ayırt edemez, bu yüzden çitli bölgeler taranmadan önce çıkarılır —
 * aksi hâlde doğru konumdaki sahte bir başlık, eksik bir gerçek başlığın
 * yerini doldurur ve yapısal kaymayı fark etmesi gereken iddia sessizce geçer.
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

  /**
   * Hiçbir kurala bağlı olmayan ama kasıtlı olarak var olan bölümler:
   * `deep_review_protocol`, motorun ulaşamadığı alanlar için bunlara dayanır.
   * Liste açıktır ki yanlışlıkla eklenen bir yetim bölüm hâlâ yakalansın.
   */
  const ADVISORY_SECTIONS = new Set([
    'doctrine/authorization',
    'doctrine/tenant-isolation',
    'doctrine/business-logic-abuse',
  ]);

  it('has no orphan section that no rule and no guide topic uses', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    const used = new Set(allRules.map((r) => r.knowledgeId));
    // Faz 0'da her bölüm en az bir kurala bağlıdır; bu değişirse bu test
    // kasıtlı olarak gevşetilmelidir, sessizce değil.
    for (const id of docs.keys()) {
      expect(used.has(id) || ADVISORY_SECTIONS.has(id), `kullanılmayan bölüm: ${id}`).toBe(true);
    }
  });

  it('gives every section the required headings, in order', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    for (const doc of docs.values()) {
      // Satır başına demirlenir ve çitli bölgeler çıkarılır: `toContain` bir
      // kod bloğunun içindeki başlığı da kabul eder ve sırayı hiç denetlemez.
      expect(headingsOf(doc.body), doc.id).toEqual(REQUIRED_HEADINGS);
    }
  });

  it('does not count a heading-shaped line inside a code fence', () => {
    const body = [
      '## Kısa cevap', 'a',
      '## Neden önemli', 'b',
      '## Doğru yapılandırma',
      '```md',
      '## Sık yapılan hatalar',
      '```',
      '## Sınırlar', 'c',
      '## Kaynaklar', 'd',
    ].join('\n');
    expect(headingsOf(body)).not.toContain('## Sık yapılan hatalar');
    // Sahte başlık, eksik gerçek başlığın yerini dolduramaz: doğru konumdaki
    // bir çit içi satır belgeyi tam listeye eşit GÖSTERMEMELİDİR.
    expect(headingsOf(body)).not.toEqual(REQUIRED_HEADINGS);
  });

  it('states a limit in every section, because unconditional advice misleads', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    for (const doc of docs.values()) {
      const limits = sectionFromLast(doc.body, '## Sınırlar').split('## Kaynaklar')[0] ?? '';
      // 40 karakterlik bir taban "Bu tavsiye bazı durumlarda geçerli
      // olmayabilir." cümlesini geçirir — yani bu bölümün yasakladığı şeyi.
      // Gerçek bölümler 150–195 kelime; taban buna göre kurulur.
      expect(limits.trim().length, doc.id).toBeGreaterThan(400);
      expect(limits.split(/[.!?]\s/).length, doc.id).toBeGreaterThan(2);
    }
  });

  it('names every frontmatter source inside the Kaynaklar section', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    for (const doc of docs.values()) {
      const section = sectionFromLast(doc.body, '## Kaynaklar');
      for (const source of doc.sources) {
        expect(section, `${doc.id} → ${source.title}`).toContain(source.url);
      }
    }
  });
});
