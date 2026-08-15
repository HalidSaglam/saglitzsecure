import { readdirSync } from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';

/** Boş bir dizin bilgi tabanı değildir; yarım kalmış bir `prepack` böyle bir dizin bırakır. */
function hasContent(dir: string): boolean {
  try {
    return readdirSync(dir).length > 0;
  } catch {
    return false;
  }
}

/**
 * Bilgi tabanının konumu iki düzende farklıdır: depoda `knowledge/` kökte
 * durur, yayınlanmış pakette ise `prepack` onu paketin içine kopyalar. Tek bir
 * sabit yol, npm'den kurulan pakette bilgi tabanını bulamaz ve `explain_finding`
 * ile `security_guide` çalışmaz — üstelik depo içi testler bunu yakalamaz.
 */
function resolveKnowledgeDir(): string {
  const packaged = fileURLToPath(new URL('../knowledge', import.meta.url));
  if (hasContent(packaged)) return packaged;
  return fileURLToPath(new URL('../../../knowledge', import.meta.url));
}

export const KNOWLEDGE_DIR = resolveKnowledgeDir();

/**
 * `volatile` işaretli bir bölüm bu yaşı geçtiğinde, ona dayanan her bulguya
 * "bu bilgi N gün önce doğrulandı" notu düşer (spec §8.3). Sessizce eskimek,
 * yanlış bilgiden farksızdır.
 */
export const VOLATILE_MAX_AGE_DAYS = 90;

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

/**
 * Biçim doğru olabilir ama tarih olmayabilir: `2026-13-45` desene uyar,
 * `new Date()` ise `Invalid Date` üretir. O noktada `ageInDays` NaN döner ve
 * `NaN > 90` her zaman false olduğu için `volatile` bir bölüm SONSUZA KADAR
 * taze görünür — tazelik garantisinin sessiz deliği buradaydı.
 *
 * Gidiş-dönüş karşılaştırması takvimi de denetler: `2026-02-31` JS'te
 * 3 Mart'a yuvarlanır ve bu yüzden geri yazıldığında girdiyle eşleşmez.
 */
function isRealDate(value: string): boolean {
  if (!ISO_DATE.test(value)) return false;
  const date = new Date(`${value}T00:00:00.000Z`);
  if (Number.isNaN(date.getTime())) return false;
  return date.toISOString().slice(0, 10) === value;
}

const isoDate = (field: string) =>
  z.string({
    required_error: `\`${field}\` alanı zorunludur`,
    invalid_type_error: `\`${field}\` bir metin olmalıdır`,
  }).refine(isRealDate, `\`${field}\` geçerli bir ISO tarihi olmalıdır (YYYY-AA-GG)`);

const SourceSchema = z.object({
  title: z.string({
    required_error: 'Kaynak `title` alanı zorunludur',
    invalid_type_error: 'Kaynak `title` bir metin olmalıdır',
  }).min(1, 'Kaynak `title` boş olamaz'),
  url: z.string({
    required_error: 'Kaynak `url` alanı zorunludur',
    invalid_type_error: 'Kaynak `url` bir metin olmalıdır',
  }).url('`url` geçerli bir URL olmalıdır'),
  checked: isoDate('checked'),
});

const FrontmatterSchema = z.object({
  id: z.string({
    required_error: '`id` alanı zorunludur',
    invalid_type_error: '`id` bir metin olmalıdır',
  }).regex(/^[a-z]+\/[a-z0-9-]+$/,
    '`id` tek düzeyli `kategori/ad` biçiminde olmalıdır (küçük harf, rakam ve tire)'),
  title: z.string({
    required_error: '`title` alanı zorunludur',
    invalid_type_error: '`title` bir metin olmalıdır',
  }).min(1, '`title` boş olamaz'),
  updated: isoDate('updated'),
  // `required_error`/`invalid_type_error` zod'un enum'larında yalnızca alan
  // eksik ya da yanlış türdeyse devreye girer; değer bir metin ama izin
  // verilen üç değerden biri değilse ('confidence: foo' gibi) o durum bu
  // ikisinin dışında kalır ve İngilizce "Invalid enum value" sızar. Üç
  // durumu da Türkçe karşılamak için özel bir errorMap gerekiyor.
  confidence: z.enum(['stable', 'evolving', 'volatile'], {
    errorMap: (issue, ctx) => {
      if (issue.code === 'invalid_type' && ctx.data === undefined) {
        return { message: '`confidence` alanı zorunludur' };
      }
      return { message: '`confidence` `stable`, `evolving` veya `volatile` olmalıdır' };
    },
  }),
  sources: z.array(SourceSchema, {
    required_error: '`sources` alanı zorunludur',
  }).min(1, 'Bir bölüm en az bir birincil kaynak taşımalıdır'),
});

export type KnowledgeSource = z.infer<typeof SourceSchema>;

export interface KnowledgeDoc extends z.infer<typeof FrontmatterSchema> {
  body: string;
  path: string;
}

const FRONTMATTER = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/;

export function parseKnowledgeDoc(relPath: string, raw: string): KnowledgeDoc {
  const match = FRONTMATTER.exec(raw);
  if (match === null) {
    throw new Error(`${relPath}: frontmatter bulunamadı`);
  }

  const parsed = FrontmatterSchema.safeParse(parseYaml(match[1]!));
  if (!parsed.success) {
    throw new Error(`${relPath}: ${parsed.error.issues.map((i) => i.message).join('; ')}`);
  }

  const expectedId = relPath.replace(/\.md$/, '');
  if (parsed.data.id !== expectedId) {
    throw new Error(
      `${relPath}: \`id\` alanı yola uymuyor (beklenen \`${expectedId}\`, bulunan \`${parsed.data.id}\`)`,
    );
  }

  return { ...parsed.data, body: match[2] ?? '', path: relPath };
}

export async function loadKnowledge(dir: string): Promise<Map<string, KnowledgeDoc>> {
  const docs = new Map<string, KnowledgeDoc>();

  async function walk(current: string): Promise<void> {
    for (const entry of await readdir(current, { withFileTypes: true })) {
      const full = join(current, entry.name);
      if (entry.isDirectory()) {
        await walk(full);
        continue;
      }
      if (!entry.name.endsWith('.md')) continue;

      const relPath = relative(dir, full).split(sep).join('/');
      const doc = parseKnowledgeDoc(relPath, await readFile(full, 'utf8'));
      docs.set(doc.id, doc);
    }
  }

  await walk(dir);
  return docs;
}

const DAY_MS = 86_400_000;

export function ageInDays(doc: KnowledgeDoc, now: Date): number {
  const updated = new Date(`${doc.updated}T00:00:00.000Z`).getTime();
  return Math.floor((now.getTime() - updated) / DAY_MS);
}

export interface FreshnessRow {
  id: string;
  title: string;
  updated: string;
  confidence: KnowledgeDoc['confidence'];
  ageDays: number;
  stale: boolean;
}

export function freshnessReport(
  docs: ReadonlyMap<string, KnowledgeDoc>,
  now: Date,
): FreshnessRow[] {
  return [...docs.values()]
    .map((doc) => {
      const ageDays = ageInDays(doc, now);
      return {
        id: doc.id,
        title: doc.title,
        updated: doc.updated,
        confidence: doc.confidence,
        ageDays,
        // Yaşı hesaplanamayan bir belge taze SAYILMAZ. Bilinmeyeni "sorun yok"
        // yönünde yorumlamak, bu dosyadaki her garantinin tersidir.
        // `!(x <= n)` NaN için true'dur; `x > n` ise false — fark budur.
        // Gelecek tarihli bir belge de (negatif yaş) `confidence` ne olursa
        // olsun eskimiş sayılır: bir şey yanlış ve kullanıcı bunu görmelidir.
        stale: doc.confidence === 'volatile'
          ? !(ageDays <= VOLATILE_MAX_AGE_DAYS)
          : ageDays < 0,
      };
    })
    .sort((a, b) => b.ageDays - a.ageDays);
}
