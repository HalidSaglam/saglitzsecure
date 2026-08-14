import { existsSync } from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';

/**
 * Bilgi tabanının konumu iki düzende farklıdır: depoda `knowledge/` kökte
 * durur, yayınlanmış pakette ise `prepack` onu paketin içine kopyalar. Tek bir
 * sabit yol, npm'den kurulan pakette bilgi tabanını bulamaz ve `explain_finding`
 * ile `security_guide` çalışmaz — üstelik depo içi testler bunu yakalamaz.
 */
function resolveKnowledgeDir(): string {
  const packaged = fileURLToPath(new URL('../knowledge', import.meta.url));
  if (existsSync(packaged)) return packaged;
  return fileURLToPath(new URL('../../../knowledge', import.meta.url));
}

export const KNOWLEDGE_DIR = resolveKnowledgeDir();

/**
 * `volatile` işaretli bir bölüm bu yaşı geçtiğinde, ona dayanan her bulguya
 * "bu bilgi N gün önce doğrulandı" notu düşer (spec §8.3). Sessizce eskimek,
 * yanlış bilgiden farksızdır.
 */
export const VOLATILE_MAX_AGE_DAYS = 90;

const SourceSchema = z.object({
  title: z.string().min(1),
  url: z.string().url(),
  checked: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
});

const FrontmatterSchema = z.object({
  id: z.string().regex(/^[a-z]+\/[a-z0-9-]+$/),
  title: z.string().min(1),
  updated: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  confidence: z.enum(['stable', 'evolving', 'volatile']),
  sources: z.array(SourceSchema).min(1, 'Bir bölüm en az bir birincil kaynak taşımalıdır'),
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
        stale: doc.confidence === 'volatile' && ageDays > VOLATILE_MAX_AGE_DAYS,
      };
    })
    .sort((a, b) => b.ageDays - a.ageDays);
}
