import { readdirSync } from 'node:fs';
import { readdir, readFile } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { presentableBody } from './snippet.js';

/** An empty directory is not a knowledge base; a half-finished `prepack` leaves one behind. */
function hasContent(dir: string): boolean {
  try {
    return readdirSync(dir).length > 0;
  } catch {
    return false;
  }
}

/**
 * The knowledge base sits in different places in the two layouts: in the
 * repository `knowledge/` is at the root, while in the published package
 * `prepack` copies it inside the package. A single hard-coded path would fail to
 * find the knowledge base in a package installed from npm, and
 * `explain_finding` and `security_guide` would stop working — and in-repo tests
 * would not catch it.
 */
function resolveKnowledgeDir(): string {
  const packaged = fileURLToPath(new URL('../knowledge', import.meta.url));
  if (hasContent(packaged)) return packaged;
  return fileURLToPath(new URL('../../../knowledge', import.meta.url));
}

export const KNOWLEDGE_DIR = resolveKnowledgeDir();

/**
 * Once a section marked `volatile` passes this age, every finding that rests on
 * it carries a "this knowledge was verified N days ago" note (spec §8.3). Going
 * stale silently is no different from being wrong.
 */
export const VOLATILE_MAX_AGE_DAYS = 90;

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

/**
 * The shape can be right while the date is not: `2026-13-45` matches the
 * pattern, but `new Date()` produces `Invalid Date`. At that point `ageInDays`
 * returns NaN, and since `NaN > 90` is always false a `volatile` section would
 * look fresh FOREVER — that was the silent hole in the freshness guarantee.
 *
 * The round-trip comparison also checks the calendar: `2026-02-31` rolls over to
 * 3 March in JS and therefore fails to match the input when written back.
 */
function isRealDate(value: string): boolean {
  if (!ISO_DATE.test(value)) return false;
  const date = new Date(`${value}T00:00:00.000Z`);
  if (Number.isNaN(date.getTime())) return false;
  return date.toISOString().slice(0, 10) === value;
}

const isoDate = (field: string) =>
  z.string({
    required_error: `\`${field}\` is required`,
    invalid_type_error: `\`${field}\` must be a string`,
  }).refine(isRealDate, `\`${field}\` must be a valid ISO date (YYYY-MM-DD)`);

const SourceSchema = z.object({
  title: z.string({
    required_error: 'Source `title` is required',
    invalid_type_error: 'Source `title` must be a string',
  }).min(1, 'Source `title` cannot be empty'),
  url: z.string({
    required_error: 'Source `url` is required',
    invalid_type_error: 'Source `url` must be a string',
  }).url('`url` must be a valid URL'),
  checked: isoDate('checked'),
});

const FrontmatterSchema = z.object({
  id: z.string({
    required_error: '`id` is required',
    invalid_type_error: '`id` must be a string',
  }).regex(/^[a-z]+\/[a-z0-9-]+$/,
    '`id` must be a single-level `category/name` (lower case, digits and hyphens)'),
  title: z.string({
    required_error: '`title` is required',
    invalid_type_error: '`title` must be a string',
  }).min(1, '`title` cannot be empty'),
  updated: isoDate('updated'),
  // On zod enums, `required_error`/`invalid_type_error` only fire when the field
  // is missing or of the wrong type; if the value is a string but not one of the
  // three allowed values ('confidence: foo', say), that case falls outside both
  // and zod's own "Invalid enum value" leaks through. A custom errorMap is what
  // lets all three cases be worded here.
  confidence: z.enum(['stable', 'evolving', 'volatile'], {
    errorMap: (issue, ctx) => {
      if (issue.code === 'invalid_type' && ctx.data === undefined) {
        return { message: '`confidence` is required' };
      }
      return { message: '`confidence` must be `stable`, `evolving` or `volatile`' };
    },
  }),
  sources: z.array(SourceSchema, {
    required_error: '`sources` is required',
  }).min(1, 'A section must carry at least one primary source'),
});

export type KnowledgeSource = z.infer<typeof SourceSchema>;

export interface KnowledgeDoc extends z.infer<typeof FrontmatterSchema> {
  /**
   * The body, ready to be shown to someone: the snippet selector's
   * `<!-- idiom: fact=value -->` markers are already gone.
   *
   * This is the DEFAULT on purpose, and the default is the safe direction. Those markers
   * are invisible in rendered markdown, which is how these documents are read on GitHub —
   * and every channel this product ships them through is raw text: JSON to a model from
   * `explain_finding` and `security_guide`, a terminal from `saglitzsecure explain`, the
   * `rationale.text` and `knowledgeLimits` of a remediation step. All of them printed the
   * markers at a reader until the strip was added at each site one by one, which meant the
   * NEXT surface someone wrote would leak them again. Stripping here instead inverts that:
   * a new consumer that does the naive thing gets clean text, and only a caller that
   * deliberately reaches for `rawBody` sees a marker.
   */
  body: string;
  /**
   * The body exactly as it sits on disk, markers included.
   *
   * Exactly one caller wants this — `selectSnippet`, which cannot read a declaration that
   * has been removed. If you are not the snippet selector or a check on the markers
   * themselves, you want `body`.
   */
  rawBody: string;
  path: string;
}

const FRONTMATTER = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/;

export function parseKnowledgeDoc(relPath: string, raw: string): KnowledgeDoc {
  const match = FRONTMATTER.exec(raw);
  if (match === null) {
    throw new Error(`${relPath}: no frontmatter found`);
  }

  const parsed = FrontmatterSchema.safeParse(parseYaml(match[1]!));
  if (!parsed.success) {
    throw new Error(`${relPath}: ${parsed.error.issues.map((i) => i.message).join('; ')}`);
  }

  const expectedId = relPath.replace(/\.md$/, '');
  if (parsed.data.id !== expectedId) {
    throw new Error(
      `${relPath}: \`id\` does not match the path (expected \`${expectedId}\`, found \`${parsed.data.id}\`)`,
    );
  }

  const rawBody = match[2] ?? '';
  return { ...parsed.data, body: presentableBody(rawBody), rawBody, path: relPath };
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
        // A document whose age cannot be computed does NOT count as fresh.
        // Reading the unknown as "nothing wrong" is the opposite of every
        // guarantee in this file. `!(x <= n)` is true for NaN; `x > n` is false —
        // that is the difference. A future-dated document (negative age) also
        // counts as stale whatever its `confidence`: something is wrong and the
        // user should see it.
        stale: doc.confidence === 'volatile'
          ? !(ageDays <= VOLATILE_MAX_AGE_DAYS)
          : ageDays < 0,
      };
    })
    .sort((a, b) => b.ageDays - a.ageDays);
}
