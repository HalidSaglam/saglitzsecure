import { mkdtemp, mkdir, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { describe, expect, it } from 'vitest';
import { KNOWLEDGE_DIR } from '../src/knowledge.js';
import { buildToolHandlers } from '../src/mcp.js';

const handlers = buildToolHandlers();

async function project(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'sgs-mcp-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel);
    await mkdir(join(full, '..'), { recursive: true });
    await writeFile(full, content, 'utf8');
  }
  return root;
}

describe('scan_project', () => {
  it('returns counts, a page of findings, a scanId and the coverage statement', async () => {
    const secret = 'sk_live_51HABCDEFGHIJKLMN';
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'src/a.ts': `const k = '${secret}';`,
    });
    const result = await handlers.scan_project({ path: root });

    expect(result.counts.critical).toBeGreaterThan(0);
    expect(result.scanId).toMatch(/^scan_/);
    expect(result.coverage.notes.length).toBeGreaterThan(0);
    expect(result.findings[0]?.evidence[0]?.excerpt).not.toContain(secret);
    expect(result.findings[0]?.evidence[0]?.excerpt).toContain(secret.slice(0, 10));
    expect(result.findings[0]?.evidence[0]?.excerpt).not.toContain(secret.slice(0, 11));
  });

  it('caps the first page so a large repo cannot flood the context', async () => {
    const many = Object.fromEntries(
      Array.from({ length: 40 }, (_, i) => [`src/f${i}.ts`, `const k${i} = 'sk_live_51ABCDEFGH${i}IJ';`]),
    );
    const root = await project({ 'package.json': '{}', ...many });
    const result = await handlers.scan_project({ path: root, limit: 20 });
    expect(result.findings.length).toBeLessThanOrEqual(20);
    expect(result.nextCursor).toBeDefined();
    expect(result.totalFindings).toBeGreaterThan(20);
  });

  it('serves the next page from disk using the same scanId', async () => {
    const many = Object.fromEntries(
      Array.from({ length: 40 }, (_, i) => [`src/f${i}.ts`, `const k${i} = 'sk_live_51ABCDEFGH${i}IJ';`]),
    );
    const root = await project({ 'package.json': '{}', ...many });
    const first = await handlers.scan_project({ path: root, limit: 20 });
    const second = await handlers.scan_project({
      path: root, scanId: first.scanId, cursor: first.nextCursor, limit: 20,
    });
    expect(second.scanId).toBe(first.scanId);
    expect(second.findings[0]?.ruleId).toBeDefined();
  });
});

describe('explain_finding', () => {
  it('returns the bound knowledge section with its sources and date', async () => {
    const result = await handlers.explain_finding({ ruleId: 'apple/ats-arbitrary-loads' });
    expect(result.knowledgeId).toBe('apple/ats-and-networking');
    expect(result.updated).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(result.sources.length).toBeGreaterThan(0);
    expect(result.body).toContain('## Kısa cevap');
  });

  it('refuses an unknown rule instead of inventing an explanation', async () => {
    await expect(handlers.explain_finding({ ruleId: 'made/up' })).rejects.toThrow(/bilinmeyen/i);
  });
});

describe('security_guide', () => {
  it('returns a section for a covered topic', async () => {
    const result = await handlers.security_guide({ topic: 'cookie' });
    expect(result.matches[0]?.id).toBe('doctrine/session-and-cookies');
  });

  it('says the topic is not covered rather than filling the gap', async () => {
    const result = await handlers.security_guide({ topic: 'kuantum kriptografi' });
    expect(result.matches).toHaveLength(0);
    expect(result.message).toContain('kapsamda değil');
    expect(result.availableTopics.length).toBeGreaterThan(0);
  });

  it('treats a blank or whitespace-only topic as no query, not a match-everything query', async () => {
    for (const topic of ['', '   ']) {
      const result = await handlers.security_guide({ topic });
      expect(result.matches).toHaveLength(0);
      expect(result.availableTopics.length).toBeGreaterThan(0);
    }
  });
});

/**
 * Beklenen kimlikler DİSKTEN, `loadKnowledge`'a hiç uğramadan çıkarılır.
 * Karşılaştırmanın diğer tarafı da `loadKnowledge` olursa iddia totolojiye
 * döner: `freshnessReport` `docs.values()` üzerinde birebir bir `map`'tir,
 * yani iki taraf aynı çağrının aynı sonucudur ve test HİÇBİR koşulda
 * kırılamaz. Asıl yakalanması gereken kusur da tam buradan kaçar:
 * frontmatter'ı bozulan bir belge `loadKnowledge`'tan sessizce düşer ve
 * eşitliğin İKİ tarafından birden eksilir.
 */
async function knowledgeIdsOnDisk(dir: string): Promise<string[]> {
  const ids: string[] = [];
  for (const entry of await readdir(dir, { withFileTypes: true, recursive: true })) {
    if (!entry.isFile() || !entry.name.endsWith('.md')) continue;
    const full = join(entry.parentPath, entry.name);
    ids.push(relative(dir, full).split(sep).join('/').replace(/\.md$/, ''));
  }
  return ids.sort();
}

describe('knowledge_freshness', () => {
  it('lists every section on disk, with a usable age', async () => {
    const result = await handlers.knowledge_freshness({});
    const expected = await knowledgeIdsOnDisk(KNOWLEDGE_DIR);

    // Taban: okunamayan ya da boşalmış bir bilgi dizini SESSİZCE geçmemeli.
    // İki taraf birden sıfıra düştüğünde eşitlik hâlâ sağlanır; bu yüzden
    // eşitlikten önce bir zemin gerekir. (Faz 0'da preflight betiğinin
    // öğrendiği aynı ders: okunamayan bir kaynak "sorun yok" demek değildir.)
    expect(expected.length).toBeGreaterThanOrEqual(11);

    // Sayı değil KİMLİK KÜMESİ karşılaştırılır: düşen bir bölümü de,
    // beklenmeyen fazladan bir bölümü de yakalar ve hata mesajı hangisi
    // olduğunu söyler.
    expect(result.sections.map((s) => s.id).sort()).toEqual(expected);

    for (const section of result.sections) {
      // `toHaveProperty('ageDays')` alanın DEĞERİNE bakmaz; NaN bir yaş da
      // o iddiayı geçer — Faz 0'ın tazelik çalışmasının düzelttiği kusur
      // tam olarak buydu. Sayının kullanılabilir olması ayrıca denetlenir.
      expect(Number.isFinite(section.ageDays), section.id).toBe(true);
    }
  });
});
