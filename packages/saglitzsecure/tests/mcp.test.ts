import { mkdtemp, mkdir, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { allRules } from '@saglitz/security-core';
import { describe, expect, it } from 'vitest';
import { KNOWLEDGE_DIR } from '../src/knowledge.js';
import { buildToolHandlers } from '../src/mcp.js';
import { ADVISORY_SECTIONS } from './advisory-sections.js';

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
 * kırılamaz — bir bölüm dosyası silindiğinde iki taraf birlikte düşer ve
 * test yemyeşil kalır. Bağımsız sayım bunu kapatır.
 *
 * `readdir`'ın `recursive` seçeneği ve `Dirent.parentPath` Node 20.12+
 * gerektirir; paket `engines` alanında `>=20` diyor. Bir testin kolaylığı
 * için yayınlanan paketin desteklediği aralığı daraltmak yanlış takas
 * olurdu, bu yüzden dizin ağacı elle dolaşılır.
 */
async function knowledgeIdsOnDisk(dir: string, base = dir): Promise<string[]> {
  const ids: string[] = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      ids.push(...(await knowledgeIdsOnDisk(full, base)));
      continue;
    }
    if (!entry.isFile() || !entry.name.endsWith('.md')) continue;
    ids.push(relative(base, full).split(sep).join('/').replace(/\.md$/, ''));
  }
  return ids.sort();
}

describe('knowledge_freshness', () => {
  it('lists every section on disk, with a usable age', async () => {
    const result = await handlers.knowledge_freshness({});
    const onDisk = await knowledgeIdsOnDisk(KNOWLEDGE_DIR);

    // Zemin, elle sayılmış bir sayı DEĞİL, gerçek bağımlılıklardan türetilir.
    // Sabit bir taban (">= 11") yeni bir bölüm eklenir eklenmez işlevini
    // yitirir: 12 bölüm varken biri silinse sayım 11'de kalır ve test susar.
    // Gerekli küme ise "bir kuralın işaret ettiği her bölüm" ile "kasıtlı
    // olarak kuralsız duran bölümler"in birleşimidir; bu küme diskte tam
    // olarak bulunmak zorundadır. Asimetri istediğimiz gibi olur: bölüm
    // EKLEMEK testi hiç kırmaz, bağımlı olunan bir bölümü SİLMEK her zaman kırar.
    const required = new Set([...allRules.map((r) => r.knowledgeId), ...ADVISORY_SECTIONS]);
    const present = new Set(onDisk);
    const missing = [...required].filter((id) => !present.has(id));
    expect(missing, 'diskte bulunmayan, bağımlı olunan bölüm').toEqual([]);

    // Sayı değil KİMLİK KÜMESİ karşılaştırılır: handler'ın atladığı bir
    // bölümü de, beklenmeyen fazladan bir bölümü de yakalar ve hata mesajı
    // hangisi olduğunu adıyla söyler.
    expect(result.sections.map((s) => s.id).sort()).toEqual(onDisk);

    for (const section of result.sections) {
      // `toHaveProperty('ageDays')` alanın DEĞERİNE bakmaz; NaN bir yaş da
      // o iddiayı geçer — Faz 0'ın tazelik çalışmasının düzelttiği kusur
      // tam olarak buydu. Sayının kullanılabilir olması ayrıca denetlenir.
      expect(Number.isFinite(section.ageDays), section.id).toBe(true);
    }
  });
});
