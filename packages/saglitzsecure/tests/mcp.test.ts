import { mkdtemp, mkdir, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { allRules } from '@saglitz/security-core';
import { describe, expect, it } from 'vitest';
import { KNOWLEDGE_DIR, loadKnowledge } from '../src/knowledge.js';
import { buildToolHandlers, createServer } from '../src/mcp.js';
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
    expect(result.body).toContain('## Short answer');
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

  // ── review-bulan hata (H2): `toLocaleLowerCase('tr')` ASCII `I`'yı noktasız
  // `ı`ya katlar — 'SESSION' bu yüzden 'sessıon' olur ve `doctrine/session-
  // and-cookies` gibi kapsanan bir konuyla ASLA eşleşmez; araç "henüz
  // kapsamda değil" der, oysa `availableTopics` aynı konuyu listeler. ──
  it('resolves an uppercase or mixed-case topic the same as its lowercase form (no Turkish dotless-I fold)', async () => {
    const lower = await handlers.security_guide({ topic: 'session' });
    expect(lower.matches.length).toBeGreaterThan(0);

    for (const topic of ['SESSION', 'Session', 'sEsSiOn']) {
      const result = await handlers.security_guide({ topic });
      expect(result.matches.map((m) => m.id)).toEqual(lower.matches.map((m) => m.id));
    }
  });

  it('resolves ISOLATION to the tenant-isolation section instead of claiming it is out of scope', async () => {
    const result = await handlers.security_guide({ topic: 'ISOLATION' });
    expect(result.matches.some((m) => m.id === 'doctrine/tenant-isolation')).toBe(true);
    expect(result.message).not.toContain('kapsamda değil');
  });

  // The corpus is English, but the QUERY can still come from a Turkish keyboard.
  // `'İ'` (U+0130) lower-cases locale-independently to `i` + a combining dot
  // (U+0069 U+0307), not to a plain `i`; without `safeLowerCase`'s pre-mapping
  // this query matches nothing.
  it('resolves a Turkish uppercase İ the same as its lowercase counterpart', async () => {
    const lower = await handlers.security_guide({ topic: 'isolation' });
    const upper = await handlers.security_guide({ topic: 'İSOLATİON' });
    expect(upper.matches.length).toBeGreaterThan(0);
    expect(upper.matches.map((m) => m.id)).toEqual(lower.matches.map((m) => m.id));
  });

  // ── fix round 1: H2 was NOT fixed, it was inverted. `safeLowerCase` used
  // plain `toLowerCase()`, which always folds ASCII `I` to DOTTED `i` — a
  // Turkish caps-lock user typing 'SIR' means the DOTLESS `ı` (`sır`), but
  // `safeLowerCase('SIR')` produces `sir`, while the corpus text `Sır
  // yönetimi` (written with a real, already-lowercase `ı`) survives
  // `safeLowerCase` as `sır yönetimi` — the two sides read the same ASCII
  // `I` differently and never meet. This is why the previous test suite
  // (only `session`/`ISOLATION`/`izolasyon`/`İZOLASYON` — no dotless `ı`
  // anywhere) could not see it: 11/11 own-title round-trips passed before
  // round 1's fix, 2/11 with `safeLowerCase` alone, 11/11 again once needle
  // AND haystack are both folded through `foldTurkishDiacritics`. ──
  it('finds every knowledge section by its own title, queried in both lower and upper case', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    expect(docs.size).toBeGreaterThan(0);

    for (const doc of docs.values()) {
      const lower = await handlers.security_guide({ topic: doc.title.toLowerCase() });
      expect(lower.matches.some((m) => m.id === doc.id), `lower-case '${doc.title}' → ${doc.id}`)
        .toBe(true);

      const upper = await handlers.security_guide({ topic: doc.title.toUpperCase() });
      expect(upper.matches.some((m) => m.id === doc.id), `UPPER-CASE '${doc.title}' → ${doc.id}`)
        .toBe(true);
    }
  });

  // Concrete cases for the dotless `ı`, the half of the ambiguity that
  // `safeLowerCase` alone gets wrong in whichever direction it leans. A Turkish
  // keyboard produces `ı` where an English one produces `i`; the corpus is now
  // English, so the fold has to happen on the NEEDLE side for these to land.
  // Without `foldTurkishDiacritics` every one of these matches nothing.
  it('resolves a Turkish-keyboard query containing a dotless ı to its section', async () => {
    const cases: Array<{ topic: string; id: string }> = [
      { topic: 'sessıon', id: 'doctrine/session-and-cookies' },
      { topic: 'ısolation', id: 'doctrine/tenant-isolation' },
      { topic: 'busıness logıc', id: 'doctrine/business-logic-abuse' },
      { topic: 'supply chaın', id: 'doctrine/supply-chain' },
    ];
    for (const { topic, id } of cases) {
      const result = await handlers.security_guide({ topic });
      expect(result.matches.some((m) => m.id === id), `'${topic}' → ${id}`).toBe(true);
    }
  });

  // The dotless `ı` above is one of six letters `foldTurkishDiacritics` maps;
  // these are the other five (`ğ ş ç ö ü`). Each case matches on the section ID,
  // never on a body substring — an assertion bound to prose or to an identifier
  // inside a code example breaks the moment that example is edited, and would be
  // measuring the corpus rather than the fold.
  it('folds the remaining Turkish diacritics in a query onto the ASCII corpus', async () => {
    const cases: Array<{ topic: string; id: string }> = [
      { topic: 'şession', id: 'doctrine/session-and-cookies' },     // ş → s
      { topic: 'çors', id: 'web/cors-and-cross-origin' },           // ç → c
      { topic: 'cörs', id: 'web/cors-and-cross-origin' },           // ö → o
      { topic: 'süpply chain', id: 'doctrine/supply-chain' },       // ü → u
      { topic: 'business loğic', id: 'doctrine/business-logic-abuse' }, // ğ → g
    ];
    for (const { topic, id } of cases) {
      const result = await handlers.security_guide({ topic });
      expect(result.matches.some((m) => m.id === id), `'${topic}' → ${id}`).toBe(true);
    }
  });

  // Kimlikler `-` ile ayrılır (`tenant-isolation`), sorgu boşlukla gelebilir.
  // Bu SADECE kimlik eşleşmesinde eşdeğer sayılır (bkz. `mcp.ts`); başlık/
  // gövde serbest metin araması hâlâ ayırıcıları KORUR (aşağıdaki test).
  it('treats a space and a hyphen as equivalent when matching against a topic id', async () => {
    const result = await handlers.security_guide({ topic: 'TENANT ISOLATION' });
    expect(result.matches.some((m) => m.id === 'doctrine/tenant-isolation')).toBe(true);
  });

  // Ayırıcı eşdeğerliği kimlik eşleşmesine ÖZGÜDÜR — başlık/gövde serbest
  // metin araması hâlâ TAM ALT DİZE arar, ayırıcıları (boşluk/tire/alt
  // çizgi) SİLMEZ.
  //
  // fix round 2: ters kelime sırasıyla test etmek (`'yönetimi oturum'`)
  // ayırıcı silinmesini SINAMAZ — `normalizeAreaName`'in yaptığı
  // `.replace(/[\s_-]+/g,'')` kelimeleri BİRBİRİNE YAPIŞTIRIR, kelime
  // SIRASINI değiştirmez; bu mutasyon uygulanınca bile ters sıralı sorgu
  // hâlâ eşleşmez ve test yeşil kalırdı (doğrulandı: mutasyon eklendi, 31
  // testin hepsi yeşil kaldı). Gerçek ayrım, ayırıcısız yazılmış bir
  // sorgunun, ayırıcılı bir başlıkta GERÇEKTEN aranmasıdır: `'oturum
  // yönetimi'` (başlıkta boşlukla) `'oturumyönetimi'` (sorguda boşluksuz)
  // içermez — GERÇEK davranışta 0 eşleşme. Ayırıcılar silinseydi başlık
  // `'...oturumyönetimiveçerezbayraklari...'`ya, sorgu da aynı biçime
  // düşer ve eşleşirdi (1). Aynı ayrım `'contentsecuritypolicy'` için de
  // geçerli (başlıkta `'Content Security Policy'`, boşluklu).
  it('does not match free text when the query omits separators the title/body has (separator stripping would leak in)', async () => {
    for (const topic of ['oturumyönetimi', 'contentsecuritypolicy']) {
      const result = await handlers.security_guide({ topic });
      expect(result.matches, `'${topic}'`).toHaveLength(0);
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

describe('remediation_plan', () => {
  it('returns a step per requested finding, ordered', async () => {
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      '.env': 'STRIPE_SECRET_KEY=sk_live_51HABCDEFGHIJKLMN\n',
    });
    const scan = await handlers.scan_project({ path: root });
    const ids = scan.findings.filter((f) => f.ruleId.startsWith('secret/')).map((f) => f.fingerprint);

    const plan = await handlers.remediation_plan({ path: root, scanId: scan.scanId, findingIds: ids });
    expect(plan.steps.length).toBe(ids.length);
    const orders = plan.steps.map((s) => s.order);
    expect([...orders].sort((a, b) => a - b)).toEqual(orders);
    expect(plan.steps[0]!.rationale.sources.length).toBeGreaterThan(0);
  });

  it('refuses a fingerprint that is not in the scan', async () => {
    const root = await project({ 'package.json': '{}' });
    const scan = await handlers.scan_project({ path: root });
    await expect(
      handlers.remediation_plan({ path: root, scanId: scan.scanId, findingIds: ['deadbeefdeadbeef'] }),
    ).rejects.toThrow(/deadbeef/);
  });

  // ── karar 2: `tailored` asla `idiom`dan kopuk sunulamaz ──
  // `idiom` projeden okunan gerçek vakıaların KANITIdır; `tailored` bu
  // kanıtın özetidir. Biri diğerinden bağımsız olamaz: `tailored` true iken
  // kanıtsız (boş `idiom`) olması ya da `idiom` dolu olduğu hâlde
  // `tailored`ın bunu yansıtmaması, bu aracın MCP çıktısında asla olmamalı.
  it('never reports tailored without the project facts that back it', async () => {
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      '.env': 'STRIPE_SECRET_KEY=sk_live_51HABCDEFGHIJKLMN\n',
    });
    const scan = await handlers.scan_project({ path: root });
    const ids = scan.findings.filter((f) => f.ruleId.startsWith('secret/')).map((f) => f.fingerprint);
    const plan = await handlers.remediation_plan({ path: root, scanId: scan.scanId, findingIds: ids });

    expect(plan.steps.length).toBeGreaterThan(0);
    for (const step of plan.steps) {
      expect(step.change.tailored).toBe(step.change.idiom.length > 0);
    }
  });
});

describe('verify_fixes', () => {
  it('separates closed, still-open and introduced', async () => {
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'package-lock.json': '{"lockfileVersion":3}',
      'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';",
    });
    const scan = await handlers.scan_project({ path: root });
    await writeFile(join(root, 'src/a.ts'), 'const k = process.env.KEY;', 'utf8');

    const result = await handlers.verify_fixes({ path: root, scanId: scan.scanId });
    expect(result.closed.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(true);
    expect(result.limitations.length).toBeGreaterThan(0);
  });
});

describe('threat_model', () => {
  it('returns assets, boundaries and a grounded path', async () => {
    const root = await project({ 'package.json': '{"dependencies":{"next":"^16.0.0"}}' });
    const model = await handlers.threat_model({ path: root });
    expect(model.assets.length).toBeGreaterThan(0);
    expect(model.path.every((s) => s.knowledgeId.includes('/'))).toBe(true);
  });
});

describe('deep_review_protocol', () => {
  it('returns a protocol for a covered area', async () => {
    const protocol = await handlers.deep_review_protocol({ area: 'authz' });
    expect(protocol.covered).toBe(true);
    expect(protocol.knowledgeId).toBe('doctrine/authorization');
  });

  it('refuses an uncovered area and lists the covered ones', async () => {
    const protocol = await handlers.deep_review_protocol({ area: 'blockchain' });
    expect(protocol.covered).toBe(false);
    expect(protocol.message).toContain('kapsamda değil');
    expect(protocol.availableAreas.length).toBeGreaterThan(0);
  });

  // ── karar 3: yakın bir yazım, doğru alana işaret eder; ret yumuşamaz ──
  it('hints the right area for a near-miss spelling, without softening the refusal', async () => {
    const protocol = await handlers.deep_review_protocol({ area: 'authorization' });
    expect(protocol.covered).toBe(false);
    expect(protocol.steps).toHaveLength(0);
    expect(protocol.message).toContain('kapsamda değil');
    expect(protocol.message).toContain('authz');
  });

  it('gives no hint for a genuinely unrelated area', async () => {
    const protocol = await handlers.deep_review_protocol({ area: 'blockchain' });
    expect(protocol.covered).toBe(false);
    for (const area of ['authz', 'tenant', 'business-logic', 'session']) {
      expect(protocol.message).not.toContain(area);
    }
  });
});

/**
 * `buildToolHandlers()` çağıran testler, işleyicilerin doğru davrandığını
 * kanıtlar ama sunucuda KAYITLI olduklarını ya da girdi şemalarının gerçek
 * bir MCP istemcisinin gönderdiğini kabul ettiğini kanıtlamaz. Bu blok gerçek
 * protokol mesajlarıyla (bellek-içi taşıma üzerinden, stdio gerekmeden)
 * `createServer()`'ı sınar.
 */
describe('createServer over the MCP protocol', () => {
  async function connectedClient(): Promise<Client> {
    const server = createServer();
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: 'test-client', version: '0.0.0' });
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
    return client;
  }

  it('registers all eight tools', async () => {
    const client = await connectedClient();
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual([
      'deep_review_protocol', 'explain_finding', 'knowledge_freshness', 'remediation_plan',
      'scan_project', 'security_guide', 'threat_model', 'verify_fixes',
    ]);
  });

  // ── karar 2, protokol düzeyinde: açıklama `tailored`ı `idiom`dan ayrı sunmaz ──
  it('describes remediation_plan.change.tailored as meaning facts were read, pointing at idiom', async () => {
    const client = await connectedClient();
    const { tools } = await client.listTools();
    const description = tools.find((t) => t.name === 'remediation_plan')?.description ?? '';
    expect(description).toContain('tailored');
    expect(description).toContain('idiom');
  });

  // ── L1, protokol düzeyinde: bu yalnızca kodda doğru olması yeten bir cümle
  // değil — `remediation_plan` ve `verify_fixes`in AYNI dosyada, AYNI
  // yayında yaşayan iki ayrı açıklaması var; ikisi de "closed = düzeltildi"
  // kuralını `notProvenFixed` istisnasıyla vermeli, yalnızca biri değil
  // (fix round 1'in bulduğu tutarsızlık). `mcp.test.ts`teki
  // `tailored`/`idiom` testiyle aynı şablonu izler. ──
  it('qualifies "closed means fixed" with notProvenFixed in both remediation_plan and verify_fixes descriptions', async () => {
    const client = await connectedClient();
    const { tools } = await client.listTools();
    const remediationPlanDesc = tools.find((t) => t.name === 'remediation_plan')?.description ?? '';
    const verifyFixesDesc = tools.find((t) => t.name === 'verify_fixes')?.description ?? '';
    expect(remediationPlanDesc).toContain('notProvenFixed');
    expect(verifyFixesDesc).toContain('notProvenFixed');
  });

  // ── H1, protokol düzeyinde: en büyük davranış değişikliği (temel taramanın
  // `target`/`exclude`ının yeniden üretilmesi) hiçbir araç açıklamasında
  // adı geçmiyordu. ──
  it('mentions that verify_fixes reproduces the baseline scan\'s target/exclude', async () => {
    const client = await connectedClient();
    const { tools } = await client.listTools();
    const description = tools.find((t) => t.name === 'verify_fixes')?.description ?? '';
    expect(description).toContain('target');
    expect(description).toContain('exclude');
  });

  it('accepts a real remediation_plan call and rejects a stale fingerprint over the wire', async () => {
    const client = await connectedClient();
    const root = await project({ 'package.json': '{}' });
    const scanRaw = await client.callTool({
      name: 'scan_project', arguments: { path: root },
    });
    const scanText = (scanRaw.content as Array<{ type: string; text: string }>)[0]?.text ?? '{}';
    const scan = JSON.parse(scanText) as { scanId: string };

    const result = await client.callTool({
      name: 'remediation_plan',
      arguments: { path: root, scanId: scan.scanId, findingIds: ['deadbeefdeadbeef'] },
    });
    expect(result.isError).toBe(true);
    const text = (result.content as Array<{ type: string; text: string }>)[0]?.text ?? '';
    expect(text).toContain('deadbeef');
  });
});
