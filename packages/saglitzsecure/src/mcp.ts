#!/usr/bin/env node
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ruleById, type CoverageStatement, type Finding } from '@saglitz/security-core';
import { z } from 'zod';
import { deepReviewProtocol, foldTurkishDiacritics, safeLowerCase, threatModel, type ReviewProtocol, type ThreatModel } from './advisory.js';
import { freshnessReport, loadKnowledge, KNOWLEDGE_DIR, type KnowledgeSource } from './knowledge.js';
import { remediationPlan, type RemediationPlan } from './remediation.js';
import { scanProject, VERSION } from './scan.js';
import { loadScan, paginate, saveScan } from './scanstore.js';
import { verifyFixes, type VerifyResult } from './verify.js';

const DEFAULT_LIMIT = 20;

export interface ScanToolResult {
  scanId: string;
  root: string;
  project: { kinds: string[]; framework: string[] };
  counts: Record<string, number>;
  totalFindings: number;
  findings: Finding[];
  nextCursor?: string;
  coverage: CoverageStatement;
}

export interface ToolHandlers {
  scan_project(input: {
    path: string; target?: 'auto' | 'web' | 'apple' | undefined; minSeverity?: string | undefined;
    scanId?: string | undefined; cursor?: string | undefined; limit?: number | undefined;
    exclude?: string[] | undefined;
  }): Promise<ScanToolResult>;
  explain_finding(input: { ruleId: string }): Promise<{
    ruleId: string; title: string; cwe: string[]; asvs: string[];
    knowledgeId: string; updated: string; confidence: string;
    sources: KnowledgeSource[]; body: string;
  }>;
  security_guide(input: { topic: string }): Promise<{
    matches: Array<{ id: string; title: string; updated: string; body: string }>;
    message: string; availableTopics: string[];
  }>;
  knowledge_freshness(input: Record<string, never>): Promise<{
    sections: ReturnType<typeof freshnessReport>;
  }>;
  remediation_plan(input: { path: string; scanId: string; findingIds: string[] }): Promise<RemediationPlan>;
  verify_fixes(input: { path: string; scanId: string }): Promise<VerifyResult>;
  threat_model(input: { path: string }): Promise<ThreatModel>;
  deep_review_protocol(input: { area: string }): Promise<ReviewProtocol>;
}

const SEVERITY_RANK: Record<string, number> = {
  info: 0, low: 1, medium: 2, high: 3, critical: 4,
};

export function buildToolHandlers(): ToolHandlers {
  return {
    async scan_project(input) {
      // Var olan bir taramanın sonraki sayfası isteniyorsa yeniden taranmaz:
      // aynı `scanId` ile iki farklı sonuç dönmek, sayfalamayı anlamsız kılar.
      let report;
      if (input.scanId === undefined) {
        report = await scanProject({
          root: input.path,
          target: input.target ?? 'auto',
          ...(input.exclude === undefined ? {} : { exclude: input.exclude }),
        });
        await saveScan(input.path, report);
      } else {
        report = await loadScan(input.path, input.scanId);
      }

      const threshold = SEVERITY_RANK[input.minSeverity ?? 'info'] ?? 0;
      const filtered = report.findings
        .filter((f) => (SEVERITY_RANK[f.severity] ?? 0) >= threshold)
        .sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0));

      const page = paginate(filtered, input.cursor, input.limit ?? DEFAULT_LIMIT);

      const result: ScanToolResult = {
        scanId: report.scanId,
        root: report.root,
        project: { kinds: report.project.kinds, framework: report.project.framework },
        counts: report.counts,
        totalFindings: filtered.length,
        findings: page.findings,
        coverage: report.coverage,
      };
      if (page.nextCursor !== undefined) result.nextCursor = page.nextCursor;
      return result;
    },

    async explain_finding(input) {
      const rule = ruleById.get(input.ruleId);
      if (rule === undefined) throw new Error(`Bilinmeyen kural: ${input.ruleId}`);

      const doc = (await loadKnowledge(KNOWLEDGE_DIR)).get(rule.knowledgeId);
      if (doc === undefined) throw new Error(`Bilgi bölümü bulunamadı: ${rule.knowledgeId}`);

      return {
        ruleId: rule.id, title: rule.title, cwe: rule.cwe, asvs: rule.asvs,
        knowledgeId: doc.id, updated: doc.updated, confidence: doc.confidence,
        sources: doc.sources, body: doc.body,
      };
    },

    async security_guide(input) {
      const docs = await loadKnowledge(KNOWLEDGE_DIR);
      // `toLocaleLowerCase('tr')` BİLEREK kullanılmaz: Türkçe yerel ayarı ASCII
      // `I`'yı noktasız `ı`ya katlar, yani 'SESSION'.toLocaleLowerCase('tr')
      // 'sessıon' olur ve hiçbir belgeyle eşleşmez — kapsanan bir konu
      // "henüz kapsamda değil" diye reddedilir.
      //
      // Ama `safeLowerCase` TEK BAŞINA yeterli değildir (fix round 1'in
      // bulduğu hata): düz `toLowerCase()` yerel ayardan bağımsızdır ve ASCII
      // `I`'yı HER ZAMAN noktalı `i`ye çevirir. 'SIR'ı caps-lock ile yazan bir
      // kullanıcı noktasız `ı`yı kastediyordur (`sır`) — `safeLowerCase` bunu
      // `sir` yapar; gövdedeki `Sır yönetimi` ise kaynakta zaten noktasız `ı`
      // ile yazılı olduğundan `sır yönetimi` olarak kalır. İkisi ASCII `I`'yı
      // FARKLI okur ve asla eşleşmez. `foldTurkishDiacritics` bu belirsizliği
      // ORTADAN KALDIRIR: noktalı `i` ile noktasız `ı`yı aynı ASCII `i`ye
      // katlar (bkz. o fonksiyonun belgesi, `advisory.ts`). İkisi de
      // `normalizeAreaName`in kullandığı PAYLAŞILAN yardımcılardır; üçüncü
      // bir varyant burada YENİDEN YAZILMAZ. Ayırıcı (boşluk/tire/alt çizgi)
      // temizliği ise BİLEREK devralınmaz — çok kelimeli bir konu aramasını
      // kırar (bkz. `normalizeAreaName`'in belgesi).
      const needle = foldTurkishDiacritics(safeLowerCase(input.topic.trim()));

      // Boş (veya yalnızca boşluktan oluşan) bir konu her belgeyle eşleşir
      // (`''.includes('')` her zaman true'dur) — bu "her şey kapsamda" gibi
      // okunur, oysa gerçek anlamı "sorgu boş". LLM çağıranlar için bu sıradan
      // bir üretim hatasıdır; "her şey eşleşti" yerine "sorgu boş" demek daha
      // dürüsttür. Kapsanmayan konu yoluyla aynı tutarlı cevabı verir.
      if (needle === '') {
        return {
          matches: [],
          message:
            'Boş bir konu ile arama yapılamaz. Aşağıdaki başlıklardan birini verin; ' +
            'kapsanmayan bir konuda bu araç tavsiye üretmez.',
          availableTopics: [...docs.keys()].sort(),
        };
      }

      // Sıralama kasıtlı olarak deterministiktir. Dizin okuma sırası işletim
      // sistemine göre değişir; sıralamayı ona bırakmak, aynı sorgunun farklı
      // makinelerde farklı ilk sonucu vermesi demektir.
      const rank = (doc: { id: string; title: string; body: string }): number => {
        // Kimlikler (`doctrine/tenant-isolation`) `-` ile ayrılır, kullanıcının
        // sorgusu (`tenant isolation`) boşlukla. Bu SADECE kimlik eşleşmesinde
        // ikisini eşdeğer sayar — `security_guide('TENANT ISOLATION')` artık
        // `availableTopics`te zaten listelenen aynı konuyu bulur. Başlık/gövde
        // serbest metin aramasına BULAŞMAZ: oradaki ayırıcılar (boşluklar)
        // aramanın çok kelimeli çalışmasının ta kendisidir, silinmez.
        if (doc.id.includes(needle) || doc.id.replace(/-/g, ' ').includes(needle)) return 0;
        if (foldTurkishDiacritics(safeLowerCase(doc.title)).includes(needle)) return 1;
        if (foldTurkishDiacritics(safeLowerCase(doc.body)).includes(needle)) return 2;
        return 3;
      };

      // Sıralamada `a.doc.id.localeCompare(b.doc.id)` DEĞİL düz karşılaştırma
      // kullanılır: yukarıdaki yorumdaki determinizm sözü ("aynı sorgunun
      // farklı makinelerde farklı ilk sonucu vermesi") argümansız
      // `localeCompare`in çalışma ortamının ICU verisine/varsayılan yerel
      // ayarına bağlı olması yüzünden BOZULURDU — kimlikler ASCII olduğu
      // için düz dize karşılaştırması hem yeterli hem gerçekten deterministik.
      const matches = [...docs.values()]
        .map((doc) => ({ doc, score: rank(doc) }))
        .filter((entry) => entry.score < 3)
        .sort((a, b) => a.score - b.score || (a.doc.id < b.doc.id ? -1 : a.doc.id > b.doc.id ? 1 : 0))
        .map(({ doc }) => ({ id: doc.id, title: doc.title, updated: doc.updated, body: doc.body }));

      return {
        matches,
        // Boşluğu doldurmak yasaktır (spec §8.2): makul görünen yanlış güvenlik
        // tavsiyesi, hiç tavsiye vermemekten kesinlikle daha kötüdür.
        message: matches.length > 0
          ? `${matches.length} bölüm bulundu.`
          : 'Bu konu bilgi tabanında henüz kapsamda değil. Aşağıdaki başlıklar mevcuttur; ' +
            'kapsanmayan bir konuda bu araç tavsiye üretmez.',
        availableTopics: [...docs.keys()].sort(),
      };
    },

    async knowledge_freshness() {
      return { sections: freshnessReport(await loadKnowledge(KNOWLEDGE_DIR), new Date()) };
    },

    async remediation_plan(input) {
      return remediationPlan(input.path, input.scanId, input.findingIds);
    },

    async verify_fixes(input) {
      return verifyFixes(input.path, input.scanId);
    },

    async threat_model(input) {
      return threatModel(input.path);
    },

    async deep_review_protocol(input) {
      return deepReviewProtocol(input.area);
    },
  };
}

export function createServer(): McpServer {
  // `VERSION`, `scan.ts`'te `package.json`dan okunur — burada AYRI bir sabit
  // yazılmaz; aksi hâlde bu sunucunun istemcilere bildirdiği sürüm ile
  // raporlara damgalanan sürüm birbirinden sessizce kayabilir.
  const server = new McpServer({ name: 'saglitzsecure', version: VERSION });
  const handlers = buildToolHandlers();

  const asText = async (value: unknown) => ({
    content: [{ type: 'text' as const, text: JSON.stringify(value, null, 2) }],
  });

  server.registerTool('scan_project', {
    description:
      'Bir proje dizinini güvenlik açısından tarar (web/backend kaynağı ve Apple platform ' +
      'yapılandırması). Bulguları önem sırasına göre sayfalanmış olarak, kapsama beyanıyla ' +
      'birlikte döner. Sonraki sayfa için aynı `scanId` ve dönen `cursor` ile tekrar çağırın. ' +
      '`exclude` ile verilen desenler (gitignore söz dizimi) taramadan bilinçli olarak çıkarılır ' +
      've dönen kapsama beyanındaki `excluded` alanında sayı ve desenlerle birlikte raporlanır — ' +
      'bu dışlama asla sessiz değildir.',
    inputSchema: {
      path: z.string().describe('Taranacak proje dizininin mutlak yolu'),
      target: z.enum(['auto', 'web', 'apple']).optional(),
      minSeverity: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
      scanId: z.string().optional().describe('Var olan bir taramadan sayfalamak için'),
      cursor: z.string().optional(),
      limit: z.number().int().min(1).max(100).optional(),
      exclude: z.array(z.string()).optional()
        .describe('Gitignore söz dizimli, bilinçli olarak dışlanacak desenler'),
    },
  }, async (input) => asText(await handlers.scan_project(input)));

  server.registerTool('explain_finding', {
    description:
      'Bir kuralın neden var olduğunu, bağlı olduğu bilgi tabanı bölümünden açıklar: istismar ' +
      'senaryosu, doğru yapılandırma ve tarihli birincil kaynaklar.',
    inputSchema: { ruleId: z.string() },
  }, async (input) => asText(await handlers.explain_finding(input)));

  server.registerTool('security_guide', {
    description:
      'Bir güvenlik konusunda tarihli, birincil kaynaklı rehber döner. Konu bilgi tabanında ' +
      'yoksa araç tavsiye üretmez ve kapsanmadığını söyler.',
    inputSchema: { topic: z.string() },
  }, async (input) => asText(await handlers.security_guide(input)));

  server.registerTool('knowledge_freshness', {
    description: 'Bilgi tabanının her bölümünün son güncelleme tarihini ve yaşını listeler.',
    inputSchema: {},
  }, async () => asText(await handlers.knowledge_freshness({})));

  server.registerTool('remediation_plan', {
    description:
      'Seçilen bulgular için düzeltme planı üretir: dosya+satır hedefi, bilgi tabanından ' +
      'gelen güvenli yapılandırma, tarihli gerekçe, bilgi bölümünün kendi sınırları ' +
      '(`knowledgeLimits` — bu DEĞİŞİKLİĞİN neyi bozabileceği DEĞİL, bilgi belgesinin nerede ' +
      'durduğu) ve uygulama sırası. Planı Claude uygular; araç hiçbir dosyayı değiştirmez. ' +
      'Uyguladıktan sonra ' +
      '`verify_fixes` çağrılmadan "düzeltildi" denmez — ve bu ÇAĞRI TEK BAŞINA da yeterli ' +
      'değildir: dönen `closed` öğesi `notProvenFixed` işaretiyle geldiyse kapanış hâlâ ' +
      'kanıtlanmamıştır (bkz. `verify_fixes`in kendi açıklaması). Her adımın `change.tailored` alanı ' +
      'yalnızca "projeye ait en az bir gerçek vakıa okundu" demektir — "snippet bu projeye ' +
      'tam oturur" demek DEĞİLDİR; hangi vakıanın okunduğu `change.idiom`da yazar ve bu iki ' +
      'alan her zaman birlikte okunmalıdır. Var olmayan bir bulgu kimliği verilirse araç ' +
      'kısmi bir plan değil, hata döner.',
    inputSchema: {
      path: z.string().describe('Proje dizininin mutlak yolu'),
      scanId: z.string(),
      findingIds: z.array(z.string()).min(1).describe('Bulguların parmak izleri'),
    },
  }, async (input) => asText(await handlers.remediation_plan(input)));

  server.registerTool('verify_fixes', {
    description:
      'Bir düzeltmeden SONRA çağrılır. Verilen taramayı temel alıp AYNI `target`/`exclude`/ ' +
      '`maxFileBytes` ile yeniden tarar (temel taramanın daraltılmış kapsamı sessizce tam ' +
      'varsayılana genişletilmez) ve üç kümeyi ayırır: kapanan, kapanmayan, YENİ ORTAYA ÇIKAN. ' +
      'Üçüncüsü, düzeltmenin kendi açtığı açıkları gösterir. Bir bulgu ancak `closed` ' +
      'kümesinde görünürse düzeltilmiş sayılır — AMA bu tek başına yeterli değildir: `closed` ' +
      'öğesi `notProvenFixed` işaretiyle geldiyse ya da dönen `coverage`ta çöken bir kural ' +
      'varsa (`rulesNotRun`, `reason: "threw"`), kapanış KANITLANMAMIŞTIR, yalnızca tarayıcı ' +
      'bir an için bakmayı bırakmıştır. Dönen `limitations` bu durumları (ve temel taramadan ' +
      'sonra `.saglitzsecureignore`nin genişletilmiş olması gibi kapsam kaymalarını) adıyla ' +
      'anar ve her zaman aktarılmalıdır; dönen `coverage`, bu doğrulama taramasının tam kapsama ' +
      'beyanıdır.',
    inputSchema: { path: z.string(), scanId: z.string() },
  }, async (input) => asText(await handlers.verify_fixes(input)));

  server.registerTool('threat_model', {
    description:
      'Kod yazılmadan ya da denetim yapılmadan önce: projenin varlıklarını, güven sınırlarını, ' +
      'saldırgan modelini ve hedeflenmesi gereken ASVS seviyesini çıkarır. Yol adımlarının her ' +
      'biri bir bilgi bölümüne bağlıdır.',
    inputSchema: { path: z.string() },
  }, async (input) => asText(await handlers.threat_model(input)));

  server.registerTool('deep_review_protocol', {
    description:
      'Motorun ulaşamadığı alanlar için (yetkilendirme, tenant izolasyonu, iş mantığı, oturum) ' +
      'Claude\'a katı bir denetim protokolü verir: hangi dosyalara hangi sırayla bakılacağı ve ' +
      'kanıtsız bulgu yazma yasağı. Bulguları araç değil Claude üretir. Kapsanmayan bir alan ' +
      'için yöntem önermez, kapsamda olmadığını söyler.',
    inputSchema: { area: z.string().describe('authz | tenant | business-logic | session') },
  }, async (input) => asText(await handlers.deep_review_protocol(input)));

  return server;
}

if (process.argv[1] !== undefined && import.meta.url === `file://${process.argv[1]}`) {
  await createServer().connect(new StdioServerTransport());
}
