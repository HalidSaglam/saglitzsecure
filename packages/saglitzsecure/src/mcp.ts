#!/usr/bin/env node
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ruleById, type CoverageStatement, type Finding } from '@saglitz/security-core';
import { z } from 'zod';
import { freshnessReport, loadKnowledge, KNOWLEDGE_DIR, type KnowledgeSource } from './knowledge.js';
import { scanProject } from './scan.js';
import { loadScan, paginate, saveScan } from './scanstore.js';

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
      const needle = input.topic.trim().toLocaleLowerCase('tr');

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
        if (doc.id.includes(needle)) return 0;
        if (doc.title.toLocaleLowerCase('tr').includes(needle)) return 1;
        if (doc.body.toLocaleLowerCase('tr').includes(needle)) return 2;
        return 3;
      };

      const matches = [...docs.values()]
        .map((doc) => ({ doc, score: rank(doc) }))
        .filter((entry) => entry.score < 3)
        .sort((a, b) => a.score - b.score || a.doc.id.localeCompare(b.doc.id))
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
  };
}

export function createServer(): McpServer {
  const server = new McpServer({ name: 'saglitzsecure', version: '0.1.0' });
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

  return server;
}

if (process.argv[1] !== undefined && import.meta.url === `file://${process.argv[1]}`) {
  await createServer().connect(new StdioServerTransport());
}
