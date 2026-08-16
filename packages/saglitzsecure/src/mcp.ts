#!/usr/bin/env node
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ruleById, type CoverageStatement, type Finding } from './core/index.js';
import { z } from 'zod';
import { deepReviewProtocol, foldTurkishDiacritics, safeLowerCase, threatModel, type ReviewProtocol, type ThreatModel } from './advisory.js';
import { isDirectEntrypoint } from './entrypoint.js';
import { freshnessReport, loadKnowledge, KNOWLEDGE_DIR, type KnowledgeSource } from './knowledge.js';
import { remediationPlan, type RemediationPlan } from './remediation.js';
import { scanProject, VERSION } from './scan.js';
import { loadScan, paginate, saveScan } from './scanstore.js';
import { presentableBody } from './snippet.js';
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
      // When a later page of an existing scan is requested, nothing is
      // rescanned: returning two different results for the same `scanId` would
      // make pagination meaningless.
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
      if (rule === undefined) throw new Error(`Unknown rule: ${input.ruleId}`);

      const doc = (await loadKnowledge(KNOWLEDGE_DIR)).get(rule.knowledgeId);
      if (doc === undefined) throw new Error(`Knowledge section not found: ${rule.knowledgeId}`);

      return {
        ruleId: rule.id, title: rule.title, cwe: rule.cwe, asvs: rule.asvs,
        knowledgeId: doc.id, updated: doc.updated, confidence: doc.confidence,
        // The body goes out as JSON to a model, not as rendered markdown: the idiom
        // markers would be read as content. They are a declaration for the snippet
        // selector and for nobody else.
        sources: doc.sources, body: presentableBody(doc.body),
      };
    },

    async security_guide(input) {
      const loaded = await loadKnowledge(KNOWLEDGE_DIR);
      // The selector's idiom markers are stripped ONCE, here, before either the search or
      // the reply sees a body. The body leaves as raw text for a reader, so the markers
      // must not go with it — and the SEARCH must read the same string it returns, or a
      // query matching only a marker would return a document whose reply does not contain
      // the queried text at all.
      const docs = new Map(
        [...loaded].map(([id, doc]) => [id, { ...doc, body: presentableBody(doc.body) }]),
      );
      // `toLocaleLowerCase('tr')` is DELIBERATELY not used: the Turkish locale
      // folds ASCII `I` onto dotless `ı`, so 'SESSION'.toLocaleLowerCase('tr')
      // becomes 'sessıon' and matches no document — a covered topic would be
      // refused as "not in scope yet".
      //
      // But `safeLowerCase` is not enough ON ITS OWN. The fold that follows is
      // there for the NEEDLE: a query typed on a Turkish keyboard carries these
      // letters, and locale-independent `toLowerCase()` maps ASCII `I` to dotted
      // `i` while leaving a genuine dotless `ı` alone, so the two spellings of
      // the same query never meet. `foldTurkishDiacritics` REMOVES that
      // ambiguity by folding both onto the same ASCII `i` (see its docs in
      // `advisory.ts`, where the fold is load-bearing on BOTH sides because the
      // alias table itself is Turkish).
      //
      // THIS knowledge base is English, so the corpus side of the fold below is
      // a no-op today — removing it breaks no test. It is applied anyway so the
      // comparison stays symmetric and a future non-ASCII document does not
      // silently stop matching. Both helpers are SHARED with
      // `normalizeAreaName`; a third variant is NOT rewritten here. Separator
      // (space/hyphen/underscore) stripping is DELIBERATELY not inherited — it
      // breaks a multi-word topic search (see `normalizeAreaName`'s docs).
      const needle = foldTurkishDiacritics(safeLowerCase(input.topic.trim()));

      // An empty (or whitespace-only) topic matches every document
      // (`''.includes('')` is always true) — which reads as "everything is in
      // scope" when what it actually means is "the query was empty". For LLM
      // callers this is an ordinary generation slip; saying "the query is empty"
      // is more honest than "everything matched". It answers through the same
      // path as an uncovered topic, so the shape of the reply stays consistent.
      if (needle === '') {
        return {
          matches: [],
          message:
            'Cannot search with an empty topic. Give one of the titles below; ' +
            'this tool produces no advice on a topic it does not cover.',
          availableTopics: [...docs.keys()].sort(),
        };
      }

      // The ordering is deliberately deterministic. Directory read order varies
      // by operating system; leaving the ordering to it would mean the same
      // query returning a different first result on different machines.
      const rank = (doc: { id: string; title: string; body: string }): number => {
        // Ids (`doctrine/tenant-isolation`) are separated by `-`, the user's
        // query (`tenant isolation`) by spaces. This treats the two as
        // equivalent for ID MATCHING ONLY — `security_guide('TENANT ISOLATION')`
        // now finds the same topic that is already listed in `availableTopics`.
        // It does NOT bleed into the title/body free-text search: the separators
        // there (the spaces) are exactly what makes that search multi-word, and
        // are not stripped.
        if (doc.id.includes(needle) || doc.id.replace(/-/g, ' ').includes(needle)) return 0;
        if (foldTurkishDiacritics(safeLowerCase(doc.title)).includes(needle)) return 1;
        if (foldTurkishDiacritics(safeLowerCase(doc.body)).includes(needle)) return 2;
        return 3;
      };

      // The sort uses plain comparison, NOT `a.doc.id.localeCompare(b.doc.id)`:
      // the determinism promised in the comment above ("the same query returning
      // a different first result on different machines") would be BROKEN by an
      // argument-less `localeCompare`, which depends on the runtime's ICU data
      // and default locale — and since the ids are ASCII, plain string
      // comparison is both sufficient and genuinely deterministic.
      const matches = [...docs.values()]
        .map((doc) => ({ doc, score: rank(doc) }))
        .filter((entry) => entry.score < 3)
        .sort((a, b) => a.score - b.score || (a.doc.id < b.doc.id ? -1 : a.doc.id > b.doc.id ? 1 : 0))
        .map(({ doc }) => ({ id: doc.id, title: doc.title, updated: doc.updated, body: doc.body }));

      return {
        matches,
        // Filling the gap is forbidden (spec §8.2): plausible-looking wrong
        // security advice is strictly worse than no advice at all.
        message: matches.length > 0
          ? `${matches.length} ${matches.length === 1 ? 'section' : 'sections'} found.`
          : 'This topic is not in scope in the knowledge base yet. The titles below are ' +
            'available; this tool produces no advice on a topic it does not cover.',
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
  // `VERSION` is read from `package.json` in `scan.ts` — no SEPARATE constant is
  // written here; otherwise the version this server reports to clients and the
  // version stamped into reports could drift apart silently.
  const server = new McpServer({ name: 'saglitzsecure', version: VERSION });
  const handlers = buildToolHandlers();

  const asText = async (value: unknown) => ({
    content: [{ type: 'text' as const, text: JSON.stringify(value, null, 2) }],
  });

  server.registerTool('scan_project', {
    description:
      'Scans a project directory for security problems (web/backend source and Apple platform ' +
      'configuration). Returns findings paginated in severity order, together with a coverage ' +
      'statement. For the next page, call again with the same `scanId` and the returned ' +
      '`cursor`. Patterns given in `exclude` (gitignore syntax) are deliberately left out of the ' +
      'scan and reported, with their count and the patterns themselves, in the `excluded` field ' +
      'of the returned coverage statement — this exclusion is never silent.',
    inputSchema: {
      path: z.string().describe('Absolute path of the project directory to scan'),
      target: z.enum(['auto', 'web', 'apple']).optional(),
      minSeverity: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
      scanId: z.string().optional().describe('To paginate through an existing scan'),
      cursor: z.string().optional(),
      limit: z.number().int().min(1).max(100).optional(),
      exclude: z.array(z.string()).optional()
        .describe('Patterns to exclude deliberately, in gitignore syntax'),
    },
  }, async (input) => asText(await handlers.scan_project(input)));

  server.registerTool('explain_finding', {
    description:
      'Explains why a rule exists, from the knowledge base section it is tied to: the ' +
      'exploitation scenario, the correct configuration, and dated primary sources.',
    inputSchema: { ruleId: z.string() },
  }, async (input) => asText(await handlers.explain_finding(input)));

  server.registerTool('security_guide', {
    description:
      'Returns a dated, primary-sourced guide on a security topic. If the topic is not in the ' +
      'knowledge base, the tool produces no advice and says it is not covered.',
    inputSchema: { topic: z.string() },
  }, async (input) => asText(await handlers.security_guide(input)));

  server.registerTool('knowledge_freshness', {
    description: 'Lists the last-updated date and the age of every section of the knowledge base.',
    inputSchema: {},
  }, async () => asText(await handlers.knowledge_freshness({})));

  server.registerTool('remediation_plan', {
    description:
      'Produces a remediation plan for the selected findings: a file+line target, the safe ' +
      'configuration taken from the knowledge base, a dated rationale, the limits of the ' +
      'knowledge section itself (`knowledgeLimits` — where the knowledge document stands, NOT ' +
      'what THIS CHANGE might break) and an order of application. Claude applies the plan; the ' +
      'tool changes no files. After applying it, nothing is called "fixed" without calling ' +
      '`verify_fixes` — and THAT CALL ALONE is not sufficient either: if the returned `closed` ' +
      'entry carries the `notProvenFixed` flag, the close is still not proven (see the ' +
      'description of `verify_fixes` itself). Each step\'s `change.tailored` field means only ' +
      '"at least one real fact about this project was read" — it does NOT mean "this snippet ' +
      'fits this project"; which fact was read is written in `change.idiom`, and these two ' +
      'fields must always be read together. The claim that the code IS written in this ' +
      'project\'s own idiom is carried by a separate field, `change.snippetSelectedFor`: when ' +
      'it is present, the knowledge document itself declared that block for the named fact and ' +
      'value (`cookieApi: res.cookie`, say) and the block was chosen for that reason; when it ' +
      'is absent, `change.snippet` is the knowledge section as a whole, fitted to nothing — ' +
      'nothing is ever chosen for being merely close. A SELECTED snippet is ONE BLOCK of that ' +
      'section, not the whole of it, so what the section says around it (a rule the block ' +
      'assumes, a second step, the shape of the header on the wire) is NOT in the reply; read ' +
      'the whole section through `rationale.knowledgeId` — the id `security_guide` and ' +
      '`explain_finding` return in full — whenever the fix is about more than the lines at ' +
      '`target`. Given a finding id that does not exist, the tool returns an error rather than ' +
      'a partial plan.',
    inputSchema: {
      path: z.string().describe('Absolute path of the project directory'),
      scanId: z.string(),
      findingIds: z.array(z.string()).min(1).describe('The findings\' fingerprints'),
    },
  }, async (input) => asText(await handlers.remediation_plan(input)));

  server.registerTool('verify_fixes', {
    description:
      'Called AFTER a fix. Takes the given scan as its baseline and rescans with the SAME ' +
      '`target`/`exclude`/`maxFileBytes` (the baseline\'s narrowed scope is not silently ' +
      'widened back to the full default) and separates three sets: closed, still open, and NEWLY ' +
      'INTRODUCED. The third shows the holes the fix opened itself. A finding counts as fixed ' +
      'only if it appears in the `closed` set — BUT that alone is not sufficient: if the ' +
      '`closed` entry carries the `notProvenFixed` flag, or the returned `coverage` contains a ' +
      'rule that threw (`rulesNotRun`, `reason: "threw"`), the close is NOT PROVEN; the scanner ' +
      'merely stopped looking for a moment. The returned `limitations` names these cases (and ' +
      'scope shifts such as `.saglitzsecureignore` having been extended after the baseline scan) ' +
      'and must always be passed on; the returned `coverage` is the full coverage statement of ' +
      'this verification scan.',
    inputSchema: { path: z.string(), scanId: z.string() },
  }, async (input) => asText(await handlers.verify_fixes(input)));

  server.registerTool('threat_model', {
    description:
      'Before code is written or an audit is run: derives the project\'s assets, trust ' +
      'boundaries, attacker model and the ASVS level it should target. Every step of the path is ' +
      'tied to a knowledge section.',
    inputSchema: { path: z.string() },
  }, async (input) => asText(await handlers.threat_model(input)));

  server.registerTool('deep_review_protocol', {
    description:
      'For the areas the engine cannot reach (authorization, tenant isolation, business logic, ' +
      'session), gives Claude a strict review protocol: which files to look at in which order, ' +
      'and a ban on writing a finding without evidence. Claude produces the findings, not the ' +
      'tool. For an area it does not cover it proposes no method and says so.',
    inputSchema: { area: z.string().describe('authz | tenant | business-logic | session') },
  }, async (input) => asText(await handlers.deep_review_protocol(input)));

  return server;
}

// Resolved through `isDirectEntrypoint` rather than compared as raw strings: npm installs
// this bin as a symlink, and a raw comparison is false for every client that starts the
// server through `npx -y --package=saglitzsecure saglitzsecure-mcp` — which is the command
// in the README — leaving the process to exit without ever speaking. See the note on the
// function.
if (isDirectEntrypoint(import.meta.url, process.argv[1])) {
  await createServer().connect(new StdioServerTransport());
}
