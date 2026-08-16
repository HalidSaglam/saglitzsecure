import { mkdtemp, mkdir, readdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { allRules } from '../src/core/index.js';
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
    await expect(handlers.explain_finding({ ruleId: 'made/up' })).rejects.toThrow(/unknown rule/i);
  });

  // ── Fix round 1: the snippet selector's markers never reach a reader ──
  // This body goes out as JSON to a model, not as rendered markdown, so "invisible when
  // rendered" buys nothing here. Asserted on the rule bound to the marked document AND
  // across every rule, so the guarantee does not depend on which document carries markers.
  it('never returns an idiom marker in a body', async () => {
    const marked = await handlers.explain_finding({
      ruleId: 'config/cookie-missing-secure-httponly-samesite',
    });
    expect(marked.knowledgeId).toBe('doctrine/session-and-cookies');
    expect(marked.body).toContain('Express / Node — setting the cookie directly:');
    expect(marked.body).not.toContain('<!-- idiom');

    for (const rule of allRules) {
      const result = await handlers.explain_finding({ ruleId: rule.id });
      expect(result.body, rule.id).not.toContain('<!-- idiom');
    }
  });
});

describe('security_guide', () => {
  it('returns a section for a covered topic', async () => {
    const result = await handlers.security_guide({ topic: 'cookie' });
    expect(result.matches[0]?.id).toBe('doctrine/session-and-cookies');
  });

  // ── Fix round 1: markers are stripped before the search AND before the reply ──
  it('never returns an idiom marker, and never matches a document only on one', async () => {
    const cookie = await handlers.security_guide({ topic: 'cookie' });
    expect(cookie.matches[0]?.body).toContain('Express / Node — setting the cookie directly:');
    for (const match of cookie.matches) expect(match.body, match.id).not.toContain('<!-- idiom');

    // The body the search reads is the body it returns. A marker-only query must not
    // produce a match whose reply does not contain the queried text at all.
    const phantom = await handlers.security_guide({ topic: '<!-- idiom' });
    expect(phantom.matches).toHaveLength(0);
  });

  it('says the topic is not covered rather than filling the gap', async () => {
    const result = await handlers.security_guide({ topic: 'quantum cryptography' });
    expect(result.matches).toHaveLength(0);
    expect(result.message).toContain('not in scope in the knowledge base yet');
    expect(result.availableTopics.length).toBeGreaterThan(0);
  });

  it('treats a blank or whitespace-only topic as no query, not a match-everything query', async () => {
    for (const topic of ['', '   ']) {
      const result = await handlers.security_guide({ topic });
      expect(result.matches).toHaveLength(0);
      expect(result.availableTopics.length).toBeGreaterThan(0);
    }
  });

  // ── review-found bug (H2): `toLocaleLowerCase('tr')` folds ASCII `I` onto the
  // dotless `ı`, so 'SESSION' becomes 'sessıon' and NEVER matches a covered topic
  // such as `doctrine/session-and-cookies`; the tool says "not in scope yet"
  // while `availableTopics` lists that very topic. ──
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
    expect(result.message).not.toContain('not in scope in the knowledge base yet');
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
  // plain `toLowerCase()`, which always folds ASCII `I` to a DOTTED `i`, while
  // leaving a genuine dotless `ı` alone — so the same word typed on an ASCII
  // keyboard and on a Turkish one never met. The previous test suite (only
  // `session`/`ISOLATION`/`izolasyon`/`İZOLASYON` — no dotless `ı` anywhere)
  // could not see it. `foldTurkishDiacritics` removes the ambiguity by folding
  // both onto the same ASCII `i`. This round-trip stays as the standing guard on
  // the shared normalisation path: every section must be findable by its own
  // title in either case. ──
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

  // Ids are separated by `-` (`tenant-isolation`), a query may arrive with
  // spaces. The two count as equivalent for ID MATCHING ONLY (see `mcp.ts`); the
  // title/body free-text search still PRESERVES separators (the test below).
  it('treats a space and a hyphen as equivalent when matching against a topic id', async () => {
    const result = await handlers.security_guide({ topic: 'TENANT ISOLATION' });
    expect(result.matches.some((m) => m.id === 'doctrine/tenant-isolation')).toBe(true);
  });

  // Separator equivalence is SPECIFIC to id matching — the title/body free-text
  // search still looks for an EXACT SUBSTRING and does NOT strip separators
  // (space/hyphen/underscore).
  //
  // fix round 2: testing with reversed word order (`'flags cookie'`) would NOT
  // exercise separator stripping — the `.replace(/[\s_-]+/g,'')` that
  // `normalizeAreaName` performs GLUES words together, it does not change word
  // ORDER; even with that mutation applied a reverse-ordered query would still
  // not match and the test would stay green (verified: the mutation was added,
  // all 31 tests stayed green). The real discriminator is a query written
  // without separators being searched for in a title that HAS them: the title
  // `'Session management and cookie flags'` does not contain
  // `'sessionmanagement'` — 0 matches under the REAL behaviour. If separators
  // were stripped, the title would collapse to
  // `'sessionmanagementandcookieflags'`, the query to the same shape, and it
  // would match (1). The same discriminator holds for
  // `'contentsecuritypolicy'` (the title has `'Content Security Policy'`, with
  // spaces).
  it('does not match free text when the query omits separators the title/body has (separator stripping would leak in)', async () => {
    for (const topic of ['sessionmanagement', 'contentsecuritypolicy']) {
      const result = await handlers.security_guide({ topic });
      expect(result.matches, `'${topic}'`).toHaveLength(0);
    }
  });
});

/**
 * The expected ids are read FROM DISK, never going through `loadKnowledge`. If
 * the other side of the comparison were `loadKnowledge` too, the assertion would
 * become a tautology: `freshnessReport` is a one-to-one `map` over
 * `docs.values()`, so both sides would be the same result of the same call and
 * the test could NEVER break — delete a section file and both sides fall
 * together while the test stays green. An independent enumeration closes that.
 *
 * `readdir`'s `recursive` option and `Dirent.parentPath` need Node 20.12+; the
 * package's `engines` field says `>=20`. Narrowing the range the published
 * package supports for the convenience of one test would be the wrong trade, so
 * the directory tree is walked by hand.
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

    // The floor is derived from the real dependencies, NOT from a hand-counted
    // number. A fixed floor (">= 11") loses its function the moment a new
    // section is added: with 12 sections, deleting one leaves the count at 11
    // and the test says nothing. The required set is the union of "every section
    // a rule points at" and "the sections that deliberately have no rule"; that
    // set must be present on disk in full. The asymmetry comes out the way we
    // want: ADDING a section never breaks the test, DELETING a section something
    // depends on always does.
    const required = new Set([...allRules.map((r) => r.knowledgeId), ...ADVISORY_SECTIONS]);
    const present = new Set(onDisk);
    const missing = [...required].filter((id) => !present.has(id));
    expect(missing, 'a depended-on section that is not present on disk').toEqual([]);

    // The comparison is over the SET OF IDS, not a count: it catches both a
    // section the handler skipped and an unexpected extra one, and the failure
    // message names which.
    expect(result.sections.map((s) => s.id).sort()).toEqual(onDisk);

    for (const section of result.sections) {
      // `toHaveProperty('ageDays')` does not look at the field's VALUE; an age
      // of NaN passes that assertion too — which is exactly the defect phase 0's
      // freshness work fixed. That the number is usable is checked separately.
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

  // ── decision 2: `tailored` can never be presented apart from `idiom` ──
  // `idiom` is the EVIDENCE of the real facts read from the project; `tailored`
  // is the summary of that evidence. Neither can stand without the other:
  // `tailored` being true with no evidence (an empty `idiom`), or `idiom` being
  // populated while `tailored` does not reflect it, must never appear in this
  // tool's MCP output.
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
    expect(protocol.message).toContain('is not in scope in this release');
    expect(protocol.availableAreas.length).toBeGreaterThan(0);
  });

  // ── decision 3: a near spelling points at the right area; the refusal does not soften ──
  it('hints the right area for a near-miss spelling, without softening the refusal', async () => {
    const protocol = await handlers.deep_review_protocol({ area: 'authorization' });
    expect(protocol.covered).toBe(false);
    expect(protocol.steps).toHaveLength(0);
    expect(protocol.message).toContain('is not in scope in this release');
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
 * Tests that call `buildToolHandlers()` prove the handlers behave correctly, but
 * not that they are REGISTERED on the server, nor that their input schemas
 * accept what a real MCP client sends. This block exercises `createServer()`
 * with real protocol messages (over an in-memory transport, with no stdio
 * needed).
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

  // ── decision 2, at the protocol level: the description does not present `tailored` apart from `idiom` ──
  it('describes remediation_plan.change.tailored as meaning facts were read, pointing at idiom', async () => {
    const client = await connectedClient();
    const { tools } = await client.listTools();
    const description = tools.find((t) => t.name === 'remediation_plan')?.description ?? '';
    expect(description).toContain('tailored');
    expect(description).toContain('idiom');
  });

  // ── L1, at the protocol level: this is not a sentence it suffices to get
  // right in the code — `remediation_plan` and `verify_fixes` have two separate
  // descriptions living in the SAME file, in the SAME release; both must state
  // the "closed = fixed" rule with the `notProvenFixed` exception, not only one
  // of them (the inconsistency found in fix round 1). It follows the same
  // template as the `tailored`/`idiom` test in `mcp.test.ts`. ──
  it('qualifies "closed means fixed" with notProvenFixed in both remediation_plan and verify_fixes descriptions', async () => {
    const client = await connectedClient();
    const { tools } = await client.listTools();
    const remediationPlanDesc = tools.find((t) => t.name === 'remediation_plan')?.description ?? '';
    const verifyFixesDesc = tools.find((t) => t.name === 'verify_fixes')?.description ?? '';
    expect(remediationPlanDesc).toContain('notProvenFixed');
    expect(verifyFixesDesc).toContain('notProvenFixed');
  });

  // ── H1, at the protocol level: the largest behaviour change (reproducing the
  // baseline scan's `target`/`exclude`) was named in no tool description. ──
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
