import { readFileSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import Ajv from 'ajv';
import { allRules, toMarkdown, toSarif } from '@saglitz/security-core';
import { describe, expect, it } from 'vitest';
import { threatModel } from '../src/advisory.js';
import { runCli } from '../src/cli.js';
import { remediationPlan } from '../src/remediation.js';
import { scanProject } from '../src/scan.js';
import { saveScan } from '../src/scanstore.js';
import { verifyFixes } from '../src/verify.js';

const NEXT_APP = fileURLToPath(new URL('./fixtures/next-app', import.meta.url));
const IOS_APP = fileURLToPath(new URL('./fixtures/ios-app', import.meta.url));
const SARIF_SCHEMA = JSON.parse(readFileSync(
  fileURLToPath(new URL('../../core/tests/fixtures/sarif-2.1.0.schema.json', import.meta.url)), 'utf8'));

/**
 * The official SARIF 2.1.0 schema carries two root keys from the draft-04 era: `id`
 * (which became `$id` in draft-06) and a `$schema` pointing at the draft-04 meta-schema.
 * Ajv v8 ikisini de derleyemez (bkz. `packages/core/tests/sarif.test.ts`).
 * They are stripped from the IN-MEMORY copy only; the fixture on disk stays a
 * byte-for-byte copy of the official file.
 */
function sarifSchemaBody(): Record<string, unknown> {
  const { id: _id, $schema: _metaSchema, ...body } = SARIF_SCHEMA as Record<string, unknown>;
  return body;
}

function capture() {
  const out: string[] = [];
  return { out, write: (line: string) => { out.push(line); } };
}

async function project(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'sgs-acceptance-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel);
    await mkdir(join(full, '..'), { recursive: true });
    await writeFile(full, content, 'utf8');
  }
  return root;
}

/**
 * A snapshot of the WHOLE project tree: every path plus its contents, excluding
 * `.saglitzsecure/` (the tool writes its own storage there; the test's real claim
 * is "source files are never touched", so that directory is deliberately left
 * out). Reading one file back (`readFile(...a.ts)`) only proves that one file did
 * not change — this function instead also proves that no new path appeared, that
 * nothing was deleted, and that no other file was quietly modified.
 */
async function snapshotTree(root: string): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  async function walk(dir: string): Promise<void> {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      const rel = relative(root, full);
      if (rel.split(sep)[0] === '.saglitzsecure') continue;
      if (entry.isDirectory()) {
        await walk(full);
      } else if (entry.isFile()) {
        out[rel] = await readFile(full, 'utf8');
      }
    }
  }
  await walk(root);
  return out;
}

describe('acceptance: the remediation loop closes a real finding', () => {
  it('plans, applies and proves the fix', async () => {
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'package-lock.json': '{"lockfileVersion":3}',
      'src/pay.ts': "export const KEY = 'sk_live_51HABCDEFGHIJKLMNOPQR';",
    });
    const before = await scanProject({ root });
    await saveScan(root, before);
    const target = before.findings.find((f) => f.ruleId === 'secret/hardcoded-api-key')!;

    const plan = await remediationPlan(root, before.scanId, [target.fingerprint]);
    expect(plan.steps[0]!.rationale.knowledgeId).toBe('doctrine/secrets-management');

    // Claude is the one who applies the plan; the test stands in for it.
    await writeFile(join(root, 'src/pay.ts'), 'export const KEY = process.env.STRIPE_KEY;', 'utf8');

    const result = await verifyFixes(root, before.scanId);
    expect(result.closed.some((f) => f.fingerprint === target.fingerprint)).toBe(true);
    expect(result.stillOpen.some((f) => f.fingerprint === target.fingerprint)).toBe(false);
  });

  it('reports a finding the fix itself introduced', async () => {
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'package-lock.json': '{"lockfileVersion":3}',
      'src/auth.ts': "res.cookie('session', t, { httpOnly: true, secure: true, sameSite: 'lax' });",
    });
    const before = await scanProject({ root });
    await saveScan(root, before);

    // sameSite is loosened "so it works in a third-party context" and secure is
    // dropped — a new hole is opened while trying to close a finding (or in an
    // unrelated change).
    await writeFile(
      join(root, 'src/auth.ts'),
      "res.cookie('session', t, { httpOnly: true, sameSite: 'none' });",
      'utf8',
    );

    const result = await verifyFixes(root, before.scanId);
    expect(result.introduced.some((f) => f.ruleId === 'config/cookie-missing-secure-httponly-samesite'))
      .toBe(true);
  });

  it('never writes a source file', async () => {
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';",
    });
    const report = await scanProject({ root });
    await saveScan(root, report);
    const before = await snapshotTree(root);

    await remediationPlan(root, report.scanId, [report.findings[0]!.fingerprint]);
    await verifyFixes(root, report.scanId);
    await threatModel(root);

    const after = await snapshotTree(root);
    expect(after).toEqual(before);
  });
});

describe('acceptance: a real Next.js project', () => {
  it('produces findings across several rule families', async () => {
    const report = await scanProject({ root: NEXT_APP });
    const ids = new Set(report.findings.map((f) => f.ruleId));
    expect(ids.has('secret/hardcoded-api-key')).toBe(true);
    expect(ids.has('transport/http-url-in-source')).toBe(true);
    expect(ids.has('header/csp-unsafe-inline')).toBe(true);
    expect(ids.has('config/cookie-missing-secure-httponly-samesite')).toBe(true);
  });

  it('does not leak the secret value into any output surface', async () => {
    const report = await scanProject({ root: NEXT_APP });
    const markdown = toMarkdown(report);
    const surfaces = [JSON.stringify(report), toSarif(report), markdown];
    const secret = 'sk_live_51HABCDEFGHIJKLMNOPQR';
    for (const surface of surfaces) {
      // The full secret must never appear — and the masking BOUNDARY must be
      // pinned. The old assertion was `not.toContain(secret.slice(10))`; that is a
      // tail substring and would still not match even if KEEP were raised from 10
      // to 28 (with 28 of the 29 characters leaking), so it does not catch the
      // mutation. The right check: the 10th character stays, the 11th must be
      // gone.
      expect(surface).not.toContain(secret);
      expect(surface).not.toContain(secret.slice(0, 11));
    }
    // Masking must not go the other way either: the report is useless if it
    // redacts everything, so the finding needs to stay identifiable by its
    // masked prefix even though the full secret never appears.
    expect(markdown).toContain(secret.slice(0, 10));
  });

  it('ends with a coverage statement', async () => {
    const report = await scanProject({ root: NEXT_APP });
    expect(report.coverage.notes.length).toBeGreaterThan(0);
    expect(report.coverage.scannedFileCount).toBeGreaterThan(0);
  });

  it('emits schema-valid SARIF', async () => {
    const report = await scanProject({ root: NEXT_APP });
    const validate = new Ajv({ strict: false, allErrors: true }).compile(sarifSchemaBody());
    expect(validate(JSON.parse(toSarif(report)))).toBe(true);
  });
});

describe('acceptance: a real iOS project', () => {
  it('produces Apple findings', async () => {
    const report = await scanProject({ root: IOS_APP });
    const ids = new Set(report.findings.map((f) => f.ruleId));
    expect(ids.has('apple/ats-arbitrary-loads')).toBe(true);
    expect(ids.has('apple/missing-usage-description')).toBe(true);
    expect(report.project.kinds).toContain('apple');
  });
});

describe('acceptance: exit codes', () => {
  it('exits 1 on the vulnerable fixture and 2 on a tool error', async () => {
    const sink = capture();
    expect(await runCli(['scan', NEXT_APP, '--fail-on', 'high', '--no-cache'], sink.write)).toBe(1);
    expect(await runCli(['scan', '/no/such/dir', '--no-cache'], sink.write)).toBe(2);
  });
});

describe('acceptance: rule inventory', () => {
  it('ships the fifteen phase 0 rules, every one bound to knowledge and a CWE', () => {
    expect(allRules).toHaveLength(15);
    for (const rule of allRules) {
      expect(rule.knowledgeId, rule.id).toMatch(/^[a-z]+\/[a-z0-9-]+$/);
      expect(rule.cwe.length, rule.id).toBeGreaterThan(0);
    }
  });
});
