import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import Ajv from 'ajv';
import { allRules, toMarkdown, toSarif } from '@saglitz/security-core';
import { describe, expect, it } from 'vitest';
import { runCli } from '../src/cli.js';
import { scanProject } from '../src/scan.js';

const NEXT_APP = fileURLToPath(new URL('./fixtures/next-app', import.meta.url));
const IOS_APP = fileURLToPath(new URL('./fixtures/ios-app', import.meta.url));
const SARIF_SCHEMA = JSON.parse(readFileSync(
  fileURLToPath(new URL('../../core/tests/fixtures/sarif-2.1.0.schema.json', import.meta.url)), 'utf8'));

/**
 * Resmî SARIF 2.1.0 şeması draft-04 döneminden iki kök anahtar taşır: `id`
 * (draft-06'da `$id` oldu) ve draft-04 meta-şemasına işaret eden `$schema`.
 * Ajv v8 ikisini de derleyemez (bkz. `packages/core/tests/sarif.test.ts`).
 * Bunlar yalnızca BELLEKTEKİ kopyadan çıkarılır; diskteki fixture resmî
 * dosyanın birebir kopyası olarak kalır.
 */
function sarifSchemaBody(): Record<string, unknown> {
  const { id: _id, $schema: _metaSchema, ...body } = SARIF_SCHEMA as Record<string, unknown>;
  return body;
}

function capture() {
  const out: string[] = [];
  return { out, write: (line: string) => { out.push(line); } };
}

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
      // Tam sır asla görünmemeli — ve maskeleme SINIRI pinlenmeli. Eski iddia
      // `not.toContain(secret.slice(10))` idi; o bir kuyruk alt dizesidir ve
      // KEEP 10'dan 28'e çıkarılsa bile (29 karakterin 28'i sızarken) yine
      // eşleşmez, yani mutasyonu yakalamaz. Doğru kontrol: 10. karakter kalır,
      // 11. karakter gitmiş olmalı.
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
