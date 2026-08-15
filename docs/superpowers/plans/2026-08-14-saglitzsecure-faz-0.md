# SaglitzSecure Faz 0 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** SaglitzSecure'un çalışan ilk sürümünü inşa etmek: parser gerektirmeyen 15 güvenlik kuralını web ve Apple projelerinde uçtan uca çalıştıran, JSON/SARIF/markdown rapor üreten, CLI ve MCP olarak sunulan bir tarayıcı.

**Architecture:** npm workspaces monorepo. `@saglitz/security-core` — bulgu tipleri, kural sistemi, keşif, rapor ve 15 parser'sız kural; tek çalışma zamanı bağımlılığı `zod`. `saglitzsecure` — bilgi tabanı, tarama deposu, CLI ve MCP kabukları. `engine` ve `apple` paketleri Faz 0'da oluşturulmaz; IR tipleri sözleşme olarak `core`'a yazılır ama üretici yazılmaz.

**Tech Stack:** TypeScript 5.7+ (ESM, `"type": "module"`), Node ≥20, vitest 2, `zod` 3, `@modelcontextprotocol/sdk` 1.29+, `yaml` (yalnızca `saglitzsecure` paketinde), `ajv` (yalnızca devDependency).

**Spec:** `docs/superpowers/specs/2026-08-14-saglitzsecure-design.md`

## Global Constraints

Bu bölüm her görevin gereksinimlerine örtük olarak dahildir.

- **`@saglitz/security-core` çalışma zamanı bağımlılıkları yalnızca `zod`'dur.** Başka hiçbir runtime `dependency` eklenemez. XML/plist okuma, glob eşleme, gitignore ayrıştırma elle yazılır. (Spec §14.3)
- **Analiz asla kod çalıştırmaz.** Hiçbir yapılandırma dosyası `import()`, `require()`, `eval` veya `new Function` ile değerlendirilmez. Hepsi metin olarak okunur. (Spec §6.1)
- **Tarama ağ kullanmaz.** Faz 0'da hiçbir modül ağ isteği yapmaz. (Spec §6.1)
- **Tarayıcı hiçbir kaynak dosyayı değiştirmez.** Yazılan tek yer `.saglitzsecure/`. (Spec §6.1)
- **Kanıtsız bulgu üretilemez.** `Finding.evidence` tipi `[Evidence, ...Evidence[]]` — boş dizi tip hatasıdır. (Spec §5)
- **Sır değerleri maskelenir.** Rapora, log'a veya MCP yanıtına giden her alıntı `maskSecrets()` üzerinden geçer. (Spec §5.2)
- **Her kural: `knowledgeId` + en az 1 CWE + en az 1 ASVS maddesi.** Bütünlük testiyle zorlanır. (Spec §8.1, §12)
- **Kural kimlikleri kararlıdır.** Yayınlandıktan sonra `ruleId` değişmez. (Spec §7)
- **Sessiz kayıp yok.** Ayrıştırılamayan dosya "atlandı" listesine, çalıştırılamayan kural `diagnostics`'e girer — hiçbiri "temiz" sayılmaz. (Spec §9)
- **Çıkış kodları:** `0` eşiğin altında · `1` eşik aşıldı · `2` araç hatası. (Spec §9)
- **Commit mesajlarına AI/Claude atfı eklenmez.** Yazar kimliği `Halid Saglam <halidsaglamUK@outlook.com>`.
- **Dil:** kod, tip adları, `ruleId`'ler ve commit mesajları İngilizce; kullanıcıya görünen bulgu metinleri, `remediationHint` ve bilgi tabanı Türkçe.

---

## File Structure

```
package.json                                 workspaces kökü, script'ler
tsconfig.base.json                           ortak TS ayarları
vitest.config.ts                             test toplama + core alias

packages/core/                               @saglitz/security-core
  package.json  tsconfig.json
  src/
    index.ts          genel API yeniden dışa aktarımı
    types.ts          Severity, Confidence, Scope, Span, Evidence, Finding, ScannedFile, ProjectProfile
    ir.ts             IR sözleşme tipleri (üretici yok — Faz 1'de dolar)
    mask.ts           sır maskeleme
    registry.ts       Rule, RuleContext, Capability, runRules (hata sınırı)
    discovery.ts      gitignore ayrıştırma, dosya envanteri, proje tespiti
    plist.ts          dar kapsamlı XML plist okuyucu
    anchor.ts         "eksik yapılandırma" bulguları için kanıt çıpası
    headers.ts        yapılandırma dosyalarından güvenlik header'ı çıkarımı + CSP ayrıştırma
    report/
      types.ts        ScanReport, CoverageStatement, exitCodeFor
      json.ts         JSON serileştirme
      sarif.ts        SARIF 2.1.0 serileştirme
      markdown.ts     insan okunur rapor
    rules/
      index.ts        allRules — tüm kuralların tek kayıt noktası
      secrets.ts      kurallar 1–4
      headers.ts      kurallar 5–9
      transport.ts    kural 10
      config.ts       kurallar 11–12
      apple.ts        kurallar 13–14
      deps.ts         kural 15
  tests/              her modül için birebir test dosyası
  tests/fixtures/sarif-2.1.0.schema.json

packages/saglitzsecure/                      saglitzsecure (bin'ler)
  package.json  tsconfig.json
  src/
    knowledge.ts      frontmatter ayrıştırma, yükleme, tazelik
    scanstore.ts      .saglitzsecure/scans kalıcılığı + sayfalama
    scan.ts           discovery + runRules + report'u birleştiren tek giriş
    cli.ts            bin: saglitzsecure
    mcp.ts            bin: saglitzsecure-mcp
  tests/

skills/                                      Claude skills (saglitzsecure paketiyle yayınlanır)
  security-audit/SKILL.md
  secure-by-default/SKILL.md
  README.md

knowledge/                                   bilgi tabanı (saglitzsecure paketiyle yayınlanır)
  doctrine/secrets-management.md
  doctrine/transport-security.md
  doctrine/session-and-cookies.md
  doctrine/supply-chain.md
  web/security-headers-csp.md
  web/cors-and-cross-origin.md
  apple/ats-and-networking.md
  apple/privacy-manifest-and-permissions.md
```

**Sorumluluk sınırları:** `discovery.ts` dosya sistemine dokunan tek `core` modülüdür — kurallar asla `fs` çağırmaz, yalnızca `ctx.files` okur. `headers.ts` (kaynak modülü) yalnızca *çıkarım* yapar, karar vermez; kararı `rules/headers.ts` verir. Bu ayrım, Faz 1'de aynı çıkarımın IR üzerinden beslenmesini kural kodunu değiştirmeden mümkün kılar.

---

## Task 1: Repo iskeleti, çekirdek tipler ve maskeleme

**Files:**
- Create: `package.json`, `tsconfig.base.json`, `vitest.config.ts`
- Create: `packages/core/package.json`, `packages/core/tsconfig.json`
- Create: `packages/core/src/types.ts`, `packages/core/src/ir.ts`, `packages/core/src/mask.ts`, `packages/core/src/index.ts`
- Test: `packages/core/tests/mask.test.ts`

**Interfaces:**
- Consumes: yok (ilk görev)
- Produces: `Severity`, `Confidence`, `Scope`, `Span`, `Evidence`, `Finding`, `ScannedFile`, `ProjectProfile`, `SkippedFile` tipleri; `maskSecrets(text: string): string`; IR sözleşme tipleri `NodeId`, `IrKind`, `IrNode`, `IrFile`, `SymbolId`, `SymbolTable`, `BasicBlock`, `CallGraphRef`.

- [ ] **Step 1: Kök `package.json` oluştur**

```json
{
  "name": "saglitzsecure-workspace",
  "private": true,
  "type": "module",
  "workspaces": ["packages/*"],
  "engines": { "node": ">=20" },
  "scripts": {
    "build": "tsc --build",
    "test": "vitest run",
    "test:watch": "vitest"
  },
  "devDependencies": {
    "@types/node": "^22.0.0",
    "ajv": "^8.17.1",
    "tsx": "^4.19.0",
    "typescript": "^5.7.0",
    "vitest": "^2.1.9"
  }
}
```

- [ ] **Step 2: `tsconfig.base.json` ve `vitest.config.ts` oluştur**

```json
{
  "compilerOptions": {
    "target": "ES2022",
    "module": "NodeNext",
    "moduleResolution": "NodeNext",
    "strict": true,
    "noUncheckedIndexedAccess": true,
    "exactOptionalPropertyTypes": true,
    "declaration": true,
    "composite": true,
    "skipLibCheck": true
  }
}
```

```ts
// vitest.config.ts
import { defineConfig } from 'vitest/config';
import { fileURLToPath } from 'node:url';

export default defineConfig({
  resolve: {
    alias: {
      '@saglitz/security-core': fileURLToPath(
        new URL('./packages/core/src/index.ts', import.meta.url),
      ),
    },
  },
  test: { include: ['packages/*/tests/**/*.test.ts'] },
});
```

- [ ] **Step 3: `packages/core/package.json` ve `tsconfig.json` oluştur**

```json
{
  "name": "@saglitz/security-core",
  "version": "0.1.0",
  "type": "module",
  "main": "dist/index.js",
  "types": "dist/index.d.ts",
  "files": ["dist", "LICENSE", "README.md"],
  "engines": { "node": ">=20" },
  "scripts": { "build": "tsc --build" },
  "dependencies": { "zod": "^3.25.0" },
  "license": "MIT"
}
```

```json
{
  "extends": "../../tsconfig.base.json",
  "compilerOptions": { "rootDir": "src", "outDir": "dist" },
  "include": ["src"]
}
```

- [ ] **Step 4: `packages/core/src/types.ts` yaz**

```ts
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Confidence = 'certain' | 'firm' | 'tentative';
export type Scope = 'web' | 'apple' | 'shared';

export const SEVERITY_ORDER: readonly Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
export const CONFIDENCE_ORDER: readonly Confidence[] = ['tentative', 'firm', 'certain'];

export interface Span {
  file: string;
  startLine: number;
  startColumn: number;
  endLine: number;
  endColumn: number;
}

export interface Evidence {
  file: string;
  line: number;
  column?: number;
  /** Maskelenmiş kaynak alıntısı. Sır değerleri asla tam yazılmaz. */
  excerpt: string;
  note?: string;
}

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  /** En az bir kanıt zorunlu — boş dizi tip hatasıdır. */
  evidence: [Evidence, ...Evidence[]];
  cwe: string[];
  asvs: string[];
  knowledgeId: string;
  remediationHint: string;
  scope: Scope;
  /** Kuralın bu bulguyu üretirken göremediği şeyler. */
  limitations?: string[];
}

export interface ScannedFile {
  /** Repo köküne göreli, her zaman `/` ayırıcı. */
  path: string;
  source: string;
}

export interface SkippedFile {
  path: string;
  reason: string;
}

export interface ProjectProfile {
  root: string;
  kinds: Array<'web' | 'apple'>;
  framework: string[];
  packageManager?: 'npm' | 'pnpm' | 'yarn' | 'bun';
}
```

- [ ] **Step 5: `packages/core/src/ir.ts` yaz (yalnızca sözleşme — Faz 0'da üretici yok)**

```ts
import type { Span } from './types.js';

export type NodeId = number;
export type SymbolId = number;

export type IrKind =
  | 'module' | 'function' | 'class' | 'block'
  | 'call' | 'member' | 'identifier' | 'literal'
  | 'assign' | 'return' | 'if' | 'loop' | 'try' | 'throw'
  | 'import' | 'export' | 'decorator'
  | 'unknown';

export interface IrNode {
  id: NodeId;
  kind: IrKind;
  span: Span;
  parent: NodeId | null;
  children: NodeId[];
  /** Ön uca özgü orijinal düğüm tipi adı — teşhis ve kural hata ayıklaması için. */
  nativeKind: string;
  text?: string;
  /** Faz 1'de dolar. */
  symbol?: SymbolId;
}

export interface SymbolTable {
  /** Faz 1'de dolar. Faz 0'da boş harita. */
  byId: ReadonlyMap<SymbolId, { id: SymbolId; name: string; declaredAt: Span }>;
}

export interface BasicBlock {
  id: number;
  nodes: NodeId[];
  successors: number[];
}

export interface CallGraphRef {
  edges: ReadonlyArray<{ from: SymbolId; to: SymbolId }>;
}

export interface IrFile {
  path: string;
  language: 'ts' | 'tsx' | 'js' | 'jsx' | 'swift';
  root: NodeId;
  nodes: ReadonlyMap<NodeId, IrNode>;
  symbols: SymbolTable;
  blocks?: readonly BasicBlock[];
  callGraph?: CallGraphRef;
}

export const EMPTY_SYMBOL_TABLE: SymbolTable = { byId: new Map() };
```

- [ ] **Step 6: Maskeleme için başarısız test yaz**

`packages/core/tests/mask.test.ts`:

```ts
import { describe, expect, it } from 'vitest';
import { maskSecrets } from '../src/mask.js';

describe('maskSecrets', () => {
  it('masks a Stripe live key but keeps a readable prefix', () => {
    const out = maskSecrets("const k = 'sk_live_51HABCDEFGHIJKLMNOP';");
    expect(out).toContain('sk_live_51');
    expect(out).not.toContain('HIJKLMNOP');
    expect(out).toContain('***');
  });

  it('masks GitHub, AWS, Google and Slack tokens', () => {
    expect(maskSecrets('ghp_abcdefghijklmnopqrstuvwxyz01')).toContain('***');
    expect(maskSecrets('AKIAIOSFODNN7EXAMPLE')).toContain('***');
    expect(maskSecrets('AIzaSyA1bC2dE3fG4hI5jK6lM7nO8pQ9rS0tU')).toContain('***');
    expect(maskSecrets('xoxb-1234567890-abcdefghij')).toContain('***');
  });

  it('masks a JWT', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r';
    expect(maskSecrets(jwt)).not.toContain('dBjftJeZ4CVPmB92K27uhbUJU1p1r');
  });

  it('collapses a PEM private key block', () => {
    const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIEow...\nAAAA\n-----END RSA PRIVATE KEY-----';
    const out = maskSecrets(pem);
    expect(out).not.toContain('MIIEow');
    expect(out).toContain('BEGIN PRIVATE KEY');
  });

  it('leaves ordinary source untouched', () => {
    const src = "const greeting = 'hello world'; // no secrets here";
    expect(maskSecrets(src)).toBe(src);
  });

  it('is idempotent', () => {
    const once = maskSecrets("token = 'ghp_abcdefghijklmnopqrstuvwxyz01'");
    expect(maskSecrets(once)).toBe(once);
  });
});
```

- [ ] **Step 7: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/core/tests/mask.test.ts`
Expected: FAIL — `Failed to resolve import "../src/mask.js"`

- [ ] **Step 8: `packages/core/src/mask.ts` yaz**

```ts
/**
 * Bilinen sır biçimlerini maskeler. Bir güvenlik aracının raporu, sırların
 * ikinci kopyası olmamalıdır (spec §5.2).
 *
 * Okunabilir bir önek bırakılır: kullanıcı hangi anahtarın kastedildiğini
 * anlamalı, ama değeri raporu okuyan herkes öğrenmemeli.
 */
const KEEP = 10;

const TOKEN_PATTERNS: readonly RegExp[] = [
  /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{8,}/g,
  /\bghp_[A-Za-z0-9]{20,}/g,
  /\bgho_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z\-_]{20,}/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
];

const PEM_BLOCK = /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g;

export function maskSecrets(text: string): string {
  let out = text.replace(PEM_BLOCK, '-----BEGIN PRIVATE KEY-----***-----END PRIVATE KEY-----');
  for (const pattern of TOKEN_PATTERNS) {
    out = out.replace(pattern, (match) =>
      match.length <= KEEP ? '***' : `${match.slice(0, KEEP)}***`,
    );
  }
  return out;
}
```

- [ ] **Step 9: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/core/tests/mask.test.ts`
Expected: PASS (6 test)

Idempotans testi geçmezse sebep şudur: maskelenmiş çıktı `sk_live_51***` yeniden eşleşiyor. Desenlerin `{8,}` alt sınırı ve `***` sonlandırıcısı bunu engeller — `sk_live_51***` içindeki `51` tek başına 8 karakteri doldurmaz.

- [ ] **Step 10: `packages/core/src/index.ts` yaz**

```ts
export * from './types.js';
export * from './ir.js';
export { maskSecrets } from './mask.js';
```

- [ ] **Step 11: Commit**

```bash
git add package.json tsconfig.base.json vitest.config.ts packages/core
git commit -m "feat(core): scaffold workspace, core types, IR contract and secret masking"
```

---

## Task 2: Kural sistemi ve hata izolasyonu

**Files:**
- Create: `packages/core/src/registry.ts`
- Modify: `packages/core/src/index.ts`
- Test: `packages/core/tests/registry.test.ts`

**Interfaces:**
- Consumes: `Finding`, `ScannedFile`, `ProjectProfile`, `Scope` (Task 1)
- Produces: `Capability`, `Rule`, `RuleContext`, `RuleDiagnostic`, `RunResult`, `runRules(rules, input, capabilities): RunResult`

- [ ] **Step 1: Başarısız test yaz**

`packages/core/tests/registry.test.ts`:

```ts
import { describe, expect, it } from 'vitest';
import { runRules, type Rule } from '../src/registry.js';
import type { ProjectProfile } from '../src/types.js';

const project: ProjectProfile = { root: '/tmp/x', kinds: ['web'], framework: [] };

function rule(over: Partial<Rule> & Pick<Rule, 'id'>): Rule {
  return {
    title: 'T', scope: 'shared', requires: ['text'],
    knowledgeId: 'doctrine/secrets-management', cwe: ['CWE-798'], asvs: ['V6.4.1'],
    run: () => {},
    ...over,
  };
}

describe('runRules', () => {
  it('collects findings from every rule that runs', () => {
    const good = rule({
      id: 'a/one',
      run: (ctx) => ctx.report({
        ruleId: 'a/one', title: 'x', severity: 'low', confidence: 'certain',
        evidence: [{ file: 'f.ts', line: 1, excerpt: 'x' }],
        cwe: ['CWE-1'], asvs: ['V1.1.1'], knowledgeId: 'k', remediationHint: 'h', scope: 'shared',
      }),
    });
    const result = runRules([good], { files: [], project }, new Set(['text']));
    expect(result.findings).toHaveLength(1);
    expect(result.ranRuleIds).toEqual(['a/one']);
    expect(result.diagnostics).toHaveLength(0);
  });

  it('does not let a throwing rule take down the scan', () => {
    const boom = rule({ id: 'a/boom', run: () => { throw new Error('kaboom'); } });
    const fine = rule({
      id: 'a/fine',
      run: (ctx) => ctx.report({
        ruleId: 'a/fine', title: 'x', severity: 'low', confidence: 'certain',
        evidence: [{ file: 'f.ts', line: 1, excerpt: 'x' }],
        cwe: ['CWE-1'], asvs: ['V1.1.1'], knowledgeId: 'k', remediationHint: 'h', scope: 'shared',
      }),
    });
    const result = runRules([boom, fine], { files: [], project }, new Set(['text']));
    expect(result.findings).toHaveLength(1);
    expect(result.ranRuleIds).toEqual(['a/fine']);
    expect(result.diagnostics).toEqual([
      { ruleId: 'a/boom', reason: 'threw', message: 'kaboom' },
    ]);
  });

  it('reports a rule as not-run when a required capability is absent', () => {
    const needsIr = rule({ id: 'a/deep', requires: ['ir'] });
    const result = runRules([needsIr], { files: [], project }, new Set(['text']));
    expect(result.ranRuleIds).toEqual([]);
    expect(result.diagnostics[0]).toMatchObject({ ruleId: 'a/deep', reason: 'missing-capability' });
  });

  it('discards findings reported by a rule that later throws', () => {
    const halfway = rule({
      id: 'a/half',
      run: (ctx) => {
        ctx.report({
          ruleId: 'a/half', title: 'x', severity: 'low', confidence: 'certain',
          evidence: [{ file: 'f.ts', line: 1, excerpt: 'x' }],
          cwe: ['CWE-1'], asvs: ['V1.1.1'], knowledgeId: 'k', remediationHint: 'h', scope: 'shared',
        });
        throw new Error('half done');
      },
    });
    const result = runRules([halfway], { files: [], project }, new Set(['text']));
    expect(result.findings).toHaveLength(0);
    expect(result.diagnostics[0]).toMatchObject({ ruleId: 'a/half', reason: 'threw' });
  });

  it('rejects a finding whose ruleId does not match the reporting rule', () => {
    const liar = rule({
      id: 'a/liar',
      run: (ctx) => ctx.report({
        ruleId: 'a/someone-else', title: 'x', severity: 'low', confidence: 'certain',
        evidence: [{ file: 'f.ts', line: 1, excerpt: 'x' }],
        cwe: ['CWE-1'], asvs: ['V1.1.1'], knowledgeId: 'k', remediationHint: 'h', scope: 'shared',
      }),
    });
    const result = runRules([liar], { files: [], project }, new Set(['text']));
    expect(result.findings).toHaveLength(0);
    expect(result.diagnostics[0]).toMatchObject({ ruleId: 'a/liar', reason: 'threw' });
  });
});
```

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/core/tests/registry.test.ts`
Expected: FAIL — `Failed to resolve import "../src/registry.js"`

- [ ] **Step 3: `packages/core/src/registry.ts` yaz**

```ts
import type { Finding, ProjectProfile, ScannedFile, Scope } from './types.js';

/**
 * Bir kuralın çalışabilmesi için gereken yetenek. Faz 0'da yalnızca 'text'
 * mevcuttur; 'ir' Faz 1'de, 'taint' Faz 3'te, 'network' Faz 4'te gelir.
 *
 * Yeteneği olmayan bir kural sessizce atlanmaz — "çalıştırılamadı" olarak
 * raporlanır, çünkü "çalışmadı" ile "temiz" aynı şey değildir (spec §9).
 */
export type Capability = 'text' | 'ir' | 'taint' | 'network';

export interface RuleContext {
  readonly files: readonly ScannedFile[];
  readonly project: ProjectProfile;
  report(finding: Finding): void;
}

export interface Rule {
  id: string;
  title: string;
  scope: Scope;
  requires: Capability[];
  knowledgeId: string;
  cwe: string[];
  asvs: string[];
  run(ctx: RuleContext): void;
}

export interface RuleDiagnostic {
  ruleId: string;
  reason: 'threw' | 'missing-capability';
  message: string;
}

export interface RunResult {
  findings: Finding[];
  diagnostics: RuleDiagnostic[];
  ranRuleIds: string[];
}

export function runRules(
  rules: readonly Rule[],
  input: { files: readonly ScannedFile[]; project: ProjectProfile },
  capabilities: ReadonlySet<Capability>,
): RunResult {
  const findings: Finding[] = [];
  const diagnostics: RuleDiagnostic[] = [];
  const ranRuleIds: string[] = [];

  for (const rule of rules) {
    const missing = rule.requires.filter((c) => !capabilities.has(c));
    if (missing.length > 0) {
      diagnostics.push({
        ruleId: rule.id,
        reason: 'missing-capability',
        message: `Gereken yetenek bu koşuda mevcut değil: ${missing.join(', ')}`,
      });
      continue;
    }

    // Bulgular önce bir tampona toplanır. Kural yarıda patlarsa ürettikleri
    // atılır: yarım bir kural koşusunun sonucu eksiktir ve eksik sonucu tam
    // sonuç gibi raporlamak, aracın yapmaması gereken tek şeydir.
    const buffer: Finding[] = [];
    try {
      rule.run({
        files: input.files,
        project: input.project,
        report(finding) {
          if (finding.ruleId !== rule.id) {
            throw new Error(
              `Kural ${rule.id}, başka bir kimlikle bulgu bildirdi: ${finding.ruleId}`,
            );
          }
          if (finding.evidence.length === 0) {
            throw new Error(`Kural ${rule.id} kanıtsız bulgu bildirdi`);
          }
          buffer.push(finding);
        },
      });
    } catch (error) {
      diagnostics.push({
        ruleId: rule.id,
        reason: 'threw',
        message: error instanceof Error ? error.message : String(error),
      });
      continue;
    }

    findings.push(...buffer);
    ranRuleIds.push(rule.id);
  }

  return { findings, diagnostics, ranRuleIds };
}
```

- [ ] **Step 4: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/core/tests/registry.test.ts`
Expected: PASS (5 test)

- [ ] **Step 5: `index.ts`'e dışa aktarım ekle**

`packages/core/src/index.ts` dosyasına ekle:

```ts
export * from './registry.js';
```

- [ ] **Step 6: Commit**

```bash
git add packages/core/src/registry.ts packages/core/src/index.ts packages/core/tests/registry.test.ts
git commit -m "feat(core): rule registry with per-rule error isolation"
```

---

## Task 3: Keşif katmanı

**Files:**
- Create: `packages/core/src/discovery.ts`
- Modify: `packages/core/src/index.ts`
- Test: `packages/core/tests/discovery.test.ts`

**Interfaces:**
- Consumes: `ScannedFile`, `SkippedFile`, `ProjectProfile` (Task 1)
- Produces: `discover(root, opts?): Promise<DiscoveryResult>`, `DiscoveryResult`, `parseGitignore(content): IgnoreRule[]`, `isIgnored(relPath, isDir, rules): boolean`, `detectProject(root, allPaths): ProjectProfile`, `DISCOVERY_LIMITATIONS: readonly string[]`

- [ ] **Step 1: Başarısız test yaz**

`packages/core/tests/discovery.test.ts`:

```ts
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { detectProject, discover, isIgnored, parseGitignore } from '../src/discovery.js';

async function fixture(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'sgs-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel);
    await mkdir(join(full, '..'), { recursive: true });
    await writeFile(full, content, 'utf8');
  }
  return root;
}

describe('parseGitignore / isIgnored', () => {
  it('ignores a plain directory pattern', () => {
    const rules = parseGitignore('build/\n');
    expect(isIgnored('build', true, rules)).toBe(true);
    expect(isIgnored('src/index.ts', false, rules)).toBe(false);
  });

  it('honours negation with last-match-wins', () => {
    const rules = parseGitignore('*.log\n!keep.log\n');
    expect(isIgnored('debug.log', false, rules)).toBe(true);
    expect(isIgnored('keep.log', false, rules)).toBe(false);
  });

  it('anchors patterns that contain a slash', () => {
    const rules = parseGitignore('/dist\n');
    expect(isIgnored('dist', true, rules)).toBe(true);
    expect(isIgnored('packages/dist', true, rules)).toBe(false);
  });

  it('skips comments and blank lines', () => {
    const rules = parseGitignore('# comment\n\n  \nsecret.txt\n');
    expect(rules).toHaveLength(1);
    expect(isIgnored('secret.txt', false, rules)).toBe(true);
  });
});

describe('detectProject', () => {
  it('detects a Next.js web project', () => {
    const p = detectProject('/r', ['package.json', 'next.config.mjs', 'package-lock.json']);
    expect(p.kinds).toContain('web');
    expect(p.framework).toContain('next');
    expect(p.packageManager).toBe('npm');
  });

  it('detects an Apple project from an xcodeproj directory', () => {
    const p = detectProject('/r', ['MyApp.xcodeproj', 'MyApp/Info.plist', 'MyApp/App.swift']);
    expect(p.kinds).toContain('apple');
  });

  it('detects a project that is both', () => {
    const p = detectProject('/r', ['package.json', 'ios/Runner/Info.plist']);
    expect(p.kinds.sort()).toEqual(['apple', 'web']);
  });
});

describe('discover', () => {
  it('reads source files and excludes node_modules', async () => {
    const root = await fixture({
      'package.json': '{"name":"x"}',
      'src/index.ts': 'export const a = 1;',
      'node_modules/lib/index.js': 'module.exports = 1;',
    });
    const result = await discover(root);
    const paths = result.files.map((f) => f.path).sort();
    expect(paths).toEqual(['package.json', 'src/index.ts']);
  });

  it('respects .gitignore', async () => {
    const root = await fixture({
      'package.json': '{}',
      '.gitignore': 'ignored/\n',
      'ignored/secret.ts': 'const a = 1;',
      'kept/ok.ts': 'const b = 2;',
    });
    const result = await discover(root);
    const paths = result.files.map((f) => f.path);
    expect(paths).toContain('kept/ok.ts');
    expect(paths).not.toContain('ignored/secret.ts');
  });

  it('records an oversized file as skipped instead of dropping it silently', async () => {
    const root = await fixture({
      'package.json': '{}',
      'huge.ts': 'x'.repeat(2000),
    });
    const result = await discover(root, { maxFileBytes: 100 });
    expect(result.files.map((f) => f.path)).not.toContain('huge.ts');
    expect(result.skipped).toContainEqual(
      expect.objectContaining({ path: 'huge.ts' }),
    );
  });

  it('always uses forward slashes in reported paths', async () => {
    const root = await fixture({ 'package.json': '{}', 'a/b/c.ts': 'const x = 1;' });
    const result = await discover(root);
    expect(result.files.map((f) => f.path)).toContain('a/b/c.ts');
  });
});
```

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/core/tests/discovery.test.ts`
Expected: FAIL — `Failed to resolve import "../src/discovery.js"`

- [ ] **Step 3: `packages/core/src/discovery.ts` yaz**

```ts
import { readdir, readFile, stat } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import type { ProjectProfile, ScannedFile, SkippedFile } from './types.js';

export interface DiscoveryResult {
  project: ProjectProfile;
  files: ScannedFile[];
  skipped: SkippedFile[];
}

/**
 * Bu keşif katmanının bilinçli sınırları. Rapordaki kapsama beyanına
 * doğrudan yazılırlar (spec §9): aracın neyi göremediğini kullanıcı
 * raporu okurken bilmelidir, kaynak koda bakarak keşfetmemelidir.
 */
export const DISCOVERY_LIMITATIONS: readonly string[] = [
  'Sembolik bağlantılar izlenmez.',
  '`.gitignore` desteği yaklaşıktır: yorumlar, olumsuzlama (`!`), dizin eki (`/`) ve `*`/`**` joker karakterleri işlenir; iç içe `.gitignore` dosyaları ve `.git/info/exclude` okunmaz.',
  'İkili dosyalar okunmaz.',
];

const ALWAYS_EXCLUDED = new Set([
  'node_modules', '.git', 'dist', 'build', '.next', '.build', '.turbo',
  'Pods', 'DerivedData', 'coverage', 'vendor', '.saglitzsecure', '.svelte-kit',
]);

const SCANNED_EXTENSIONS = new Set([
  '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.json', '.yml', '.yaml',
  '.toml', '.plist', '.entitlements', '.swift', '.html', '.pem', '.p12', '.key',
]);

const SCANNED_FILENAMES = new Set([
  '_headers', 'Dockerfile', '.npmrc', '.gitignore', 'Procfile',
]);

const DEFAULT_MAX_FILE_BYTES = 512_000;

export interface IgnoreRule {
  negated: boolean;
  dirOnly: boolean;
  re: RegExp;
}

export function parseGitignore(content: string): IgnoreRule[] {
  const rules: IgnoreRule[] = [];
  for (const raw of content.split('\n')) {
    const line = raw.replace(/\r$/, '').trim();
    if (line === '' || line.startsWith('#')) continue;

    let pattern = line;
    const negated = pattern.startsWith('!');
    if (negated) pattern = pattern.slice(1);

    const dirOnly = pattern.endsWith('/');
    if (dirOnly) pattern = pattern.slice(0, -1);

    // Bir eğik çizgi içeren desen köke sabitlenir; içermeyen desen her
    // derinlikte eşleşir. git'in kuralı budur.
    const anchored = pattern.includes('/');
    if (pattern.startsWith('/')) pattern = pattern.slice(1);

    rules.push({ negated, dirOnly, re: globToRegExp(pattern, anchored) });
  }
  return rules;
}

function globToRegExp(pattern: string, anchored: boolean): RegExp {
  let out = '';
  for (let i = 0; i < pattern.length; i += 1) {
    const c = pattern[i]!;
    if (c === '*') {
      if (pattern[i + 1] === '*') {
        i += 1;
        if (pattern[i + 1] === '/') {
          // `**/` sıfır veya daha fazla TAM yol parçası demektir. Sınırsız bir
          // `.*` yazmak `**/foo` desenini `xfoo` ile de eşleştirir — ve glob ile
          // dışlanan dosya `skipped` listesine düşmediği için kayıp görünmez olur.
          i += 1;
          out += '(?:.*/)?';
        } else {
          // Desen sonundaki `**` (ör. `a/**`): geri kalan her şey.
          out += '.*';
        }
      } else {
        out += '[^/]*';
      }
    } else if (c === '?') {
      out += '[^/]';
    } else if ('.+^${}()|[]\\'.includes(c)) {
      out += `\\${c}`;
    } else {
      out += c;
    }
  }
  return new RegExp(anchored ? `^${out}$` : `(^|/)${out}$`);
}

/** git ile aynı sıra: son eşleşen kural kazanır, olumsuzlama dahil. */
export function isIgnored(relPath: string, isDir: boolean, rules: readonly IgnoreRule[]): boolean {
  let ignored = false;
  for (const rule of rules) {
    if (rule.dirOnly && !isDir) continue;
    if (rule.re.test(relPath)) ignored = !rule.negated;
  }
  return ignored;
}

export function detectProject(root: string, allPaths: readonly string[]): ProjectProfile {
  const kinds = new Set<'web' | 'apple'>();
  const framework = new Set<string>();
  let packageManager: ProjectProfile['packageManager'];

  for (const path of allPaths) {
    const base = path.split('/').pop() ?? '';

    if (base === 'package.json') kinds.add('web');
    if (base.startsWith('next.config.')) { kinds.add('web'); framework.add('next'); }
    if (base.startsWith('vite.config.')) { kinds.add('web'); framework.add('vite'); }
    if (base.startsWith('nuxt.config.')) { kinds.add('web'); framework.add('nuxt'); }
    if (base.startsWith('svelte.config.')) { kinds.add('web'); framework.add('sveltekit'); }
    if (base.startsWith('astro.config.')) { kinds.add('web'); framework.add('astro'); }

    if (base.endsWith('.xcodeproj') || base.endsWith('.xcworkspace')) kinds.add('apple');
    if (base === 'Package.swift' || base === 'Info.plist') kinds.add('apple');
    if (base.endsWith('.swift') || base.endsWith('.entitlements')) kinds.add('apple');

    if (base === 'package-lock.json') packageManager = 'npm';
    if (base === 'pnpm-lock.yaml') packageManager = 'pnpm';
    if (base === 'yarn.lock') packageManager = 'yarn';
    if (base === 'bun.lockb' || base === 'bun.lock') packageManager = 'bun';
  }

  const profile: ProjectProfile = {
    root,
    kinds: [...kinds].sort(),
    framework: [...framework].sort(),
  };
  if (packageManager !== undefined) profile.packageManager = packageManager;
  return profile;
}

function isScannedFile(name: string): boolean {
  if (name.startsWith('.env')) return true;
  if (SCANNED_FILENAMES.has(name)) return true;
  const dot = name.lastIndexOf('.');
  return dot > 0 && SCANNED_EXTENSIONS.has(name.slice(dot));
}

export async function discover(
  root: string,
  opts: { maxFileBytes?: number } = {},
): Promise<DiscoveryResult> {
  const maxFileBytes = opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;

  let ignoreRules: IgnoreRule[] = [];
  try {
    ignoreRules = parseGitignore(await readFile(join(root, '.gitignore'), 'utf8'));
  } catch {
    // .gitignore yoksa varsayılan dışlamalar yeterlidir.
  }

  const files: ScannedFile[] = [];
  const skipped: SkippedFile[] = [];
  const allPaths: string[] = [];

  async function walk(dir: string): Promise<void> {
    const entries = await readdir(dir, { withFileTypes: true });
    for (const entry of entries) {
      const full = join(dir, entry.name);
      const rel = relative(root, full).split(sep).join('/');
      allPaths.push(rel);

      if (entry.isSymbolicLink()) {
        skipped.push({ path: rel, reason: 'Sembolik bağlantı — izlenmez.' });
        continue;
      }

      const isDir = entry.isDirectory();
      if (ALWAYS_EXCLUDED.has(entry.name) || isIgnored(rel, isDir, ignoreRules)) continue;

      if (isDir) {
        // .xcodeproj bir dizindir ama içeriği kaynak değildir; varlığı
        // proje tespiti için allPaths'e zaten yazıldı.
        if (entry.name.endsWith('.xcodeproj') || entry.name.endsWith('.xcworkspace')) continue;
        await walk(full);
        continue;
      }

      if (!entry.isFile() || !isScannedFile(entry.name)) continue;

      const info = await stat(full);
      if (info.size > maxFileBytes) {
        skipped.push({
          path: rel,
          reason: `Dosya boyut sınırını aşıyor (${info.size} > ${maxFileBytes} bayt).`,
        });
        continue;
      }

      const buffer = await readFile(full);
      if (buffer.includes(0)) {
        skipped.push({ path: rel, reason: 'İkili dosya — okunmadı.' });
        continue;
      }

      files.push({ path: rel, source: buffer.toString('utf8') });
    }
  }

  await walk(root);

  return { project: detectProject(root, allPaths), files, skipped };
}
```

- [ ] **Step 4: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/core/tests/discovery.test.ts`
Expected: PASS (11 test)

- [ ] **Step 5: `index.ts`'e dışa aktarım ekle**

`packages/core/src/index.ts` dosyasına ekle:

```ts
export * from './discovery.js';
```

- [ ] **Step 6: Commit**

```bash
git add packages/core/src/discovery.ts packages/core/src/index.ts packages/core/tests/discovery.test.ts
git commit -m "feat(core): file discovery with gitignore support and project detection"
```

---

## Task 4: Rapor modeli, JSON ve markdown çıktısı, çıkış kodu

**Files:**
- Create: `packages/core/src/report/types.ts`, `packages/core/src/report/json.ts`, `packages/core/src/report/markdown.ts`
- Modify: `packages/core/src/index.ts`
- Test: `packages/core/tests/report.test.ts`

**Interfaces:**
- Consumes: `Finding`, `Severity`, `Confidence`, `SkippedFile`, `ProjectProfile` (Task 1), `RuleDiagnostic` (Task 2), `DISCOVERY_LIMITATIONS` (Task 3)
- Produces: `CoverageStatement`, `ScanReport`, `countBySeverity(findings): Record<Severity, number>`, `exitCodeFor(report, opts): 0 | 1`, `toJson(report): string`, `toMarkdown(report): string`, `STANDING_COVERAGE_NOTES: readonly string[]`

- [ ] **Step 1: Başarısız test yaz**

`packages/core/tests/report.test.ts`:

```ts
import { describe, expect, it } from 'vitest';
import { countBySeverity, exitCodeFor, type ScanReport } from '../src/report/types.js';
import { toJson } from '../src/report/json.js';
import { toMarkdown } from '../src/report/markdown.js';
import type { Finding } from '../src/types.js';

function finding(over: Partial<Finding> = {}): Finding {
  return {
    ruleId: 'secret/hardcoded-api-key',
    title: 'Kaynakta gömülü API anahtarı',
    severity: 'critical',
    confidence: 'certain',
    evidence: [{ file: 'src/a.ts', line: 3, excerpt: "const k = 'sk_live_51***'" }],
    cwe: ['CWE-798'],
    asvs: ['V6.4.1'],
    knowledgeId: 'doctrine/secrets-management',
    remediationHint: 'Anahtarı ortam değişkenine taşıyın.',
    scope: 'shared',
    ...over,
  };
}

function report(findings: Finding[]): ScanReport {
  return {
    scanId: 'scan_test',
    tool: { name: 'saglitzsecure', version: '0.1.0' },
    startedAt: '2026-08-14T12:00:00.000Z',
    root: '/tmp/project',
    project: { root: '/tmp/project', kinds: ['web'], framework: ['next'] },
    findings,
    counts: countBySeverity(findings),
    coverage: {
      scannedFileCount: 12,
      skipped: [{ path: 'big.ts', reason: 'Dosya boyut sınırını aşıyor.' }],
      rulesNotRun: [{ ruleId: 'a/deep', reason: 'missing-capability', message: 'ir yok' }],
      notes: ['Bu denetim ağ isteği yapmaz.'],
    },
  };
}

describe('countBySeverity', () => {
  it('counts every severity, including zeros', () => {
    const counts = countBySeverity([finding(), finding({ severity: 'low' })]);
    expect(counts).toEqual({ critical: 1, high: 0, medium: 0, low: 1, info: 0 });
  });
});

describe('exitCodeFor', () => {
  it('returns 1 when a certain finding meets the threshold', () => {
    expect(exitCodeFor(report([finding()]), { failOn: 'high' })).toBe(1);
  });

  it('returns 0 when the only finding is below the threshold', () => {
    expect(exitCodeFor(report([finding({ severity: 'low' })]), { failOn: 'high' })).toBe(0);
  });

  it('does not fail on a tentative finding by default', () => {
    const f = finding({ confidence: 'tentative' });
    expect(exitCodeFor(report([f]), { failOn: 'high' })).toBe(0);
  });

  it('fails on a tentative finding when explicitly asked', () => {
    const f = finding({ confidence: 'tentative' });
    expect(exitCodeFor(report([f]), { failOn: 'high', includeTentative: true })).toBe(1);
  });

  it('returns 0 for an empty report', () => {
    expect(exitCodeFor(report([]), { failOn: 'low' })).toBe(0);
  });
});

describe('toJson', () => {
  it('round-trips through JSON.parse', () => {
    const parsed = JSON.parse(toJson(report([finding()])));
    expect(parsed.findings[0].ruleId).toBe('secret/hardcoded-api-key');
    expect(parsed.coverage.scannedFileCount).toBe(12);
  });
});

describe('toMarkdown', () => {
  it('ends with a coverage statement naming what was not covered', () => {
    const md = toMarkdown(report([finding()]));
    expect(md).toContain('## Kapsama beyanı');
    expect(md).toContain('big.ts');
    expect(md).toContain('a/deep');
    expect(md).toContain('Bu denetim ağ isteği yapmaz.');
  });

  it('states plainly when nothing was found rather than implying safety', () => {
    const md = toMarkdown(report([]));
    expect(md).toContain('Bulgu yok');
    expect(md).toContain('## Kapsama beyanı');
  });

  it('shows severity, confidence and evidence location for each finding', () => {
    const md = toMarkdown(report([finding()]));
    expect(md).toContain('critical');
    expect(md).toContain('certain');
    expect(md).toContain('src/a.ts:3');
  });
});
```

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/core/tests/report.test.ts`
Expected: FAIL — `Failed to resolve import "../src/report/types.js"`

- [ ] **Step 3: `packages/core/src/report/types.ts` yaz**

```ts
import type { Finding, ProjectProfile, Severity, SkippedFile } from '../types.js';
import type { RuleDiagnostic } from '../registry.js';
import { SEVERITY_ORDER } from '../types.js';

/**
 * Her raporda yer alan, koşudan bağımsız doğru olan uyarılar. Bir güvenlik
 * aracının en tehlikeli hata modu bakmadığı yeri bakmış gibi göstermektir
 * (spec §9), ve bu notlar o boşluğu okunur hale getirir.
 */
export const STANDING_COVERAGE_NOTES: readonly string[] = [
  'Bu denetim ağ isteği yapmaz. Bir CDN veya ters vekil sunucu tarafından eklenen güvenlik header’ları görülemez; `header/*` bulguları yalnızca depodaki yapılandırmayı yansıtır.',
  'Yapılandırma dosyaları metin olarak okunur, çalıştırılmaz. Çalışma anında hesaplanan değerler görülemez.',
  'Bu sürüm veri akışı (taint) analizi yapmaz; girdiden tehlikeli hedefe uzanan zincirler değerlendirilmemiştir.',
];

export interface CoverageStatement {
  scannedFileCount: number;
  skipped: SkippedFile[];
  rulesNotRun: RuleDiagnostic[];
  notes: string[];
}

export interface ScanReport {
  scanId: string;
  tool: { name: string; version: string };
  startedAt: string;
  root: string;
  project: ProjectProfile;
  findings: Finding[];
  counts: Record<Severity, number>;
  coverage: CoverageStatement;
}

export function countBySeverity(findings: readonly Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}

export interface ExitCodeOptions {
  failOn: Severity;
  /**
   * `tentative` bulgular varsayılan olarak kapıyı kapatmaz: motorun
   * "göremediğim bir bağlam bunu geçersiz kılabilir" dediği bir şey,
   * kimsenin derlemesini sessizce kırmamalıdır (spec §5.1).
   */
  includeTentative?: boolean;
}

export function exitCodeFor(report: ScanReport, opts: ExitCodeOptions): 0 | 1 {
  const threshold = SEVERITY_ORDER.indexOf(opts.failOn);
  const includeTentative = opts.includeTentative ?? false;

  for (const f of report.findings) {
    if (!includeTentative && f.confidence === 'tentative') continue;
    if (SEVERITY_ORDER.indexOf(f.severity) >= threshold) return 1;
  }
  return 0;
}
```

- [ ] **Step 4: `packages/core/src/report/json.ts` yaz**

```ts
import type { ScanReport } from './types.js';

export function toJson(report: ScanReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}
```

- [ ] **Step 5: `packages/core/src/report/markdown.ts` yaz**

```ts
import type { Finding, Severity } from '../types.js';
import { SEVERITY_ORDER } from '../types.js';
import type { ScanReport } from './types.js';

function bySeverityDescending(a: Finding, b: Finding): number {
  return SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity);
}

function severityLine(counts: Record<Severity, number>): string {
  return [...SEVERITY_ORDER]
    .reverse()
    .map((s) => `${s}: ${counts[s]}`)
    .join(' · ');
}

export function toMarkdown(report: ScanReport): string {
  const lines: string[] = [];

  lines.push(`# Güvenlik raporu — ${report.root}`, '');
  lines.push(`Tarama: \`${report.scanId}\` · ${report.startedAt}`);
  lines.push(`Proje: ${report.project.kinds.join(', ') || 'tespit edilemedi'}` +
    (report.project.framework.length > 0 ? ` (${report.project.framework.join(', ')})` : ''));
  lines.push('', severityLine(report.counts), '');

  if (report.findings.length === 0) {
    lines.push('**Bulgu yok.** Bu, çalıştırılan kuralların hiçbirinin tetiklenmediği');
    lines.push('anlamına gelir — kapsanmayan alanlar için aşağıdaki beyanı okuyun.', '');
  } else {
    lines.push('## Bulgular', '');
    for (const f of [...report.findings].sort(bySeverityDescending)) {
      lines.push(`### ${f.title}`, '');
      lines.push(`\`${f.ruleId}\` · **${f.severity}** · güven: **${f.confidence}** · ` +
        `${f.cwe.join(', ')} · ASVS ${f.asvs.join(', ')}`, '');
      for (const e of f.evidence) {
        lines.push(`- \`${e.file}:${e.line}\` — \`${e.excerpt.trim()}\``);
        if (e.note !== undefined) lines.push(`  - ${e.note}`);
      }
      lines.push('', `**Düzeltme:** ${f.remediationHint}`, '');
      if (f.limitations !== undefined && f.limitations.length > 0) {
        lines.push('**Bu bulgunun sınırları:**');
        for (const l of f.limitations) lines.push(`- ${l}`);
        lines.push('');
      }
    }
  }

  lines.push('## Kapsama beyanı', '');
  lines.push(`Okunan dosya sayısı: ${report.coverage.scannedFileCount}`, '');

  if (report.coverage.skipped.length > 0) {
    lines.push('**Atlanan dosyalar:**');
    for (const s of report.coverage.skipped) lines.push(`- \`${s.path}\` — ${s.reason}`);
    lines.push('');
  }

  if (report.coverage.rulesNotRun.length > 0) {
    lines.push('**Çalıştırılamayan kurallar** (bu alanlar denetlenmemiştir, temiz değildir):');
    for (const d of report.coverage.rulesNotRun) {
      lines.push(`- \`${d.ruleId}\` — ${d.message}`);
    }
    lines.push('');
  }

  for (const note of report.coverage.notes) lines.push(`- ${note}`);
  lines.push('');

  return lines.join('\n');
}
```

- [ ] **Step 6: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/core/tests/report.test.ts`
Expected: PASS (9 test)

- [ ] **Step 7: `index.ts`'e dışa aktarım ekle**

`packages/core/src/index.ts` dosyasına ekle:

```ts
export * from './report/types.js';
export { toJson } from './report/json.js';
export { toMarkdown } from './report/markdown.js';
```

- [ ] **Step 8: Commit**

```bash
git add packages/core/src/report packages/core/src/index.ts packages/core/tests/report.test.ts
git commit -m "feat(core): scan report model, json and markdown output, exit code policy"
```

---

## Task 5: SARIF 2.1.0 çıktısı

**Files:**
- Create: `packages/core/src/report/sarif.ts`
- Create: `packages/core/tests/fixtures/sarif-2.1.0.schema.json` (indirilir)
- Modify: `packages/core/src/index.ts`
- Test: `packages/core/tests/sarif.test.ts`

**Interfaces:**
- Consumes: `ScanReport` (Task 4), `Finding`, `Severity`, `Confidence` (Task 1)
- Produces: `toSarif(report): string`, `sarifLevelFor(severity): 'error' | 'warning' | 'note'`

- [ ] **Step 1: SARIF şemasını fixture olarak indir**

```bash
mkdir -p packages/core/tests/fixtures
curl -fsSL -o packages/core/tests/fixtures/sarif-2.1.0.schema.json \
  https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json
```

İndirme başarısız olursa şema OASIS SARIF spec deposundan (`oasis-tcs/sarif-spec`, `sarif-2.1/schema/`) elle alınır. Dosya repoya commit edilir — testin ağ erişimine bağlı olmaması gerekir.

- [ ] **Step 2: Başarısız test yaz**

`packages/core/tests/sarif.test.ts`:

```ts
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import Ajv from 'ajv';
import { describe, expect, it } from 'vitest';
import { sarifLevelFor, toSarif } from '../src/report/sarif.js';
import { countBySeverity, type ScanReport } from '../src/report/types.js';
import type { Finding } from '../src/types.js';

const schema = JSON.parse(
  readFileSync(fileURLToPath(new URL('./fixtures/sarif-2.1.0.schema.json', import.meta.url)), 'utf8'),
);

function finding(over: Partial<Finding> = {}): Finding {
  return {
    ruleId: 'secret/hardcoded-api-key',
    title: 'Kaynakta gömülü API anahtarı',
    severity: 'critical',
    confidence: 'certain',
    evidence: [{ file: 'src/a.ts', line: 3, column: 11, excerpt: "const k = 'sk_live_51***'" }],
    cwe: ['CWE-798'],
    asvs: ['V6.4.1'],
    knowledgeId: 'doctrine/secrets-management',
    remediationHint: 'Anahtarı ortam değişkenine taşıyın.',
    scope: 'shared',
    ...over,
  };
}

function report(findings: Finding[]): ScanReport {
  return {
    scanId: 'scan_test',
    tool: { name: 'saglitzsecure', version: '0.1.0' },
    startedAt: '2026-08-14T12:00:00.000Z',
    root: '/tmp/project',
    project: { root: '/tmp/project', kinds: ['web'], framework: [] },
    findings,
    counts: countBySeverity(findings),
    coverage: { scannedFileCount: 3, skipped: [], rulesNotRun: [], notes: ['not'] },
  };
}

describe('sarifLevelFor', () => {
  it('maps severities onto SARIF levels', () => {
    expect(sarifLevelFor('critical')).toBe('error');
    expect(sarifLevelFor('high')).toBe('error');
    expect(sarifLevelFor('medium')).toBe('warning');
    expect(sarifLevelFor('low')).toBe('note');
    expect(sarifLevelFor('info')).toBe('note');
  });
});

describe('toSarif', () => {
  it('validates against the official SARIF 2.1.0 schema', () => {
    const ajv = new Ajv({ strict: false, allErrors: true });
    const validate = ajv.compile(schema);
    const doc = JSON.parse(toSarif(report([finding()])));
    const ok = validate(doc);
    if (!ok) console.error(validate.errors);
    expect(ok).toBe(true);
  });

  it('validates when there are no findings', () => {
    const ajv = new Ajv({ strict: false, allErrors: true });
    const validate = ajv.compile(schema);
    expect(validate(JSON.parse(toSarif(report([]))))).toBe(true);
  });

  it('emits one rule descriptor per distinct ruleId, not per finding', () => {
    const doc = JSON.parse(toSarif(report([finding(), finding({ severity: 'high' })])));
    expect(doc.runs[0].tool.driver.rules).toHaveLength(1);
    expect(doc.runs[0].results).toHaveLength(2);
  });

  it('carries CWE tags and the confidence as a property', () => {
    const doc = JSON.parse(toSarif(report([finding()])));
    expect(doc.runs[0].tool.driver.rules[0].properties.tags).toContain('CWE-798');
    expect(doc.runs[0].results[0].properties.confidence).toBe('certain');
  });

  it('uses relative artifact URIs so the report is machine independent', () => {
    const doc = JSON.parse(toSarif(report([finding()])));
    const loc = doc.runs[0].results[0].locations[0].physicalLocation;
    expect(loc.artifactLocation.uri).toBe('src/a.ts');
    expect(loc.region.startLine).toBe(3);
  });

  it('records the coverage notes so they survive the machine-readable format', () => {
    const doc = JSON.parse(toSarif(report([])));
    expect(doc.runs[0].properties.coverage.notes).toContain('not');
  });
});
```

- [ ] **Step 3: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/core/tests/sarif.test.ts`
Expected: FAIL — `Failed to resolve import "../src/report/sarif.js"`

- [ ] **Step 4: `packages/core/src/report/sarif.ts` yaz**

```ts
import type { Finding, Severity } from '../types.js';
import type { ScanReport } from './types.js';

export function sarifLevelFor(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function ruleDescriptor(f: Finding): Record<string, unknown> {
  return {
    id: f.ruleId,
    name: f.ruleId.replace(/[^A-Za-z0-9]/g, ''),
    shortDescription: { text: f.title },
    fullDescription: { text: f.remediationHint },
    defaultConfiguration: { level: sarifLevelFor(f.severity) },
    properties: {
      // SARIF taksonomi alanları tüketiciye göre değişir; CWE'yi hem etiket
      // hem ayrı alan olarak yazmak GitHub Code Scanning ve Azure DevOps'un
      // ikisinde de görünür olmasını sağlar.
      tags: [...f.cwe, ...f.asvs.map((a) => `ASVS-${a}`), f.scope],
      cwe: f.cwe,
      asvs: f.asvs,
      knowledgeId: f.knowledgeId,
      'security-severity': securitySeverity(f.severity),
    },
  };
}

function securitySeverity(severity: Severity): string {
  switch (severity) {
    case 'critical': return '9.5';
    case 'high': return '7.5';
    case 'medium': return '5.0';
    case 'low': return '3.0';
    case 'info': return '1.0';
  }
}

export function toSarif(report: ScanReport): string {
  const seen = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    if (!seen.has(f.ruleId)) seen.set(f.ruleId, ruleDescriptor(f));
  }
  const rules = [...seen.values()];
  const ruleIndex = new Map([...seen.keys()].map((id, i) => [id, i]));

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    ruleIndex: ruleIndex.get(f.ruleId) ?? 0,
    level: sarifLevelFor(f.severity),
    message: { text: `${f.title} — ${f.remediationHint}` },
    locations: f.evidence.map((e) => ({
      physicalLocation: {
        artifactLocation: { uri: e.file },
        region: {
          startLine: e.line,
          ...(e.column === undefined ? {} : { startColumn: e.column }),
          snippet: { text: e.excerpt },
        },
      },
    })),
    properties: {
      confidence: f.confidence,
      severity: f.severity,
      ...(f.limitations === undefined ? {} : { limitations: f.limitations }),
    },
  }));

  const doc = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: report.tool.name,
            version: report.tool.version,
            informationUri: 'https://github.com/HalidSaglam/saglitzsecure',
            rules,
          },
        },
        results,
        properties: {
          scanId: report.scanId,
          // Kapsama beyanı makine okunur formatta da kaybolmamalıdır: SARIF'i
          // tüketen bir CI panosu da neyin denetlenmediğini görebilmelidir.
          coverage: report.coverage,
        },
      },
    ],
  };

  return `${JSON.stringify(doc, null, 2)}\n`;
}
```

- [ ] **Step 5: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/core/tests/sarif.test.ts`
Expected: PASS (7 test)

Şema doğrulaması başarısız olursa en olası iki sebep: `results[].locations[].physicalLocation.region.startLine` sıfır veya negatif (SARIF 1-tabanlı ister), ya da `ruleIndex` `rules` dizisinin sınırları dışında.

- [ ] **Step 6: `index.ts`'e dışa aktarım ekle**

`packages/core/src/index.ts` dosyasına ekle:

```ts
export { toSarif, sarifLevelFor } from './report/sarif.js';
```

- [ ] **Step 7: Commit**

```bash
git add packages/core/src/report/sarif.ts packages/core/src/index.ts \
  packages/core/tests/sarif.test.ts packages/core/tests/fixtures/sarif-2.1.0.schema.json
git commit -m "feat(core): SARIF 2.1.0 report output validated against the official schema"
```

---

## Task 6: Metin yardımcıları, kanıt çıpası ve sır kuralları (1–4)

**Files:**
- Create: `packages/core/src/text.ts`, `packages/core/src/anchor.ts`, `packages/core/src/rules/secrets.ts`
- Modify: `packages/core/src/index.ts`
- Test: `packages/core/tests/text.test.ts`, `packages/core/tests/rules-secrets.test.ts`

**Interfaces:**
- Consumes: `Rule`, `RuleContext`, `runRules` (Task 2), `maskSecrets` (Task 1), `parseGitignore`, `isIgnored` (Task 3)
- Produces: `lineNumberAt(source, index): number`, `lineTextAt(source, line): string`, `evidenceAt(file, source, index, note?): Evidence`, `configAnchor(files, note): Evidence`, `secretRules: Rule[]`

- [ ] **Step 1: `text.ts` için başarısız test yaz**

`packages/core/tests/text.test.ts`:

```ts
import { describe, expect, it } from 'vitest';
import { evidenceAt, lineNumberAt, lineTextAt } from '../src/text.js';

const src = 'const a = 1;\nconst k = "sk_live_51ABCDEFGHIJ";\nconst b = 2;\n';

describe('lineNumberAt', () => {
  it('is 1-based', () => {
    expect(lineNumberAt(src, 0)).toBe(1);
  });

  it('finds the line of an offset on a later line', () => {
    expect(lineNumberAt(src, src.indexOf('sk_live'))).toBe(2);
  });

  it('handles an offset on the last line', () => {
    expect(lineNumberAt(src, src.indexOf('const b'))).toBe(3);
  });
});

describe('lineTextAt', () => {
  it('returns the full text of a 1-based line', () => {
    expect(lineTextAt(src, 2)).toBe('const k = "sk_live_51ABCDEFGHIJ";');
  });

  it('returns an empty string for an out-of-range line', () => {
    expect(lineTextAt(src, 99)).toBe('');
  });
});

describe('evidenceAt', () => {
  it('masks the excerpt it captures', () => {
    const e = evidenceAt('a.ts', src, src.indexOf('sk_live'));
    expect(e.line).toBe(2);
    expect(e.excerpt).not.toContain('ABCDEFGHIJ');
    expect(e.excerpt).toContain('***');
  });

  it('trims a very long line so a minified bundle cannot flood the report', () => {
    const long = `const x = "${'a'.repeat(1000)}";`;
    const e = evidenceAt('a.js', long, 5);
    expect(e.excerpt.length).toBeLessThanOrEqual(203);
    expect(e.excerpt).toContain('…');
  });
});
```

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/core/tests/text.test.ts`
Expected: FAIL — `Failed to resolve import "../src/text.js"`

- [ ] **Step 3: `packages/core/src/text.ts` yaz**

```ts
import { maskSecrets } from './mask.js';
import type { Evidence } from './types.js';

const MAX_EXCERPT = 200;

export function lineNumberAt(source: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < source.length; i += 1) {
    if (source.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

export function lineTextAt(source: string, line: number): string {
  return source.split('\n')[line - 1] ?? '';
}

/**
 * Kanıt üretmenin tek yolu. Maskeleme ve uzunluk kırpma burada yapılır,
 * her kuralda ayrı ayrı değil — bir kuralın maskelemeyi unutması, sırrın
 * rapora düşmesi demektir (spec §5.2).
 */
export function evidenceAt(
  file: string,
  source: string,
  index: number,
  note?: string,
  redact?: string,
): Evidence {
  const line = lineNumberAt(source, index);
  const raw = lineTextAt(source, line);

  // `maskSecrets` yalnızca tanınan sağlayıcı biçimlerini maskeler. Ad-tabanlı
  // tespitin yakaladığı değerler tanım gereği o biçimlere uymaz — kural, sırrın
  // tam metnini bildiği için burada veriyor. Verilmezse rapor sırrın ikinci
  // kopyası olur (spec §5.2).
  //
  // Sağlayıcı biçimindeki anahtarlarda `redact` KULLANILMAZ: orada `maskSecrets`
  // okunabilir bir önek bırakır ve kullanıcı hangi anahtardan söz edildiğini
  // anlar. Biçimsiz bir değerde ise gösterilecek bir kimlik yoktur; tamamı gider.
  const redacted =
    redact !== undefined && redact.length > 0 ? raw.split(redact).join('***') : raw;

  const masked = maskSecrets(redacted).trim();
  const excerpt = masked.length > MAX_EXCERPT ? `${masked.slice(0, MAX_EXCERPT)}…` : masked;

  const evidence: Evidence = { file, line, excerpt };
  if (note !== undefined) evidence.note = note;
  return evidence;
}
```

- [ ] **Step 4: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/core/tests/text.test.ts`
Expected: PASS (7 test)

- [ ] **Step 5: `packages/core/src/anchor.ts` yaz**

```ts
import type { Evidence, ScannedFile } from './types.js';
import { evidenceAt } from './text.js';

/**
 * "Eksik yapılandırma" bulgularının kanıt sorunu: eksik olan şeyin bir satırı
 * yoktur. Çözüm, o yapılandırmanın *bulunması gereken* dosyayı göstermektir —
 * kullanıcı böylece nereye bakacağını bilir.
 */
const ANCHOR_PREFERENCE = [
  'next.config.ts', 'next.config.mjs', 'next.config.js', 'next.config.cjs',
  'vercel.json', 'middleware.ts', 'proxy.ts', 'middleware.js', '_headers',
  'netlify.toml', 'package.json',
];

export function configAnchor(files: readonly ScannedFile[], note: string): Evidence {
  for (const name of ANCHOR_PREFERENCE) {
    const file = files.find((f) => f.path === name || f.path.endsWith(`/${name}`));
    if (file !== undefined) return evidenceAt(file.path, file.source, 0, note);
  }
  return {
    file: '.',
    line: 1,
    excerpt: '',
    note: `${note} (Yapılandırma içerebilecek bir dosya bulunamadı.)`,
  };
}
```

- [ ] **Step 6: Sır kuralları için başarısız test yaz**

`packages/core/tests/rules-secrets.test.ts`:

```ts
import { describe, expect, it } from 'vitest';
import { runRules } from '../src/registry.js';
import { secretRules } from '../src/rules/secrets.js';
import type { ProjectProfile, ScannedFile } from '../src/types.js';

const project: ProjectProfile = { root: '/r', kinds: ['web'], framework: [] };

function run(files: ScannedFile[], ruleId?: string) {
  const rules = ruleId === undefined ? secretRules : secretRules.filter((r) => r.id === ruleId);
  return runRules(rules, { files, project }, new Set(['text'])).findings;
}

describe('secret/hardcoded-api-key', () => {
  it('flags a Stripe live key in source', () => {
    const f = run([{ path: 'src/pay.ts', source: "const k = 'sk_live_51HABCDEFGHIJKLMN';" }],
      'secret/hardcoded-api-key');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('critical');
    expect(f[0]!.confidence).toBe('certain');
    expect(f[0]!.evidence[0].excerpt).not.toContain('GHIJKLMN');
  });

  it('flags a long literal assigned to a secret-named variable', () => {
    const f = run([{ path: 'src/a.ts', source: 'const CLIENT_SECRET = "8f2c1a9be40d77b3c5";' }],
      'secret/hardcoded-api-key');
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('firm');
  });

  // ── negatif fixture'lar: false positive'e karşı tek gerçek savunma ──
  it('does not flag a value read from the environment', () => {
    expect(run([{ path: 'src/a.ts', source: 'const CLIENT_SECRET = process.env.CLIENT_SECRET;' }],
      'secret/hardcoded-api-key')).toHaveLength(0);
  });

  it('does not flag the AWS documentation example key', () => {
    expect(run([{ path: 'docs/a.ts', source: "const id = 'AKIAIOSFODNN7EXAMPLE';" }],
      'secret/hardcoded-api-key')).toHaveLength(0);
  });

  it('does not flag an obvious placeholder', () => {
    expect(run([{ path: '.env.example', source: 'API_SECRET=your_secret_here' }],
      'secret/hardcoded-api-key')).toHaveLength(0);
  });

  it('does not flag a short value or a URL', () => {
    expect(run([{ path: 'src/a.ts', source: 'const API_KEY_NAME = "stripe";' }],
      'secret/hardcoded-api-key')).toHaveLength(0);
    expect(run([{ path: 'src/a.ts', source: 'const TOKEN_URL = "https://auth.example.com/token";' }],
      'secret/hardcoded-api-key')).toHaveLength(0);
  });
});

describe('secret/private-key-file-in-repo', () => {
  it('flags a PEM private key block', () => {
    const f = run([{ path: 'certs/key.pem', source: '-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----' }],
      'secret/private-key-file-in-repo');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('critical');
  });

  it('does not flag a public certificate', () => {
    expect(run([{ path: 'certs/cert.pem', source: '-----BEGIN CERTIFICATE-----\nMIIE\n-----END CERTIFICATE-----' }],
      'secret/private-key-file-in-repo')).toHaveLength(0);
  });

  it('does not flag a public key', () => {
    expect(run([{ path: 'certs/id.pub', source: 'ssh-rsa AAAAB3NzaC1yc2E user@host' }],
      'secret/private-key-file-in-repo')).toHaveLength(0);
  });
});

describe('secret/env-file-not-ignored', () => {
  it('flags a .env file that .gitignore does not cover', () => {
    const f = run([
      { path: '.gitignore', source: 'node_modules/\n' },
      { path: '.env', source: 'DB_PASSWORD=hunter2hunter2\n' },
    ], 'secret/env-file-not-ignored');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('critical');
  });

  it('does not flag a .env file that is ignored', () => {
    expect(run([
      { path: '.gitignore', source: '.env\n.env.*\n' },
      { path: '.env', source: 'DB_PASSWORD=hunter2hunter2\n' },
    ], 'secret/env-file-not-ignored')).toHaveLength(0);
  });

  it('does not flag .env.example, which is meant to be committed', () => {
    expect(run([
      { path: '.gitignore', source: 'node_modules/\n' },
      { path: '.env.example', source: 'DB_PASSWORD=\n' },
    ], 'secret/env-file-not-ignored')).toHaveLength(0);
  });

  it('flags the .env file when there is no .gitignore at all', () => {
    expect(run([{ path: '.env', source: 'A=b\n' }], 'secret/env-file-not-ignored')).toHaveLength(1);
  });
});

describe('secret/public-prefix-leak', () => {
  it('flags a secret name behind a public build prefix', () => {
    const f = run([{ path: '.env.local', source: 'NEXT_PUBLIC_STRIPE_SECRET_KEY=sk_live_51ABCDEFGHIJ\n' }],
      'secret/public-prefix-leak');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('critical');
  });

  it('flags VITE_ and EXPO_PUBLIC_ prefixes too', () => {
    expect(run([{ path: '.env', source: 'VITE_API_PRIVATE_KEY=abc\n' }],
      'secret/public-prefix-leak')).toHaveLength(1);
    expect(run([{ path: '.env', source: 'EXPO_PUBLIC_ACCESS_TOKEN=abc\n' }],
      'secret/public-prefix-leak')).toHaveLength(1);
  });

  it('does not flag a publishable key, which is public by design', () => {
    expect(run([{ path: '.env', source: 'NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_live_51ABCDEFGHIJ\n' }],
      'secret/public-prefix-leak')).toHaveLength(0);
  });

  it('does not flag an asymmetric public key or a Supabase anon key', () => {
    expect(run([{ path: '.env', source: 'NEXT_PUBLIC_VAPID_PUBLIC_KEY=abc\n' }],
      'secret/public-prefix-leak')).toHaveLength(0);
    expect(run([{ path: '.env', source: 'NEXT_PUBLIC_SUPABASE_ANON_KEY=abc\n' }],
      'secret/public-prefix-leak')).toHaveLength(0);
  });

  it('does not flag a non-public variable holding a secret', () => {
    expect(run([{ path: '.env', source: 'STRIPE_SECRET_KEY=sk_live_51ABCDEFGHIJ\n' }],
      'secret/public-prefix-leak')).toHaveLength(0);
  });
});

describe('every secret rule', () => {
  it('declares a knowledge id, a CWE and an ASVS item', () => {
    for (const rule of secretRules) {
      expect(rule.knowledgeId).toMatch(/\S/);
      expect(rule.cwe.length).toBeGreaterThan(0);
      expect(rule.asvs.length).toBeGreaterThan(0);
    }
  });
});
```

- [ ] **Step 7: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/core/tests/rules-secrets.test.ts`
Expected: FAIL — `Failed to resolve import "../src/rules/secrets.js"`

- [ ] **Step 8: `packages/core/src/rules/secrets.ts` yaz**

```ts
import { isIgnored, parseGitignore } from '../discovery.js';
import type { Rule, RuleContext } from '../registry.js';
import { evidenceAt, lineNumberAt, lineTextAt } from '../text.js';
import type { ScannedFile } from '../types.js';

const KNOWN_TOKENS: readonly RegExp[] = [
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}/g,
  /\bghp_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z\-_]{20,}/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}/g,
];

/**
 * Dokümantasyon örnekleri gerçek sır değildir. AWS'in `AKIAIOSFODNN7EXAMPLE`
 * anahtarı her AWS eğitiminde geçer; onu bildirmek raporun ilk cümlesini
 * yanlış yapar ve geri kalanını okunmaz kılar.
 */
const DOC_EXAMPLE = /EXAMPLE|SAMPLE|XXXXXX|000000/i;

const PLACEHOLDER =
  /^(?:your[_-]?|my[_-]?|the[_-]?|change[_-]?me|replace[_-]?me|todo|tbd|xxx+|\.{3}|<.*>|\$\{)/i;

const SECRET_NAME =
  /\b([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:SECRET|PRIVATE_KEY|API_KEY|ACCESS_KEY|AUTH_TOKEN|PASSWORD|PASSWD|CREDENTIALS)|(?:SECRET|PRIVATE_KEY|API_KEY|ACCESS_KEY|AUTH_TOKEN|PASSWORD)(?:_[A-Z0-9]+)*)\b/;

const ASSIGNMENT = /\b([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*(['"`])([^'"`\n]{16,})\2/g;
const ENV_ASSIGNMENT = /^([A-Z][A-Z0-9_]*)=(.*)$/;

function looksLikeUrl(value: string): boolean {
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(value);
}

function isRealSecretValue(value: string): boolean {
  if (value.length < 16) return false;
  if (PLACEHOLDER.test(value)) return false;
  if (DOC_EXAMPLE.test(value)) return false;
  if (looksLikeUrl(value)) return false;
  if (/^process\.env\./.test(value)) return false;
  // Tek karakter sınıfından oluşan bir değer (yalnızca harf ve boşluk) bir
  // anahtar değil, bir cümledir.
  if (/^[A-Za-z ]+$/.test(value)) return false;
  return true;
}

const hardcodedApiKey: Rule = {
  id: 'secret/hardcoded-api-key',
  title: 'Kaynakta gömülü API anahtarı',
  scope: 'shared',
  requires: ['text'],
  knowledgeId: 'doctrine/secrets-management',
  cwe: ['CWE-798'],
  asvs: ['V6.4.1'],
  run(ctx: RuleContext) {
    for (const file of ctx.files) {
      const reported = new Set<number>();

      for (const pattern of KNOWN_TOKENS) {
        pattern.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = pattern.exec(file.source)) !== null) {
          if (DOC_EXAMPLE.test(match[0])) continue;
          const line = lineNumberAt(file.source, match.index);
          if (reported.has(line)) continue;
          reported.add(line);
          ctx.report({
            ruleId: hardcodedApiKey.id,
            title: hardcodedApiKey.title,
            severity: 'critical',
            confidence: 'certain',
            evidence: [evidenceAt(file.path, file.source, match.index,
              'Bu değer tanınan bir sağlayıcı anahtarı biçimindedir.')],
            cwe: hardcodedApiKey.cwe,
            asvs: hardcodedApiKey.asvs,
            knowledgeId: hardcodedApiKey.knowledgeId,
            remediationHint:
              'Anahtarı kaynaktan çıkarın, sağlayıcı panelinden iptal edip yenisini üretin, ' +
              'yeni değeri yalnızca sunucu tarafında okunan bir ortam değişkeninde tutun. ' +
              'Anahtar git geçmişine girdiyse geçmişten de temizlenmelidir.',
            scope: 'shared',
          });
        }
      }

      ASSIGNMENT.lastIndex = 0;
      let assign: RegExpExecArray | null;
      while ((assign = ASSIGNMENT.exec(file.source)) !== null) {
        const [, name = '', , value = ''] = assign;
        if (!SECRET_NAME.test(name)) continue;
        if (!isRealSecretValue(value)) continue;
        const line = lineNumberAt(file.source, assign.index);
        if (reported.has(line)) continue;
        reported.add(line);
        ctx.report({
          ruleId: hardcodedApiKey.id,
          title: hardcodedApiKey.title,
          severity: 'critical',
          confidence: 'firm',
          evidence: [evidenceAt(file.path, file.source, assign.index,
            `\`${name}\` adı bir sır taşıdığını, değer ise sabit yazıldığını gösteriyor.`)],
          cwe: hardcodedApiKey.cwe,
          asvs: hardcodedApiKey.asvs,
          knowledgeId: hardcodedApiKey.knowledgeId,
          remediationHint:
            'Değeri ortam değişkenine taşıyın ve yalnızca sunucu tarafında okuyun. ' +
            'Değer gerçekten bir sır değilse adını sır çağrıştırmayacak şekilde değiştirin.',
          scope: 'shared',
          limitations: [
            'Bu bulgu değişken adına ve değerin biçimine dayanır; değerin gerçekten bir sır olup olmadığı doğrulanamaz.',
          ],
        });
      }

      // .env dosyalarındaki `AD=değer` biçimi yukarıdaki ASSIGNMENT desenine
      // uymaz (tırnak yoktur), bu yüzden ayrıca taranır.
      if (!file.path.split('/').pop()!.startsWith('.env')) continue;
      if (isExampleEnv(file.path)) continue;
      file.source.split('\n').forEach((raw, index) => {
        const match = ENV_ASSIGNMENT.exec(raw.trim());
        if (match === null) return;
        const [, name = '', value = ''] = match;
        if (!SECRET_NAME.test(name)) return;
        if (!isRealSecretValue(value.trim())) return;
        const line = index + 1;
        if (reported.has(line)) return;
        reported.add(line);
        ctx.report({
          ruleId: hardcodedApiKey.id,
          title: hardcodedApiKey.title,
          severity: 'critical',
          confidence: 'firm',
          evidence: [evidenceAt(file.path, file.source,
            file.source.indexOf(raw), 'Ortam dosyasında sabit yazılmış sır değeri.')],
          cwe: hardcodedApiKey.cwe,
          asvs: hardcodedApiKey.asvs,
          knowledgeId: hardcodedApiKey.knowledgeId,
          remediationHint:
            'Bu dosya depoya girmemelidir. `.gitignore` ile dışlayın, değeri iptal edip ' +
            'yenileyin ve dağıtım ortamının sır yönetimine taşıyın.',
          scope: 'shared',
        });
      });
    }
  },
};

function isExampleEnv(path: string): boolean {
  const base = path.split('/').pop() ?? '';
  return /^\.env\.(example|sample|template|dist)$/.test(base) || base === '.env.example';
}

const PRIVATE_KEY_BLOCK = /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/;
const PRIVATE_KEY_EXTENSION = /\.(?:pem|p12|pfx|key|jks|keystore)$/i;

const privateKeyFile: Rule = {
  id: 'secret/private-key-file-in-repo',
  title: 'Depoda özel anahtar dosyası',
  scope: 'shared',
  requires: ['text'],
  knowledgeId: 'doctrine/secrets-management',
  cwe: ['CWE-312', 'CWE-798'],
  asvs: ['V6.4.1'],
  run(ctx: RuleContext) {
    for (const file of ctx.files) {
      const blockAt = file.source.search(PRIVATE_KEY_BLOCK);
      const byExtension = PRIVATE_KEY_EXTENSION.test(file.path) && blockAt >= 0;
      if (blockAt < 0 && !byExtension) continue;

      ctx.report({
        ruleId: privateKeyFile.id,
        title: privateKeyFile.title,
        severity: 'critical',
        confidence: 'certain',
        evidence: [evidenceAt(file.path, file.source, Math.max(blockAt, 0),
          'Özel anahtar başlığı bu dosyada bulundu.')],
        cwe: privateKeyFile.cwe,
        asvs: privateKeyFile.asvs,
        knowledgeId: privateKeyFile.knowledgeId,
        remediationHint:
          'Anahtarı depodan çıkarın, geçersiz kılın ve yenisini üretin. Yeni anahtarı bir sır ' +
          'yöneticisinde (Vault, 1Password, platform sır deposu) tutun ve `.gitignore` ile dışlayın. ' +
          'Anahtar git geçmişinde kaldıysa geçmiş de temizlenmelidir.',
        scope: 'shared',
      });
    }
  },
};

const envFileNotIgnored: Rule = {
  id: 'secret/env-file-not-ignored',
  title: 'Ortam dosyası sürüm denetiminden dışlanmamış',
  scope: 'shared',
  requires: ['text'],
  knowledgeId: 'doctrine/secrets-management',
  cwe: ['CWE-538'],
  asvs: ['V6.4.1'],
  run(ctx: RuleContext) {
    const gitignore = ctx.files.find((f) => f.path === '.gitignore');
    const rules = gitignore === undefined ? [] : parseGitignore(gitignore.source);

    for (const file of ctx.files) {
      const base = file.path.split('/').pop() ?? '';
      if (!base.startsWith('.env')) continue;
      if (isExampleEnv(file.path)) continue;
      if (isIgnored(file.path, false, rules)) continue;

      ctx.report({
        ruleId: envFileNotIgnored.id,
        title: envFileNotIgnored.title,
        severity: 'critical',
        confidence: 'certain',
        evidence: [evidenceAt(file.path, file.source, 0,
          gitignore === undefined
            ? 'Depoda `.gitignore` bulunamadı.'
            : '`.gitignore` bu dosyayı dışlamıyor.')],
        cwe: envFileNotIgnored.cwe,
        asvs: envFileNotIgnored.asvs,
        knowledgeId: envFileNotIgnored.knowledgeId,
        remediationHint:
          '`.gitignore` dosyasına `.env` ve `.env.*` satırlarını ekleyin (`!.env.example` ile ' +
          'örnek dosyayı hariç tutun). Dosya zaten commit edildiyse içindeki her değeri iptal ' +
          'edip yenileyin — dışlamak, geçmişe girmiş bir sırrı geri almaz.',
        scope: 'shared',
      });
    }
  },
};

const PUBLIC_PREFIX = /^(NEXT_PUBLIC_|VITE_|PUBLIC_|REACT_APP_|EXPO_PUBLIC_|GATSBY_)/;

const DANGEROUS_SEGMENT =
  /(?:^|_)(SECRET|PRIVATE|PASSWORD|PASSWD|CREDENTIALS|API_KEY|ACCESS_KEY|ACCESS_TOKEN|AUTH_TOKEN|SERVICE_ROLE)(?:_|$)/;

/**
 * Açıkça yayımlanmak üzere tasarlanmış anahtarlar. `PUBLIC_KEY` bir asimetrik
 * çiftin yayımlanan yarısıdır; `PUBLISHABLE_KEY` Stripe'ın istemci anahtarıdır;
 * `ANON_KEY` Supabase'in RLS arkasında çalışan istemci anahtarıdır. Bunları
 * bildirmek, doğru yapılmış işi hata gibi göstermektir.
 */
const INTENTIONALLY_PUBLIC = /(?:^|_)(PUBLIC_KEY|PUBLISHABLE_KEY|ANON_KEY|CLIENT_ID)(?:_|$)/;

const publicPrefixLeak: Rule = {
  id: 'secret/public-prefix-leak',
  title: 'Sır, istemciye gönderilen bir ortam değişkeninde',
  scope: 'web',
  requires: ['text'],
  knowledgeId: 'doctrine/secrets-management',
  cwe: ['CWE-200'],
  asvs: ['V6.4.1'],
  run(ctx: RuleContext) {
    const NAME = /\b([A-Z][A-Z0-9_]{3,})\b/g;
    for (const file of ctx.files) {
      NAME.lastIndex = 0;
      const reported = new Set<string>();
      let match: RegExpExecArray | null;
      while ((match = NAME.exec(file.source)) !== null) {
        const name = match[1]!;
        if (!PUBLIC_PREFIX.test(name)) continue;
        const rest = name.replace(PUBLIC_PREFIX, '');
        if (INTENTIONALLY_PUBLIC.test(rest)) continue;
        if (!DANGEROUS_SEGMENT.test(rest)) continue;
        if (reported.has(name)) continue;
        reported.add(name);

        ctx.report({
          ruleId: publicPrefixLeak.id,
          title: publicPrefixLeak.title,
          severity: 'critical',
          confidence: 'certain',
          evidence: [evidenceAt(file.path, file.source, match.index,
            `\`${name}\` derleme sırasında istemci paketine gömülür ve herkes tarafından okunabilir.`)],
          cwe: publicPrefixLeak.cwe,
          asvs: publicPrefixLeak.asvs,
          knowledgeId: publicPrefixLeak.knowledgeId,
          remediationHint:
            'Genel önekini kaldırın ve değeri yalnızca sunucu tarafında okuyun. İstemcinin bu ' +
            'yeteneğe ihtiyacı varsa, sırrı taşımak yerine sunucuda bir uç nokta açıp yetkilendirin. ' +
            'Değer daha önce yayına çıktıysa iptal edilip yenilenmelidir.',
          scope: 'web',
        });
      }
    }
  },
};

export const secretRules: Rule[] = [
  hardcodedApiKey,
  privateKeyFile,
  envFileNotIgnored,
  publicPrefixLeak,
];
```

- [ ] **Step 9: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/core/tests/rules-secrets.test.ts`
Expected: PASS (17 test)

- [ ] **Step 10: `index.ts`'e dışa aktarım ekle**

`packages/core/src/index.ts` dosyasına ekle:

```ts
export * from './text.js';
export { configAnchor } from './anchor.js';
export { secretRules } from './rules/secrets.js';
```

- [ ] **Step 11: Commit**

```bash
git add packages/core/src/text.ts packages/core/src/anchor.ts packages/core/src/rules \
  packages/core/src/index.ts packages/core/tests/text.test.ts packages/core/tests/rules-secrets.test.ts
git commit -m "feat(core): secret detection rules with masked evidence and placeholder guards"
```

---

## Task 7: Güvenlik header'ı çıkarımı ve CSP ayrıştırma

**Files:**
- Create: `packages/core/src/headers.ts`
- Modify: `packages/core/src/index.ts`
- Test: `packages/core/tests/headers.test.ts`

**Interfaces:**
- Consumes: `ScannedFile` (Task 1), `lineNumberAt` (Task 6)
- Produces: `HEADER_NAMES`, `HeaderName`, `HeaderHit`, `extractHeaders(files): Map<HeaderName, HeaderHit>`, `parseCsp(value): Map<string, string[]>`, `effectiveDirective(csp, name): string[] | undefined`

- [ ] **Step 1: Başarısız test yaz**

`packages/core/tests/headers.test.ts`:

```ts
import { describe, expect, it } from 'vitest';
import { effectiveDirective, extractHeaders, parseCsp } from '../src/headers.js';
import type { ScannedFile } from '../src/types.js';

describe('parseCsp', () => {
  it('splits directives and their sources', () => {
    const csp = parseCsp("default-src 'self'; script-src 'self' 'unsafe-inline' cdn.example.com");
    expect(csp.get('default-src')).toEqual(["'self'"]);
    expect(csp.get('script-src')).toEqual(["'self'", "'unsafe-inline'", 'cdn.example.com']);
  });

  it('handles a directive with no sources', () => {
    expect(parseCsp('upgrade-insecure-requests').get('upgrade-insecure-requests')).toEqual([]);
  });

  it('lowercases directive names and tolerates extra whitespace', () => {
    expect(parseCsp("  Script-SRC   'self'  ;  ").get('script-src')).toEqual(["'self'"]);
  });
});

describe('effectiveDirective', () => {
  it('falls back to default-src when the directive is absent', () => {
    const csp = parseCsp("default-src 'self'");
    expect(effectiveDirective(csp, 'script-src')).toEqual(["'self'"]);
  });

  it('prefers the explicit directive over default-src', () => {
    const csp = parseCsp("default-src 'none'; script-src 'self'");
    expect(effectiveDirective(csp, 'script-src')).toEqual(["'self'"]);
  });

  it('returns undefined when neither is present', () => {
    expect(effectiveDirective(parseCsp("img-src 'self'"), 'script-src')).toBeUndefined();
  });
});

function files(list: Array<[string, string]>): ScannedFile[] {
  return list.map(([path, source]) => ({ path, source }));
}

describe('extractHeaders', () => {
  it('reads the Next.js headers() key/value shape', () => {
    const hits = extractHeaders(files([['next.config.js', `
      module.exports = {
        async headers() {
          return [{ source: '/(.*)', headers: [
            { key: 'Content-Security-Policy', value: "default-src 'self'" },
            { key: 'Strict-Transport-Security', value: 'max-age=63072000' },
          ]}];
        },
      };
    `]]));
    expect(hits.get('content-security-policy')?.value).toBe("default-src 'self'");
    expect(hits.get('strict-transport-security')?.value).toBe('max-age=63072000');
    expect(hits.get('content-security-policy')?.source).toBe('next-config');
  });

  it('reads the vercel.json key/value shape without parsing JSON', () => {
    const hits = extractHeaders(files([['vercel.json',
      '{"headers":[{"source":"/(.*)","headers":[{"key":"X-Content-Type-Options","value":"nosniff"}]}]}']]));
    expect(hits.get('x-content-type-options')?.value).toBe('nosniff');
    expect(hits.get('x-content-type-options')?.source).toBe('vercel-json');
  });

  it('reads middleware set/setHeader/header calls', () => {
    const hits = extractHeaders(files([['middleware.ts',
      `res.headers.set('Referrer-Policy', 'no-referrer');\nreply.header('X-Frame-Options', 'DENY');`]]));
    expect(hits.get('referrer-policy')?.value).toBe('no-referrer');
    expect(hits.get('x-frame-options')?.value).toBe('DENY');
  });

  it('reads a Netlify/Cloudflare _headers file', () => {
    const hits = extractHeaders(files([['_headers', '/*\n  X-Frame-Options: SAMEORIGIN\n']]));
    expect(hits.get('x-frame-options')?.value).toBe('SAMEORIGIN');
    expect(hits.get('x-frame-options')?.line).toBe(2);
  });

  it('records helmet as declaring headers whose values it cannot read', () => {
    const hits = extractHeaders(files([['server.ts', "import helmet from 'helmet';\napp.use(helmet());"]]));
    expect(hits.get('content-security-policy')?.source).toBe('helmet');
    expect(hits.get('content-security-policy')?.value).toBeUndefined();
    expect(hits.get('strict-transport-security')).toBeDefined();
  });

  // ── negatif fixture'lar ──
  it('does not treat Content-Security-Policy-Report-Only as the enforcing header', () => {
    const hits = extractHeaders(files([['next.config.js',
      `{ key: 'Content-Security-Policy-Report-Only', value: "default-src 'self'" }`]]));
    expect(hits.get('content-security-policy')).toBeUndefined();
  });

  it('does not pick up a header name that appears inside prose', () => {
    const hits = extractHeaders(files([['README.md',
      'We should add a Content-Security-Policy one day.']]));
    expect(hits.get('content-security-policy')).toBeUndefined();
  });

  it('prefers a hit that carries a value over one that does not', () => {
    const hits = extractHeaders(files([
      ['server.ts', 'app.use(helmet());'],
      ['next.config.js', `{ key: 'Content-Security-Policy', value: "default-src 'none'" }`],
    ]));
    expect(hits.get('content-security-policy')?.value).toBe("default-src 'none'");
  });
});
```

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/core/tests/headers.test.ts`
Expected: FAIL — `Failed to resolve import "../src/headers.js"`

- [ ] **Step 3: `packages/core/src/headers.ts` yaz**

```ts
import { lineNumberAt } from './text.js';
import type { ScannedFile } from './types.js';

export const HEADER_NAMES = [
  'content-security-policy',
  'strict-transport-security',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'permissions-policy',
] as const;

export type HeaderName = (typeof HEADER_NAMES)[number];

export type HeaderSource =
  | 'next-config' | 'vercel-json' | 'middleware' | 'headers-file' | 'netlify-toml' | 'helmet' | 'source';

export interface HeaderHit {
  name: HeaderName;
  /** Okunamayan değerler için tanımsız — helmet gibi kaynaklar header'ı beyan eder ama değerini vermez. */
  value?: string;
  file: string;
  line: number;
  source: HeaderSource;
}

export function parseCsp(value: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const part of value.split(';')) {
    const tokens = part.trim().split(/\s+/).filter((t) => t !== '');
    const name = tokens.shift();
    if (name === undefined) continue;
    out.set(name.toLowerCase(), tokens);
  }
  return out;
}

/** CSP'de bir yönerge yoksa `default-src` devreye girer; kural bunu bilmek zorundadır. */
export function effectiveDirective(
  csp: ReadonlyMap<string, string[]>,
  name: string,
): string[] | undefined {
  return csp.get(name) ?? csp.get('default-src');
}

function sourceOf(path: string): HeaderSource {
  const base = path.split('/').pop() ?? '';
  if (base.startsWith('next.config.')) return 'next-config';
  if (base === 'vercel.json') return 'vercel-json';
  if (base === '_headers') return 'headers-file';
  if (base === 'netlify.toml') return 'netlify-toml';
  if (/^(middleware|proxy)\.(ts|js|mjs)$/.test(base)) return 'middleware';
  return 'source';
}

/**
 * Bir header adının değerini, adın hemen ardındaki metinden okur. Dört biçim
 * kapsanır ve hepsi metin düzeyindedir — hiçbir yapılandırma dosyası
 * çalıştırılmaz (spec §6.1).
 */
const VALUE_PATTERNS: readonly RegExp[] = [
  /^["']?\s*,\s*["']?value["']?\s*:\s*(["'`])([\s\S]*?)\1/,   // { key: 'X', value: 'v' }
  /^["']?\s*,\s*(["'`])([\s\S]*?)\1\s*\)/,                     // .set('X', 'v')
  /^["']?\s*:\s*(["'`])([\s\S]*?)\1/,                          // 'X': 'v'
  /^["']?\s*=\s*(["'`])([\s\S]*?)\1/,                          // X = "v"   (toml)
  /^\s*:[ \t]*([^\r\n]+)/,                                      // X: v      (_headers)
];

const NAME_BOUNDARY = /[A-Za-z0-9-]/;

function readValue(after: string): string | undefined {
  for (const pattern of VALUE_PATTERNS) {
    const match = pattern.exec(after);
    if (match === null) continue;
    const captured = match[2] ?? match[1];
    if (captured === undefined) continue;
    const value = captured.trim();
    if (value !== '') return value;
  }
  return undefined;
}

const HELMET_CALL = /\bhelmet\s*\(/;

/** helmet'in varsayılan olarak yerleştirdiği header'lar. Değerleri okunamaz. */
const HELMET_DEFAULTS: readonly HeaderName[] = [
  'content-security-policy',
  'strict-transport-security',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
];

export function extractHeaders(files: readonly ScannedFile[]): Map<HeaderName, HeaderHit> {
  const hits = new Map<HeaderName, HeaderHit>();

  function record(hit: HeaderHit): void {
    const existing = hits.get(hit.name);
    // Değeri olan bir tespit, değeri olmayana tercih edilir: bir kuralın
    // CSP'yi denetleyebilmesi için değerini okuyabilmesi gerekir.
    if (existing === undefined || (existing.value === undefined && hit.value !== undefined)) {
      hits.set(hit.name, hit);
    }
  }

  for (const file of files) {
    // Markdown ve benzeri düzyazı dosyaları yapılandırma değildir; içlerinde
    // geçen header adı bir beyan değil, bir cümledir.
    if (/\.(md|mdx|txt)$/i.test(file.path)) continue;

    const lower = file.source.toLowerCase();
    const source = sourceOf(file.path);

    for (const name of HEADER_NAMES) {
      let from = 0;
      for (;;) {
        const index = lower.indexOf(name, from);
        if (index < 0) break;
        from = index + name.length;

        const before = file.source[index - 1];
        const after = file.source[index + name.length];
        if (before !== undefined && NAME_BOUNDARY.test(before)) continue;
        // `Content-Security-Policy-Report-Only` uygulayıcı header değildir.
        if (after !== undefined && NAME_BOUNDARY.test(after)) continue;

        const value = readValue(file.source.slice(index + name.length, index + name.length + 600));
        const hit: HeaderHit = {
          name,
          file: file.path,
          line: lineNumberAt(file.source, index),
          source,
        };
        if (value !== undefined) hit.value = value;
        record(hit);
      }
    }

    if (HELMET_CALL.test(file.source)) {
      const index = file.source.search(HELMET_CALL);
      for (const name of HELMET_DEFAULTS) {
        record({ name, file: file.path, line: lineNumberAt(file.source, index), source: 'helmet' });
      }
    }
  }

  return hits;
}
```

- [ ] **Step 4: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/core/tests/headers.test.ts`
Expected: PASS (12 test)

`_headers` testi başarısız olursa sebep desen sırasıdır: `X-Frame-Options: SAMEORIGIN` hem `^["']?\s*:\s*(["'`])` (tırnak gerektirir, eşleşmez) hem `^\s*:[ \t]*([^\r\n]+)` desenine bakar; ikincisi listede son sırada olmalıdır ki tırnaklı biçimler önce denensin.

- [ ] **Step 5: `index.ts`'e dışa aktarım ekle**

`packages/core/src/index.ts` dosyasına ekle:

```ts
export * from './headers.js';
```

- [ ] **Step 6: Commit**

```bash
git add packages/core/src/headers.ts packages/core/src/index.ts packages/core/tests/headers.test.ts
git commit -m "feat(core): security header extraction from config files and CSP parsing"
```

---

## Task 8: Header kuralları (5–9)

**Files:**
- Create: `packages/core/src/rules/headers.ts`
- Modify: `packages/core/src/index.ts`
- Test: `packages/core/tests/rules-headers.test.ts`

**Interfaces:**
- Consumes: `extractHeaders`, `parseCsp`, `effectiveDirective`, `HeaderHit` (Task 7), `configAnchor` (Task 6), `Rule` (Task 2)
- Produces: `headerRules: Rule[]`

- [ ] **Step 1: Başarısız test yaz**

`packages/core/tests/rules-headers.test.ts`:

```ts
import { describe, expect, it } from 'vitest';
import { runRules } from '../src/registry.js';
import { headerRules } from '../src/rules/headers.js';
import type { ProjectProfile, ScannedFile } from '../src/types.js';

const web: ProjectProfile = { root: '/r', kinds: ['web'], framework: ['next'] };
const apple: ProjectProfile = { root: '/r', kinds: ['apple'], framework: [] };

function run(files: ScannedFile[], ruleId: string, project = web) {
  return runRules(headerRules.filter((r) => r.id === ruleId), { files, project },
    new Set(['text'])).findings;
}

const pkg: ScannedFile = { path: 'package.json', source: '{"name":"app"}' };

function nextConfig(headers: string): ScannedFile {
  return { path: 'next.config.js', source: `module.exports = { async headers() { return [${headers}]; } };` };
}

describe('header/csp-missing', () => {
  it('flags a web project with no CSP anywhere', () => {
    const f = run([pkg], 'header/csp-missing');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('high');
    expect(f[0]!.confidence).toBe('tentative');
    expect(f[0]!.limitations?.join(' ')).toContain('CDN');
  });

  it('does not flag when a CSP is declared', () => {
    expect(run([pkg, nextConfig(`{ key: 'Content-Security-Policy', value: "default-src 'self'" }`)],
      'header/csp-missing')).toHaveLength(0);
  });

  it('does not flag when helmet declares it, even though the value is unreadable', () => {
    expect(run([pkg, { path: 'server.ts', source: 'app.use(helmet());' }],
      'header/csp-missing')).toHaveLength(0);
  });

  it('does not run on a project that is not a web project', () => {
    expect(run([{ path: 'App.swift', source: 'import SwiftUI' }], 'header/csp-missing', apple))
      .toHaveLength(0);
  });
});

describe('header/csp-unsafe-inline', () => {
  it('flags unsafe-inline in script-src', () => {
    const f = run([pkg, nextConfig(
      `{ key: 'Content-Security-Policy', value: "script-src 'self' 'unsafe-inline'" }`)],
      'header/csp-unsafe-inline');
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('certain');
  });

  it('flags unsafe-inline inherited from default-src', () => {
    expect(run([pkg, nextConfig(
      `{ key: 'Content-Security-Policy', value: "default-src 'self' 'unsafe-inline'" }`)],
      'header/csp-unsafe-inline')).toHaveLength(1);
  });

  it('does not flag when a nonce is present, which neutralises unsafe-inline', () => {
    expect(run([pkg, nextConfig(
      `{ key: 'Content-Security-Policy', value: "script-src 'self' 'unsafe-inline' 'nonce-abc123'" }`)],
      'header/csp-unsafe-inline')).toHaveLength(0);
  });

  it('does not flag a strict CSP', () => {
    expect(run([pkg, nextConfig(
      `{ key: 'Content-Security-Policy', value: "default-src 'self'" }`)],
      'header/csp-unsafe-inline')).toHaveLength(0);
  });

  it('does not flag when the CSP value cannot be read', () => {
    expect(run([pkg, { path: 'server.ts', source: 'app.use(helmet());' }],
      'header/csp-unsafe-inline')).toHaveLength(0);
  });

  it('does not flag unsafe-inline in style-src, which this rule does not cover', () => {
    expect(run([pkg, nextConfig(
      `{ key: 'Content-Security-Policy', value: "default-src 'self'; style-src 'unsafe-inline'" }`)],
      'header/csp-unsafe-inline')).toHaveLength(0);
  });
});

describe('header/hsts-missing', () => {
  it('flags a missing HSTS header', () => {
    const f = run([pkg], 'header/hsts-missing');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('medium');
  });

  it('does not flag when HSTS is declared', () => {
    expect(run([pkg, nextConfig(
      `{ key: 'Strict-Transport-Security', value: 'max-age=63072000' }`)],
      'header/hsts-missing')).toHaveLength(0);
  });
});

describe('header/x-content-type-options-missing', () => {
  it('flags the missing header at low severity', () => {
    const f = run([pkg], 'header/x-content-type-options-missing');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('low');
  });

  it('does not flag when nosniff is set', () => {
    expect(run([pkg, nextConfig(`{ key: 'X-Content-Type-Options', value: 'nosniff' }`)],
      'header/x-content-type-options-missing')).toHaveLength(0);
  });
});

describe('header/frame-ancestors-missing', () => {
  it('flags when neither frame-ancestors nor X-Frame-Options is present', () => {
    expect(run([pkg], 'header/frame-ancestors-missing')).toHaveLength(1);
  });

  it('does not flag when CSP frame-ancestors is set', () => {
    expect(run([pkg, nextConfig(
      `{ key: 'Content-Security-Policy', value: "frame-ancestors 'none'" }`)],
      'header/frame-ancestors-missing')).toHaveLength(0);
  });

  it('does not flag when X-Frame-Options is set', () => {
    expect(run([pkg, nextConfig(`{ key: 'X-Frame-Options', value: 'DENY' }`)],
      'header/frame-ancestors-missing')).toHaveLength(0);
  });

  it('does not flag when a CSP exists but its value is unreadable', () => {
    expect(run([pkg, { path: 'server.ts', source: 'app.use(helmet());' }],
      'header/frame-ancestors-missing')).toHaveLength(0);
  });
});
```

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/core/tests/rules-headers.test.ts`
Expected: FAIL — `Failed to resolve import "../src/rules/headers.js"`

- [ ] **Step 3: `packages/core/src/rules/headers.ts` yaz**

```ts
import { configAnchor } from '../anchor.js';
import { effectiveDirective, extractHeaders, parseCsp, type HeaderName } from '../headers.js';
import type { Rule, RuleContext } from '../registry.js';
import { evidenceAt } from '../text.js';

/**
 * Header'ların yokluğu yereldeki yapılandırmadan çıkarılır. Bir CDN veya ters
 * vekil sunucu bu header'ı ekliyor olabilir ve bu araç oraya bakamaz — bu
 * yüzden "eksik" bulguları `tentative`'dir ve neyi göremediklerini söylerler
 * (spec §5.1). Bir "var" bulgusu ise kaynakta doğrudan görülür: `certain`.
 */
const CANNOT_SEE_RUNTIME = [
  'Bu denetim ağ isteği yapmaz. Header bir CDN, ters vekil sunucu veya barındırma platformu tarafından ekleniyorsa burada görülemez.',
  'Yalnızca tanınan yapılandırma biçimleri okunur: Next.js `headers()`, `vercel.json`, `_headers`, `netlify.toml`, middleware/proxy `set`/`setHeader`/`header` çağrıları ve `helmet()`.',
];

function isWeb(ctx: RuleContext): boolean {
  return ctx.project.kinds.includes('web');
}

interface MissingHeaderSpec {
  id: string;
  title: string;
  header: HeaderName;
  severity: 'high' | 'medium' | 'low';
  cwe: string[];
  asvs: string[];
  knowledgeId: string;
  remediationHint: string;
}

function missingHeaderRule(spec: MissingHeaderSpec): Rule {
  return {
    id: spec.id,
    title: spec.title,
    scope: 'web',
    requires: ['text'],
    knowledgeId: spec.knowledgeId,
    cwe: spec.cwe,
    asvs: spec.asvs,
    run(ctx) {
      if (!isWeb(ctx)) return;
      if (extractHeaders(ctx.files).has(spec.header)) return;

      ctx.report({
        ruleId: spec.id,
        title: spec.title,
        severity: spec.severity,
        confidence: 'tentative',
        evidence: [configAnchor(ctx.files,
          `\`${spec.header}\` header'ı bu projenin yapılandırmasında bulunamadı.`)],
        cwe: spec.cwe,
        asvs: spec.asvs,
        knowledgeId: spec.knowledgeId,
        remediationHint: spec.remediationHint,
        scope: 'web',
        limitations: CANNOT_SEE_RUNTIME,
      });
    },
  };
}

const cspMissing = missingHeaderRule({
  id: 'header/csp-missing',
  title: 'Content Security Policy tanımlı değil',
  header: 'content-security-policy',
  severity: 'high',
  cwe: ['CWE-1021'],
  asvs: ['V14.4.3'],
  knowledgeId: 'web/security-headers-csp',
  remediationHint:
    "Sıkı bir CSP ekleyin: `default-src 'self'; object-src 'none'; base-uri 'self'; " +
    "frame-ancestors 'none'`. Satır içi script gerekiyorsa `'unsafe-inline'` yerine istek " +
    'başına üretilen bir nonce kullanın. Önce `Content-Security-Policy-Report-Only` ile ' +
    'yayına alıp ihlalleri toplamak, kırılmadan geçiş yapmanın güvenli yoludur.',
});

const hstsMissing = missingHeaderRule({
  id: 'header/hsts-missing',
  title: 'HTTP Strict Transport Security tanımlı değil',
  header: 'strict-transport-security',
  severity: 'medium',
  cwe: ['CWE-319'],
  asvs: ['V14.4.5'],
  knowledgeId: 'web/security-headers-csp',
  remediationHint:
    '`Strict-Transport-Security: max-age=63072000; includeSubDomains; preload` ekleyin. ' +
    'Alt alan adlarının tamamı HTTPS sunmadan `includeSubDomains` eklemeyin — bu, çalışan ' +
    'bir alt alanı erişilemez hale getirir.',
});

const nosniffMissing = missingHeaderRule({
  id: 'header/x-content-type-options-missing',
  title: 'X-Content-Type-Options tanımlı değil',
  header: 'x-content-type-options',
  severity: 'low',
  cwe: ['CWE-430'],
  asvs: ['V14.4.4'],
  knowledgeId: 'web/security-headers-csp',
  remediationHint:
    '`X-Content-Type-Options: nosniff` ekleyin. Tek satırlık bir değişiklik; tarayıcının ' +
    'içerik türünü tahmin etmesini ve bir yüklenen dosyayı script olarak çalıştırmasını engeller.',
});

const UNSAFE_INLINE = "'unsafe-inline'";
const NONCE_OR_HASH = /^'(?:nonce-|sha(?:256|384|512)-)/;

const cspUnsafeInline: Rule = {
  id: 'header/csp-unsafe-inline',
  title: "CSP script-src'te 'unsafe-inline'",
  scope: 'web',
  requires: ['text'],
  knowledgeId: 'web/security-headers-csp',
  cwe: ['CWE-79'],
  asvs: ['V14.4.3'],
  run(ctx) {
    if (!isWeb(ctx)) return;
    const hit = extractHeaders(ctx.files).get('content-security-policy');
    // Değeri okunamayan bir CSP denetlenemez. Bunu bulgu olarak bildirmek
    // tahmin olurdu; sessiz geçmek ise kapsama beyanında zaten görünür.
    if (hit?.value === undefined) return;

    const directive = effectiveDirective(parseCsp(hit.value), 'script-src');
    if (directive === undefined) return;
    if (!directive.includes(UNSAFE_INLINE)) return;
    // Bir nonce veya hash varsa modern tarayıcılar `'unsafe-inline'` değerini
    // yok sayar; bu, eski tarayıcılar için bilinçli bir geri düşüş kalıbıdır.
    if (directive.some((token) => NONCE_OR_HASH.test(token))) return;

    const file = ctx.files.find((f) => f.path === hit.file);
    const evidence = file === undefined
      ? { file: hit.file, line: hit.line, excerpt: hit.value }
      : evidenceAt(hit.file, file.source, indexOfLine(file.source, hit.line),
        "Bu politika satır içi script çalıştırılmasına izin veriyor.");

    ctx.report({
      ruleId: cspUnsafeInline.id,
      title: cspUnsafeInline.title,
      severity: 'high',
      confidence: 'certain',
      evidence: [evidence],
      cwe: cspUnsafeInline.cwe,
      asvs: cspUnsafeInline.asvs,
      knowledgeId: cspUnsafeInline.knowledgeId,
      remediationHint:
        "`'unsafe-inline'` değerini script-src'ten kaldırın. Satır içi script gerekiyorsa her " +
        'istek için rastgele bir nonce üretip hem header\'a hem `<script nonce="…">` etiketine ' +
        'yazın; sabit bir nonce koruma sağlamaz. Üçüncü taraf script\'ler için hash tabanlı ' +
        "(`'sha256-…'`) izin verin.",
      scope: 'web',
    });
  },
};

function indexOfLine(source: string, line: number): number {
  const lines = source.split('\n');
  let index = 0;
  for (let i = 0; i < line - 1 && i < lines.length; i += 1) index += lines[i]!.length + 1;
  return index;
}

const frameAncestorsMissing: Rule = {
  id: 'header/frame-ancestors-missing',
  title: 'Çerçeveleme koruması yok (frame-ancestors / X-Frame-Options)',
  scope: 'web',
  requires: ['text'],
  knowledgeId: 'web/security-headers-csp',
  cwe: ['CWE-1021'],
  asvs: ['V14.4.7'],
  run(ctx) {
    if (!isWeb(ctx)) return;
    const hits = extractHeaders(ctx.files);
    if (hits.has('x-frame-options')) return;

    const csp = hits.get('content-security-policy');
    // CSP var ama değeri okunamıyorsa `frame-ancestors` içerip içermediği
    // bilinemez. Bilinmeyeni "eksik" saymak, doğru yapılmış işi hata gibi
    // göstermenin en hızlı yoludur.
    if (csp !== undefined && csp.value === undefined) return;
    if (csp?.value !== undefined && parseCsp(csp.value).has('frame-ancestors')) return;

    ctx.report({
      ruleId: frameAncestorsMissing.id,
      title: frameAncestorsMissing.title,
      severity: 'medium',
      confidence: 'tentative',
      evidence: [configAnchor(ctx.files,
        'Ne CSP `frame-ancestors` yönergesi ne de `X-Frame-Options` header\'ı bulundu.')],
      cwe: frameAncestorsMissing.cwe,
      asvs: frameAncestorsMissing.asvs,
      knowledgeId: frameAncestorsMissing.knowledgeId,
      remediationHint:
        "CSP'ye `frame-ancestors 'none'` ekleyin (sitenizin başka bir sayfada gömülmesi " +
        "gerekiyorsa `'self'` veya izin verilen kaynak listesi). `X-Frame-Options` eski " +
        'tarayıcılar için ek olarak bırakılabilir ama tek başına yeterli değildir.',
      scope: 'web',
      limitations: CANNOT_SEE_RUNTIME,
    });
  },
};

export const headerRules: Rule[] = [
  cspMissing,
  cspUnsafeInline,
  hstsMissing,
  nosniffMissing,
  frameAncestorsMissing,
];
```

- [ ] **Step 4: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/core/tests/rules-headers.test.ts`
Expected: PASS (17 test)

- [ ] **Step 5: `index.ts`'e dışa aktarım ekle**

`packages/core/src/index.ts` dosyasına ekle:

```ts
export { headerRules } from './rules/headers.js';
```

- [ ] **Step 6: Commit**

```bash
git add packages/core/src/rules/headers.ts packages/core/src/index.ts packages/core/tests/rules-headers.test.ts
git commit -m "feat(core): security header rules with runtime-blindness stated on every finding"
```

---

## Task 9: Aktarım, CORS ve çerez kuralları (10–12)

**Files:**
- Create: `packages/core/src/rules/transport.ts`, `packages/core/src/rules/config.ts`
- Modify: `packages/core/src/index.ts`
- Test: `packages/core/tests/rules-transport.test.ts`, `packages/core/tests/rules-config.test.ts`

**Interfaces:**
- Consumes: `Rule`, `RuleContext` (Task 2), `evidenceAt`, `lineNumberAt` (Task 6)
- Produces: `transportRules: Rule[]`, `configRules: Rule[]`

- [ ] **Step 1: Aktarım kuralı için başarısız test yaz**

`packages/core/tests/rules-transport.test.ts`:

```ts
import { describe, expect, it } from 'vitest';
import { runRules } from '../src/registry.js';
import { transportRules } from '../src/rules/transport.js';
import type { ProjectProfile, ScannedFile } from '../src/types.js';

const project: ProjectProfile = { root: '/r', kinds: ['web'], framework: [] };

function run(files: ScannedFile[]) {
  return runRules(transportRules, { files, project }, new Set(['text'])).findings;
}

describe('transport/http-url-in-source', () => {
  it('flags a plaintext HTTP endpoint', () => {
    const f = run([{ path: 'src/api.ts', source: "fetch('http://api.example.com/users');" }]);
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('medium');
    expect(f[0]!.confidence).toBe('firm');
  });

  it('reports each distinct host once, not each occurrence', () => {
    const f = run([{ path: 'src/api.ts', source:
      "fetch('http://api.example.com/a');\nfetch('http://api.example.com/b');" }]);
    expect(f).toHaveLength(1);
  });

  // ── negatif fixture'lar ──
  it('does not flag an XML namespace, which is an identifier and not an endpoint', () => {
    expect(run([{ path: 'src/Icon.tsx', source:
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" />' }])).toHaveLength(0);
  });

  it('does not flag localhost or loopback addresses', () => {
    expect(run([{ path: 'src/dev.ts', source:
      "const dev = 'http://localhost:3000';\nconst lo = 'http://127.0.0.1:8080';" }])).toHaveLength(0);
  });

  it('does not flag an https URL', () => {
    expect(run([{ path: 'src/api.ts', source: "fetch('https://api.example.com');" }])).toHaveLength(0);
  });

  it('does not flag a DTD or schema location', () => {
    expect(run([{ path: 'Info.plist', source:
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' }]))
      .toHaveLength(0);
  });

  it('does not flag a .test or .local development hostname', () => {
    expect(run([{ path: 'src/dev.ts', source: "const u = 'http://myapp.local/api';" }])).toHaveLength(0);
  });
});
```

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/core/tests/rules-transport.test.ts`
Expected: FAIL — `Failed to resolve import "../src/rules/transport.js"`

- [ ] **Step 3: `packages/core/src/rules/transport.ts` yaz**

```ts
import type { Rule } from '../registry.js';
import { evidenceAt } from '../text.js';

const HTTP_URL = /\bhttp:\/\/([A-Za-z0-9.-]+(?::\d+)?)/g;

/**
 * `http://` her geçtiği yerde bir güvenlik açığı değildir. XML ad alanları
 * (`xmlns`), DTD tanımlayıcıları ve şema konumları *tanımlayıcıdır*: hiçbir
 * zaman getirilmezler, HTTPS'e çevrilmeleri de spesifikasyonu bozar. Bunları
 * bildirmek her SVG içeren projeye onlarca yanlış bulgu üretir ve raporun
 * geri kalanını okunmaz kılar.
 */
const IDENTIFIER_HOSTS = [
  'www.w3.org', 'www.apple.com', 'schemas.microsoft.com', 'schemas.xmlsoap.org',
  'java.sun.com', 'xmlns.jcp.org', 'purl.org', 'ns.adobe.com', 'www.inkscape.org',
  'sodipodi.sourceforge.net', 'docbook.org', 'maven.apache.org',
];

const LOCAL_HOST = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|host\.docker\.internal)(?::\d+)?$/;
const LOCAL_TLD = /\.(?:local|test|localhost|internal|example)(?::\d+)?$/;

function isIdentifierOnly(host: string): boolean {
  const bare = host.replace(/:\d+$/, '');
  return IDENTIFIER_HOSTS.includes(bare);
}

const httpUrlInSource: Rule = {
  id: 'transport/http-url-in-source',
  title: 'Kaynakta şifrelenmemiş HTTP adresi',
  scope: 'shared',
  requires: ['text'],
  knowledgeId: 'doctrine/transport-security',
  cwe: ['CWE-319'],
  asvs: ['V9.1.1'],
  run(ctx) {
    for (const file of ctx.files) {
      HTTP_URL.lastIndex = 0;
      const reportedHosts = new Set<string>();
      let match: RegExpExecArray | null;

      while ((match = HTTP_URL.exec(file.source)) !== null) {
        const host = match[1]!;
        if (isIdentifierOnly(host)) continue;
        if (LOCAL_HOST.test(host)) continue;
        if (LOCAL_TLD.test(host)) continue;
        if (reportedHosts.has(host)) continue;
        reportedHosts.add(host);

        ctx.report({
          ruleId: httpUrlInSource.id,
          title: httpUrlInSource.title,
          severity: 'medium',
          confidence: 'firm',
          evidence: [evidenceAt(file.path, file.source, match.index,
            `\`${host}\` adresine şifrelenmemiş bağlantı kuruluyor.`)],
          cwe: httpUrlInSource.cwe,
          asvs: httpUrlInSource.asvs,
          knowledgeId: httpUrlInSource.knowledgeId,
          remediationHint:
            'Adresi `https://` yapın. Hedef sunucu HTTPS sunmuyorsa, aradaki her ağ düğümü ' +
            'trafiği okuyabilir ve değiştirebilir — bu bir yapılandırma tercihi değil, bir ' +
            'güven sınırıdır. Apple platformlarında ATS zaten engelleyecektir.',
          scope: 'shared',
          limitations: [
            'Bu adresin gerçekten çağrılıp çağrılmadığı statik olarak doğrulanamaz; yalnızca kaynakta geçtiği görülmüştür.',
          ],
        });
      }
    }
  },
};

export const transportRules: Rule[] = [httpUrlInSource];
```

- [ ] **Step 4: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/core/tests/rules-transport.test.ts`
Expected: PASS (7 test)

- [ ] **Step 5: CORS ve çerez kuralları için başarısız test yaz**

`packages/core/tests/rules-config.test.ts`:

```ts
import { describe, expect, it } from 'vitest';
import { runRules } from '../src/registry.js';
import { configRules } from '../src/rules/config.js';
import type { ProjectProfile, ScannedFile } from '../src/types.js';

const project: ProjectProfile = { root: '/r', kinds: ['web'], framework: [] };

function run(files: ScannedFile[], ruleId: string) {
  return runRules(configRules.filter((r) => r.id === ruleId), { files, project },
    new Set(['text'])).findings;
}

describe('config/cors-wildcard-with-credentials', () => {
  it('flags a wildcard origin combined with credentials', () => {
    const f = run([{ path: 'src/server.ts', source: `
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
    ` }], 'config/cors-wildcard-with-credentials');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('critical');
    expect(f[0]!.confidence).toBe('certain');
  });

  it('flags the cors() middleware form', () => {
    expect(run([{ path: 'src/app.ts', source:
      "app.use(cors({ origin: '*', credentials: true }));" }],
      'config/cors-wildcard-with-credentials')).toHaveLength(1);
  });

  it('flags an origin reflected from the request with credentials', () => {
    expect(run([{ path: 'src/app.ts', source:
      "res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n" +
      "res.setHeader('Access-Control-Allow-Credentials', 'true');" }],
      'config/cors-wildcard-with-credentials')).toHaveLength(1);
  });

  // ── negatif fixture'lar ──
  it('does not flag a wildcard origin without credentials', () => {
    expect(run([{ path: 'src/server.ts', source:
      "res.setHeader('Access-Control-Allow-Origin', '*');" }],
      'config/cors-wildcard-with-credentials')).toHaveLength(0);
  });

  it('does not flag credentials with an explicit allowlisted origin', () => {
    expect(run([{ path: 'src/app.ts', source:
      "app.use(cors({ origin: 'https://app.example.com', credentials: true }));" }],
      'config/cors-wildcard-with-credentials')).toHaveLength(0);
  });

  it('does not flag the two settings when they live in different files', () => {
    expect(run([
      { path: 'src/a.ts', source: "res.setHeader('Access-Control-Allow-Origin', '*');" },
      { path: 'src/b.ts', source: "res.setHeader('Access-Control-Allow-Credentials', 'true');" },
    ], 'config/cors-wildcard-with-credentials')).toHaveLength(0);
  });
});

describe('config/cookie-missing-secure-httponly-samesite', () => {
  it('flags a session cookie with no flags at all', () => {
    const f = run([{ path: 'src/auth.ts', source:
      "res.cookie('session', token, { maxAge: 3600 });" }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('high');
    expect(f[0]!.remediationHint).toContain('httpOnly');
  });

  it('flags a cookie missing only sameSite', () => {
    const f = run([{ path: 'src/auth.ts', source:
      "cookies().set({ name: 's', value: t, httpOnly: true, secure: true });" }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
    expect(f[0]!.evidence[0].note).toContain('sameSite');
  });

  it('flags a raw Set-Cookie header string without flags', () => {
    expect(run([{ path: 'src/auth.ts', source:
      `res.setHeader('Set-Cookie', 'session=' + token + '; Path=/');` }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(1);
  });

  // ── negatif fixture'lar ──
  it('does not flag a cookie that sets all three flags', () => {
    expect(run([{ path: 'src/auth.ts', source:
      "res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'lax' });" }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  it('does not flag a Set-Cookie string that carries all three attributes', () => {
    expect(run([{ path: 'src/auth.ts', source:
      `res.setHeader('Set-Cookie', 'session=abc; HttpOnly; Secure; SameSite=Lax');` }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  it('does not flag reading a cookie', () => {
    expect(run([{ path: 'src/auth.ts', source: "const s = cookies().get('session');" }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  it('does not flag a cookie deletion', () => {
    expect(run([{ path: 'src/auth.ts', source: "cookies().delete('session');" }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });
});
```

- [ ] **Step 6: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/core/tests/rules-config.test.ts`
Expected: FAIL — `Failed to resolve import "../src/rules/config.js"`

- [ ] **Step 7: `packages/core/src/rules/config.ts` yaz**

```ts
import type { Rule } from '../registry.js';
import { evidenceAt } from '../text.js';

const ALLOW_ORIGIN_WILDCARD =
  /Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*['"]|\borigin\s*:\s*['"]\*['"]/;

/** İsteğin kendi Origin'ini yansıtmak, `*` ile aynı sonucu verir ama kimlik bilgisiyle çalışır. */
const ALLOW_ORIGIN_REFLECTED =
  /Access-Control-Allow-Origin['"]?\s*[,:]\s*(?:req|request|ctx)\b[^,;\n)]*origin/i;

const ALLOW_CREDENTIALS =
  /Access-Control-Allow-Credentials['"]?\s*[,:]\s*['"]?true['"]?|\bcredentials\s*:\s*true\b/i;

const corsWildcardWithCredentials: Rule = {
  id: 'config/cors-wildcard-with-credentials',
  title: 'CORS: her kaynağa izin verilirken kimlik bilgisi de gönderiliyor',
  scope: 'web',
  requires: ['text'],
  knowledgeId: 'web/cors-and-cross-origin',
  cwe: ['CWE-942'],
  asvs: ['V14.5.3'],
  run(ctx) {
    for (const file of ctx.files) {
      if (!ALLOW_CREDENTIALS.test(file.source)) continue;

      const wildcard = file.source.search(ALLOW_ORIGIN_WILDCARD);
      const reflected = file.source.search(ALLOW_ORIGIN_REFLECTED);
      const at = wildcard >= 0 ? wildcard : reflected;
      if (at < 0) continue;

      ctx.report({
        ruleId: corsWildcardWithCredentials.id,
        title: corsWildcardWithCredentials.title,
        severity: 'critical',
        confidence: 'certain',
        evidence: [evidenceAt(file.path, file.source, at,
          wildcard >= 0
            ? 'Kaynak `*` olarak açılmış ve aynı dosyada kimlik bilgisi gönderimi etkin.'
            : 'Kaynak isteğin kendi Origin başlığından yansıtılıyor ve kimlik bilgisi gönderimi etkin.')],
        cwe: corsWildcardWithCredentials.cwe,
        asvs: corsWildcardWithCredentials.asvs,
        knowledgeId: corsWildcardWithCredentials.knowledgeId,
        remediationHint:
          'İzin verilen kaynakları açık bir listeye bağlayın ve gelen `Origin` değerini o listeye ' +
          'karşı doğrulayın; eşleşmiyorsa hiçbir CORS header\'ı göndermeyin. Kimlik bilgisi ' +
          'gerekmiyorsa `credentials` seçeneğini kapatın — o zaman `*` güvenlidir.',
        scope: 'web',
      });
    }
  },
};

const COOKIE_WRITE =
  /\b(?:res|reply|response)\.cookie\s*\(|\bcookies\(\)\.set\s*\(|\bcookieStore\.set\s*\(|\bresponse\.cookies\.set\s*\(|\bsetCookie\s*\(/g;

const SET_COOKIE_HEADER = /['"]Set-Cookie['"]\s*,/g;

const FLAGS = [
  { key: 'httpOnly', object: /\bhttpOnly\s*:\s*true\b/i, header: /;\s*HttpOnly\b/i },
  { key: 'secure', object: /\bsecure\s*:\s*true\b/i, header: /;\s*Secure\b/i },
  { key: 'sameSite', object: /\bsameSite\s*:/i, header: /;\s*SameSite\s*=/i },
] as const;

/** Yazma çağrısının argüman listesini kabaca çıkarır: parantez dengelemesi, en fazla 600 karakter. */
function argumentSlice(source: string, openParenIndex: number): string {
  let depth = 0;
  const end = Math.min(source.length, openParenIndex + 600);
  for (let i = openParenIndex; i < end; i += 1) {
    const c = source[i];
    if (c === '(') depth += 1;
    else if (c === ')') {
      depth -= 1;
      if (depth === 0) return source.slice(openParenIndex, i + 1);
    }
  }
  return source.slice(openParenIndex, end);
}

const cookieFlags: Rule = {
  id: 'config/cookie-missing-secure-httponly-samesite',
  title: 'Çerez güvenlik bayrakları eksik',
  scope: 'web',
  requires: ['text'],
  knowledgeId: 'doctrine/session-and-cookies',
  cwe: ['CWE-1004', 'CWE-614'],
  asvs: ['V3.4.1', 'V3.4.2', 'V3.4.3'],
  run(ctx) {
    for (const file of ctx.files) {
      const sites: Array<{ index: number; slice: string; isHeader: boolean }> = [];

      COOKIE_WRITE.lastIndex = 0;
      let write: RegExpExecArray | null;
      while ((write = COOKIE_WRITE.exec(file.source)) !== null) {
        const paren = file.source.indexOf('(', write.index);
        if (paren < 0) continue;
        sites.push({ index: write.index, slice: argumentSlice(file.source, paren), isHeader: false });
      }

      SET_COOKIE_HEADER.lastIndex = 0;
      let header: RegExpExecArray | null;
      while ((header = SET_COOKIE_HEADER.exec(file.source)) !== null) {
        sites.push({
          index: header.index,
          slice: file.source.slice(header.index, header.index + 600),
          isHeader: true,
        });
      }

      for (const site of sites) {
        const missing = FLAGS.filter((flag) =>
          !(site.isHeader ? flag.header : flag.object).test(site.slice) &&
          !(site.isHeader ? flag.object : flag.header).test(site.slice),
        ).map((flag) => flag.key);

        if (missing.length === 0) continue;

        ctx.report({
          ruleId: cookieFlags.id,
          title: cookieFlags.title,
          severity: 'high',
          confidence: 'firm',
          evidence: [evidenceAt(file.path, file.source, site.index,
            `Eksik bayraklar: ${missing.join(', ')}.`)],
          cwe: cookieFlags.cwe,
          asvs: cookieFlags.asvs,
          knowledgeId: cookieFlags.knowledgeId,
          remediationHint:
            'Oturum çerezlerine `httpOnly: true` (JavaScript okuyamaz), `secure: true` (yalnızca ' +
            'HTTPS) ve `sameSite: "lax"` veya `"strict"` (CSRF savunması) ekleyin. Üçüncü taraf ' +
            'bağlamda kullanılan bir çerez için `sameSite: "none"` gerekiyorsa `secure` zorunludur.',
          scope: 'web',
          limitations: [
            'Bayraklar bu çağrının argüman listesinde aranır; ortak bir yardımcı fonksiyonda merkezî olarak ekleniyorlarsa görülemezler.',
          ],
        });
      }
    }
  },
};

export const configRules: Rule[] = [corsWildcardWithCredentials, cookieFlags];
```

- [ ] **Step 8: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/core/tests/rules-config.test.ts`
Expected: PASS (13 test)

- [ ] **Step 9: `index.ts`'e dışa aktarım ekle**

`packages/core/src/index.ts` dosyasına ekle:

```ts
export { transportRules } from './rules/transport.js';
export { configRules } from './rules/config.js';
```

- [ ] **Step 10: Commit**

```bash
git add packages/core/src/rules/transport.ts packages/core/src/rules/config.ts \
  packages/core/src/index.ts packages/core/tests/rules-transport.test.ts packages/core/tests/rules-config.test.ts
git commit -m "feat(core): transport, CORS and cookie flag rules"
```

---

## Task 10: Dar kapsamlı plist okuyucu

**Files:**
- Create: `packages/core/src/plist.ts`
- Modify: `packages/core/src/index.ts`
- Test: `packages/core/tests/plist.test.ts`

**Interfaces:**
- Consumes: yok
- Produces: `PlistValue`, `PlistResult`, `parsePlist(source): PlistResult`, `plistGet(value, path): PlistValue | undefined`

- [ ] **Step 1: Başarısız test yaz**

`packages/core/tests/plist.test.ts`:

```ts
import { describe, expect, it } from 'vitest';
import { parsePlist, plistGet } from '../src/plist.js';

const INFO_PLIST = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>com.example.app</string>
	<key>NSCameraUsageDescription</key>
	<string></string>
	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSAllowsArbitraryLoads</key>
		<true/>
	</dict>
	<key>UIBackgroundModes</key>
	<array>
		<string>audio</string>
		<string>fetch</string>
	</array>
	<key>MaxCount</key>
	<integer>42</integer>
</dict>
</plist>
`;

describe('parsePlist', () => {
  it('reads top-level string values', () => {
    const result = parsePlist(INFO_PLIST);
    expect(result.ok).toBe(true);
    if (!result.ok) return;
    expect(result.value.CFBundleIdentifier).toBe('com.example.app');
  });

  it('reads an empty string as an empty string, not as missing', () => {
    const result = parsePlist(INFO_PLIST);
    if (!result.ok) throw new Error('parse failed');
    expect(result.value.NSCameraUsageDescription).toBe('');
    expect('NSCameraUsageDescription' in result.value).toBe(true);
  });

  it('reads nested dictionaries and boolean values', () => {
    const result = parsePlist(INFO_PLIST);
    if (!result.ok) throw new Error('parse failed');
    expect(plistGet(result.value, 'NSAppTransportSecurity.NSAllowsArbitraryLoads')).toBe(true);
  });

  it('reads arrays and integers', () => {
    const result = parsePlist(INFO_PLIST);
    if (!result.ok) throw new Error('parse failed');
    expect(result.value.UIBackgroundModes).toEqual(['audio', 'fetch']);
    expect(result.value.MaxCount).toBe(42);
  });

  it('records the line of every key so findings can point at one', () => {
    const result = parsePlist(INFO_PLIST);
    if (!result.ok) throw new Error('parse failed');
    expect(result.keyLines.get('NSAppTransportSecurity.NSAllowsArbitraryLoads')).toBe(11);
    expect(result.keyLines.get('CFBundleIdentifier')).toBe(5);
  });

  it('decodes XML entities in string values', () => {
    const result = parsePlist(
      '<plist><dict><key>A</key><string>a &amp; b &lt;c&gt;</string></dict></plist>');
    if (!result.ok) throw new Error('parse failed');
    expect(result.value.A).toBe('a & b <c>');
  });

  // ── başarısızlık, sessiz boşluk değil ──
  it('fails loudly on a binary plist rather than returning an empty result', () => {
    const result = parsePlist('bplist00 ');
    expect(result.ok).toBe(false);
    if (result.ok) return;
    // Türkçe büyük İ (U+0130) düz ASCII `i`ye küçülmez; belirsiz karakteri
    // içermeyen bir alt dize üzerinden doğrula.
    expect(result.reason).toContain('(binary) plist');
  });

  it('fails on a file that is not a plist at all', () => {
    const result = parsePlist('{"json": true}');
    expect(result.ok).toBe(false);
  });

  it('fails on a truncated plist instead of returning half a dictionary', () => {
    const result = parsePlist('<plist><dict><key>A</key><string>a');
    expect(result.ok).toBe(false);
  });
});
```

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/core/tests/plist.test.ts`
Expected: FAIL — `Failed to resolve import "../src/plist.js"`

- [ ] **Step 3: `packages/core/src/plist.ts` yaz**

```ts
/**
 * XML plist'in yalnızca Faz 0 kurallarının ihtiyaç duyduğu alt kümesini okur:
 * dict, array, string, integer, real, true/false. `@saglitz/security-core`
 * yalnızca `zod`'a bağlı olduğu için (Global Constraints) bir XML kütüphanesi
 * eklenemez.
 *
 * Ayrıştırılamayan girdi sessizce boş sonuç dönmez; başarısızlık açıkça
 * bildirilir ve çağıran onu "atlandı" listesine yazar (spec §9).
 */
export type PlistValue = string | number | boolean | PlistValue[] | { [key: string]: PlistValue };

export interface PlistOk {
  ok: true;
  value: Record<string, PlistValue>;
  /** Nokta ile birleştirilmiş anahtar yolu → `<key>` etiketinin 1-tabanlı satırı. */
  keyLines: Map<string, number>;
}

export interface PlistFailure {
  ok: false;
  reason: string;
}

export type PlistResult = PlistOk | PlistFailure;

type Token =
  | { kind: 'open'; name: string; line: number }
  | { kind: 'close'; name: string; line: number }
  | { kind: 'empty'; name: string; line: number }
  | { kind: 'text'; value: string; line: number };

const TAG =
  /<!--[\s\S]*?-->|<\?[\s\S]*?\?>|<!DOCTYPE[^>]*>|<\/([A-Za-z0-9_]+)\s*>|<([A-Za-z0-9_]+)[^>]*\/>|<([A-Za-z0-9_]+)[^>]*>/g;

function decodeEntities(text: string): string {
  return text
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#(\d+);/g, (_, code: string) => String.fromCodePoint(Number(code)))
    .replace(/&amp;/g, '&');
}

function tokenize(source: string): Token[] {
  const tokens: Token[] = [];
  const lineStarts = [0];
  for (let i = 0; i < source.length; i += 1) {
    if (source.charCodeAt(i) === 10) lineStarts.push(i + 1);
  }
  const lineAt = (offset: number): number => {
    let low = 0;
    let high = lineStarts.length - 1;
    while (low < high) {
      const mid = Math.ceil((low + high) / 2);
      if (lineStarts[mid]! <= offset) low = mid;
      else high = mid - 1;
    }
    return low + 1;
  };

  TAG.lastIndex = 0;
  let cursor = 0;
  let match: RegExpExecArray | null;
  while ((match = TAG.exec(source)) !== null) {
    if (match.index > cursor) {
      const raw = source.slice(cursor, match.index);
      if (raw.trim() !== '') {
        tokens.push({ kind: 'text', value: decodeEntities(raw.trim()), line: lineAt(cursor) });
      }
    }
    const line = lineAt(match.index);
    if (match[1] !== undefined) tokens.push({ kind: 'close', name: match[1], line });
    else if (match[2] !== undefined) tokens.push({ kind: 'empty', name: match[2], line });
    else if (match[3] !== undefined) tokens.push({ kind: 'open', name: match[3], line });
    cursor = match.index + match[0].length;
  }
  return tokens;
}

class Parser {
  private index = 0;

  constructor(
    private readonly tokens: readonly Token[],
    readonly keyLines: Map<string, number>,
  ) {}

  peek(): Token | undefined {
    return this.tokens[this.index];
  }

  next(): Token | undefined {
    const token = this.tokens[this.index];
    this.index += 1;
    return token;
  }

  expectClose(name: string): void {
    const token = this.next();
    if (token === undefined || token.kind !== 'close' || token.name !== name) {
      throw new Error(`\`${name}\` etiketi kapatılmamış (satır ${token?.line ?? '?'})`);
    }
  }

  /** Bir `<string>` gövdesi boş olabilir; metin belirteci hiç gelmez. */
  readText(name: string): string {
    const token = this.peek();
    if (token !== undefined && token.kind === 'text') {
      this.index += 1;
      this.expectClose(name);
      return token.value;
    }
    this.expectClose(name);
    return '';
  }

  parseValue(path: string): PlistValue {
    const token = this.next();
    if (token === undefined) throw new Error('Beklenmedik dosya sonu');

    if (token.kind === 'empty') {
      if (token.name === 'true') return true;
      if (token.name === 'false') return false;
      if (token.name === 'string') return '';
      if (token.name === 'array') return [];
      if (token.name === 'dict') return {};
      return '';
    }

    if (token.kind !== 'open') throw new Error(`Beklenmedik belirteç, satır ${token.line}`);

    switch (token.name) {
      case 'string':
      case 'data':
      case 'date':
        return this.readText(token.name);
      case 'integer':
      case 'real': {
        const raw = this.readText(token.name);
        const parsed = Number(raw);
        return Number.isNaN(parsed) ? raw : parsed;
      }
      case 'true':
        this.expectClose('true');
        return true;
      case 'false':
        this.expectClose('false');
        return false;
      case 'array': {
        const items: PlistValue[] = [];
        for (;;) {
          const ahead = this.peek();
          if (ahead === undefined) throw new Error('`array` etiketi kapatılmamış');
          if (ahead.kind === 'close' && ahead.name === 'array') { this.index += 1; return items; }
          items.push(this.parseValue(path));
        }
      }
      case 'dict':
        return this.parseDict(path);
      default:
        throw new Error(`Bilinmeyen plist etiketi \`${token.name}\`, satır ${token.line}`);
    }
  }

  parseDict(path: string): Record<string, PlistValue> {
    const result: Record<string, PlistValue> = {};
    for (;;) {
      const token = this.next();
      if (token === undefined) throw new Error('`dict` etiketi kapatılmamış');
      if (token.kind === 'close' && token.name === 'dict') return result;
      if (token.kind !== 'open' || token.name !== 'key') {
        throw new Error(`\`dict\` içinde \`key\` bekleniyordu, satır ${token.line}`);
      }
      const keyLine = token.line;
      const key = this.readText('key');
      const fullPath = path === '' ? key : `${path}.${key}`;
      this.keyLines.set(fullPath, keyLine);
      result[key] = this.parseValue(fullPath);
    }
  }
}

export function parsePlist(source: string): PlistResult {
  if (source.startsWith('bplist')) {
    return { ok: false, reason: 'İkili (binary) plist bu sürümde desteklenmiyor.' };
  }
  if (!/<plist\b/.test(source)) {
    return { ok: false, reason: '`<plist>` kök öğesi bulunamadı; dosya XML plist değil.' };
  }

  const tokens = tokenize(source);
  const start = tokens.findIndex((t) => t.kind === 'open' && t.name === 'dict');
  if (start < 0) return { ok: false, reason: '`<plist>` içinde kök `<dict>` bulunamadı.' };

  const keyLines = new Map<string, number>();
  const parser = new Parser(tokens.slice(start + 1), keyLines);
  try {
    return { ok: true, value: parser.parseDict(''), keyLines };
  } catch (error) {
    return { ok: false, reason: error instanceof Error ? error.message : String(error) };
  }
}

export function plistGet(
  value: Record<string, PlistValue>,
  path: string,
): PlistValue | undefined {
  let current: PlistValue | undefined = value;
  for (const segment of path.split('.')) {
    if (typeof current !== 'object' || current === null || Array.isArray(current)) return undefined;
    current = (current as Record<string, PlistValue>)[segment];
    if (current === undefined) return undefined;
  }
  return current;
}
```

- [ ] **Step 4: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/core/tests/plist.test.ts`
Expected: PASS (9 test)

Satır numarası testi başarısız olursa `keyLines` fixture'daki gerçek satırlara göre kontrol edilmelidir: `INFO_PLIST` şablon dizesi bir satırsonu ile başlar, yani `<?xml` satır 1'dir.

- [ ] **Step 5: `index.ts`'e dışa aktarım ekle**

`packages/core/src/index.ts` dosyasına ekle:

```ts
export * from './plist.js';
```

- [ ] **Step 6: Commit**

```bash
git add packages/core/src/plist.ts packages/core/src/index.ts packages/core/tests/plist.test.ts
git commit -m "feat(core): dependency-free XML plist reader with key line tracking"
```

---

## Task 11: Apple kuralları (13–14)

**Files:**
- Create: `packages/core/src/rules/apple.ts`
- Modify: `packages/core/src/index.ts`
- Test: `packages/core/tests/rules-apple.test.ts`

**Interfaces:**
- Consumes: `parsePlist`, `plistGet` (Task 10), `Rule` (Task 2), `evidenceAt`, `lineTextAt` (Task 6)
- Produces: `appleRules: Rule[]`, `PERMISSION_APIS: ReadonlyArray<{ api: RegExp; key: string; label: string }>`

- [ ] **Step 1: Başarısız test yaz**

`packages/core/tests/rules-apple.test.ts`:

```ts
import { describe, expect, it } from 'vitest';
import { runRules } from '../src/registry.js';
import { appleRules } from '../src/rules/apple.js';
import type { ProjectProfile, ScannedFile } from '../src/types.js';

const project: ProjectProfile = { root: '/r', kinds: ['apple'], framework: [] };

function run(files: ScannedFile[], ruleId: string) {
  return runRules(appleRules.filter((r) => r.id === ruleId), { files, project },
    new Set(['text']));
}

function plist(body: string): ScannedFile {
  return { path: 'MyApp/Info.plist', source: `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
${body}
</dict>
</plist>
` };
}

describe('apple/ats-arbitrary-loads', () => {
  it('flags NSAllowsArbitraryLoads set to true', () => {
    const f = run([plist(`	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSAllowsArbitraryLoads</key>
		<true/>
	</dict>`)], 'apple/ats-arbitrary-loads').findings;
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('high');
    expect(f[0]!.confidence).toBe('certain');
    expect(f[0]!.evidence[0].line).toBe(6);
  });

  // ── negatif fixture'lar ──
  it('does not flag NSAllowsArbitraryLoads set to false', () => {
    expect(run([plist(`	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSAllowsArbitraryLoads</key>
		<false/>
	</dict>`)], 'apple/ats-arbitrary-loads').findings).toHaveLength(0);
  });

  it('does not flag a plist with no ATS dictionary at all', () => {
    expect(run([plist('	<key>CFBundleName</key>\n	<string>MyApp</string>')],
      'apple/ats-arbitrary-loads').findings).toHaveLength(0);
  });

  it('reports itself as not-run rather than clean when a plist cannot be parsed', () => {
    const result = run([{ path: 'MyApp/Info.plist', source: 'bplist00 binary junk' }],
      'apple/ats-arbitrary-loads');
    expect(result.findings).toHaveLength(0);
    expect(result.ranRuleIds).toHaveLength(0);
    expect(result.diagnostics[0]).toMatchObject({ reason: 'threw' });
    expect(result.diagnostics[0]!.message).toContain('Info.plist');
  });
});

describe('apple/missing-usage-description', () => {
  it('flags a usage description key with an empty value', () => {
    const f = run([plist('	<key>NSCameraUsageDescription</key>\n	<string></string>')],
      'apple/missing-usage-description').findings;
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('certain');
  });

  it('flags a placeholder usage description', () => {
    expect(run([plist('	<key>NSMicrophoneUsageDescription</key>\n	<string>TODO</string>')],
      'apple/missing-usage-description').findings).toHaveLength(1);
  });

  it('flags a permission-gated API used with no matching plist key', () => {
    const f = run([
      plist('	<key>CFBundleName</key>\n	<string>MyApp</string>'),
      { path: 'MyApp/Camera.swift', source: 'import AVFoundation\nlet d = AVCaptureDevice.default(for: .video)' },
    ], 'apple/missing-usage-description').findings;
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('firm');
    expect(f[0]!.title).toContain('izin');
    expect(f[0]!.remediationHint).toContain('NSCameraUsageDescription');
  });

  // ── negatif fixture'lar ──
  it('does not flag a real usage description', () => {
    expect(run([plist(
      '	<key>NSCameraUsageDescription</key>\n	<string>Profil fotoğrafı çekmek için kameraya erişiyoruz.</string>')],
      'apple/missing-usage-description').findings).toHaveLength(0);
  });

  it('does not flag an API whose key is present', () => {
    expect(run([
      plist('	<key>NSCameraUsageDescription</key>\n	<string>Fotoğraf çekmek için.</string>'),
      { path: 'MyApp/Camera.swift', source: 'let d = AVCaptureDevice.default(for: .video)' },
    ], 'apple/missing-usage-description').findings).toHaveLength(0);
  });

  it('does not flag a Swift file when the project has no Info.plist to check against', () => {
    expect(run([{ path: 'MyApp/Camera.swift', source: 'let d = AVCaptureDevice.default(for: .video)' }],
      'apple/missing-usage-description').findings).toHaveLength(0);
  });
});
```

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/core/tests/rules-apple.test.ts`
Expected: FAIL — `Failed to resolve import "../src/rules/apple.js"`

- [ ] **Step 3: `packages/core/src/rules/apple.ts` yaz**

```ts
import { parsePlist, plistGet, type PlistOk } from '../plist.js';
import type { Rule, RuleContext } from '../registry.js';
import { evidenceAt } from '../text.js';
import type { Evidence, ScannedFile } from '../types.js';

function infoPlists(ctx: RuleContext): ScannedFile[] {
  return ctx.files.filter((f) => (f.path.split('/').pop() ?? '') === 'Info.plist');
}

/**
 * Ayrıştırılamayan bir plist karşısında kural sessizce "temiz" dönemez.
 * Fırlatmak, kuralı kayıt defterinde "çalıştırılamadı" yapar ve kapsama
 * beyanında görünür (spec §9) — yanlış bir güvence vermekten iyidir.
 */
function parseOrThrow(file: ScannedFile): PlistOk {
  const result = parsePlist(file.source);
  if (!result.ok) throw new Error(`${file.path} okunamadı: ${result.reason}`);
  return result;
}

function keyEvidence(file: ScannedFile, parsed: PlistOk, path: string, note: string): Evidence {
  const line = parsed.keyLines.get(path);
  if (line === undefined) return { file: file.path, line: 1, excerpt: '', note };
  const offset = file.source.split('\n').slice(0, line - 1).join('\n').length + (line > 1 ? 1 : 0);
  return evidenceAt(file.path, file.source, offset, note);
}

const atsArbitraryLoads: Rule = {
  id: 'apple/ats-arbitrary-loads',
  title: 'App Transport Security tamamen devre dışı',
  scope: 'apple',
  requires: ['text'],
  knowledgeId: 'apple/ats-and-networking',
  cwe: ['CWE-319'],
  asvs: ['V9.1.1'],
  run(ctx) {
    for (const file of infoPlists(ctx)) {
      const parsed = parseOrThrow(file);
      const value = plistGet(parsed.value, 'NSAppTransportSecurity.NSAllowsArbitraryLoads');
      if (value !== true) continue;

      ctx.report({
        ruleId: atsArbitraryLoads.id,
        title: atsArbitraryLoads.title,
        severity: 'high',
        confidence: 'certain',
        evidence: [keyEvidence(file, parsed, 'NSAppTransportSecurity.NSAllowsArbitraryLoads',
          'Bu ayar, uygulamanın tüm ağ trafiğinde şifrelenmemiş HTTP bağlantılarına izin verir.')],
        cwe: atsArbitraryLoads.cwe,
        asvs: atsArbitraryLoads.asvs,
        knowledgeId: atsArbitraryLoads.knowledgeId,
        remediationHint:
          '`NSAllowsArbitraryLoads` değerini kaldırın. Belirli bir alan adı gerçekten HTTPS ' +
          'sunamıyorsa yalnızca o alan için `NSExceptionDomains` altında dar bir istisna tanımlayın ' +
          've gerekçesini belgeleyin — App Store incelemesi bu gerekçeyi isteyebilir.',
        scope: 'apple',
      });
    }
  },
};

export const PERMISSION_APIS: ReadonlyArray<{ api: RegExp; key: string; label: string }> = [
  { api: /\bAVCaptureDevice\b|\bAVCaptureSession\b/, key: 'NSCameraUsageDescription', label: 'kamera' },
  { api: /\bAVAudioRecorder\b|\brequestRecordPermission\b/, key: 'NSMicrophoneUsageDescription', label: 'mikrofon' },
  { api: /\bCLLocationManager\b/, key: 'NSLocationWhenInUseUsageDescription', label: 'konum' },
  { api: /\bPHPhotoLibrary\b|\bPHPickerViewController\b/, key: 'NSPhotoLibraryUsageDescription', label: 'fotoğraf kitaplığı' },
  { api: /\bCNContactStore\b/, key: 'NSContactsUsageDescription', label: 'kişiler' },
  { api: /\bEKEventStore\b/, key: 'NSCalendarsUsageDescription', label: 'takvim' },
  { api: /\bCBCentralManager\b|\bCBPeripheralManager\b/, key: 'NSBluetoothAlwaysUsageDescription', label: 'Bluetooth' },
  { api: /\bLAContext\b/, key: 'NSFaceIDUsageDescription', label: 'Face ID' },
];

const PLACEHOLDER_DESCRIPTION = /^(?:|todo|tbd|xxx+|\.{2,}|description|açıklama|placeholder|n\/a|-)$/i;

const missingUsageDescription: Rule = {
  id: 'apple/missing-usage-description',
  title: 'İzin gerekçesi eksik veya anlamsız',
  scope: 'apple',
  requires: ['text'],
  knowledgeId: 'apple/privacy-manifest-and-permissions',
  cwe: ['CWE-359'],
  asvs: ['V8.3.4'],
  run(ctx) {
    const plists = infoPlists(ctx);
    // Karşılaştırılacak bir Info.plist yoksa ikinci tespit yapılamaz. Bu bir
    // bulgu değil, bir kapsam sınırıdır.
    if (plists.length === 0) return;

    const declared = new Set<string>();

    for (const file of plists) {
      const parsed = parseOrThrow(file);

      for (const [key, value] of Object.entries(parsed.value)) {
        if (!/^NS\w+UsageDescription$/.test(key)) continue;
        declared.add(key);
        if (typeof value !== 'string' || !PLACEHOLDER_DESCRIPTION.test(value.trim())) continue;

        ctx.report({
          ruleId: missingUsageDescription.id,
          title: missingUsageDescription.title,
          severity: 'medium',
          confidence: 'certain',
          evidence: [keyEvidence(file, parsed, key,
            `\`${key}\` tanımlı ama kullanıcıya gösterilecek bir gerekçe içermiyor.`)],
          cwe: missingUsageDescription.cwe,
          asvs: missingUsageDescription.asvs,
          knowledgeId: missingUsageDescription.knowledgeId,
          remediationHint:
            'Kullanıcının izin isteminde göreceği metni yazın: hangi veriye, ne için, hangi ' +
            'somut özellik uğruna eriştiğinizi bir cümlede söyleyin. Boş veya genel bir metin ' +
            'hem App Store incelemesinde reddedilir hem de izin verme oranını düşürür.',
          scope: 'apple',
        });
      }
    }

    const swift = ctx.files.filter((f) => f.path.endsWith('.swift'));
    for (const entry of PERMISSION_APIS) {
      if (declared.has(entry.key)) continue;
      const using = swift.find((f) => entry.api.test(f.source));
      if (using === undefined) continue;

      const at = using.source.search(entry.api);
      ctx.report({
        ruleId: missingUsageDescription.id,
        title: `${missingUsageDescription.title} (${entry.label} izni)`,
        severity: 'medium',
        confidence: 'firm',
        evidence: [evidenceAt(using.path, using.source, at,
          `${entry.label} erişimi kullanılıyor ama Info.plist'te \`${entry.key}\` yok.`)],
        cwe: missingUsageDescription.cwe,
        asvs: missingUsageDescription.asvs,
        knowledgeId: missingUsageDescription.knowledgeId,
        remediationHint:
          `Info.plist'e \`${entry.key}\` anahtarını ve kullanıcıya gösterilecek gerekçeyi ekleyin. ` +
          'Bu anahtar olmadan iOS, izin istendiği anda uygulamayı sonlandırır — bu bir uyarı değil, ' +
          'çalışma zamanında kesin çökmedir.',
        scope: 'apple',
        limitations: [
          'Eşleşme API adının kaynakta geçmesine dayanır; kod ölü bir dalda ise izin hiç istenmiyor olabilir.',
        ],
      });
    }
  },
};

export const appleRules: Rule[] = [atsArbitraryLoads, missingUsageDescription];
```

- [ ] **Step 4: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/core/tests/rules-apple.test.ts`
Expected: PASS (9 test)

Satır beklentisi (`line: 6`) tutmazsa fixture'ın gerçek satırlarını sayın: şablon dizesi `<?xml` ile satır 1'de başlar, `<plist>` 2, `<dict>` 3, gövdenin ilk satırı 4'tür.

- [ ] **Step 5: `index.ts`'e dışa aktarım ekle**

`packages/core/src/index.ts` dosyasına ekle:

```ts
export { appleRules, PERMISSION_APIS } from './rules/apple.js';
```

- [ ] **Step 6: Commit**

```bash
git add packages/core/src/rules/apple.ts packages/core/src/index.ts packages/core/tests/rules-apple.test.ts
git commit -m "feat(core): Apple ATS and permission usage-description rules"
```

---

## Task 12: Bağımlılık kuralı (15) ve kural kayıt defteri

**Files:**
- Create: `packages/core/src/rules/deps.ts`, `packages/core/src/rules/index.ts`
- Modify: `packages/core/src/index.ts`
- Test: `packages/core/tests/rules-deps.test.ts`, `packages/core/tests/rules-registry-integrity.test.ts`

**Interfaces:**
- Consumes: tüm kural modülleri (Tasks 6, 8, 9, 11), `configAnchor` (Task 6)
- Produces: `depsRules: Rule[]`, `allRules: Rule[]`, `ruleById: ReadonlyMap<string, Rule>`

- [ ] **Step 1: Başarısız test yaz**

`packages/core/tests/rules-deps.test.ts`:

```ts
import { describe, expect, it } from 'vitest';
import { runRules } from '../src/registry.js';
import { depsRules } from '../src/rules/deps.js';
import type { ProjectProfile, ScannedFile } from '../src/types.js';

function run(files: ScannedFile[], project: ProjectProfile) {
  return runRules(depsRules, { files, project }, new Set(['text'])).findings;
}

const web = (pm?: ProjectProfile['packageManager']): ProjectProfile =>
  pm === undefined
    ? { root: '/r', kinds: ['web'], framework: [] }
    : { root: '/r', kinds: ['web'], framework: [], packageManager: pm };

describe('deps/lockfile-missing', () => {
  it('flags a node project with a manifest but no lockfile', () => {
    const f = run([{ path: 'package.json', source: '{"dependencies":{"react":"^19.0.0"}}' }], web());
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('medium');
    expect(f[0]!.confidence).toBe('certain');
  });

  // ── negatif fixture'lar ──
  it('does not flag when a lockfile is present', () => {
    expect(run([
      { path: 'package.json', source: '{"dependencies":{"react":"^19.0.0"}}' },
      { path: 'package-lock.json', source: '{"lockfileVersion":3}' },
    ], web('npm'))).toHaveLength(0);
  });

  it('does not flag a manifest with no dependencies at all', () => {
    expect(run([{ path: 'package.json', source: '{"name":"x","private":true}' }], web()))
      .toHaveLength(0);
  });

  it('does not flag a workspace root, where the lockfile lives once at the top', () => {
    expect(run([
      { path: 'package.json', source: '{"workspaces":["packages/*"]}' },
      { path: 'packages/a/package.json', source: '{"dependencies":{"react":"^19.0.0"}}' },
      { path: 'package-lock.json', source: '{"lockfileVersion":3}' },
    ], web('npm'))).toHaveLength(0);
  });

  it('does not run on a project that is not a node project', () => {
    expect(run([{ path: 'App.swift', source: 'import SwiftUI' }],
      { root: '/r', kinds: ['apple'], framework: [] })).toHaveLength(0);
  });
});
```

`packages/core/tests/rules-registry-integrity.test.ts`:

```ts
import { describe, expect, it } from 'vitest';
import { allRules, ruleById } from '../src/rules/index.js';

describe('allRules', () => {
  it('contains exactly the fifteen Faz 0 rules', () => {
    expect(allRules).toHaveLength(15);
  });

  it('has unique, stable rule ids in `family/name` form', () => {
    const ids = allRules.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) expect(id).toMatch(/^[a-z]+\/[a-z0-9-]+$/);
  });

  it('gives every rule a knowledge id, a CWE and an ASVS item', () => {
    for (const rule of allRules) {
      expect(rule.knowledgeId, rule.id).toMatch(/^[a-z]+\/[a-z0-9-]+$/);
      expect(rule.cwe.length, rule.id).toBeGreaterThan(0);
      expect(rule.asvs.length, rule.id).toBeGreaterThan(0);
      for (const cwe of rule.cwe) expect(cwe, rule.id).toMatch(/^CWE-\d+$/);
    }
  });

  it('declares only capabilities that exist in this phase', () => {
    for (const rule of allRules) expect(rule.requires, rule.id).toEqual(['text']);
  });

  it('indexes every rule by id', () => {
    expect(ruleById.size).toBe(allRules.length);
    expect(ruleById.get('secret/hardcoded-api-key')?.scope).toBe('shared');
  });

  it('covers both target kinds, so phase 0 is useful to web and Apple projects alike', () => {
    const scopes = new Set(allRules.map((r) => r.scope));
    expect(scopes.has('web')).toBe(true);
    expect(scopes.has('apple')).toBe(true);
    expect(scopes.has('shared')).toBe(true);
  });
});
```

- [ ] **Step 2: Testleri çalıştır, başarısız olduklarını doğrula**

Run: `npx vitest run packages/core/tests/rules-deps.test.ts packages/core/tests/rules-registry-integrity.test.ts`
Expected: FAIL — `Failed to resolve import "../src/rules/deps.js"`

- [ ] **Step 3: `packages/core/src/rules/deps.ts` yaz**

```ts
import type { Rule } from '../registry.js';
import { evidenceAt } from '../text.js';

const LOCKFILES = ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'bun.lock'];

const lockfileMissing: Rule = {
  id: 'deps/lockfile-missing',
  title: 'Bağımlılık kilit dosyası yok',
  scope: 'shared',
  requires: ['text'],
  knowledgeId: 'doctrine/supply-chain',
  cwe: ['CWE-1104'],
  asvs: ['V14.2.1'],
  run(ctx) {
    if (!ctx.project.kinds.includes('web')) return;

    const hasLockfile = ctx.files.some((f) => LOCKFILES.includes(f.path.split('/').pop() ?? ''));
    if (hasLockfile) return;

    const manifest = ctx.files.find((f) => f.path === 'package.json');
    if (manifest === undefined) return;

    // Bağımlılığı olmayan bir manifest kilitlenecek bir şey içermez; bunu
    // bildirmek boş bir paket için gürültü üretir.
    if (!/"(?:dependencies|devDependencies|peerDependencies)"\s*:\s*\{\s*"/.test(manifest.source)) return;

    ctx.report({
      ruleId: lockfileMissing.id,
      title: lockfileMissing.title,
      severity: 'medium',
      confidence: 'certain',
      evidence: [evidenceAt(manifest.path, manifest.source, 0,
        'Bağımlılıklar tanımlı ama hiçbir kilit dosyası bulunamadı.')],
      cwe: lockfileMissing.cwe,
      asvs: lockfileMissing.asvs,
      knowledgeId: lockfileMissing.knowledgeId,
      remediationHint:
        'Kilit dosyasını üretip (`npm install`, `pnpm install`, `yarn install`) depoya ekleyin. ' +
        'Kilit dosyası olmadan her kurulum farklı sürümler çekebilir: bir bağımlılığın ele ' +
        'geçirilmiş bir yaması sizin sürümünüz olmadan sizin derlemenize girebilir. CI\'da ' +
        '`npm ci` gibi kilit dosyasına sadık kurulum komutlarını kullanın.',
      scope: 'shared',
    });
  },
};

export const depsRules: Rule[] = [lockfileMissing];
```

- [ ] **Step 4: `packages/core/src/rules/index.ts` yaz**

```ts
import type { Rule } from '../registry.js';
import { appleRules } from './apple.js';
import { configRules } from './config.js';
import { depsRules } from './deps.js';
import { headerRules } from './headers.js';
import { secretRules } from './secrets.js';
import { transportRules } from './transport.js';

/**
 * Faz 0'ın tamamı. Bir kuralın burada olmaması, hiç çalışmaması demektir —
 * bu yüzden yeni bir kural eklerken tek yapılacak iş onu bu listeye koymaktır.
 */
export const allRules: Rule[] = [
  ...secretRules,
  ...headerRules,
  ...transportRules,
  ...configRules,
  ...appleRules,
  ...depsRules,
];

export const ruleById: ReadonlyMap<string, Rule> = new Map(allRules.map((r) => [r.id, r]));

export { appleRules, configRules, depsRules, headerRules, secretRules, transportRules };
```

- [ ] **Step 5: Testleri çalıştır, geçtiklerini doğrula**

Run: `npx vitest run packages/core/tests/rules-deps.test.ts packages/core/tests/rules-registry-integrity.test.ts`
Expected: PASS (11 test)

- [ ] **Step 6: `index.ts`'i sadeleştir**

`packages/core/src/index.ts` içindeki tek tek kural dışa aktarımlarını (`secretRules`, `headerRules`, `transportRules`, `configRules`, `appleRules`) kaldır ve şu iki satırla değiştir. İkinci satır gereklidir: `PERMISSION_APIS` yalnızca `rules/apple.ts`'te tanımlıdır ve `rules/index.ts` onu yeniden dışa aktarmaz.

```ts
export * from './rules/index.js';
export { PERMISSION_APIS } from './rules/apple.js';
```

- [ ] **Step 7: Tüm core testlerini çalıştır**

Run: `npx vitest run packages/core`
Expected: PASS — tüm dosyalar yeşil

- [ ] **Step 8: Commit**

```bash
git add packages/core/src/rules packages/core/src/index.ts packages/core/tests
git commit -m "feat(core): lockfile rule and the phase 0 rule registry"
```

---

## Task 13: `saglitzsecure` paketi ve bilgi tabanı yükleyicisi

**Files:**
- Create: `packages/saglitzsecure/package.json`, `packages/saglitzsecure/tsconfig.json`
- Create: `packages/saglitzsecure/src/knowledge.ts`
- Create: `packages/saglitzsecure/tests/fixtures/knowledge/doctrine/example.md`
- Create: `packages/saglitzsecure/tests/fixtures/knowledge/web/stale.md`
- Test: `packages/saglitzsecure/tests/knowledge.test.ts`

**Interfaces:**
- Consumes: yok (yeni paket)
- Produces: `KnowledgeDoc`, `KnowledgeSource`, `loadKnowledge(dir): Promise<Map<string, KnowledgeDoc>>`, `ageInDays(doc, now): number`, `freshnessReport(docs, now): FreshnessRow[]`, `VOLATILE_MAX_AGE_DAYS`

- [ ] **Step 1: `packages/saglitzsecure/package.json` ve `tsconfig.json` oluştur**

```json
{
  "name": "saglitzsecure",
  "version": "0.1.0",
  "type": "module",
  "main": "dist/index.js",
  "bin": {
    "saglitzsecure": "dist/cli.js",
    "saglitzsecure-mcp": "dist/mcp.js"
  },
  "files": ["dist", "knowledge", "LICENSE", "README.md"],
  "engines": { "node": ">=20" },
  "scripts": { "build": "tsc --build" },
  "dependencies": {
    "@modelcontextprotocol/sdk": "^1.29.0",
    "@saglitz/security-core": "0.1.0",
    "yaml": "^2.6.0",
    "zod": "^3.25.0"
  },
  "license": "MIT"
}
```

```json
{
  "extends": "../../tsconfig.base.json",
  "compilerOptions": { "rootDir": "src", "outDir": "dist" },
  "include": ["src"],
  "references": [{ "path": "../core" }]
}
```

- [ ] **Step 2: Fixture bilgi dosyalarını oluştur**

`packages/saglitzsecure/tests/fixtures/knowledge/doctrine/example.md`:

```markdown
---
id: doctrine/example
title: Örnek doktrin
updated: 2026-08-01
confidence: stable
sources:
  - title: Örnek birincil kaynak
    url: https://example.org/spec
    checked: 2026-08-01
---

Gövde metni.
```

`packages/saglitzsecure/tests/fixtures/knowledge/web/stale.md`:

```markdown
---
id: web/stale
title: Eskimiş bölüm
updated: 2026-01-01
confidence: volatile
sources:
  - title: Hızlı değişen kaynak
    url: https://example.org/advisories
    checked: 2026-01-01
---

Gövde metni.
```

- [ ] **Step 3: Başarısız test yaz**

`packages/saglitzsecure/tests/knowledge.test.ts`:

```ts
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { ageInDays, freshnessReport, loadKnowledge, VOLATILE_MAX_AGE_DAYS } from '../src/knowledge.js';

const FIXTURES = fileURLToPath(new URL('./fixtures/knowledge', import.meta.url));
const NOW = new Date('2026-08-14T00:00:00.000Z');

describe('loadKnowledge', () => {
  it('loads every document keyed by its id', async () => {
    const docs = await loadKnowledge(FIXTURES);
    expect([...docs.keys()].sort()).toEqual(['doctrine/example', 'web/stale']);
  });

  it('parses frontmatter into typed fields', async () => {
    const doc = (await loadKnowledge(FIXTURES)).get('doctrine/example');
    expect(doc?.title).toBe('Örnek doktrin');
    expect(doc?.confidence).toBe('stable');
    expect(doc?.sources[0]?.url).toBe('https://example.org/spec');
    expect(doc?.body.trim()).toBe('Gövde metni.');
  });

  it('rejects a document whose id does not match its path', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'kb-'));
    await mkdir(join(dir, 'web'), { recursive: true });
    await writeFile(join(dir, 'web/a.md'),
      '---\nid: web/wrong\ntitle: T\nupdated: 2026-08-01\nconfidence: stable\n' +
      'sources:\n  - title: S\n    url: https://x\n    checked: 2026-08-01\n---\nb\n', 'utf8');
    await expect(loadKnowledge(dir)).rejects.toThrow(/web\/a/);
  });

  it('rejects a document with no sources, because an unsourced claim is not knowledge', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'kb-'));
    await mkdir(join(dir, 'web'), { recursive: true });
    await writeFile(join(dir, 'web/a.md'),
      '---\nid: web/a\ntitle: T\nupdated: 2026-08-01\nconfidence: stable\nsources: []\n---\nb\n', 'utf8');
    await expect(loadKnowledge(dir)).rejects.toThrow(/kaynak/i);
  });

  it('rejects a document with no frontmatter at all', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'kb-'));
    await mkdir(join(dir, 'web'), { recursive: true });
    await writeFile(join(dir, 'web/a.md'), 'just a body\n', 'utf8');
    await expect(loadKnowledge(dir)).rejects.toThrow(/frontmatter/i);
  });
});

describe('ageInDays', () => {
  it('counts whole days since the updated date', async () => {
    const docs = await loadKnowledge(FIXTURES);
    expect(ageInDays(docs.get('doctrine/example')!, NOW)).toBe(13);
  });
});

describe('freshnessReport', () => {
  it('marks a volatile document past the age limit as stale', async () => {
    const rows = freshnessReport(await loadKnowledge(FIXTURES), NOW);
    const stale = rows.find((r) => r.id === 'web/stale');
    expect(stale?.stale).toBe(true);
    expect(stale?.ageDays).toBeGreaterThan(VOLATILE_MAX_AGE_DAYS);
  });

  it('does not mark a stable document as stale at the same age', async () => {
    const rows = freshnessReport(await loadKnowledge(FIXTURES), NOW);
    expect(rows.find((r) => r.id === 'doctrine/example')?.stale).toBe(false);
  });

  it('sorts oldest first so the refresh queue reads top-down', async () => {
    const rows = freshnessReport(await loadKnowledge(FIXTURES), NOW);
    expect(rows[0]?.id).toBe('web/stale');
  });
});
```

- [ ] **Step 4: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/knowledge.test.ts`
Expected: FAIL — `Failed to resolve import "../src/knowledge.js"`

- [ ] **Step 5: `packages/saglitzsecure/src/knowledge.ts` yaz**

```ts
import { readdir, readFile } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';

/**
 * `volatile` işaretli bir bölüm bu yaşı geçtiğinde, ona dayanan her bulguya
 * "bu bilgi N gün önce doğrulandı" notu düşer (spec §8.3). Sessizce eskimek,
 * yanlış bilgiden farksızdır.
 */
export const VOLATILE_MAX_AGE_DAYS = 90;

const SourceSchema = z.object({
  title: z.string().min(1),
  url: z.string().url(),
  checked: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
});

const FrontmatterSchema = z.object({
  id: z.string().regex(/^[a-z]+\/[a-z0-9-]+$/),
  title: z.string().min(1),
  updated: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  confidence: z.enum(['stable', 'evolving', 'volatile']),
  sources: z.array(SourceSchema).min(1, 'Bir bölüm en az bir birincil kaynak taşımalıdır'),
});

export type KnowledgeSource = z.infer<typeof SourceSchema>;

export interface KnowledgeDoc extends z.infer<typeof FrontmatterSchema> {
  body: string;
  path: string;
}

const FRONTMATTER = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/;

export function parseKnowledgeDoc(relPath: string, raw: string): KnowledgeDoc {
  const match = FRONTMATTER.exec(raw);
  if (match === null) {
    throw new Error(`${relPath}: frontmatter bulunamadı`);
  }

  const parsed = FrontmatterSchema.safeParse(parseYaml(match[1]!));
  if (!parsed.success) {
    throw new Error(`${relPath}: ${parsed.error.issues.map((i) => i.message).join('; ')}`);
  }

  const expectedId = relPath.replace(/\.md$/, '');
  if (parsed.data.id !== expectedId) {
    throw new Error(
      `${relPath}: \`id\` alanı yola uymuyor (beklenen \`${expectedId}\`, bulunan \`${parsed.data.id}\`)`,
    );
  }

  return { ...parsed.data, body: match[2] ?? '', path: relPath };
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
        stale: doc.confidence === 'volatile' && ageDays > VOLATILE_MAX_AGE_DAYS,
      };
    })
    .sort((a, b) => b.ageDays - a.ageDays);
}
```

- [ ] **Step 6: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/knowledge.test.ts`
Expected: PASS (9 test)

- [ ] **Step 7: Commit**

```bash
git add packages/saglitzsecure
git commit -m "feat(saglitzsecure): knowledge base loader with frontmatter validation and freshness"
```

---

## Task 14: Bilgi tabanı içeriği (8 bölüm) ve kural↔bilgi bütünlüğü

Her belge aynı iskeleti taşır. Frontmatter alanları Task 13'teki şemaya uyar; `updated` ve `checked` alanları belgeyi yazdığın gün olmalıdır (bu plan yazılırken 2026-08-14).

Gövde şu başlıkları bu sırayla içerir:

```markdown
## Kısa cevap
(2–3 cümle: doğru yapılmış hâli nedir.)

## Neden önemli
(Somut istismar senaryosu. Soyut risk değil, olayın nasıl gerçekleştiği.)

## Doğru yapılandırma
(Kopyalanabilir kod/yapılandırma örneği.)

## Sık yapılan hatalar
(Madde madde; her madde neden yanlış olduğunu söyler.)

## Sınırlar
(Bu tavsiyenin geçerli olmadığı durumlar. Her bölüm bir tane yazmak zorundadır —
koşulsuz tavsiye, uygulanmadığında kullanıcıyı yanıltır.)

## Kaynaklar
(Frontmatter'daki kaynakların okunur listesi, tarihleriyle.)
```

**Files:**
- Create: `knowledge/doctrine/secrets-management.md`, `knowledge/doctrine/transport-security.md`, `knowledge/doctrine/session-and-cookies.md`, `knowledge/doctrine/supply-chain.md`
- Create: `knowledge/web/security-headers-csp.md`, `knowledge/web/cors-and-cross-origin.md`
- Create: `knowledge/apple/ats-and-networking.md`, `knowledge/apple/privacy-manifest-and-permissions.md`
- Test: `packages/saglitzsecure/tests/knowledge-integrity.test.ts`

**Interfaces:**
- Consumes: `loadKnowledge`, `parseKnowledgeDoc` (Task 13), `allRules` (Task 12)
- Produces: `knowledge/` dizini — 8 doğrulanmış belge

- [ ] **Step 1: Bütünlük testini yaz (önce, çünkü belgeleri o yönlendirecek)**

`packages/saglitzsecure/tests/knowledge-integrity.test.ts`:

```ts
import { fileURLToPath } from 'node:url';
import { allRules } from '@saglitz/security-core';
import { describe, expect, it } from 'vitest';
import { loadKnowledge } from '../src/knowledge.js';

const KNOWLEDGE_DIR = fileURLToPath(new URL('../../../knowledge', import.meta.url));

const REQUIRED_HEADINGS = [
  '## Kısa cevap',
  '## Neden önemli',
  '## Doğru yapılandırma',
  '## Sık yapılan hatalar',
  '## Sınırlar',
  '## Kaynaklar',
];

describe('knowledge base', () => {
  it('loads without a validation error', async () => {
    await expect(loadKnowledge(KNOWLEDGE_DIR)).resolves.toBeInstanceOf(Map);
  });

  it('has a section for every knowledgeId a rule points at', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    const missing = allRules
      .map((r) => r.knowledgeId)
      .filter((id) => !docs.has(id));
    expect([...new Set(missing)]).toEqual([]);
  });

  it('has no orphan section that no rule and no guide topic uses', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    const used = new Set(allRules.map((r) => r.knowledgeId));
    // Faz 0'da her bölüm en az bir kurala bağlıdır; bu değişirse bu test
    // kasıtlı olarak gevşetilmelidir, sessizce değil.
    for (const id of docs.keys()) expect(used.has(id), `kullanılmayan bölüm: ${id}`).toBe(true);
  });

  it('gives every section the required headings', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    for (const doc of docs.values()) {
      for (const heading of REQUIRED_HEADINGS) {
        expect(doc.body, `${doc.id} → ${heading}`).toContain(heading);
      }
    }
  });

  it('states a limit in every section, because unconditional advice misleads', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    for (const doc of docs.values()) {
      const limits = doc.body.split('## Sınırlar')[1]?.split('## Kaynaklar')[0] ?? '';
      expect(limits.trim().length, doc.id).toBeGreaterThan(40);
    }
  });

  it('names every frontmatter source inside the Kaynaklar section', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    for (const doc of docs.values()) {
      const section = doc.body.split('## Kaynaklar')[1] ?? '';
      for (const source of doc.sources) {
        expect(section, `${doc.id} → ${source.title}`).toContain(source.url);
      }
    }
  });
});
```

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/knowledge-integrity.test.ts`
Expected: FAIL — `ENOENT` (knowledge dizini yok)

- [ ] **Step 3: `knowledge/doctrine/secrets-management.md` yaz**

Bu belge 4 kurala hizmet eder: `secret/hardcoded-api-key`, `secret/private-key-file-in-repo`, `secret/env-file-not-ignored`, `secret/public-prefix-leak`.

```markdown
---
id: doctrine/secrets-management
title: Sır yönetimi
updated: 2026-08-14
confidence: stable
sources:
  - title: "OWASP ASVS 4.0.3 — V6.4 Secret Management"
    url: https://owasp.org/www-project-application-security-verification-standard/
    checked: 2026-08-14
  - title: "CWE-798: Use of Hard-coded Credentials"
    url: https://cwe.mitre.org/data/definitions/798.html
    checked: 2026-08-14
  - title: "NIST SP 800-218 (SSDF) — PW.4, PW.9"
    url: https://csrc.nist.gov/pubs/sp/800/218/final
    checked: 2026-08-14
---
```

Gövdenin içeriği şu iddiaları taşımalıdır:

- **Kısa cevap:** Sır kaynak kodunda, git geçmişinde ve istemci paketinde bulunmaz; çalışma anında ortamdan veya bir sır yöneticisinden okunur; her sırrın iptal edilebilir ve döndürülebilir olması tasarımın parçasıdır.
- **Neden önemli:** Depoya giren bir anahtarın maliyeti "gizlilik ihlali" değil, *anahtarın süresiz geçerli kalmasıdır* — depo özelleşse bile geçmişte kalır, forklarda kalır, CI log'larında kalır. Somut senaryo: bir `.env` dosyası commit edilir, depo aylar sonra açık kaynağa çevrilir, tarayıcı botları dakikalar içinde anahtarı bulur.
- **Doğru yapılandırma:** `.gitignore` içeriği (`.env`, `.env.*`, `!.env.example`); ortam değişkeni okuma örneği; sunucu/istemci ayrımı; `NEXT_PUBLIC_`/`VITE_` öneklerinin derleme zamanında paketi gömdüğünün gösterimi.
- **Sık yapılan hatalar:** Sırrı `.gitignore`'a eklemenin geçmişi temizlediğini sanmak; anahtarı iptal etmeden yalnızca dosyadan silmek; "özel depo" varsayımı; `NEXT_PUBLIC_` önekini "erişilebilir olsun" diye eklemek; test anahtarlarını zararsız saymak.
- **Sınırlar:** Bazı anahtarlar tasarım gereği geneldir — Stripe publishable key, Supabase anon key, VAPID public key, OAuth client id. Bunları sır saymak, doğru yapılmış işi hata gibi gösterir. Ayırt edici soru: *bu değeri bilen biri, sunucunun yetkilendirmesini atlayabilir mi?*
- **Kaynaklar:** Frontmatter'daki üç kaynağın başlık + URL + kontrol tarihi listesi.

- [ ] **Step 4: `knowledge/web/security-headers-csp.md` yaz**

5 kurala hizmet eder: `header/csp-missing`, `header/csp-unsafe-inline`, `header/hsts-missing`, `header/x-content-type-options-missing`, `header/frame-ancestors-missing`.

Frontmatter kaynakları: MDN Content Security Policy referansı, OWASP Secure Headers Project, W3C CSP Level 3 spesifikasyonu, RFC 6797 (HSTS). Hepsi `checked: 2026-08-14`.

İçerik şu iddiaları taşımalıdır:

- **Kısa cevap:** Sıkı bir CSP + HSTS + `nosniff` + `frame-ancestors`. CSP'nin işe yarayan hâli nonce veya hash tabanlıdır; `'unsafe-inline'` içeren bir CSP, XSS'e karşı koruma sağlamaz ve varlığı yanlış bir güven duygusu üretir.
- **Neden önemli:** Somut senaryo — bir yorum alanından enjekte edilen `<script>`, nonce olmadığı için çalışır ve oturum çerezini (HttpOnly değilse) veya kullanıcı adına istek yapma yeteneğini ele geçirir.
- **Doğru yapılandırma:** Next.js `headers()` örneği ve middleware'de istek başına nonce üretimi; `default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; upgrade-insecure-requests`; `Strict-Transport-Security: max-age=63072000; includeSubDomains; preload`.
- **Sık yapılan hatalar:** Sabit nonce; `'unsafe-inline'` ile birlikte nonce yazıp nonce'un onu geçersiz kıldığını bilmemek; `Report-Only` header'ını uygulayıcı sanmak; `X-Frame-Options`'ı `frame-ancestors` yerine yeterli saymak; tüm alt alanlar HTTPS sunmadan `includeSubDomains` eklemek.
- **Sınırlar:** Header'lar bir CDN, ters vekil sunucu veya barındırma platformu tarafından ekleniyor olabilir; depoda görülmemeleri yokluk kanıtı değildir. `preload` listesine girmek geri alması aylar süren bir taahhüttür.
- **Kaynaklar:** Dört kaynağın listesi.

- [ ] **Step 5: `knowledge/doctrine/transport-security.md` yaz**

`transport/http-url-in-source` kuralına hizmet eder. Kaynaklar: RFC 8446 (TLS 1.3), OWASP Transport Layer Security Cheat Sheet, `CWE-319`.

İddialar: her dış çağrı TLS üzerinden yapılır; `http://` yalnızca yerel geliştirmede ve tanımlayıcı (XML ad alanı, DTD) olarak kabul edilir; sertifika doğrulaması hiçbir koşulda kapatılmaz; "iç ağ" güvenli değildir. **Sınırlar:** XML ad alanları ve DTD tanımlayıcıları getirilmez, HTTPS'e çevrilmeleri spesifikasyonu bozar; `localhost` ve `.local`/`.test` adları geliştirme ortamıdır.

- [ ] **Step 6: `knowledge/doctrine/session-and-cookies.md` yaz**

`config/cookie-missing-secure-httponly-samesite` kuralına hizmet eder. Kaynaklar: RFC 6265bis (Cookies: HTTP State Management Mechanism), OWASP Session Management Cheat Sheet, `CWE-1004`, `CWE-614`.

İddialar: oturum çerezi `HttpOnly` + `Secure` + `SameSite=Lax` (veya `Strict`); `SameSite=None` yalnızca `Secure` ile ve gerçekten üçüncü taraf bağlam gerekiyorsa; oturum kimliği girişte yenilenir (session fixation); çıkışta sunucu tarafında geçersiz kılınır. **Sınırlar:** `SameSite=Lax` CSRF'ye karşı tam savunma değildir — durum değiştiren `GET` uç noktaları hâlâ savunmasızdır; çerez bayrakları merkezî bir yardımcıda ayarlanıyorsa çağrı yerinde görülmez.

- [ ] **Step 7: `knowledge/web/cors-and-cross-origin.md` yaz**

`config/cors-wildcard-with-credentials` kuralına hizmet eder. Kaynaklar: MDN CORS referansı, Fetch Living Standard (CORS protokolü), `CWE-942`.

İddialar: izin verilen kaynaklar açık bir listeye bağlanır; gelen `Origin` doğrulanmadan yansıtılmaz; `credentials: true` ile `*` tarayıcı tarafından reddedilir ama *yansıtılmış Origin* reddedilmez ve tam yetkiyle çalışır — asıl tehlike budur; `Vary: Origin` önbellek zehirlenmesini önler. **Sınırlar:** CORS bir yetkilendirme mekanizması değildir; tarayıcı dışı istemciler (curl, mobil uygulama, sunucu) CORS'u hiç uygulamaz — sunucu tarafı yetkilendirme her hâlükârda gereklidir.

- [ ] **Step 8: `knowledge/doctrine/supply-chain.md` yaz**

`deps/lockfile-missing` kuralına hizmet eder. Kaynaklar: NIST SP 800-218 (SSDF) PW.4, SLSA v1.0 spesifikasyonu, OpenSSF Scorecard belgeleri, `CWE-1104`.

İddialar: kilit dosyası depoya girer; CI kilit dosyasına sadık kurulum yapar (`npm ci`); yeni bağımlılık eklerken bakım durumu ve yayıncı doğrulanır; kurulum betikleri (`postinstall`) bir yürütme yüzeyidir. **Sınırlar:** kilit dosyası bilinen bir açığa karşı korumaz, yalnızca *sürüm sürprizine* karşı korur; CVE eşleştirmesi ayrı bir yetenektir ve bu sürümde yoktur.

- [ ] **Step 9: `knowledge/apple/ats-and-networking.md` yaz**

`apple/ats-arbitrary-loads` kuralına hizmet eder. Kaynaklar: Apple Developer — "Preventing Insecure Network Connections" (NSAppTransportSecurity), Apple Platform Security Guide, `CWE-319`.

İddialar: ATS varsayılan olarak açıktır ve açık kalmalıdır; `NSAllowsArbitraryLoads` uygulamanın tüm trafiğini açar; gerçekten HTTPS sunamayan tek bir alan için `NSExceptionDomains` altında dar istisna tanımlanır; App Store incelemesi geniş istisnalar için gerekçe isteyebilir. **Sınırlar:** ATS yalnızca `URLSession` ve üzerine kurulu API'leri kapsar; ham soketler (`Network.framework` düşük seviye kullanımı, üçüncü taraf C kütüphaneleri) ATS'yi hiç görmez.

- [ ] **Step 10: `knowledge/apple/privacy-manifest-and-permissions.md` yaz**

`apple/missing-usage-description` kuralına hizmet eder. Kaynaklar: Apple Developer — "Requesting authorization to access sensitive data" / Information Property List `NS…UsageDescription` referansı, Apple Developer — Privacy manifest files, `CWE-359`.

İddialar: izin gerektiren her API için Info.plist'te karşılık gelen `NS…UsageDescription` anahtarı bulunmalıdır — yoksa iOS izin istendiği anda uygulamayı sonlandırır; metin somut olmalıdır (hangi veri, ne için, hangi özellik); privacy manifest (`PrivacyInfo.xcprivacy`) toplanan veri türlerini ve gerekçeli API kullanımlarını ayrıca beyan eder. **Sınırlar:** bu bölüm izin *beyanını* kapsar, izin *akışının* zamanlamasını (kullanıcıya bağlam vermeden istem göstermek) değil; privacy manifest gereklilikleri SDK'ya göre değişir ve Apple'ın listesi güncellenir.

- [ ] **Step 11: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/knowledge-integrity.test.ts`
Expected: PASS (6 test)

Test "kullanılmayan bölüm" diye başarısız olursa, o bölüm hiçbir kuralın `knowledgeId`'si değildir: ya kural bağlantısı yanlış yazılmıştır ya da bölüm Faz 0 kapsamı dışıdır ve şimdi eklenmemelidir.

- [ ] **Step 12: `saglitzsecure` paketine `knowledge` dizinini bağla**

Kök `package.json`'daki `files` alanı `knowledge`'ı zaten içeriyor, ama dizin depo kökündedir ve paket `packages/saglitzsecure/` altındadır. Yayında dizinin pakete girmesi için `packages/saglitzsecure/package.json` içine ekle:

```json
"scripts": {
  "build": "tsc --build",
  "prepack": "node -e \"require('node:fs').cpSync('../../knowledge','knowledge',{recursive:true})\""
}
```

- [ ] **Step 13: Commit**

```bash
git add knowledge packages/saglitzsecure
git commit -m "feat(knowledge): eight sourced, dated knowledge sections backing every phase 0 rule"
```

---

## Task 15: Tarama düzenleyici, tarama deposu ve CLI

**Files:**
- Create: `packages/saglitzsecure/src/scan.ts`, `packages/saglitzsecure/src/scanstore.ts`, `packages/saglitzsecure/src/cli.ts`
- Test: `packages/saglitzsecure/tests/scan.test.ts`, `packages/saglitzsecure/tests/cli.test.ts`

**Interfaces:**
- Consumes: `discover`, `DISCOVERY_LIMITATIONS` (Task 3), `runRules` (Task 2), `allRules` (Task 12), `countBySeverity`, `exitCodeFor`, `STANDING_COVERAGE_NOTES`, `toJson`, `toMarkdown` (Task 4), `toSarif` (Task 5), `loadKnowledge`, `freshnessReport` (Task 13)
- Produces: `scanProject(opts: ScanOptions): Promise<ScanReport>`, `ScanOptions`, `saveScan(root: string, report: ScanReport): Promise<string>`, `loadScan(root: string, scanId: string): Promise<ScanReport>`, `loadLastScan(root: string): Promise<ScanReport | undefined>`, `paginate(findings: readonly Finding[], cursor: string | undefined, limit: number): Page`, `runCli(argv: string[], write: (line: string) => void): Promise<0 | 1 | 2>`, `KNOWLEDGE_DIR`, CLI binary

- [ ] **Step 1: Tarama düzenleyici için başarısız test yaz**

`packages/saglitzsecure/tests/scan.test.ts`:

```ts
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { paginate, saveScan, loadScan, loadLastScan } from '../src/scanstore.js';
import { scanProject } from '../src/scan.js';

async function project(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'sgs-proj-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel);
    await mkdir(join(full, '..'), { recursive: true });
    await writeFile(full, content, 'utf8');
  }
  return root;
}

describe('scanProject', () => {
  it('finds a hardcoded key in a Next.js project and reports coverage', async () => {
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'package-lock.json': '{"lockfileVersion":3}',
      'next.config.js': 'module.exports = {};',
      'src/pay.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';",
    });
    const report = await scanProject({ root });

    expect(report.findings.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(true);
    expect(report.project.kinds).toContain('web');
    expect(report.counts.critical).toBeGreaterThan(0);
    expect(report.coverage.scannedFileCount).toBeGreaterThan(0);
    expect(report.coverage.notes.join(' ')).toContain('ağ isteği yapmaz');
  });

  it('runs Apple rules on an iOS project', async () => {
    const root = await project({
      'MyApp/Info.plist': `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
	<key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict>
</dict></plist>`,
      'MyApp/App.swift': 'import SwiftUI',
    });
    const report = await scanProject({ root });
    expect(report.findings.some((f) => f.ruleId === 'apple/ats-arbitrary-loads')).toBe(true);
  });

  it('restricts the rule set when a target is given', async () => {
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'MyApp/Info.plist': '<plist><dict><key>A</key><string>b</string></dict></plist>',
    });
    const report = await scanProject({ root, target: 'apple' });
    expect(report.findings.every((f) => f.scope !== 'web')).toBe(true);
  });

  it('lists rules that could not run instead of implying they were clean', async () => {
    const root = await project({ 'MyApp/Info.plist': 'bplist00 binary' });
    const report = await scanProject({ root });
    expect(report.coverage.rulesNotRun.some((d) => d.ruleId.startsWith('apple/'))).toBe(true);
  });

  it('carries discovery limitations into the coverage notes', async () => {
    const root = await project({ 'package.json': '{}' });
    const report = await scanProject({ root });
    expect(report.coverage.notes.join(' ')).toContain('Sembolik bağlantılar');
  });

  it('produces a unique scan id per run', async () => {
    const root = await project({ 'package.json': '{}' });
    const a = await scanProject({ root });
    const b = await scanProject({ root });
    expect(a.scanId).not.toBe(b.scanId);
  });
});

describe('scanstore', () => {
  it('round-trips a report through disk', async () => {
    const root = await project({ 'package.json': '{}' });
    const report = await scanProject({ root });
    await saveScan(root, report);
    expect((await loadScan(root, report.scanId)).scanId).toBe(report.scanId);
    expect((await loadLastScan(root))?.scanId).toBe(report.scanId);
  });

  it('returns undefined when there is no previous scan', async () => {
    const root = await project({ 'package.json': '{}' });
    expect(await loadLastScan(root)).toBeUndefined();
  });
});

describe('paginate', () => {
  const findings = Array.from({ length: 25 }, (_, i) => ({
    ruleId: `r/${i}`, title: `t${i}`, severity: 'low' as const, confidence: 'certain' as const,
    evidence: [{ file: 'a.ts', line: 1, excerpt: 'x' }] as [{ file: string; line: number; excerpt: string }],
    cwe: ['CWE-1'], asvs: ['V1.1.1'], knowledgeId: 'k', remediationHint: 'h', scope: 'shared' as const,
  }));

  it('returns the first page and a cursor', () => {
    const page = paginate(findings, undefined, 10);
    expect(page.findings).toHaveLength(10);
    expect(page.nextCursor).toBe('10');
  });

  it('returns no cursor on the final page', () => {
    const page = paginate(findings, '20', 10);
    expect(page.findings).toHaveLength(5);
    expect(page.nextCursor).toBeUndefined();
  });

  it('treats an invalid cursor as the beginning rather than throwing', () => {
    expect(paginate(findings, 'nonsense', 10).findings).toHaveLength(10);
  });
});
```

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/scan.test.ts`
Expected: FAIL — `Failed to resolve import "../src/scanstore.js"`

- [ ] **Step 3: `packages/saglitzsecure/src/scan.ts` yaz**

```ts
import { randomUUID } from 'node:crypto';
import {
  allRules,
  countBySeverity,
  discover,
  DISCOVERY_LIMITATIONS,
  runRules,
  STANDING_COVERAGE_NOTES,
  type Capability,
  type ScanReport,
} from '@saglitz/security-core';

export const VERSION = '0.1.0';

export interface ScanOptions {
  root: string;
  target?: 'auto' | 'web' | 'apple';
  maxFileBytes?: number;
}

/** Faz 0'da yalnızca metin yeteneği vardır; 'ir' ve 'taint' sonraki fazlarda gelir. */
const CAPABILITIES: ReadonlySet<Capability> = new Set<Capability>(['text']);

export async function scanProject(options: ScanOptions): Promise<ScanReport> {
  const startedAt = new Date().toISOString();
  const discovery = await discover(
    options.root,
    options.maxFileBytes === undefined ? {} : { maxFileBytes: options.maxFileBytes },
  );

  const target = options.target ?? 'auto';
  const rules = target === 'auto'
    ? allRules
    : allRules.filter((rule) => rule.scope === target || rule.scope === 'shared');

  const run = runRules(rules, { files: discovery.files, project: discovery.project }, CAPABILITIES);

  return {
    scanId: `scan_${randomUUID().replace(/-/g, '').slice(0, 16)}`,
    tool: { name: 'saglitzsecure', version: VERSION },
    startedAt,
    root: options.root,
    project: discovery.project,
    findings: run.findings,
    counts: countBySeverity(run.findings),
    coverage: {
      scannedFileCount: discovery.files.length,
      skipped: discovery.skipped,
      rulesNotRun: run.diagnostics,
      notes: [...STANDING_COVERAGE_NOTES, ...DISCOVERY_LIMITATIONS],
    },
  };
}
```

- [ ] **Step 4: `packages/saglitzsecure/src/scanstore.ts` yaz**

```ts
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { Finding, ScanReport } from '@saglitz/security-core';

const DIR = '.saglitzsecure';

/**
 * Tam sonuç her zaman diske yazılır. MCP yanıtı sayfalandığı için (spec §10.2)
 * kalan bulguların kaybolmadığı tek yer burasıdır.
 */
export async function saveScan(root: string, report: ScanReport): Promise<string> {
  const dir = join(root, DIR, 'scans');
  await mkdir(dir, { recursive: true });
  const path = join(dir, `${report.scanId}.json`);
  const serialised = `${JSON.stringify(report, null, 2)}\n`;
  await writeFile(path, serialised, 'utf8');
  await writeFile(join(root, DIR, 'last-scan.json'), serialised, 'utf8');
  return path;
}

export async function loadScan(root: string, scanId: string): Promise<ScanReport> {
  const raw = await readFile(join(root, DIR, 'scans', `${scanId}.json`), 'utf8');
  return JSON.parse(raw) as ScanReport;
}

export async function loadLastScan(root: string): Promise<ScanReport | undefined> {
  try {
    return JSON.parse(await readFile(join(root, DIR, 'last-scan.json'), 'utf8')) as ScanReport;
  } catch {
    return undefined;
  }
}

export interface Page {
  findings: Finding[];
  nextCursor?: string;
}

export function paginate(
  findings: readonly Finding[],
  cursor: string | undefined,
  limit: number,
): Page {
  const parsed = cursor === undefined ? 0 : Number.parseInt(cursor, 10);
  // Bozuk bir imleci hata yapmak yerine baştan başlatmak, MCP istemcisinin
  // bir yazım hatası yüzünden tüm sonuca erişimini kaybetmesini önler.
  const start = Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
  const slice = findings.slice(start, start + limit);
  const end = start + slice.length;

  const page: Page = { findings: slice };
  if (end < findings.length) page.nextCursor = String(end);
  return page;
}
```

- [ ] **Step 5: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/scan.test.ts`
Expected: PASS (11 test)

- [ ] **Step 6: CLI için başarısız test yaz**

`packages/saglitzsecure/tests/cli.test.ts`:

```ts
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { runCli } from '../src/cli.js';

async function project(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'sgs-cli-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel);
    await mkdir(join(full, '..'), { recursive: true });
    await writeFile(full, content, 'utf8');
  }
  return root;
}

function capture() {
  const out: string[] = [];
  return { out, write: (line: string) => { out.push(line); } };
}

const CLEAN = {
  'package.json': '{"dependencies":{"next":"^16.0.0"}}',
  'package-lock.json': '{"lockfileVersion":3}',
  'next.config.js': `module.exports = { async headers() { return [{ source: '/(.*)', headers: [
    { key: 'Content-Security-Policy', value: "default-src 'self'; frame-ancestors 'none'" },
    { key: 'Strict-Transport-Security', value: 'max-age=63072000' },
    { key: 'X-Content-Type-Options', value: 'nosniff' },
  ]}]; } };`,
};

describe('runCli scan', () => {
  it('exits 1 when a critical finding is present', async () => {
    const root = await project({ ...CLEAN, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const sink = capture();
    expect(await runCli(['scan', root, '--fail-on', 'high'], sink.write)).toBe(1);
  });

  it('exits 0 on a project with nothing above the threshold', async () => {
    const root = await project(CLEAN);
    const sink = capture();
    expect(await runCli(['scan', root, '--fail-on', 'critical'], sink.write)).toBe(0);
  });

  it('emits valid JSON with --format json', async () => {
    const root = await project(CLEAN);
    const sink = capture();
    await runCli(['scan', root, '--format', 'json'], sink.write);
    expect(() => JSON.parse(sink.out.join('\n'))).not.toThrow();
  });

  it('emits a SARIF document with --format sarif', async () => {
    const root = await project(CLEAN);
    const sink = capture();
    await runCli(['scan', root, '--format', 'sarif'], sink.write);
    expect(JSON.parse(sink.out.join('\n')).version).toBe('2.1.0');
  });

  it('does not fail on a tentative finding unless asked', async () => {
    const root = await project({ 'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'package-lock.json': '{"lockfileVersion":3}' });
    const sink = capture();
    expect(await runCli(['scan', root, '--fail-on', 'high'], sink.write)).toBe(0);
    expect(await runCli(['scan', root, '--fail-on', 'high', '--fail-on-tentative'], sink.write)).toBe(1);
  });

  it('exits 2 — not 0 — when the target directory does not exist', async () => {
    const sink = capture();
    expect(await runCli(['scan', '/definitely/not/a/real/path'], sink.write)).toBe(2);
    expect(sink.out.join('\n')).toContain('Hata');
  });

  it('exits 2 on an unknown command rather than doing nothing quietly', async () => {
    const sink = capture();
    expect(await runCli(['frobnicate'], sink.write)).toBe(2);
  });
});

describe('runCli explain', () => {
  it('prints the knowledge section a rule is bound to', async () => {
    const sink = capture();
    expect(await runCli(['explain', 'secret/hardcoded-api-key'], sink.write)).toBe(0);
    const text = sink.out.join('\n');
    expect(text).toContain('CWE-798');
    expect(text).toContain('## Kısa cevap');
  });

  it('exits 2 for an unknown rule id', async () => {
    const sink = capture();
    expect(await runCli(['explain', 'nope/nope'], sink.write)).toBe(2);
  });
});

describe('runCli knowledge', () => {
  it('lists every section with its age', async () => {
    const sink = capture();
    expect(await runCli(['knowledge', '--freshness'], sink.write)).toBe(0);
    expect(sink.out.join('\n')).toContain('doctrine/secrets-management');
  });
});
```

- [ ] **Step 7: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/cli.test.ts`
Expected: FAIL — `Failed to resolve import "../src/cli.js"`

- [ ] **Step 8: `packages/saglitzsecure/src/cli.ts` yaz**

```ts
#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { fileURLToPath } from 'node:url';
import {
  exitCodeFor, ruleById, toJson, toMarkdown, toSarif, type Severity,
} from '@saglitz/security-core';
import { freshnessReport, loadKnowledge } from './knowledge.js';
import { scanProject } from './scan.js';
import { saveScan } from './scanstore.js';

export const KNOWLEDGE_DIR = fileURLToPath(new URL('../../../knowledge', import.meta.url));

type Write = (line: string) => void;

const USAGE = `saglitzsecure — güvenlik taraması

  saglitzsecure scan [dizin] [--target auto|web|apple] [--format text|json|sarif]
                             [--fail-on critical|high|medium|low|info] [--fail-on-tentative]
                             [--no-cache]
  saglitzsecure explain <ruleId>
  saglitzsecure knowledge --freshness

Çıkış kodları: 0 eşiğin altında · 1 eşik aşıldı · 2 araç hatası`;

const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

function isSeverity(value: string): value is Severity {
  return (SEVERITIES as readonly string[]).includes(value);
}

async function scanCommand(argv: string[], write: Write): Promise<0 | 1 | 2> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      target: { type: 'string', default: 'auto' },
      format: { type: 'string', default: 'text' },
      'fail-on': { type: 'string', default: 'high' },
      'fail-on-tentative': { type: 'boolean', default: false },
      'no-cache': { type: 'boolean', default: false },
    },
  });

  const root = positionals[0] ?? process.cwd();
  const target = values.target as 'auto' | 'web' | 'apple';
  if (!['auto', 'web', 'apple'].includes(target)) {
    write(`Hata: bilinmeyen --target değeri: ${target}`);
    return 2;
  }

  const failOn = values['fail-on'] as string;
  if (!isSeverity(failOn)) {
    write(`Hata: bilinmeyen --fail-on değeri: ${failOn}`);
    return 2;
  }

  const report = await scanProject({ root, target });
  if (values['no-cache'] !== true) await saveScan(root, report);

  switch (values.format) {
    case 'json': write(toJson(report)); break;
    case 'sarif': write(toSarif(report)); break;
    case 'text': write(toMarkdown(report)); break;
    default:
      write(`Hata: bilinmeyen --format değeri: ${String(values.format)}`);
      return 2;
  }

  return exitCodeFor(report, {
    failOn,
    includeTentative: values['fail-on-tentative'] === true,
  });
}

async function explainCommand(argv: string[], write: Write): Promise<0 | 2> {
  const ruleId = argv[0];
  if (ruleId === undefined) { write('Hata: kural kimliği verilmedi'); return 2; }

  const rule = ruleById.get(ruleId);
  if (rule === undefined) { write(`Hata: bilinmeyen kural: ${ruleId}`); return 2; }

  const docs = await loadKnowledge(KNOWLEDGE_DIR);
  const doc = docs.get(rule.knowledgeId);
  if (doc === undefined) {
    write(`Hata: \`${rule.knowledgeId}\` bilgi bölümü bulunamadı`);
    return 2;
  }

  write(`# ${rule.title}`);
  write(`\`${rule.id}\` · ${rule.cwe.join(', ')} · ASVS ${rule.asvs.join(', ')} · kapsam: ${rule.scope}`);
  write(`Bilgi bölümü: \`${doc.id}\` (güncelleme: ${doc.updated}, güven: ${doc.confidence})`);
  write('');
  write(doc.body);
  return 0;
}

async function knowledgeCommand(argv: string[], write: Write): Promise<0 | 2> {
  const { values } = parseArgs({
    args: argv,
    options: { freshness: { type: 'boolean', default: false } },
  });
  if (values.freshness !== true) { write(USAGE); return 2; }

  const rows = freshnessReport(await loadKnowledge(KNOWLEDGE_DIR), new Date());
  write('Bilgi tabanı tazeliği (en eski önce):');
  for (const row of rows) {
    write(`  ${row.stale ? '!' : ' '} ${row.id.padEnd(46)} ${row.updated}  ` +
      `${String(row.ageDays).padStart(4)} gün  ${row.confidence}`);
  }
  return 0;
}

export async function runCli(argv: string[], write: Write): Promise<0 | 1 | 2> {
  try {
    const [command, ...rest] = argv;
    switch (command) {
      case 'scan': return await scanCommand(rest, write);
      case 'explain': return await explainCommand(rest, write);
      case 'knowledge': return await knowledgeCommand(rest, write);
      case undefined:
      case '--help':
      case '-h': write(USAGE); return 0;
      default: write(`Hata: bilinmeyen komut: ${command}\n\n${USAGE}`); return 2;
    }
  } catch (error) {
    // Araç hatası ile "kod temiz" asla aynı sinyali vermez (spec §9).
    write(`Hata: ${error instanceof Error ? error.message : String(error)}`);
    return 2;
  }
}

if (process.argv[1] !== undefined && import.meta.url === `file://${process.argv[1]}`) {
  process.exitCode = await runCli(process.argv.slice(2), (line) => { process.stdout.write(`${line}\n`); });
}
```

- [ ] **Step 9: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/cli.test.ts`
Expected: PASS (10 test)

"Temiz proje" testi 1 dönerse, `CLEAN` fixture'ının hangi bulguyu ürettiğini `--format json` ile bakarak görün: büyük olasılıkla `header/csp-unsafe-inline` değil, `deps/lockfile-missing` veya bir `tentative` header bulgusudur — `--fail-on critical` bunları zaten geçirmelidir.

- [ ] **Step 10: Commit**

```bash
git add packages/saglitzsecure/src packages/saglitzsecure/tests
git commit -m "feat(saglitzsecure): scan orchestrator, scan store and CLI with CI-grade exit codes"
```

---

## Task 16: MCP sunucusu ve uçtan uca kabul testi

**Files:**
- Create: `packages/saglitzsecure/src/mcp.ts`, `packages/saglitzsecure/src/index.ts`
- Test: `packages/saglitzsecure/tests/mcp.test.ts`, `packages/saglitzsecure/tests/acceptance.test.ts`
- Test fixtures: `packages/saglitzsecure/tests/fixtures/next-app/**`, `packages/saglitzsecure/tests/fixtures/ios-app/**`

**Interfaces:**
- Consumes: `scanProject` (Task 15), `saveScan`, `loadScan`, `paginate` (Task 15), `loadKnowledge`, `freshnessReport` (Task 13), `ruleById` (Task 12)
- Produces: `buildToolHandlers(): ToolHandlers`, `createServer(): McpServer`, `saglitzsecure-mcp` binary

- [ ] **Step 1: MCP araç işleyicileri için başarısız test yaz**

İşleyiciler taşımadan (transport) ayrı test edilir; MCP protokolünü test etmek SDK'nın işidir, bizim işimiz araçların doğru veri döndürmesidir.

`packages/saglitzsecure/tests/mcp.test.ts`:

```ts
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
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
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';",
    });
    const result = await handlers.scan_project({ path: root });

    expect(result.counts.critical).toBeGreaterThan(0);
    expect(result.scanId).toMatch(/^scan_/);
    expect(result.coverage.notes.length).toBeGreaterThan(0);
    expect(result.findings[0]?.evidence[0]?.excerpt).not.toContain('GHIJKLMN');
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
});

describe('knowledge_freshness', () => {
  it('lists every section with an age', async () => {
    const result = await handlers.knowledge_freshness({});
    expect(result.sections.length).toBe(8);
    expect(result.sections[0]).toHaveProperty('ageDays');
  });
});
```

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/mcp.test.ts`
Expected: FAIL — `Failed to resolve import "../src/mcp.js"`

- [ ] **Step 3: `packages/saglitzsecure/src/mcp.ts` yaz**

```ts
#!/usr/bin/env node
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { ruleById, type CoverageStatement, type Finding } from '@saglitz/security-core';
import { z } from 'zod';
import { KNOWLEDGE_DIR } from './cli.js';
import { freshnessReport, loadKnowledge, type KnowledgeSource } from './knowledge.js';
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
    path: string; target?: 'auto' | 'web' | 'apple'; minSeverity?: string;
    scanId?: string; cursor?: string; limit?: number;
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
        report = await scanProject({ root: input.path, target: input.target ?? 'auto' });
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
      const needle = input.topic.toLocaleLowerCase('tr');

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
      'birlikte döner. Sonraki sayfa için aynı `scanId` ve dönen `cursor` ile tekrar çağırın.',
    inputSchema: {
      path: z.string().describe('Taranacak proje dizininin mutlak yolu'),
      target: z.enum(['auto', 'web', 'apple']).optional(),
      minSeverity: z.enum(['critical', 'high', 'medium', 'low', 'info']).optional(),
      scanId: z.string().optional().describe('Var olan bir taramadan sayfalamak için'),
      cursor: z.string().optional(),
      limit: z.number().int().min(1).max(100).optional(),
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
```

- [ ] **Step 4: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/mcp.test.ts`
Expected: PASS (9 test)

- [ ] **Step 5: Kabul testi fixture projelerini oluştur**

`packages/saglitzsecure/tests/fixtures/next-app/package.json`:

```json
{ "name": "next-app", "dependencies": { "next": "^16.0.0", "react": "^19.0.0" } }
```

`packages/saglitzsecure/tests/fixtures/next-app/package-lock.json`:

```json
{ "lockfileVersion": 3 }
```

`packages/saglitzsecure/tests/fixtures/next-app/next.config.js`:

```js
module.exports = {
  async headers() {
    return [{
      source: '/(.*)',
      headers: [{ key: 'Content-Security-Policy', value: "default-src 'self' 'unsafe-inline'" }],
    }];
  },
};
```

`packages/saglitzsecure/tests/fixtures/next-app/src/api.ts`:

```ts
export const ENDPOINT = 'http://api.insecure-example.com/v1';
export const STRIPE_SECRET_KEY = 'sk_live_51HABCDEFGHIJKLMNOPQR';
export function setSession(res: { cookie: (n: string, v: string, o: object) => void }, token: string) {
  res.cookie('session', token, { maxAge: 3600 });
}
```

`packages/saglitzsecure/tests/fixtures/ios-app/MyApp/Info.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>com.example.myapp</string>
	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSAllowsArbitraryLoads</key>
		<true/>
	</dict>
</dict>
</plist>
```

`packages/saglitzsecure/tests/fixtures/ios-app/MyApp/Camera.swift`:

```swift
import AVFoundation

func startCapture() {
    let device = AVCaptureDevice.default(for: .video)
    print(device as Any)
}
```

- [ ] **Step 6: Kabul testini yaz**

`packages/saglitzsecure/tests/acceptance.test.ts` — spec §14.3'teki kabul kriterlerini birebir doğrular:

```ts
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import Ajv from 'ajv';
import { allRules, toSarif } from '@saglitz/security-core';
import { describe, expect, it } from 'vitest';
import { runCli } from '../src/cli.js';
import { scanProject } from '../src/scan.js';

const NEXT_APP = fileURLToPath(new URL('./fixtures/next-app', import.meta.url));
const IOS_APP = fileURLToPath(new URL('./fixtures/ios-app', import.meta.url));
const SARIF_SCHEMA = JSON.parse(readFileSync(
  fileURLToPath(new URL('../../core/tests/fixtures/sarif-2.1.0.schema.json', import.meta.url)), 'utf8'));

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
    const surfaces = [JSON.stringify(report), toSarif(report)];
    for (const surface of surfaces) expect(surface).not.toContain('HIJKLMNOPQR');
  });

  it('ends with a coverage statement', async () => {
    const report = await scanProject({ root: NEXT_APP });
    expect(report.coverage.notes.length).toBeGreaterThan(0);
    expect(report.coverage.scannedFileCount).toBeGreaterThan(0);
  });

  it('emits schema-valid SARIF', async () => {
    const report = await scanProject({ root: NEXT_APP });
    const ajv = new Ajv({ strict: false });
    expect(ajv.validate(SARIF_SCHEMA, JSON.parse(toSarif(report)))).toBe(true);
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
```

- [ ] **Step 7: Kabul testini çalıştır**

Run: `npx vitest run packages/saglitzsecure/tests/acceptance.test.ts`
Expected: PASS (7 test)

- [ ] **Step 8: `packages/saglitzsecure/src/index.ts` yaz**

```ts
export { scanProject, type ScanOptions, VERSION } from './scan.js';
export { saveScan, loadScan, loadLastScan, paginate } from './scanstore.js';
export { loadKnowledge, freshnessReport, ageInDays } from './knowledge.js';
export { buildToolHandlers, createServer } from './mcp.js';
export { runCli, KNOWLEDGE_DIR } from './cli.js';
```

- [ ] **Step 9: Paket meta dosyalarını oluştur**

Her iki `package.json` de `"files"` içinde `LICENSE` ve `README.md` sayar; bu dosyalar olmadan yayınlanan paket eksiktir.

`LICENSE` (depo kökü) — MIT metni, telif satırı `Copyright (c) 2026 Halid Saglam`. Ardından her iki pakete kopyala:

```bash
cp LICENSE packages/core/LICENSE
cp LICENSE packages/saglitzsecure/LICENSE
```

`packages/core/README.md` — bir paragraf: bu paketin ne olduğu (bulgu modeli, kural sistemi, parser gerektirmeyen kurallar), tek bağımlılığının `zod` olduğu ve doğrudan kullanılmak yerine `saglitzsecure` veya `saglitzdesign-mcp` tarafından gömüldüğü.

`packages/saglitzsecure/README.md` — kurulum (`npx saglitzsecure scan .`), MCP yapılandırma örneği (`claude mcp add saglitzsecure -- npx -y saglitzsecure-mcp`), dört MCP aracının listesi, çıkış kodları tablosu ve **kapsam beyanı**: bu sürümün neyi kapsadığı (parser gerektirmeyen 15 kural, web + Apple) ve neyi kapsamadığı (taint analizi, bağımlılık CVE eşleştirmesi, canlı hedef testi). README'de kapsanmayanı yazmamak, aracın iddiasını abartmaktır.

`CHANGELOG.md` (depo kökü) — `## 0.1.0 — 2026-08-14` başlığı altında Faz 0'da eklenen 15 kural, iki yüz (CLI + MCP) ve 8 bilgi bölümü.

- [ ] **Step 10: `core` bağımlılık kısıtını doğrula**

```bash
node -e "const p=require('./packages/core/package.json');const d=Object.keys(p.dependencies||{});if(d.length!==1||d[0]!=='zod'){console.error('core bağımlılıkları kısıtı ihlal edildi:',d);process.exit(1)}console.log('core deps OK:',d)"
```

Expected: `core deps OK: [ 'zod' ]`

- [ ] **Step 11: Tüm test paketini ve derlemeyi çalıştır**

```bash
npm run build && npm test
```

Expected: derleme hatasız, tüm testler yeşil.

- [ ] **Step 12: MCP sunucusunu elle doğrula**

```bash
npx @modelcontextprotocol/inspector node packages/saglitzsecure/dist/mcp.js
```

Inspector'da dört aracın da listelendiğini ve `scan_project`'in bu deponun kendi kökünde çalıştığını gör. Bu adım otomatik test edilmez çünkü doğrulanan şey protokol taşımasıdır, bizim mantığımız değil.

- [ ] **Step 13: Commit**

```bash
git add -A
git commit -m "feat(saglitzsecure): MCP server, package metadata and end-to-end acceptance tests"
```

---

## Task 17: Claude Skills (`security-audit`, `secure-by-default`)

MCP araç açıklaması Claude'a *ne yapabileceğini* söyler; skill *ne zaman ve hangi sırayla*
yapacağını söyler. Faz 0'ın iki skill'i spec §10.4'te tanımlıdır.

**Files:**
- Create: `skills/security-audit/SKILL.md`, `skills/secure-by-default/SKILL.md`, `skills/README.md`
- Modify: `packages/saglitzsecure/package.json` (`files` ve `prepack`)
- Test: `packages/saglitzsecure/tests/skills.test.ts`

**Interfaces:**
- Consumes: MCP araç adları (Task 16), `ruleById`, `allRules` (Task 12), bilgi bölümü kimlikleri (Task 14)
- Produces: `skills/` dizini — iki doğrulanmış skill

- [ ] **Step 1: Başarısız test yaz**

Skill'ler metindir, ama *yanlış* metin olabilirler: var olmayan bir araca ya da silinmiş bir
kural kimliğine atıf yapan bir skill, Claude'u olmayan bir yeteneğe yönlendirir. Bu yüzden
doğrulanırlar.

`packages/saglitzsecure/tests/skills.test.ts`:

```ts
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { allRules } from '@saglitz/security-core';
import { describe, expect, it } from 'vitest';
import { loadKnowledge } from '../src/knowledge.js';
import { KNOWLEDGE_DIR } from '../src/cli.js';

const SKILLS_DIR = fileURLToPath(new URL('../../../skills', import.meta.url));

const MCP_TOOLS = ['scan_project', 'explain_finding', 'security_guide', 'knowledge_freshness'];

function skillFiles(): Array<{ name: string; text: string }> {
  return readdirSync(SKILLS_DIR, { withFileTypes: true })
    .filter((e) => e.isDirectory())
    .map((e) => ({ name: e.name, text: readFileSync(join(SKILLS_DIR, e.name, 'SKILL.md'), 'utf8') }));
}

describe('skills', () => {
  it('ships exactly the two phase 0 skills', () => {
    expect(skillFiles().map((s) => s.name).sort()).toEqual(['secure-by-default', 'security-audit']);
  });

  it('gives every skill the frontmatter Claude needs to select it', () => {
    for (const skill of skillFiles()) {
      const match = /^---\r?\n([\s\S]*?)\r?\n---/.exec(skill.text);
      expect(match, skill.name).not.toBeNull();
      expect(match![1], skill.name).toMatch(/^name:\s*\S+/m);
      expect(match![1], skill.name).toMatch(/^description:\s*\S+/m);
    }
  });

  it('names only MCP tools that actually exist', () => {
    const known = new Set(MCP_TOOLS);
    for (const skill of skillFiles()) {
      const mentioned = skill.text.match(/`([a-z_]+)`/g) ?? [];
      for (const raw of mentioned) {
        const name = raw.replaceAll('`', '');
        // Yalnızca araç adına benzeyenleri denetle: snake_case ve alt çizgi içeren.
        if (!name.includes('_')) continue;
        expect(known.has(name), `${skill.name} → ${name}`).toBe(true);
      }
    }
  });

  it('references only rule ids that exist', () => {
    const known = new Set(allRules.map((r) => r.id));
    for (const skill of skillFiles()) {
      const mentioned = skill.text.match(/`([a-z]+\/[a-z0-9-]+)`/g) ?? [];
      for (const raw of mentioned) {
        const id = raw.replaceAll('`', '');
        if (!/^(secret|header|transport|config|apple|deps)\//.test(id)) continue;
        expect(known.has(id), `${skill.name} → ${id}`).toBe(true);
      }
    }
  });

  it('references only knowledge sections that exist', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    for (const skill of skillFiles()) {
      const mentioned = skill.text.match(/`((?:doctrine|web|apple|research|standards)\/[a-z0-9-]+)`/g) ?? [];
      for (const raw of mentioned) {
        const id = raw.replaceAll('`', '');
        expect(docs.has(id), `${skill.name} → ${id}`).toBe(true);
      }
    }
  });

  it('makes the evidence rule and the coverage statement mandatory in the audit skill', () => {
    const audit = skillFiles().find((s) => s.name === 'security-audit')!;
    expect(audit.text).toContain('kanıt');
    expect(audit.text).toContain('kapsama beyanı');
  });
});
```

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/skills.test.ts`
Expected: FAIL — `ENOENT` (skills dizini yok)

- [ ] **Step 3: `skills/security-audit/SKILL.md` yaz**

```markdown
---
name: security-audit
description: Kullanıcı bir projenin güvenlik analizini, denetimini veya "güvenli mi" sorusunun cevabını istediğinde kullanılır. Web sitesi, backend API, iOS/macOS uygulaması veya GitHub deposu fark etmez. Bulguları kanıtla sunar, kapsanmayan alanları açıkça söyler.
---
```

Gövde şu adımları bu sırayla dayatmalıdır:

1. **Tara.** `scan_project` çağrılır. Kullanıcı hedefi belirtmediyse `target: "auto"`.
2. **Önce kapsama beyanını oku.** Rapordan kullanıcıya bir şey söylemeden önce
   `coverage.rulesNotRun` ve `coverage.skipped` okunur. Bir kural çalışmadıysa o alan
   *denetlenmemiştir*, temiz değildir — ve kullanıcıya bu söylenmeden rapor sunulmaz.
3. **Önem sırasına göre oku, güveni ayrı aktar.** `certain` bulgular kesin ifadeyle,
   `tentative` bulgular "şu koşulda geçerli" biçiminde aktarılır. Bir `tentative` bulguyu
   kesinmiş gibi sunmak, kullanıcıyı gereksiz bir değişikliğe sokar ve aracın güvenilirliğini
   bitirir.
4. **Derinleştir.** Kullanıcı bir bulgu hakkında "neden" diye sorduğunda `explain_finding`
   çağrılır. Cevap oradan gelir; hafızadan değil.
5. **Sayfala.** `nextCursor` döndüyse ve kullanıcı tamamını istiyorsa aynı `scanId` ile
   devam edilir. Tüm bulgular tek seferde okunmaz.

Gövde ayrıca şu yasakları içermelidir:

- **Kanıtsız iddia yok.** Motorun üretmediği bir bulgu, "muhtemelen şu da vardır" diye
  eklenmez. Ek bir şüphe varsa, o bir bulgu değil bir sorudur ve öyle sorulur.
- **Kapsama beyanı atlanmaz.** Rapor sunumu her zaman "neye bakılmadı" ile biter.
- **Düzeltme bu fazda otomatik uygulanmaz.** Kullanıcı düzeltme isterse, bulgunun
  `remediationHint` alanı ve `explain_finding` çıktısı temel alınarak değişiklik önerilir;
  değişiklik uygulandıktan sonra `scan_project` yeniden çalıştırılıp bulgunun kapandığı
  gösterilmeden "düzeltildi" denmez.

- [ ] **Step 4: `skills/secure-by-default/SKILL.md` yaz**

```markdown
---
name: secure-by-default
description: Kullanıcı yeni bir özellik yazarken — oturum açma akışı, API uç noktası, dosya yükleme, çerez yönetimi, Keychain kullanımı, dış servis çağrısı — hangi güvenli varsayılanların baştan uygulanacağını belirlemek için kullanılır. Denetim değil, önleme; kod yazılmadan önce devreye girer.
---
```

Gövde şunları içermelidir:

1. **Konuyu bilgi tabanına bağla.** `security_guide` çağrılır. Dönen bölüm tarihlidir ve
   birincil kaynak taşır; tavsiye oradan alınır.
2. **Konu kapsanmıyorsa uydurma.** `security_guide` "kapsamda değil" dediğinde, cevap da bunu
   söyler ve genel ilkelerle sınırlı kalır. Bir güvenlik aracında makul görünen yanlış
   tavsiye, hiç tavsiye vermemekten kesinlikle daha kötüdür: kullanıcı ona güvenip konuyu
   kapatır.
3. **Yazılan kodu hemen doğrula.** Özellik yazıldıktan sonra `scan_project` çalıştırılır;
   yeni kodun kural ihlali üretmediği gösterilir.

Gövde ayrıca konu → bilgi bölümü eşlemesini vermelidir:

| Kullanıcı ne yazıyor | Okunacak bölüm |
|---|---|
| API anahtarı, dış servis kimlik bilgisi, ortam değişkeni | `doctrine/secrets-management` |
| Oturum, çerez, giriş/çıkış akışı | `doctrine/session-and-cookies` |
| Dış servis çağrısı, webhook, üçüncü taraf API | `doctrine/transport-security` |
| Tarayıcıdan çağrılan API, farklı origin | `web/cors-and-cross-origin` |
| Sayfa şablonu, script yükleme, gömülü içerik | `web/security-headers-csp` |
| Yeni bağımlılık, paket kurulumu | `doctrine/supply-chain` |
| iOS/macOS ağ çağrısı | `apple/ats-and-networking` |
| Kamera, konum, mikrofon, kişiler, Face ID erişimi | `apple/privacy-manifest-and-permissions` |

- [ ] **Step 5: `skills/README.md` yaz**

İki skill'i, ne zaman devreye girdiklerini ve sonraki fazlarda hangilerinin ekleneceğini
(`remediation` ve `threat-modeling` Faz 1, `apple-app-hardening` Faz 2) listeleyen kısa bir
dizin.

- [ ] **Step 6: Skill'leri pakete bağla**

`packages/saglitzsecure/package.json` içinde `files` dizisine `"skills"` ekle ve `prepack`
betiğini iki dizini de kopyalayacak biçimde güncelle:

```json
"files": ["dist", "knowledge", "skills", "LICENSE", "README.md"],
"scripts": {
  "build": "tsc --build",
  "prepack": "node -e \"const {cpSync}=require('node:fs');cpSync('../../knowledge','knowledge',{recursive:true});cpSync('../../skills','skills',{recursive:true})\""
}
```

- [ ] **Step 7: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/skills.test.ts`
Expected: PASS (6 test)

"var olmayan araç adı" testi başarısız olursa, skill metninde backtick içinde alt çizgili bir
kelime geçiyordur (örneğin bir alan adı). Ya adı backtick'ten çıkarın ya da gerçekten bir araç
adıysa yazımını düzeltin — test kasıtlı olarak katıdır.

- [ ] **Step 8: Tüm test paketini çalıştır**

Run: `npm test`
Expected: PASS — tüm dosyalar yeşil.

- [ ] **Step 9: Commit**

```bash
git add skills packages/saglitzsecure
git commit -m "feat(skills): security-audit and secure-by-default Claude skills with reference validation"
```

---

## Faz 0 tamamlanma kontrolü

Spec §14.3'teki kabul kriterlerinin her biri, yukarıdaki hangi adımla karşılandığı:

| Kabul kriteri (spec §14.3) | Karşılandığı yer |
|---|---|
| Gerçek Next.js ve iOS projesinde çalışır, kapsama beyanıyla biter | Task 16, Adım 5–7 |
| MCP sunucusu bağlanır, `scan_project` sayfalanmış sonuç döner | Task 16, Adım 1–4 ve 12 |
| 15 kuralın her biri için pozitif ve negatif fixture testi geçer | Task 6, 8, 9, 11, 12 |
| Bütünlük testleri: bilgi bölümü, CWE, ASVS | Task 12 (kural tarafı), Task 14 (bilgi tarafı) |
| SARIF şema doğrulaması geçer | Task 5, Adım 5; Task 16, Adım 6–7 |
| `@saglitz/security-core` bağımlılıkları yalnızca `zod` | Task 16, Adım 10 |
| Hiçbir çıktı maskesiz sır alıntısı içermez | Task 16, Adım 6 ("does not leak the secret value") |
| Çıkış kodları 0 / 1 / 2 | Task 15, Adım 6; Task 16, Adım 6 |
| İki Claude skill'i, referansları doğrulanmış | Task 17 |

## Faz 0'da bilinçli olarak yapılmayanlar

Spec §14.4'ün karşılığı — bu plan bunları **kapsamaz** ve kapsamaya çalışan bir görev
eklenmemelidir: IR üreticisi, TypeScript ön ucu, taint motoru, Swift kaynak analizi,
`remediation_plan` / `verify_fixes` / `deep_review_protocol` / `threat_model` araçları,
`check_dependencies` ve canlı besleme, macOS uygulaması (Faz 5 — motor köprüsü kararı o
fazın kendi spec'ine aittir, bkz. spec §10.5), ve Faz 1–2'ye ait skill'ler (`remediation`,
`threat-modeling`, `apple-app-hardening`).

Faz 0'ın sözleşmeleri (IR tipleri, `Capability`, `Rule.requires`, kural↔bilgi bağı) bunların
hiçbirini engellemeyecek şekilde tasarlanmıştır; her biri kendi spec'i ve planıyla gelir.


---

## Uygulama sırasında planda düzeltilen kusurlar

Bu plan yürütülürken inceleme turları planın kendi kodunda üç kusur buldu. Kod düzeltildi ve
plan metni senkronlandı; kayıt burada durur ki yeniden koşuda aynı kusurlar üremesin.

| Görev | Kusur | Düzeltme |
|---|---|---|
| T3 | `globToRegExp`, `**` desenini yol parçası sınırı olmadan `.*`'a çeviriyordu: `**/foo` deseni `xfoo` ile de eşleşiyordu. Glob ile yanlış dışlanan dosya `skipped` listesine bile düşmediği için kayıp izsizdi. | `**/` artık `(?:.*/)?` üretiyor; desen sonundaki `**` `.*` kalıyor. Üç regresyon testi eklendi. |
| T6 | `evidenceAt`'in maskelemesi yalnızca tanınan sağlayıcı biçimlerini kapsıyordu; oysa ad-tabanlı tespit dalı tam da o biçimlere uymayan sırları yakalar. `CLIENT_SECRET`/`DB_PASSWORD` bulguları sırrı rapora olduğu gibi yazıyordu (spec §5.2 ihlali). | `evidenceAt`'e isteğe bağlı `redact` span'i eklendi (yukarıdaki kod). Sağlayıcı biçimlerinde kullanılmaz — okunabilir önek korunur. |
| T7 | `extractHeaders`, header adını DEĞERİN içinde de eşliyordu: bir CSP'deki `report-uri /x-frame-options` metni X-Frame-Options'ı "tanımlı ama okunamıyor" diye kaydettiriyordu. Task 8 bunu meşru `helmet()` durumuyla karıştırıp gerçekten eksik korumayı sessizce geçerdi. | İki taraflı bildirim-bağlamı kontrolü: adın önünde satır başı/`(`/`,`/`{`/`:`, ardında `,`/`:`/`=`/`)` aranıyor. |
| T7 | `parseCsp` yinelenen yönergede SONUNCUYU tutuyordu; CSP spesifikasyonu ve tarayıcılar İLKİNİ uygular — yani gerçekte yürürlükte olan politikanın tersi değerlendiriliyordu. | `if (!out.has(key))` ile ilk-kazanır. |
| T7 | Şablon değişkeni taşıyan değer (`max-age=${age}`) somut bir dize olarak kaydediliyordu; uydurulmuş bir politika rapora gerçekmiş gibi girebilirdi. | `${` içeren değer artık `undefined` — "tanımlı ama okunamıyor". |
| T7 | `_headers` biçiminde 600 karakterlik pencereyi aşan CSP sessizce kırpılıyordu (tırnaklı biçimler doğru davranıp `undefined` dönüyordu). | Çıplak iki nokta deseni artık satırın tamamına karşı çalışıyor. |
| T8 | `csp-unsafe-inline`, `'strict-dynamic'` varken de bulgu üretiyordu. Tarayıcı `'unsafe-inline'`ı orada da yok sayar ve bu, Google'ın önerdiği "Strict CSP" kalıbının ta kendisi — üstelik bu, dosyanın tek `certain` kuralıydı, yani sahip olmadığı kesinliği iddia ediyordu. | `'strict-dynamic'` nonce/hash ile birlikte etkisizleştirici sayıldı; nonce/hash artık en az bir karakter gerektiriyor ve eşleşme büyük/küçük harfe duyarsız. |
| T8 | `frame-ancestors-missing` yalnızca `X-Frame-Options`ın VARLIĞINA bakıyordu; `ALLOWALL` gibi hiçbir koruma sağlamayan bir değer kuralı susturuyordu. | Yalnızca `DENY`/`SAMEORIGIN` koruma sayılıyor; okunamayan değerde sessiz kalınıyor; koruma sağlamayan değerde bulgu o değeri adıyla söylüyor. |
| T9 | `argumentSlice` 600 karakterde kesip dengelenmemiş bir dilim döndürüyordu; `httpOnly`/`secure`/`sameSite` üçünü de ayarlamış GÜVENLİ bir çerez "hepsi eksik" diye bildiriliyordu. | Pencere 4000; dengelenemezse `undefined` ve çağrı bildirilmez; `limitations` bunu söylüyor. Aynı ilke `Set-Cookie` değeri bir yardımcı fonksiyondan geliyorsa da uygulanıyor. |
| T9 | `cors({ origin: true, credentials: true })` hiç görülmüyordu — `origin: true`, cors paketinde "isteğin Origin'ini yansıt" demektir ve CWE-942'nin gerçek dünyadaki en yaygın yazımıdır. | Desene eklendi. |
| T9 | CORS kuralı dosya kapsamlı korelasyon yapıp `certain` iddia ediyor, yalnızca origin konumunu kanıt gösteriyor ve kapsamı açıklamıyordu. | Her iki konum da kanıt; aynı ifadedeki ikili `certain`, uzaktaki ikili `firm`; dosya kapsamı `limitations`ta. |
| T9 | `http://` eşleşmesi büyük/küçük harfe duyarlıydı (`HTTP://…` kaçıyordu); çerez şiddeti her zaman `high`'dı. | `gi` bayrağı + host küçük harfe indiriliyor; oturum çerezleri `high`, diğerleri `medium`, adı okunamayan `high`. |
| T10 | Plist okuyucunun hata metni `'İkili (binary) plist…'` (Türkçe büyük İ) iken testi `toContain('ikili')` arıyordu; farklı kod noktaları olduğu için dize kendi testini asla geçemezdi. Testi geçirmek için metin küçük `i` yapılınca kullanıcıya giden Türkçe bozuldu. | Metin geri alındı; test belirsiz karakteri içermeyen `'(binary) plist'` alt dizesini arıyor. Bu, planda üçüncü kez "test ürün metnini bozdurdu" vakasıydı. |
| T10 | `plistGet` yolu naif biçimde noktadan bölüyordu. ATS'in `NSExceptionDomains` sözlüğü ALAN ADLARIYLA anahtarlanır (`api.example.com`), yani gerçekten tanımlı bir istisna `undefined` dönüyor ve "ayar yok" ile ayırt edilemiyordu — hem de her kuralın çağıracağı erişimcide. | Kesin `readonly string[]` biçimi eklendi; dize biçiminde her seviyede kalan yola uyan EN UZUN anahtar seçiliyor. |
| T10 | Dizi elemanları yola indekssiz katıldığı için iki kardeş `dict` içindeki aynı adlı anahtar tek bir `keyLines` girdisine çakışıyor, bulgu yanlış satırı gösteriyordu. | Eleman indeksi yola katılıyor (`Items.0.Name`). |
| T11 | `parseOrThrow` doğru içgüdüyü yanlış katmana nişanlıyordu: bir `Info.plist` ikili olduğunda kural fırlatıyor, registry de o kuralın DİĞER dosyada zaten bulduğu HIGH şiddetli ATS açığını beraberinde çöpe atıyordu. Uygulama + eklenti hedefli projeler sıradan olduğu için bu bir köşe durumu değil. | Dosya başına ele alınıyor; okunamayan her dosya `info` şiddetinde bir bulgu olarak raporda adıyla görünüyor ve "temiz sayılamaz" diyor. |
| T11 | Testin `toContain('izin')` iddiası hiç eşleşemezdi: Türkçede `izin` + iyelik eki `izni` olur (ünlü düşmesi), yani alt dize yok. Düzeltilmiş `toContain('İzin')` ise her bulguda bulunan sabit önekle tetikleniyordu — testin asıl işini sınamıyordu. | İddia `'kamera izni'` ekini pinliyor; ek silinirse test kırmızıya döner. |
| T12 | `deps/lockfile-missing` tek bir kök `package.json` varsayıyordu. İki yönde birden yanılıyordu: kökte bağımlılığı olmayan bir monorepo'da alt paketin kilitsiz bağımlılıkları hiç görülmüyor, `test/fixtures/` içindeki alakasız bir kilit ise gerçek kökü susturuyordu. | Yerellik modeli: kilit dosyası bulunduğu dizini ve altını kapsar; her manifest kendi dizininden köke yürüyerek kapsayan kilidi arar; kapsanmayan her manifest ayrı bulgu. |
| T12 | Bütünlük testinin kapsam-örtüşme iddiası oyunlanabilirdi: iki Apple kuralı silinip alakasız bir kural `apple` etiketlense test yine geçerdi. | On beş kimliğin tam envanteri + aile/kapsam tutarlılık kontrolü (`apple/*` ⇔ `scope: 'apple'`) eklendi. |
| T13 | `updated: '2026-13-45'` frontmatter regex'ine uyuyor ama `new Date()` `NaN` üretiyordu; `NaN > 90` her zaman `false` olduğu için `volatile` bir bölüm SONSUZA KADAR taze görünüyordu. Tazelik garantisinin tamamı bu tek karşılaştırmaya dayanıyordu. | Takvim doğrulaması (ISO gidiş-dönüş, `2026-02-31` de yakalanıyor, `2024-02-29` kabul ediliyor) + staleness ifadesi `!(ageDays <= N)` biçimine çevrildi — bu biçim `NaN`de `true` döner. |
| T13 | `KNOWLEDGE_DIR` `cli.ts`'te tanımlanıp `mcp.ts` tarafından import ediliyordu (iki yüz birbirine bağlanıyordu) ve tek sabit yol, `prepack` dizini paketin içine kopyaladığı için yayınlanmış pakette bilgi tabanını bulamıyordu. | `knowledge.ts`'e taşındı ve iki düzeni birden çözüyor; boş bir dizinin gerçek içeriği gölgelememesi için `existsSync` yerine içerik sınanıyor. |
| T14 | Plan, kaynakları ASVS 4.0.3 / SLSA v1.0 / "RFC 6265bis" olarak adlandırıyordu. Üçü de geçersiz: ASVS 5.0.0 bölümleri yeniden numaraladı, SLSA v1.0 "Retired", RFC 6265bis hâlâ IETF taslağı (RFC numarası yok). | Belgeler güncel sürümleri, immutable etiketlere sabitlenmiş URL'lerle alıntılıyor; her URL yazılmadan önce fetch edilip başlığı doğrulandı. |
| T14 | Bütünlük testi, brief'in en çok önemsediği garantiyi (`## Sınırlar` esaslı olmalı) 40 karakterlik bir alt sınırla koruyordu — tek cümlelik bir kaçamak geçerdi. Başlık kontrolü de sırasızdı ve kod çiti içindeki satırları başlık sayıyordu. | Eşik 400 karakter + birden fazla cümle; başlıklar satır başına sabitlenip SIRALI karşılaştırılıyor; kod çitleri taranmadan önce çıkarılıyor. |
| T14 | `prepack`, bilgi tabanını `packages/saglitzsecure/knowledge/` altına kopyalıyor, orası gitignore'da değildi ve `resolveKnowledgeDir()` o kopyayı tercih ediyordu. Bütünlük testi kendi sabit yolunu kullandığı için bayat bir kopya commit edilse CLI/MCP eski içeriği sunarken testler yeşil kalırdı. | Dizin gitignore'a eklendi; test artık `KNOWLEDGE_DIR`i sevk edilen çözümleyiciden alıyor. |
| T12/T14b | Kuralların `asvs` alanları ASVS 4.0.3 numaralarını taşıyordu; bilgi tabanı ise 5.0.0 alıntılıyordu. 5.0.0 bölümleri yeniden numaraladığı için üç çerez etiketi (`V3.4.1/.2/.3`) 5.0.0'da sırasıyla HSTS, CORS ve CSP gereksinimlerine denk geliyordu — yani kullanıcı yanlış ama makul görünen bir gereksinime varıyordu. | On iki referans, OWASP'ın `v5.0.0`-sabitli resmî eşleme dosyasına karşı doğrulanarak çevrildi; `ASVS_VERSION` sabiti eklendi ve markdown/SARIF çıktısında sürüm açıkça yazılıyor. |
| T15 | `loadScan`, doğrulanmamış `scanId`den dosya yolu kuruyordu; traversal segmentleri onurlandırılıyordu. CLI kendi ürettiği kimliği verdiği için bugün zararsızdı, ama T16'da `scanId` MCP istemcisinden gelecekti. | `scan_[0-9a-f]{16}` biçimi, dosya sistemine dokunulmadan ÖNCE doğrulanıyor. |
| T15 | `paginate`, `limit: 0`da ilerlemeyen imleç (istemci sonsuz döner) ve negatif limitte `slice` semantiği yüzünden 25 bulgudan 20'sini döndürüyordu. | Kırpma değil RED: çağıran argümanının yanlış olduğunu öğrenmeli, makul görünen bir sayfa almamalı. |
| T15 | Rapor, bulguların test/fixture dosyalarını da kapsadığını söylemiyordu. Araç bu depoda 38 bulgunun 35'ini test dosyalarında buluyor; kullanıcı bunu bilmezse sayılara güvenini kaybeder. | Kapsama beyanına bir satır eklendi. Yol dışlama bayrağı Faz 0 kapsamında değil; Faz 1 önerisi olarak kayıtlı. |
| T16 | Kabul testinin "sır sızmıyor" iddiası, CLI'ın VARSAYILAN çıktı biçimini (`toMarkdown`) hiç denetlemiyordu; ayrıca yalnızca sırrın kuyruğunu arıyordu, yani ilk 20 karakterlik kısmi bir sızıntı geçerdi. | Üç yüzey de denetleniyor (JSON, SARIF, markdown), tam sır dizesi de aranıyor, ve `sk_live_51` önekinin KALDIĞI ayrıca doğrulanıyor — aşırı maskeleme de bir başarısızlıktır. |
| T16 | `security_guide`, boş bir konu ile çağrıldığında sekiz bölümün hepsini döndürüp "8 bölüm bulundu" diyordu; boş sorgu tam kapsama gibi okunuyordu. | Boş ve yalnızca boşluk içeren konu, standart "kapsamda değil" yoluna düşürülüyor. |
| T17 | Skill doğrulama testinin kural-kimliği ve bilgi-kimliği iddiaları İKİSİ DE `apple/` önekini kendine mal ediyordu; zorunlu konu tablosundaki `apple/ats-and-networking` (bir bilgi kimliği) kendi testini geçemezdi. | Her iki test de kimliğin kural VEYA bilgi bölümü olarak var olmasını arıyor; sahte araç/kural/bilgi adlarının hâlâ reddedildiği deneyle doğrulandı. |
| T17 | Brief'in testi `KNOWLEDGE_DIR`i `cli.ts`'ten import ediyordu; orası onu dışa aktarmıyor (T15'te `knowledge.ts`'e taşınmıştı). | Diğer testlerin kullandığı yola çevrildi. |
| T6 | `SECRET_NAME` yalnızca `UPPER_SNAKE_CASE` eşliyordu; `clientSecret`, `apiKey`, `dbPassword` görünmüyordu. Ayrıca `/^[A-Za-z ]+$/` guard'ı hem gerçek parolaları bastırıyor hem ASCII olmadığı için Türkçe arayüz dizelerini sır sanıyordu. | `normaliseIdentifier` ile camelCase normalize ediliyor; guard üç dar kurala bölündü (boşluk = cümle, tek karakter tekrarı = doldurma, ad PLACEHOLDER/EXAMPLE/DUMMY diyorsa atla). |

Kuralların güncel hâli için `packages/core/src/rules/secrets.ts` ve `packages/core/src/text.ts`
kaynaktır; bu plan onların türetildiği argümandır.
