import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
// A plain .mjs dev script, shared with scripts/preflight-release.mjs so the release gate
// and this test cannot drift into checking two different things. `allowJs` in
// tsconfig.tests.json lets the typecheck read its JSDoc rather than treat it as `any`.
import {
  analyzeCoreBoundary,
  coreEntryBypasses,
  DEFAULT_ALLOWED_BUILTINS,
} from '../../../scripts/core-boundary.mjs';

const CORE_DIR = fileURLToPath(new URL('../src/core', import.meta.url));
const PACKAGE_SRC = resolve(CORE_DIR, '..');

interface Violation {
  file: string;
  line: number;
  specifier: string;
  reason: string;
}
interface Analysis {
  fileCount: number;
  specifierCount: number;
  externalPackages: string[];
  builtins: string[];
  violations: Violation[];
}
interface Bypass {
  file: string;
  line: number;
  specifier: string;
  resolved: string;
}
const analyze = (opts: { coreDir: string; allowedPackages?: string[] }): Analysis =>
  analyzeCoreBoundary(opts) as Analysis;

/**
 * Until 0.4.0 the rule engine was its own npm package (`@saglitz/security-core`) and
 * npm enforced two properties for free: exactly one runtime dependency (`zod`), and no
 * knowledge of MCP, the CLI or any other face of the tool. The package wall is gone;
 * these tests are the wall now. See `scripts/core-boundary.mjs` for why the check
 * parses the sources instead of grepping them.
 */
describe('the rule engine stays behind its boundary', () => {
  it('imports nothing outside src/core, no package other than zod, and no builtin off the list', () => {
    const result = analyze({ coreDir: CORE_DIR });
    expect(result.violations).toEqual([]);
  });

  // A check that scans nothing passes everything. This is the guard against the
  // previous test becoming a tautology by way of an empty or mis-pointed directory:
  // the numbers below are lower bounds on what the engine actually contains today, and
  // they are compared against the analyser's report of what it READ, not against
  // themselves.
  it('actually read the engine — the empty scan cannot pass', () => {
    const result = analyze({ coreDir: CORE_DIR });
    expect(result.fileCount).toBeGreaterThanOrEqual(20);
    expect(result.specifierCount).toBeGreaterThanOrEqual(40);
    // The engine really does import node builtins; seeing them proves specifiers are
    // being extracted rather than silently dropped.
    expect(result.builtins).toContain('node:crypto');
  });

  // The engine's permitted dependency list is `{ zod }`, and today it does not even
  // spend that one: nothing outside node builtins is imported at all. Pinning the
  // observed set (rather than only "is a subset of the allowed set") makes the arrival
  // of a first real third-party import a deliberate, visible act.
  it('spends no third-party dependency at all today', () => {
    const result = analyze({ coreDir: CORE_DIR });
    expect(result.externalPackages).toEqual([]);
  });

  // Node builtins are NOT free. "Only depends on zod" was always an incomplete statement
  // of the constraint — `node:child_process` is not an npm dependency either, and for a
  // security scanner the property worth being able to state is that the part which reads
  // your source cannot execute anything or open a socket. The observed set is pinned
  // exactly, so widening it is a deliberate, reviewed act rather than a side effect of
  // writing an import.
  it('reaches for exactly three node builtins, none of which can run or connect anything', () => {
    const result = analyze({ coreDir: CORE_DIR });
    expect(result.builtins).toEqual(['node:crypto', 'node:fs/promises', 'node:path']);
    expect(DEFAULT_ALLOWED_BUILTINS).toEqual(['node:crypto', 'node:fs/promises', 'node:path']);
  });

  // Proof the check bites. Each fixture below is the exact mistake the vanished package
  // wall used to make impossible; if the analyser returned "no violations" for a
  // directory, these would fail.
  describe('rejects what the package boundary used to reject', () => {
    let dir: string;
    let core: string;

    beforeEach(async () => {
      dir = await mkdtemp(join(tmpdir(), 'core-boundary-'));
      core = join(dir, 'src', 'core');
      await mkdir(join(core, 'rules'), { recursive: true });
      await writeFile(join(dir, 'src', 'mcp.ts'), 'export const face = 1;\n', 'utf8');
      await writeFile(join(core, 'types.ts'), 'export type Finding = { id: string };\n', 'utf8');
    });
    afterEach(async () => {
      await rm(dir, { recursive: true, force: true });
    });

    const write = (rel: string, body: string) => writeFile(join(core, rel), body, 'utf8');
    const violationsFor = async (rel: string, body: string) => {
      await write(rel, body);
      return analyze({ coreDir: core }).violations;
    };

    it('a clean fixture produces no violations — the fixtures below fail for their content', async () => {
      const violations = await violationsFor(
        'rules/ok.ts',
        "import { createHash } from 'node:crypto';\nimport type { Finding } from '../types.js';\n" +
          'export const h = (f: Finding) => createHash("sha256").update(f.id).digest("hex");\n',
      );
      expect(violations).toEqual([]);
    });

    it('the MCP SDK', async () => {
      const violations = await violationsFor(
        'rules/bad.ts',
        "import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\nexport const s = McpServer;\n",
      );
      expect(violations).toHaveLength(1);
      expect(violations[0]!.specifier).toBe('@modelcontextprotocol/sdk/server/mcp.js');
      expect(violations[0]!.reason).toContain('@modelcontextprotocol/sdk');
    });

    // The class the old `dependencies must be { zod }` check could never have caught:
    // neither of these is an npm dependency, so nothing about a package.json — or about
    // the vanished package wall — ever stood in their way.
    it('a builtin that can execute something', async () => {
      const violations = await violationsFor(
        'rules/bad.ts',
        "import { execSync } from 'node:child_process';\nexport const run = execSync;\n",
      );
      expect(violations).toHaveLength(1);
      expect(violations[0]!.specifier).toBe('node:child_process');
      expect(violations[0]!.reason).toContain('spawning a process');
    });

    it('a builtin that can open a socket', async () => {
      const violations = await violationsFor(
        'rules/bad.ts',
        "import { get } from 'node:http';\nexport const fetchIt = get;\n",
      );
      expect(violations.map((v) => v.specifier)).toEqual(['node:http']);
    });

    // `node:path` and `path` name the same module, so the allowlist must not be evadable
    // by dropping the prefix — in either direction.
    it('but not the three builtins the engine legitimately needs, prefixed or not', async () => {
      const violations = await violationsFor(
        'rules/ok2.ts',
        "import { createHash } from 'node:crypto';\nimport { readFile } from 'fs/promises';\n" +
          "import { join } from 'path';\nexport const use = [createHash, readFile, join];\n",
      );
      expect(violations).toEqual([]);
    });

    it('and the allowlist cannot be evaded by dropping the node: prefix', async () => {
      const violations = await violationsFor(
        'rules/bad.ts',
        "import { execSync } from 'child_process';\nexport const run = execSync;\n",
      );
      expect(violations.map((v) => v.specifier)).toEqual(['child_process']);
    });

    it('a YAML parser', async () => {
      const violations = await violationsFor(
        'rules/bad.ts',
        "import { parse } from 'yaml';\nexport const p = parse;\n",
      );
      expect(violations.map((v) => v.specifier)).toEqual(['yaml']);
    });

    it('a module outside the engine, even as a type', async () => {
      const violations = await violationsFor(
        'rules/bad.ts',
        "import type { face } from '../../mcp.js';\nexport type F = typeof face;\n",
      );
      expect(violations).toHaveLength(1);
      expect(violations[0]!.reason).toContain('reaches OUT');
    });

    // The forms a text grep for `^import` would walk straight past.
    it('a re-export, a dynamic import and a require', async () => {
      const violations = await violationsFor(
        'rules/bad.ts',
        "export { face } from '../../mcp.js';\n" +
          "export const later = () => import('yaml');\n" +
          "export const legacy = () => require('@modelcontextprotocol/sdk');\n",
      );
      expect(violations).toHaveLength(3);
      expect(violations.map((v) => v.specifier).sort()).toEqual([
        '../../mcp.js',
        '@modelcontextprotocol/sdk',
        'yaml',
      ]);
    });

    it('an import whose specifier cannot be read at all', async () => {
      const violations = await violationsFor(
        'rules/bad.ts',
        'export const sneaky = (name: string) => import(name);\n',
      );
      expect(violations).toHaveLength(1);
      expect(violations[0]!.specifier).toBe('<computed dynamic-import>');
    });

    // The mirror image: a string that merely LOOKS like an import must not be reported.
    // The engine is full of source-code-shaped literals (that is what the rules match
    // against), so a text scan would fail this one in the other direction.
    it('but not an import-shaped string or comment, which the rules are full of', async () => {
      const violations = await violationsFor(
        'rules/patterns.ts',
        "// import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';\n" +
          "export const PATTERN = \"import { parse } from 'yaml';\";\n" +
          'export const TEMPLATE = `require("@modelcontextprotocol/sdk")`;\n',
      );
      expect(violations).toEqual([]);
    });
  });

  // The other half of the old package boundary, pointing the other way. As a published
  // package the engine had ONE entry point; `dist/rules/apple.js` was unreachable from
  // outside no matter how convenient it would have been. Inside one package every file
  // is reachable from every other, so this pins the direction of travel: the faces enter
  // through `src/core/index.ts`.
  it('the faces enter the engine through its index, not through its internals', () => {
    const bypasses = coreEntryBypasses({ faceDir: PACKAGE_SRC, coreDir: CORE_DIR }) as Bypass[];
    expect(bypasses).toEqual([]);
  });

  it('and that entry-point check is not vacuous', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'core-entry-'));
    try {
      const core = join(dir, 'core');
      await mkdir(join(core, 'rules'), { recursive: true });
      await writeFile(join(core, 'index.ts'), "export * from './rules/apple.js';\n", 'utf8');
      await writeFile(join(core, 'rules', 'apple.ts'), 'export const appleRules = [];\n', 'utf8');
      await writeFile(join(dir, 'clean.ts'), "export { appleRules } from './core/index.js';\n", 'utf8');
      expect(coreEntryBypasses({ faceDir: dir, coreDir: core })).toEqual([]);

      await writeFile(join(dir, 'greedy.ts'), "export { appleRules } from './core/rules/apple.js';\n", 'utf8');
      const bypasses = coreEntryBypasses({ faceDir: dir, coreDir: core }) as Bypass[];
      expect(bypasses).toHaveLength(1);
      expect(bypasses[0]!.resolved).toBe(join('rules', 'apple.ts'));
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
