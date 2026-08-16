//
// The wall that used to be a package boundary.
//
// Until 0.4.0 the rule engine lived in its own workspace, `packages/core`, published
// as `@saglitz/security-core`. That split bought exactly two guarantees, and npm
// enforced both for free:
//
//   1. the engine has ONE runtime dependency, `zod` — no XML parser, no YAML parser,
//      no HTTP client (the rules read text, and a rule that needs a parser is a rule
//      that has stopped being a rule);
//   2. the engine knows nothing about MCP, the CLI, or any other face — it cannot
//      import them, because they were not in its dependency graph.
//
// 0.4.0 collapsed the two packages into one and the engine moved to
// `packages/saglitzsecure/src/core/`. Nothing about the code changed; what changed is
// that `import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'` inside
// `src/core/rules/apple.ts` now RESOLVES. The wall is gone, so the wall has to be a
// test.
//
// This module is that test's engine, and preflight's. It parses every file under the
// core directory with the TypeScript compiler's own parser and reads the module
// specifiers out of the AST — NOT out of the source text. The difference matters:
// a regex over the text cannot tell an import from the same string inside a comment,
// a template literal or a rule pattern (this engine is full of source-code-shaped
// string literals, so a text scan would be noisy in both directions), and it does not
// see `export … from`, `import type`, `import()` in a type position, or
// `import x = require(...)`. The parser sees all of them.
//
// What it deliberately reports rather than ignores: a dynamic `import()` or
// `require()` whose argument is not a literal string. Such a call is a hole this check
// cannot see through, so it is a violation by construction rather than a silent pass.
//
// It is also STRICTER than the package boundary ever was, in two places, and both are
// deliberate:
//
//   - node builtins are allowlisted rather than waved through (see
//     DEFAULT_ALLOWED_BUILTINS). npm never had an opinion about `node:child_process`,
//     because it is not a dependency — but a rule engine that can spawn a process is not
//     a rule engine, and for a SECURITY scanner "the part that reads your source cannot
//     execute anything or open a socket" is the property worth being able to state;
//   - the permitted package list is a literal here, not a read of the merged
//     package.json. That file now legitimately carries `yaml` and
//     `@modelcontextprotocol/sdk` for the CLI and MCP faces; deriving the engine's budget
//     from it would quietly permit both inside the engine.

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { builtinModules } from 'node:module';
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import ts from 'typescript';

const SOURCE_EXTENSIONS = ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs'];
const BUILTINS = new Set([...builtinModules, ...builtinModules.map((m) => `node:${m}`)]);

/**
 * Node builtins are NOT waved through. "Its only runtime dependency is zod" was always
 * an incomplete statement of the constraint: `node:child_process` and `node:http` are
 * not npm dependencies, and an engine that can spawn a process or open a socket has
 * stopped being a parser-free rule engine no matter what its package.json says. For a
 * security scanner that property is the interesting one — the tool reads your source, and
 * the part of it that reads your source cannot execute anything or phone anywhere.
 *
 * So the budget is an ALLOWLIST of what the engine actually needs, and it is deliberately
 * short. `node:crypto` computes finding fingerprints, `node:fs/promises` and `node:path`
 * are the discovery layer walking the tree. Anything else — a process, a socket, a worker,
 * a VM — is a violation, and widening this list should be an argued decision rather than
 * a side effect of writing an import.
 */
export const DEFAULT_ALLOWED_BUILTINS = ['node:crypto', 'node:fs/promises', 'node:path'];

/** `node:path` and `path` name the same module; compare them the same way. */
const bareBuiltin = (specifier) => (specifier.startsWith('node:') ? specifier.slice(5) : specifier);

/** Every file under `dir` that the TypeScript parser can read, recursively. */
function sourceFilesUnder(dir) {
  const out = [];
  for (const entry of readdirSync(dir).sort()) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) out.push(...sourceFilesUnder(full));
    else if (SOURCE_EXTENSIONS.some((ext) => entry.endsWith(ext))) out.push(full);
  }
  return out;
}

/**
 * Every module specifier in one file, read from the AST. Non-literal dynamic
 * specifiers come back as `{ text: null }` so the caller can refuse them.
 */
function specifiersIn(fileName, text) {
  const source = ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  const found = [];
  const record = (node, kind) => {
    if (node === undefined) return;
    if (ts.isStringLiteralLike(node)) found.push({ text: node.text, kind, pos: node.getStart(source) });
    else found.push({ text: null, kind, pos: node.getStart(source) });
  };

  const visit = (node) => {
    if (ts.isImportDeclaration(node)) record(node.moduleSpecifier, 'import');
    else if (ts.isExportDeclaration(node) && node.moduleSpecifier) record(node.moduleSpecifier, 'export-from');
    else if (ts.isImportEqualsDeclaration(node) && ts.isExternalModuleReference(node.moduleReference)) {
      record(node.moduleReference.expression, 'import-equals');
    } else if (ts.isImportTypeNode(node)) {
      const arg = node.argument;
      record(ts.isLiteralTypeNode(arg) ? arg.literal : arg, 'import-type');
    } else if (ts.isCallExpression(node)) {
      if (node.expression.kind === ts.SyntaxKind.ImportKeyword) record(node.arguments[0], 'dynamic-import');
      else if (ts.isIdentifier(node.expression) && node.expression.text === 'require') {
        record(node.arguments[0], 'require');
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return found.map((s) => ({
    ...s,
    line: source.getLineAndCharacterOfPosition(s.pos).line + 1,
  }));
}

/** `@scope/name/deep/path` → `@scope/name`; `yaml/dist/x` → `yaml`. */
function packageNameOf(specifier) {
  const parts = specifier.split('/');
  return specifier.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0];
}

/**
 * Resolve a relative specifier the way NodeNext does from TypeScript source: the
 * specifier names the EMITTED `.js`, the file on disk is the `.ts`.
 */
function resolveRelative(fromFile, specifier) {
  const base = resolve(dirname(fromFile), specifier);
  const candidates = [base];
  const rewrites = { '.js': ['.ts', '.tsx', '.d.ts'], '.mjs': ['.mts'], '.cjs': ['.cts'] };
  for (const [from, tos] of Object.entries(rewrites)) {
    if (base.endsWith(from)) for (const to of tos) candidates.push(base.slice(0, -from.length) + to);
  }
  for (const ext of SOURCE_EXTENSIONS) candidates.push(base + ext, join(base, `index${ext}`));
  return candidates.find((c) => existsSync(c) && statSync(c).isFile()) ?? null;
}

function isInside(dir, file) {
  const rel = relative(dir, file);
  return rel !== '' && rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

/**
 * Analyse the core directory.
 *
 * @param {object} opts
 * @param {string} opts.coreDir absolute path to the rule engine's directory
 * @param {string[]} [opts.allowedPackages] bare packages the engine may import
 * @param {string[]} [opts.allowedBuiltins] node builtins the engine may import; see
 *   DEFAULT_ALLOWED_BUILTINS for why this is an allowlist and not "any builtin"
 * @returns {{ fileCount: number, specifierCount: number, externalPackages: string[],
 *            builtins: string[], imports: Array<{file: string, line: number, kind: string, specifier: string|null, resolved: string|null}>,
 *            violations: Array<{file: string, line: number, specifier: string, reason: string}> }}
 */
export function analyzeCoreBoundary({
  coreDir,
  allowedPackages = ['zod'],
  allowedBuiltins = DEFAULT_ALLOWED_BUILTINS,
}) {
  const allowed = new Set(allowedPackages);
  const allowedBuiltinSet = new Set(allowedBuiltins.map(bareBuiltin));
  const files = sourceFilesUnder(coreDir);
  const violations = [];
  const imports = [];
  const externalPackages = new Set();
  const builtins = new Set();
  let specifierCount = 0;

  for (const file of files) {
    const rel = relative(coreDir, file);
    for (const spec of specifiersIn(file, readFileSync(file, 'utf8'))) {
      specifierCount += 1;
      const at = { file: rel, line: spec.line };
      imports.push({
        file: rel,
        line: spec.line,
        kind: spec.kind,
        specifier: spec.text,
        resolved: spec.text !== null && spec.text.startsWith('.') ? resolveRelative(file, spec.text) : null,
      });
      if (spec.text === null) {
        violations.push({
          ...at,
          specifier: `<computed ${spec.kind}>`,
          reason:
            `a ${spec.kind} whose specifier is not a literal string. The boundary cannot be ` +
            'decided by reading it, so it is refused rather than waved through.',
        });
        continue;
      }
      const specifier = spec.text;
      if (specifier.startsWith('.')) {
        const target = resolveRelative(file, specifier);
        if (target === null) {
          violations.push({ ...at, specifier, reason: 'relative import resolves to no file on disk' });
        } else if (!isInside(coreDir, target)) {
          violations.push({
            ...at,
            specifier,
            reason:
              `reaches OUT of the rule engine, to ${relative(coreDir, target)}. The engine may not ` +
              'know about the CLI, the MCP server or any other face of the tool.',
          });
        }
        continue;
      }
      if (BUILTINS.has(specifier) || BUILTINS.has(packageNameOf(specifier))) {
        builtins.add(specifier);
        if (!allowedBuiltinSet.has(bareBuiltin(specifier))) {
          violations.push({
            ...at,
            specifier,
            reason:
              `"${specifier}" is a node builtin, but not one the rule engine is allowed ` +
              `(${allowedBuiltins.join(', ')}). Being a builtin rather than an npm package is not ` +
              'a licence: the engine reads source text, so it has no business spawning a process, ' +
              'opening a socket or evaluating code.',
          });
        }
        continue;
      }
      const pkg = packageNameOf(specifier);
      externalPackages.add(pkg);
      if (!allowed.has(pkg)) {
        violations.push({
          ...at,
          specifier,
          reason:
            `"${pkg}" is not among the rule engine's permitted runtime dependencies ` +
            `(${[...allowed].join(', ')}). The rules read text; they take no parser and no client.`,
        });
      }
    }
  }

  return {
    fileCount: files.length,
    specifierCount,
    externalPackages: [...externalPackages].sort(),
    builtins: [...builtins].sort(),
    imports,
    violations,
  };
}

/**
 * The other half of the vanished package boundary. `@saglitz/security-core` had a
 * published entry point (`dist/index.js`); a consumer could not reach `dist/rules/
 * apple.js` even if it wanted to, so the engine's public surface was a decision. Inside
 * one package every file is reachable from every other, and the faces (CLI, MCP server,
 * scan orchestration) could start importing engine internals one convenience at a time.
 *
 * This reports every import that crosses from `faceDir` INTO `coreDir` without going
 * through `coreDir/index.*`.
 */
export function coreEntryBypasses({ faceDir, coreDir }) {
  const entry = ['index.ts', 'index.js', 'index.mts'].map((f) => join(coreDir, f));
  const out = [];
  for (const file of sourceFilesUnder(faceDir)) {
    if (isInside(coreDir, file)) continue; // the engine's own internals are its business
    for (const spec of specifiersIn(file, readFileSync(file, 'utf8'))) {
      if (spec.text === null || !spec.text.startsWith('.')) continue;
      const target = resolveRelative(file, spec.text);
      if (target === null || !isInside(coreDir, target)) continue;
      if (!entry.includes(target)) {
        out.push({ file: relative(faceDir, file), line: spec.line, specifier: spec.text, resolved: relative(coreDir, target) });
      }
    }
  }
  return out;
}

export function formatViolations(violations) {
  return violations.map((v) => `  ${v.file}:${v.line}  ${v.specifier} — ${v.reason}`).join('\n');
}
