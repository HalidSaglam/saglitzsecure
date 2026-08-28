#!/usr/bin/env node
//
// Refuses to publish anything that is wrong.
//
// Until 0.4.0 there were TWO packages here — `saglitzsecure` and
// `@saglitz/security-core` — with an ordering dependency between them that
// neither npm nor the MCP Registry could notice on its own, and the largest part
// of this script existed to police it. 0.4.0 collapsed them into one package,
// which removes that hazard entirely (there is no cross-package pin left to
// drift) but does NOT remove the properties the split was buying. Those moved
// here and to `packages/saglitzsecure/tests/core-boundary.test.ts`:
//
//   - the rule engine's runtime dependency budget (`zod` and nothing else) is
//     now step 4, which reads the engine's actual imports rather than a
//     package.json field — a stronger check than the one it replaces, since the
//     old one could be satisfied by a package.json that lied about the code;
//   - the engine's ignorance of MCP/CLI/any face, which the package graph used
//     to enforce for free, is checked in the same step;
//   - version consistency, which used to mean "the two packages agree", now
//     means "every artifact that states a version agrees with the one package":
//     `server.json` (twice), the plugin manifest, the marketplace entry, the
//     VERSION stamped into every report, and the version the MCP server tells
//     its clients.
//
// So this script asks both "is everything consistent" and "is this publishable"
// (clean working tree, `tsc --build`, the test suite typechecked, the test suite
// green) in ONE place — npm and
// the MCP Registry both refuse to republish a version, so a mistake noticed late
// cannot be undone, only papered over with another patch release.
//
// Usage:
//   node scripts/preflight-release.mjs             # from the repository root
//   node scripts/preflight-release.mjs --skip-build # version/file checks, without `tsc`/tests —
//     for manual, NON-release iteration on the script ITSELF only. During a release
//     (`npm_lifecycle_event=prepublishOnly`) this flag is REJECTED — not ignored, it is an
//     error — because otherwise a release could look green with the build and tests never run.
//
// It runs in the package's `prepublishOnly` (see RELEASING.md) with no arguments, so the ONLY
// way `--skip-build` can reach a release is someone trying to slip it through by hand with
// something like `npm publish -- --skip-build` — which is exactly what the
// `npm_lifecycle_event` check above stops.

import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  analyzeCoreBoundary,
  coreEntryBypasses,
  DEFAULT_ALLOWED_BUILTINS,
  formatViolations,
} from "./core-boundary.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const readJson = (relPath) => JSON.parse(readFileSync(join(root, relPath), "utf8"));

// The logic that interprets `npm audit --omit=dev`'s JSON body; it must be applied the SAME
// way in the success and the `catch` branch, or the two would drift towards different defaults
// over time (indeed, the previous version had both settling on "an unreadable count = 0
// vulnerabilities"). It is `export`ed so a test can call it directly when the module is
// imported without running `main()` below.
export function auditVerdict(report) {
  const total = report?.metadata?.vulnerabilities?.total;
  if (typeof total !== "number") {
    return {
      ok: false,
      message:
        "Could not read the output of `npm audit --omit=dev`: `metadata.vulnerabilities.total` " +
        "is not a number. The release was stopped because we cannot confirm there are no " +
        "vulnerabilities.",
    };
  }
  if (total > 0) {
    return {
      ok: false,
      message: `npm audit --omit=dev reports ${total} ${total === 1 ? "vulnerability" : "vulnerabilities"} — the published packages ship with ${total === 1 ? "it" : "them"}. Run \`npm audit --omit=dev\` and fix ${total === 1 ? "it" : "them"}.`,
    };
  }
  return { ok: true, message: "npm audit --omit=dev — 0 vulnerabilities" };
}

// The actual check runs only when the script is executed directly — loading it with `import`
// (to test pure functions such as `auditVerdict` above) TRIGGERS no `git`/`npm`/network side
// effect.
const isMain = process.argv[1] === fileURLToPath(import.meta.url);
if (isMain) await main();

async function main() {
  const errors = [];
  const ok = [];
  const warnings = [];
  const fail = (msg) => errors.push(msg);
  const pass = (msg) => ok.push(msg);
  const warn = (msg) => warnings.push(msg);

  const skipBuild = process.argv.includes("--skip-build");

  // ── 1. Is the working tree clean ──────────────────────────────────────────
  // If the published tarball carries an uncommitted change, the tree `git tag`
  // points at and the tree that goes to npm are DIFFERENT — and nobody notices,
  // because both look "successful".
  {
    const status = execFileSync("git", ["status", "--porcelain"], { cwd: root, encoding: "utf8" });
    if (status.trim()) {
      fail(`working tree is not clean:\n${status.trim().split("\n").map((l) => `      ${l}`).join("\n")}`);
    } else {
      pass("working tree is clean");
    }
  }

  // ── 2. `tsc --build`, the tests' own types, and the full test suite ──────
  // `npm test` runs the whole suite from the workspace root (a single
  // vitest.config.ts at the root), the rule engine's tests included — they live
  // beside the rest now that `src/core/` is part of this package.
  //
  // `npm run typecheck` is separate from `npm run build` because `tsc --build`
  // compiles `src` alone: vitest strips types without checking them, so until
  // this step existed a test could construct a `Finding` missing a required
  // field, or read a property no longer on the type, and still go green. What it
  // then asserted about was a shape the product does not produce.
  if (skipBuild) {
    if (process.env.npm_lifecycle_event === "prepublishOnly") {
      // Under normal conditions this cannot reach `prepublishOnly`, which calls
      // the script with no arguments (see the note at the top of the file) — but
      // if someone tried something like `npm publish -- --skip-build` by hand, a
      // release could go green with the build and tests NEVER RUN. In a release
      // context this flag is an error.
      fail(
        "--skip-build was rejected in a release context (`npm_lifecycle_event=prepublishOnly`): " +
        "`tsc --build`, the typecheck and the test suite cannot be skipped BEFORE a release. This " +
        "flag is only for manual, NON-release iteration on the script.",
      );
    } else {
      // NOT `pass`: this is not a verification, it is a record that the
      // verification was skipped. It prints with its own marker (`!`) so it does
      // not blend into the unbroken ✓ column and suggest "everything was
      // verified".
      warn("`tsc --build`, the typecheck and the test suite were SKIPPED (--skip-build) — this is NOT a ✓, only a record that they were skipped.");
    }
  } else {
    try {
      execFileSync("npm", ["run", "build"], { cwd: root, stdio: "pipe" });
      pass("`tsc --build` — 0");
    } catch (e) {
      fail(`\`tsc --build\` failed:\n${(e.stdout ?? "").toString()}${(e.stderr ?? "").toString()}`);
    }
    try {
      execFileSync("npm", ["run", "typecheck"], { cwd: root, stdio: "pipe" });
      pass("`npm run typecheck` (tests + src) — 0");
    } catch (e) {
      fail(`the tests do not typecheck:\n${(e.stdout ?? "").toString()}${(e.stderr ?? "").toString()}`);
    }
    try {
      execFileSync("npx", ["vitest", "run"], { cwd: root, stdio: "pipe" });
      pass("test suite (`npx vitest run`) — green");
    } catch (e) {
      fail(`test suite failed:\n${(e.stdout ?? "").toString()}${(e.stderr ?? "").toString()}`);
    }
  }

  // ── 3. Version, and the collapse that must stay collapsed ────────────────
  // What this step used to check — that two packages carried the same version
  // and that the exact pin between them matched — has no subject any more. What
  // it PROTECTED does: a release must state one version, and it must state it
  // the same way everywhere. The "everywhere" half is steps 3b, 7b and 8; this
  // is the one source they are all compared against.
  const securePkg = readJson("packages/saglitzsecure/package.json");
  const secureVersion = securePkg.version;

  if (!/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(secureVersion ?? "")) {
    fail(`packages/saglitzsecure/package.json version "${secureVersion}" is not valid semver`);
  } else {
    pass(`package version — ${secureVersion}`);
  }

  // There is one workspace now, and one published package. A second one
  // reappearing is not automatically wrong, but it is exactly the kind of thing
  // that must not happen by accident: it is what 0.4.0 removed, and it would
  // restore the publish-ordering hazard this script was built around.
  {
    const rootPkg = readJson("package.json");
    const workspaceDirs = (rootPkg.workspaces ?? []).flatMap((pattern) => {
      if (!pattern.endsWith("/*")) return [pattern];
      const parent = join(root, pattern.slice(0, -2));
      if (!existsSync(parent)) return [];
      return readdirSync(parent)
        .filter((e) => existsSync(join(parent, e, "package.json")))
        .map((e) => `${pattern.slice(0, -2)}/${e}`);
    });
    if (workspaceDirs.length !== 1 || workspaceDirs[0] !== "packages/saglitzsecure") {
      fail(
        `expected exactly one workspace package, packages/saglitzsecure; found ${workspaceDirs.length}: ` +
        `${workspaceDirs.join(", ") || "none"}. Since 0.4.0 SaglitzSecure ships as ONE npm package; a ` +
        "second one brings back the publish-ordering hazard (an exact cross-package pin that npm " +
        "cannot notice is wrong until after the release is immutable).",
      );
    } else {
      pass("workspace — one package, packages/saglitzsecure");
    }

    const stray = Object.keys({ ...securePkg.dependencies, ...securePkg.peerDependencies })
      .filter((d) => d.startsWith("@saglitz/"));
    if (stray.length) {
      fail(
        `packages/saglitzsecure/package.json still depends on ${stray.join(", ")}. The rule engine ` +
        "lives at src/core/ in this package since 0.4.0; a dependency on the retired " +
        "@saglitz/security-core would install a second, frozen copy of it alongside.",
      );
    } else {
      pass("no dependency on the retired @saglitz/security-core");
    }
  }

  // ── 3b. Version constants: `scan.ts`'s VERSION and the version `mcp.ts` ───
  // gives McpServer must match package.json. `scan.ts` now derives VERSION by
  // READING package.json (no second constant is written) and `mcp.ts` imports
  // and uses that same VERSION — so both are already fed from ONE source. This
  // check stays here all the same: if someone turns it back into a string
  // literal one day (`version: '0.1.0'`), neither the build nor the tests would
  // CATCH it — only actually running it and reading what the server tells
  // clients and what the report stamps would. Skipped with `--skip-build`: in
  // that mode `dist/` may be out of date.
  if (!skipBuild) {
    try {
      const scanModule = await import(join(root, "packages/saglitzsecure/dist/scan.js"));
      if (scanModule.VERSION !== secureVersion) {
        fail(
          `packages/saglitzsecure/dist/scan.js → VERSION "${scanModule.VERSION}" does not match ` +
          `the package.json version ("${secureVersion}") — every scan report would be stamped with a WRONG version.`,
        );
      } else {
        pass(`scan.ts VERSION — matches ${secureVersion}`);
      }

      const { Client } = await import("@modelcontextprotocol/sdk/client/index.js");
      const { InMemoryTransport } = await import("@modelcontextprotocol/sdk/inMemory.js");
      const mcpModule = await import(join(root, "packages/saglitzsecure/dist/mcp.js"));
      const server = mcpModule.createServer();
      const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
      const client = new Client({ name: "preflight-release", version: "0.0.0" });
      await Promise.all([client.connect(clientTransport), server.connect(serverTransport)]);
      try {
        const serverInfo = client.getServerVersion();
        if (serverInfo?.version !== secureVersion) {
          fail(
            `the MCP server reports version "${serverInfo?.version}" to clients while ` +
            `package.json says "${secureVersion}" — a client would be told something false ` +
            "about the server itself.",
          );
        } else {
          pass(`version reported by the MCP server — matches ${secureVersion}`);
        }

        // ── 3c. Tool count: eight ───────────────────────────────────────────
        // The same reason the knowledge and skill counts are pinned (steps 6-7):
        // adding a tool should be a deliberate act, not silent growth.
        const { tools } = await client.listTools();
        if (tools.length !== 8) {
          fail(`expected 8 tools on the MCP server, ${tools.length} ${tools.length === 1 ? "is" : "are"} registered: ${tools.map((t) => t.name).join(", ")}`);
        } else {
          pass(`MCP server — 8 tools`);
        }
      } finally {
        await client.close();
        await server.close();
      }
    } catch (e) {
      fail(`could not run the version-constant / tool-count check:\n${e?.stack ?? String(e)}`);
    }
  } else {
    warn("version-constant / tool-count check SKIPPED (--skip-build) — this is NOT a ✓.");
  }

  // ── 4. The rule engine's boundary ────────────────────────────────────────
  // This is the re-expression of the old "@saglitz/security-core's runtime
  // dependencies must be exactly { zod }" check, and it is strictly stronger
  // than what it replaces. The old check read a package.json field; a field can
  // say `{ zod }` while the code imports `yaml` — npm would install the missing
  // package from the consumer's own tree and nobody would notice until it did
  // not. This one reads the ENGINE'S IMPORTS, parsed out of the AST, and asks
  // the same question of the code itself. It also asks the second question the
  // package boundary used to answer for free: that the engine imports nothing
  // outside `src/core/`, i.e. that it still knows nothing about the CLI, the MCP
  // server or any other face. `packages/saglitzsecure/tests/core-boundary.test.ts`
  // runs the same analyser — including the negative controls that prove it bites
  // — so the gate and the test cannot drift apart.
  //
  // Two ways it is stricter than the check it replaces, both on purpose. The
  // permitted package list is a literal, not a read of this package.json: the
  // merged package legitimately carries `yaml` and `@modelcontextprotocol/sdk`
  // for the faces, and deriving the engine's budget from it would quietly permit
  // both inside the engine. And node builtins are allowlisted rather than waved
  // through — `node:child_process` and `node:http` were never npm dependencies,
  // so nothing ever stopped them, and an engine that can spawn a process or open
  // a socket is not one whose findings can be described as read-only.
  {
    const coreDir = join(root, "packages/saglitzsecure/src/core");
    const faceDir = join(root, "packages/saglitzsecure/src");
    const analysis = analyzeCoreBoundary({
      coreDir,
      allowedPackages: ["zod"],
      allowedBuiltins: DEFAULT_ALLOWED_BUILTINS,
    });
    if (analysis.fileCount < 20 || analysis.specifierCount < 40) {
      // A check that read nothing would pass everything below.
      fail(
        `the rule-engine boundary analyser read ${analysis.fileCount} files and ` +
        `${analysis.specifierCount} module specifiers under ${coreDir} — far too few for it to ` +
        "have actually looked at the engine. Its verdict below means nothing; fix the path first.",
      );
    } else if (analysis.violations.length) {
      fail(
        "the rule engine reaches outside its boundary:\n" + formatViolations(analysis.violations) +
        "\n      The engine's package budget is `zod` alone, its builtin budget is " +
        `${DEFAULT_ALLOWED_BUILTINS.join(", ")}, and it may not know about any face of the tool — ` +
        "that is what `packages/core` used to enforce, and what this check replaced when the two " +
        "packages became one.",
      );
    } else {
      pass(
        `rule engine boundary — ${analysis.fileCount} files, ${analysis.specifierCount} specifiers, ` +
        `packages ${analysis.externalPackages.length ? analysis.externalPackages.join(", ") : "none (budget: zod)"}, ` +
        `builtins ${analysis.builtins.join(", ")}`,
      );
    }

    const bypasses = coreEntryBypasses({ faceDir, coreDir });
    if (bypasses.length) {
      fail(
        "the CLI/MCP faces import the rule engine's internals rather than its entry point:\n" +
        bypasses.map((b) => `  ${b.file}:${b.line}  ${b.specifier} → core/${b.resolved}`).join("\n") +
        "\n      As a separate package the engine had ONE reachable entry point; keep it that way, " +
        "or `saglitzsecure/core` stops describing what the engine actually offers.",
      );
    } else {
      pass("the faces enter the rule engine through src/core/index.ts alone");
    }
  }

  // ── 5. Does every path in the `files` arrays exist ───────────────────────
  // `dist` exists only after a build (step 2 guarantees that). `knowledge` and
  // `skills` do not exist inside saglitzsecure's OWN directory until `prepack`
  // runs (see .gitignore) — so for those the real source at the root is checked,
  // which is exactly what `prepack` will copy.
  function checkFiles(pkgDir, files, { knownRootCopies = [] } = {}) {
    // A missing or empty `files` is NOT "nothing to check" — by default npm
    // packs EVERYTHING not excluded by `.npmignore`/`.gitignore`, so the absence
    // of this field directly produces precisely what this check exists to
    // prevent: silently publishing the package's entire directory.
    if (!Array.isArray(files) || files.length === 0) {
      fail(
        `${pkgDir}/package.json → the "files" array is missing or empty. In that case npm puts ` +
        "EVERYTHING in the directory (node_modules, sources and test fixtures included) into the " +
        "tarball unless there is a \".npmignore\" — preventing exactly that is why this check " +
        "exists.",
      );
      return;
    }
    for (const entry of files) {
      if (entry.startsWith("!")) continue; // a negative pattern needs no existence check
      if (knownRootCopies.includes(entry)) {
        const rootPath = join(root, entry);
        if (!existsSync(rootPath)) fail(`${pkgDir}/package.json → files: "${entry}" is not at the root (${rootPath})`);
        else pass(`${pkgDir} → "${entry}" will be copied from the root, the source exists`);
        continue;
      }
      const p = join(root, pkgDir, entry);
      if (!existsSync(p)) fail(`${pkgDir}/package.json → files: "${entry}" does not exist (${p})`);
      else pass(`${pkgDir} → "${entry}" exists`);
    }
  }
  checkFiles("packages/saglitzsecure", securePkg.files, { knownRootCopies: ["knowledge", "skills"] });

  // ── 5b. Every `exports` target must exist ────────────────────────────────
  // `saglitzsecure/core` is the replacement for `@saglitz/security-core`: the way
  // a consumer embeds the rule engine without the MCP surface. Unlike a missing
  // `files` entry, a broken subpath export produces no npm warning at all — the
  // tarball packs, installs, and only the consumer's `import` fails, with
  // ERR_PACKAGE_PATH_NOT_EXPORTED. Skipped with `--skip-build`, where `dist/` may
  // be stale.
  if (!skipBuild) {
    const targets = [];
    const walk = (node, path) => {
      if (typeof node === "string") targets.push([path, node]);
      else if (node && typeof node === "object") for (const [k, v] of Object.entries(node)) walk(v, `${path} → ${k}`);
    };
    walk(securePkg.exports ?? {}, "exports");
    if (!targets.length) {
      fail(
        "packages/saglitzsecure/package.json has no \"exports\" map. `saglitzsecure/core` is what a " +
        "consumer of the retired @saglitz/security-core is told to use instead; without the map it " +
        "does not resolve.",
      );
    }
    for (const [path, target] of targets) {
      const p = join(root, "packages/saglitzsecure", target);
      if (!existsSync(p)) fail(`packages/saglitzsecure/package.json → ${path}: "${target}" does not exist (${p})`);
      else pass(`packages/saglitzsecure → ${path} resolves to ${target}`);
    }
  } else {
    warn("the \"exports\" target check was SKIPPED (--skip-build) — this is NOT a ✓.");
  }

  // ── 6. Knowledge base: eleven sections ───────────────────────────────────
  // 8 in phase 0; phase 1a added three (the sections the threat model and the
  // deep review protocol rest on). The number is deliberately fixed — adding a
  // section breaks this check, which makes the addition a deliberate act.
  function countMarkdownFiles(dir) {
    let count = 0;
    for (const entry of readdirSync(dir)) {
      const p = join(dir, entry);
      if (statSync(p).isDirectory()) count += countMarkdownFiles(p);
      else if (entry.endsWith(".md")) count += 1;
    }
    return count;
  }
  {
    const knowledgeDir = join(root, "knowledge");
    const n = existsSync(knowledgeDir) ? countMarkdownFiles(knowledgeDir) : 0;
    if (n !== 11) fail(`expected 11 sections under knowledge/, found ${n}`);
    else pass("knowledge/ — 11 sections");
  }

  // ── 7. skills/: four skills ──────────────────────────────────────────────
  // 2 in phase 0 (security-audit, secure-by-default); phase 1a added two more
  // (threat-modeling, remediation). Same reasoning: a fixed number, a deliberate
  // break.
  {
    const skillsDir = join(root, "skills");
    const n = existsSync(skillsDir)
      ? readdirSync(skillsDir).filter((e) => statSync(join(skillsDir, e)).isDirectory()).length
      : 0;
    if (n !== 4) fail(`expected 4 skill directories under skills/, found ${n}`);
    else pass("skills/ — 4 skills");
  }

  // ── 7b. Plugin and marketplace manifest versions ─────────────────────────
  // The Claude Code plugin is a SECOND distribution channel for the same
  // product: `.claude-plugin/plugin.json` carries its own `version`, and the
  // marketplace entry in `.claude-plugin/marketplace.json` may carry one too.
  // Nothing links either of them to package.json, so the moment someone bumps
  // the npm packages without touching the manifests, the two channels claim
  // different versions of the same code — and the plugin one is the one that
  // decides whether an installed user EVER RECEIVES the update: Claude Code
  // ships a plugin update only when that field changes. A silent mismatch is
  // therefore not cosmetic; it is an update that never arrives.
  {
    const pluginManifest = readJson(".claude-plugin/plugin.json");
    if (pluginManifest.version !== secureVersion) {
      fail(
        `.claude-plugin/plugin.json says version "${pluginManifest.version}", the packages are ` +
        `${secureVersion}. Claude Code hands installed users a plugin update only when this field ` +
        "changes, so leaving it behind means the update never reaches them.",
      );
    } else {
      pass(`.claude-plugin/plugin.json version — matches ${secureVersion}`);
    }

    const marketplace = readJson(".claude-plugin/marketplace.json");
    const entries = marketplace.plugins ?? [];
    const staleEntries = entries.filter((p) => p.version !== undefined && p.version !== secureVersion);
    if (staleEntries.length) {
      fail(
        `.claude-plugin/marketplace.json: ${staleEntries.map((p) => `"${p.name}" says ${p.version}`).join(", ")}, ` +
        `the packages are ${secureVersion}. The marketplace entry is what users read before installing.`,
      );
    } else {
      pass(
        `.claude-plugin/marketplace.json — ${entries.length} plugin ${entries.length === 1 ? "entry" : "entries"}, ` +
        `no version disagrees with ${secureVersion}`,
      );
    }
  }

  // ── 8. server.json version ───────────────────────────────────────────────
  {
    const manifest = readJson("server.json");
    const manifestVersions = [manifest.version, ...(manifest.packages ?? []).map((p) => p.version)];
    const stale = manifestVersions.filter((v) => v !== secureVersion);
    if (stale.length) {
      fail(
        `server.json says ${[...new Set(stale)].join(", ")}, the packages are ${secureVersion}. ` +
        "Update server.json by hand and commit it.",
      );
    } else {
      pass(`server.json — ${manifestVersions.length} version ${manifestVersions.length === 1 ? "field matches" : "fields match"} ${secureVersion}`);
    }

    const expectedMcpName = manifest.name;
    if (securePkg.mcpName !== expectedMcpName) {
      fail(
        `the mcpName in packages/saglitzsecure/package.json ("${securePkg.mcpName}") ` +
        `does not match server.json's name ("${expectedMcpName}").`,
      );
    } else {
      pass(`mcpName — matches server.json (${expectedMcpName})`);
    }

    const npmPkg = (manifest.packages ?? []).find((p) => p.registryType === "npm");
    if (npmPkg?.identifier !== securePkg.name) {
      fail(
        `the npm package identifier in server.json ("${npmPkg?.identifier}") ` +
        `does not match saglitzsecure's package.json name ("${securePkg.name}").`,
      );
    } else {
      pass(`server.json npm package identifier — ${npmPkg.identifier}`);
    }
  }

  // ── 9. `npm audit --omit=dev` must be zero ───────────────────────────────
  // Only what the user ACTUALLY installs counts. Vulnerabilities in the full
  // tree (dev included) are informational and do NOT stop the release here — see
  // "the npm audit decision" in RELEASING.md: at the first release all of them
  // were in the dev-only `vitest` chain (fixing them meant a major version jump)
  // and `vitest` is nowhere in the tarball that reaches the user.
  {
    // `report` can arrive by EITHER path (success or `catch`); whichever it came
    // by, it is interpreted with the SAME logic via `auditVerdict` — see the note
    // at the function's definition.
    let report;
    try {
      const out = execFileSync("npm", ["audit", "--omit=dev", "--json"], { cwd: root, encoding: "utf8" });
      report = JSON.parse(out);
    } catch (e) {
      // npm audit exits non-zero when it finds vulnerabilities; the JSON on
      // stdout is still readable, so take the count from there.
      try {
        report = JSON.parse((e.stdout ?? "").toString());
      } catch {
        fail(`could not run npm audit --omit=dev:\n${(e.stdout ?? "").toString()}${(e.stderr ?? "").toString()}`);
      }
    }
    if (report !== undefined) {
      const verdict = auditVerdict(report);
      if (verdict.ok) pass(verdict.message);
      else fail(verdict.message);
    }
  }

  // ── Result ───────────────────────────────────────────────────────────────
  console.log("preflight-release");
  for (const line of ok) console.log(`  ✓ ${line}`);
  for (const line of warnings) console.log(`  ! ${line}`);
  for (const line of errors) console.log(`  ✗ ${line}`);

  if (errors.length) {
    console.error(`\npreflight-release — ${errors.length} ${errors.length === 1 ? "problem" : "problems"}. Nothing was published.`);
    process.exit(1);
  }
  console.log(`\npreflight-release — ok. saglitzsecure@${secureVersion} is consistent.`);
}
