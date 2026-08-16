import { readFileSync } from 'node:fs';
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

/**
 * Read from `package.json` rather than hard-coded: the version lives in one
 * place (package.json) and no second copy is kept here. `dist/scan.js` and
 * `src/scan.ts` sit at the same depth from the package root (`dist/` is a
 * sibling of `src/`), so `../package.json` resolves to the same file in both —
 * in the built package and when tests run straight from source. What guarantees
 * that the version stamped into a report really is the package's version is this
 * single-source read, not a build-time match; even so, in case someone turns it
 * back into a constant one day, `scripts/preflight-release.mjs` verifies it
 * separately.
 */
const PACKAGE_JSON = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
) as { version: string };

export const VERSION = PACKAGE_JSON.version;

export interface ScanOptions {
  root: string;
  target?: 'auto' | 'web' | 'apple';
  maxFileBytes?: number;
  /** Patterns the user deliberately excluded, in gitignore syntax. */
  exclude?: string[];
}

/** In phase 0 only the text capability exists; 'ir' and 'taint' arrive in later phases. */
const CAPABILITIES: ReadonlySet<Capability> = new Set<Capability>(['text']);

export interface InternalScanResult {
  report: ScanReport;
  /**
   * The paths of the files actually read in this scan (the same as
   * `discovery.files`, just `.path`). `ScanReport.coverage` carries only the
   * count (`scannedFileCount`) — putting the full list into every `scan_project`
   * response would inflate the payload of every call (and the text sent over MCP)
   * with the size of the project. Because `verifyFixes` has to know whether a
   * finding's file was read in THIS scan (a file added to `.gitignore` and thus
   * gone invisible, say), it reaches this already-in-memory list through an
   * in-package path; no second discovery pass is run.
   */
  scannedFiles: string[];
}

/**
 * The body of `scanProject`. The only reason it is kept separate: `verifyFixes`
 * needs the path list from `discovery.files`, without adding it to the public
 * `ScanReport` contract (and therefore to every `scan_project` response).
 */
async function runScan(options: ScanOptions): Promise<InternalScanResult> {
  const startedAt = new Date().toISOString();
  const discovery = await discover(options.root, {
    ...(options.maxFileBytes === undefined ? {} : { maxFileBytes: options.maxFileBytes }),
    ...(options.exclude === undefined ? {} : { exclude: options.exclude }),
  });

  const target = options.target ?? 'auto';
  const rules = target === 'auto'
    ? allRules
    : allRules.filter((rule) => rule.scope === target || rule.scope === 'shared');

  const run = runRules(rules, { files: discovery.files, project: discovery.project }, CAPABILITIES);

  const report: ScanReport = {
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
      ranRuleIds: run.ranRuleIds,
      notes: [...STANDING_COVERAGE_NOTES, ...DISCOVERY_LIMITATIONS],
      excluded: discovery.excluded,
    },
    // So `verifyFixes` can repeat this scan EXACTLY for the next verification
    // (see the docs on `ScanReport.scanOptions`).
    scanOptions: {
      target,
      exclude: [...(options.exclude ?? [])],
      ...(options.maxFileBytes === undefined ? {} : { maxFileBytes: options.maxFileBytes }),
    },
  };

  return { report, scannedFiles: discovery.files.map((f) => f.path) };
}

/**
 * For in-package use: returns the scanned file paths ALONGSIDE the report. Not
 * exported publicly (via index.ts) — only `verify.ts` uses it.
 */
export async function scanProjectInternal(options: ScanOptions): Promise<InternalScanResult> {
  return runScan(options);
}

export async function scanProject(options: ScanOptions): Promise<ScanReport> {
  return (await runScan(options)).report;
}
