import { mkdir, readdir, readFile, rm, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { Finding, ScanReport } from '@saglitz/security-core';

const DIR = '.saglitzsecure';

/**
 * `scanId` becomes part of a file path. This scanner refuses to execute code
 * from the repository it scans; reading an arbitrary file because of a string
 * the caller supplied is equally unacceptable. Only the format the tool itself
 * produces is accepted.
 */
const SCAN_ID = /^scan_[0-9a-f]{16}$/;

function assertScanId(scanId: string): void {
  if (!SCAN_ID.test(scanId)) {
    throw new Error(
      `Invalid scan id: ${scanId}. A scan id is \`scan_\` followed by 16 lowercase hex ` +
        'characters, exactly as `scan_project` returned it — anything else is refused rather ' +
        'than resolved as a path. Use the `scanId` from the scan you want, or call ' +
        '`scan_project` again to take a fresh one.',
    );
  }
}

/**
 * `Finding.fingerprint` became MANDATORY on this branch (saglitzsecure 0.2.0,
 * `CHANGELOG.md`). A scan file written BEFORE that (0.1.0 and earlier) does not
 * carry a `fingerprint` on every finding — `JSON.parse` accepts that silently,
 * and the type system does not validate what comes off disk. The problem is not
 * `undefined` itself but the code that USES it: `verifyFixes` builds
 * `new Map(findings.map(f => [f.fingerprint, f]))`; when every finding lacks a
 * fingerprint they all collapse onto ONE `undefined` key, ten out of eleven
 * findings vanish silently, and the one surviving key appears in the `closed`
 * and `introduced` sets at once — a wrong finding leaks into the ONE set we can
 * call "fixed", and without an error.
 *
 * This function makes sure such a report NEVER REACHES the comparison: whichever
 * caller goes through `loadScan` (`verifyFixes`, `remediation_plan`,
 * `scan_project`'s `scanId` pagination path) passes through the same gate.
 * `tool.version` is deliberately NOT compared here — the real guarantee is
 * whether the field itself is present, not the promise of a version number;
 * without a second compatibility table tracking which version changed the
 * fingerprint algorithm how, comparing versions would be either needlessly
 * strict (rejecting every patch release) or accidentally loose (missing an
 * algorithm change). `tool.version` is put in the message to make the error
 * READABLE; the gate is closed by the `fingerprint` field itself.
 */
function assertFingerprinted(report: ScanReport, scanId: string): void {
  const findings = Array.isArray(report.findings) ? report.findings : [];
  const unfingerprinted = findings.filter(
    (f) => typeof (f as { fingerprint?: unknown }).fingerprint !== 'string'
      || (f as { fingerprint: string }).fingerprint === '',
  );
  if (unfingerprinted.length === 0) return;

  const version = report.tool?.version ?? 'unknown';
  throw new Error(
    `Could not read scan: ${scanId} (tool version: ${version}). ${unfingerprinted.length} ` +
      `${unfingerprinted.length === 1 ? 'finding has' : 'findings have'} no \`fingerprint\` ` +
      'field. That field became MANDATORY in saglitzsecure ' +
      '0.2.0; this scan was probably written by a version BEFORE that. Such a report is NEVER ' +
      'admitted to a comparison — missing fingerprints collapse onto a single `undefined` key, ' +
      'most findings vanish silently from both the "closed" and the "introduced" set, and the ' +
      'one surviving record is wrongly counted as "fixed". Call `scan_project` again to take a ' +
      'fresh baseline scan of this project.',
  );
}

/**
 * How many of the most recent scans are kept in `.saglitzsecure/scans/`.
 * `verifyFixes` writes a full snapshot on EVERY call, and a fix loop may call it
 * repeatedly (two consecutive no-op verifications mean two new files) — so that
 * this directory does not grow without bound, `saveScan` triggers the pruning
 * itself after every write.
 */
const MAX_SCANS = 20;

/**
 * The full result is always written to disk. Because the MCP response is
 * paginated (spec §10.2), this is the only place the remaining findings are not
 * lost.
 */
export async function saveScan(root: string, report: ScanReport): Promise<string> {
  const dir = join(root, DIR, 'scans');
  await mkdir(dir, { recursive: true });
  const path = join(dir, `${report.scanId}.json`);
  const serialised = `${JSON.stringify(report, null, 2)}\n`;
  await writeFile(path, serialised, 'utf8');
  await writeFile(join(root, DIR, 'last-scan.json'), serialised, 'utf8');
  await pruneScans(root);
  return path;
}

export async function loadScan(root: string, scanId: string): Promise<ScanReport> {
  assertScanId(scanId);
  const path = join(root, DIR, 'scans', `${scanId}.json`);
  let raw: string;
  try {
    raw = await readFile(path, 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
      throw new Error(
        `Scan not found: ${scanId}. This id may never have existed, or it may have fallen ` +
          `outside the retention limit (the most recent ${MAX_SCANS} scans, plus whichever one ` +
          '`last-scan.json` points at) and been deleted. Call `scan_project` again and continue ' +
          'from a fresh scan.',
      );
    }
    throw error;
  }
  const report = JSON.parse(raw) as ScanReport;
  assertFingerprinted(report, scanId);
  return report;
}

/**
 * Returns the `scanId` `last-scan.json` currently points at — `undefined` when it
 * cannot be read (no file, broken JSON, no `scanId` field). That is not an
 * error: pruning then simply keeps the most recent `MAX_SCANS` scans without
 * pinning anything additional.
 */
async function pinnedScanId(root: string): Promise<string | undefined> {
  try {
    const raw = await readFile(join(root, DIR, 'last-scan.json'), 'utf8');
    const parsed = JSON.parse(raw) as { scanId?: unknown };
    return typeof parsed.scanId === 'string' ? parsed.scanId : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Returns a scan file's `startedAt` (epoch ms) — `undefined` when the file cannot
 * be read or parsed, or the field is absent. Why this and NOT `mtime`: `mtime` is
 * a property of the file system, not of the data. Extracting an archive, a cloud
 * sync or restoring from a backup — none exotic, all ordinary ways a user might
 * back up `.saglitzsecure/` — can put the files' `mtime`s into an order
 * unrelated to the order they were written in; and equal `mtime`s drop the
 * ordering down to `readdir`'s order, which is NOT write order. `startedAt` is
 * produced in `scan.ts`, is a field of `ScanReport`, and `saveScan` writes it to
 * disk as is — it comes from the data itself, not from the file system.
 */
async function scanStartedAt(dir: string, file: string): Promise<number | undefined> {
  try {
    const raw = await readFile(join(dir, file), 'utf8');
    const parsed = JSON.parse(raw) as { startedAt?: unknown };
    if (typeof parsed.startedAt !== 'string') return undefined;
    const epochMs = Date.parse(parsed.startedAt);
    return Number.isNaN(epochMs) ? undefined : epochMs;
  } catch {
    return undefined;
  }
}

/**
 * Prunes `.saglitzsecure/scans/` down to the most recent `MAX_SCANS` files (by
 * `startedAt`). The scan `last-scan.json` points at is NEVER deleted, even when
 * it falls OUTSIDE that count — silently deleting a `scanId` a caller still
 * holds (Claude in the middle of a fix loop, say) would make `loadScan` fail for
 * that caller alone, inexplicably.
 *
 * A file whose `startedAt` cannot be read or parsed is NEVER deleted either:
 * pruning a file whose position we do not know means treating that unknown as
 * "unimportant" and deleting it — this phase was spent closing the places that
 * read an unknown as "nothing wrong", and the pruning code does not get a new
 * one. Keeping an unreadable file costs disk; deleting it costs data.
 *
 * When the directory is already under the limit (usually) the only cost is one
 * `readdir`; no file contents are read.
 */
export async function pruneScans(root: string): Promise<void> {
  const dir = join(root, DIR, 'scans');
  let entries: string[];
  try {
    entries = await readdir(dir);
  } catch {
    return;
  }
  const files = entries.filter((entry) => entry.endsWith('.json'));
  if (files.length <= MAX_SCANS) return;

  const pinned = await pinnedScanId(root);
  const pinnedFile = pinned === undefined ? undefined : `${pinned}.json`;

  const withTimes = await Promise.all(files.map(async (file) => {
    const startedAt = await scanStartedAt(dir, file);
    return { file, startedAt };
  }));

  const rankable = withTimes.filter(
    (entry): entry is { file: string; startedAt: number } => entry.startedAt !== undefined,
  );
  const unrankable = withTimes.filter((entry) => entry.startedAt === undefined);
  rankable.sort((a, b) => b.startedAt - a.startedAt);

  const keep = new Set(rankable.slice(0, MAX_SCANS).map((entry) => entry.file));
  for (const entry of unrankable) keep.add(entry.file);
  if (pinnedFile !== undefined) keep.add(pinnedFile);

  await Promise.all(
    withTimes
      .filter((entry) => !keep.has(entry.file))
      .map((entry) => rm(join(dir, entry.file), { force: true })),
  );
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
  // An invalid `limit` from a caller is not clamped and answered as if it were
  // valid: 0 produces a cursor that never advances, and a negative value returns
  // almost the whole list because `Array.slice`'s second end counts backwards —
  // both look like "a reasonable page" rather than "an error".
  if (!Number.isInteger(limit) || limit < 1) {
    throw new Error(`Page size must be at least 1: ${limit}`);
  }

  const parsed = cursor === undefined ? 0 : Number.parseInt(cursor, 10);
  // Restarting from the beginning on a broken cursor, rather than erroring,
  // stops an MCP client from losing access to the whole result over a typo.
  const start = Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
  const slice = findings.slice(start, start + limit);
  const end = start + slice.length;

  const page: Page = { findings: slice };
  if (end < findings.length) page.nextCursor = String(end);
  return page;
}
