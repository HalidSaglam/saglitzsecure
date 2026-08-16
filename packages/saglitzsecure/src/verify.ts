import { stat } from 'node:fs/promises';
import { resolve, sep } from 'node:path';
import { hasRuleFailure, type CoverageStatement, type Finding } from '@saglitz/security-core';
import { scanProjectInternal, type ScanOptions } from './scan.js';
import { loadScan, saveScan } from './scanstore.js';

export interface VerifyResult {
  baselineScanId: string;
  currentScanId: string;
  /**
   * Present in the baseline scan, gone now. "Fixed" is said ONLY from here — but
   * this alone is NOT sufficient: if a finding carries the `notProvenFixed` flag
   * (its evidence file was not read in this scan but is still on disk), or if the
   * rule it belongs to threw in `coverage` (`hasRuleFailure`), its presence here
   * is not PROOF of a close but a sign that the scanner stopped looking.
   * `limitations` names both cases explicitly.
   */
  closed: Finding[];
  /** Present in both. */
  stillOpen: Finding[];
  /** Absent from the baseline, present now — the holes the fix opened itself are here. */
  introduced: Finding[];
  limitations: string[];
  /**
   * The full coverage statement of the verification scan (THIS scan, not the
   * baseline). `scan_project` always returns one; `verify_fixes` owes the same
   * transparency — otherwise the caller cannot check `coverage.rulesNotRun`
   * (`reason: 'threw'`, exactly the field `hasRuleFailure` looks at for the CLI
   * exit code) for themselves.
   */
  coverage: CoverageStatement;
}

/**
 * The limits of verification itself. Present in every result: a verification
 * tool that does not say what it could not see turns the verification into a
 * claim.
 *
 * A version difference is NO LONGER listed here as a blanket "this may apply"
 * hypothesis (a clash found in fix round 1): `verifyFixes` actually COMPARES
 * `tool.version` (below) and adds a line naming the real version numbers only
 * when they genuinely differ. Adding it to EVERY result as a fixed hypothesis
 * would have revived, even on exactly matching versions, a doubt the tool had
 * ALREADY resolved; and when they did differ we would have stated the same fact
 * twice, once generically and once concretely.
 */
const LIMITATIONS: readonly string[] = [
  'The fingerprint includes the file path: findings in a file that was renamed appear TWICE, once as "closed" and once as "introduced".',
  'Two findings of the same rule with identical text in the same file share one fingerprint; the set logic accepts this because both need the same fix.',
  'The fingerprint is computed over the masked evidence: a secret\'s VALUE can change while its masked form stays the same. Rotating a secret but leaving it hard-coded does NOT CLOSE the finding — and that is correct, because the problem is not the key itself but that it is hard-coded.',
];

/**
 * Joins `relPath` to `root` and verifies the result does not escape OUTSIDE
 * `root`. `relPath` is always the evidence path of a finding produced by our own
 * baseline scan (a relative, `/`-separated path written by `discover()`) — so in
 * practice it is already safe. But a security tool that does not ask "is this
 * path really inside the project root" before touching the disk creates its own
 * exposure; this check exists for that reason, not because of a demonstrated
 * threat.
 */
function resolveWithinRoot(root: string, relPath: string): string | undefined {
  const resolvedRoot = resolve(root);
  const resolvedPath = resolve(resolvedRoot, relPath);
  if (resolvedPath !== resolvedRoot && !resolvedPath.startsWith(resolvedRoot + sep)) return undefined;
  return resolvedPath;
}

/**
 * Answers "can this count as deleted" — not "does it exist". `ENOENT` is a real
 * deletion: it returns `false` and the finding quietly stays `closed`. Any other
 * error (`EACCES`, `ELOOP`, ...) does NOT tell us whether the file exists;
 * treating that as "deleted" and suppressing the caveat produces exactly the
 * false "closed" signal this fix exists to prevent. When it cannot be sure it
 * errs towards `true` ("it may still be there, warn") — so that even if the
 * coverage path hits a permission error, the user does not walk away saying
 * "closed".
 */
async function existsOnDisk(root: string, relPath: string): Promise<boolean> {
  const full = resolveWithinRoot(root, relPath);
  // A path that escapes the root is never `stat`ed (see the function above) —
  // but that does NOT MEAN the file was deleted, only that we refused to check
  // it. The same "warn when unsure" rule applies here: an out-of-scope path
  // returns `true`.
  if (full === undefined) return true;
  try {
    await stat(full);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== 'ENOENT';
  }
}

/**
 * Turns the baseline scan's `scanOptions` (`target`, `exclude`, `maxFileBytes`)
 * into a `ScanOptions` for the verification scan. When the baseline does not
 * carry that field (a report written BEFORE this fix), it falls back to the
 * defaults — a full-scope scan — but never SILENTLY: the caller adds a caveat to
 * `limitations` (see `verifyFixes`).
 */
function verifyOptionsFor(
  root: string,
  baseline: { scanOptions?: { target: 'auto' | 'web' | 'apple'; exclude: string[]; maxFileBytes?: number } },
): ScanOptions {
  if (baseline.scanOptions === undefined) return { root };
  return {
    root,
    target: baseline.scanOptions.target,
    exclude: baseline.scanOptions.exclude,
    ...(baseline.scanOptions.maxFileBytes === undefined
      ? {}
      : { maxFileBytes: baseline.scanOptions.maxFileBytes }),
  };
}

export async function verifyFixes(root: string, baselineScanId: string): Promise<VerifyResult> {
  const baseline = await loadScan(root, baselineScanId);
  // If the baseline was taken with a scope narrowed by `exclude`/`target`, the
  // verification scan uses the SAME scope — otherwise everything the baseline
  // deliberately excluded or left out would look "introduced" this round (an
  // `--exclude` user would be told their own fix opened a hole it never
  // touched).
  const { report: current, scannedFiles } = await scanProjectInternal(verifyOptionsFor(root, baseline));
  await saveScan(root, current);

  const before = new Map(baseline.findings.map((f) => [f.fingerprint, f]));
  const after = new Map(current.findings.map((f) => [f.fingerprint, f]));

  const closed: Finding[] = [];
  const stillOpen: Finding[] = [];
  const introduced: Finding[] = [];

  for (const [fingerprint, finding] of before) {
    if (after.has(fingerprint)) stillOpen.push(finding);
    else closed.push(finding);
  }
  for (const [fingerprint, finding] of after) {
    if (!before.has(fingerprint)) introduced.push(finding);
  }

  // "Closed" only says the finding disappeared between scans; it does not say
  // WHY. If the file really was deleted, that is correct. But if the file is
  // still on disk and simply was not read in this scan (added to `.gitignore`,
  // matched by an exclusion pattern, no longer visited because its directory was
  // removed...) — then the scanner PROVED nothing, it just stopped looking.
  //
  // This is resolved NOT with a second project scan but with two cheap steps:
  // (1) is the file in this scan's list of scanned files — already in memory, no
  // new work; (2) if not, is it still on disk — only for findings that are
  // "closed" and unscanned, one `stat` each. The cost scales with the size of
  // the `closed` set, not with the size of the tree.
  const scannedSet = new Set(scannedFiles);
  const staleFiles = new Set<string>();
  for (let i = 0; i < closed.length; i += 1) {
    const finding = closed[i]!;
    const unscanned = finding.evidence.map((e) => e.file).filter((file) => !scannedSet.has(file));
    if (unscanned.length === 0) continue;

    const stillPresent: string[] = [];
    for (const file of unscanned) {
      if (await existsOnDisk(root, file)) stillPresent.push(file);
    }
    if (stillPresent.length === 0) continue;

    for (const file of stillPresent) staleFiles.add(file);
    // Purely additive: only the `notProvenFixed` field is added, nothing else
    // changes. The finding is replaced (a new object, not a mutation) so the
    // shared reference in `baseline.findings` is not polluted.
    closed[i] = { ...finding, notProvenFixed: true };
  }

  // If a rule THREW during this verification scan (`coverage.rulesNotRun`,
  // `reason: 'threw'`), the "closed" findings belonging to it are in the same
  // "I stopped looking" state — they are absent from the `after` map not because
  // the rule saw the fix and confirmed it, but because the rule never RAN. The
  // CLI turns this into exit code 2 via `hasRuleFailure` (spec); `verify_fixes`
  // cannot swallow the same signal and keep saying "closed" — the "stopped
  // watching" case gets the SAME treatment as the case `notProvenFixed` already
  // covers.
  const crashedRuleIds = hasRuleFailure(current)
    ? new Set(current.coverage.rulesNotRun.filter((d) => d.reason === 'threw').map((d) => d.ruleId))
    : new Set<string>();
  const affectedByCrash = new Set<string>();
  if (crashedRuleIds.size > 0) {
    for (let i = 0; i < closed.length; i += 1) {
      const finding = closed[i]!;
      if (!crashedRuleIds.has(finding.ruleId)) continue;
      affectedByCrash.add(finding.ruleId);
      if (finding.notProvenFixed !== true) closed[i] = { ...finding, notProvenFixed: true };
    }
  }

  const limitations = [...LIMITATIONS];
  if (staleFiles.size > 0) {
    const fileList = [...staleFiles].sort().map((f) => `\`${f}\``).join(', ');
    limitations.push(
      `These files are still on disk but were not read in this scan: ${fileList}. ` +
        'The findings in them are therefore listed as "closed", but that they were fixed is ' +
        'NOT PROVEN — the scanner stopped seeing them not because it found the file deleted but ' +
        'because it no longer looks at it (it was added to `.gitignore`, say, or matched an ' +
        'exclusion pattern).',
    );
  }
  if (affectedByCrash.size > 0) {
    const ruleList = [...affectedByCrash].sort().map((id) => `\`${id}\``).join(', ');
    limitations.push(
      `These rules THREW during this verification scan and never ran: ${ruleList}. That the ` +
        '"closed" findings belonging to them were fixed is NOT PROVEN — they may be absent ' +
        'simply because the scanner could not RUN that rule at all this round; see ' +
        '`coverage.rulesNotRun`.',
    );
  }
  if (baseline.scanOptions === undefined) {
    limitations.push(
      'The baseline scan was taken by a version from BEFORE this fix and does not carry which ' +
        '`target`/`exclude` options it ran with. This verification scan therefore used the ' +
        'DEFAULT (full-scope) settings: if the baseline was taken with a narrowed scope ' +
        '(`--exclude`, or a specific `target`), the findings in the `introduced` set may not be ' +
        'new at all — they may simply be places the baseline NEVER LOOKED at.',
    );
  }
  if (baseline.tool.version !== current.tool.version) {
    limitations.push(
      `The baseline scan was taken with saglitzsecure ${baseline.tool.version}, this ` +
        `verification with ${current.tool.version}. If the rule set or the fingerprint ` +
        'computation changed between those versions, two different measures may be being ' +
        'compared.',
    );
  }

  // H1 leftover 1 (fix round 1): `scanOptions.exclude` carries only the CALL's
  // own `--exclude` argument — `.saglitzsecureignore` is DELIBERATELY re-read
  // from disk on every scan (the file can change, and a copy frozen at scan time
  // would be wrong). But that leaves silent the case where the file was narrowed
  // BETWEEN the baseline and this scan (a pattern was REMOVED): with no source
  // file changing at all, emptying `.saglitzsecureignore` makes a previously
  // excluded file be scanned again and the finding inside it look "introduced" —
  // H1 itself, arriving through the ONE exclusion source `scanOptions` does not
  // cover. ADDING a pattern is already caught by the stale-file path (the
  // finding lands in `closed` with `notProvenFixed`); only WIDENING (removing a
  // pattern) is silent.
  const widenedExclusions = baseline.coverage.excluded.patterns.filter(
    (p) => !current.coverage.excluded.patterns.includes(p),
  );
  if (widenedExclusions.length > 0) {
    const patternList = widenedExclusions.sort().map((p) => `\`${p}\``).join(', ');
    limitations.push(
      `These patterns were excluded in the baseline scan but are no longer excluded in this ` +
        `one: ${patternList}. That usually means \`.saglitzsecureignore\` was changed between the ` +
        'two scans — no source file need have changed at all. Findings in files matching these ' +
        'patterns may appear as `introduced`; that may be the scope WIDENING rather than a hole ' +
        'the fix OPENED.',
    );
  }

  return {
    baselineScanId,
    currentScanId: current.scanId,
    closed,
    stillOpen,
    introduced,
    limitations,
    coverage: current.coverage,
  };
}
