import type { Finding, ProjectProfile, Severity, SkippedFile } from '../types.js';
import type { RuleDiagnostic } from '../registry.js';
import { SEVERITY_ORDER } from '../types.js';

/**
 * Caveats that appear in every report and hold true regardless of the run. The
 * most dangerous failure mode of a security tool is presenting a place it never
 * looked as if it had looked (spec §9); these notes make that gap readable.
 */
export const STANDING_COVERAGE_NOTES: readonly string[] = [
  'This audit makes no network requests. Security headers added by a CDN or reverse proxy cannot be seen; `header/*` findings reflect only the configuration in the repository.',
  'Configuration files are read as text, not executed. Values computed at runtime cannot be seen.',
  'This release performs no data-flow (taint) analysis; chains running from an input to a dangerous sink have not been evaluated.',
  'Findings also cover test and fixture files: this release cannot tell a deliberately insecure example apart from a real vulnerability. Set your CI thresholds accordingly.',
];

export interface CoverageStatement {
  scannedFileCount: number;
  skipped: SkippedFile[];
  rulesNotRun: RuleDiagnostic[];
  ranRuleIds: string[];
  notes: string[];
  /**
   * Files the user excluded by their own choice. Kept apart from the files the
   * tool skipped on its own (`skipped`): one is the user's deliberate decision,
   * the other is a limit of the tool. Both must be visible, but merging them
   * would make the user's own decision look like a shortcoming of the tool.
   */
  excluded: { count: number; patterns: string[] };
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
  /**
   * The `target`/`exclude`/`maxFileBytes` options of the call that produced this
   * scan. `verifyFixes` reads them to repeat the verification scan with the SAME
   * configuration (see `verify.ts`) — without them, a baseline scan that was
   * given `exclude`, `target` or `maxFileBytes` would be compared against a full
   * default scan, and everything the baseline deliberately left out would look
   * "introduced". The field is ABSENT (`undefined`) in reports written BEFORE
   * this fix; `verifyFixes` does not turn that into an error — it compares what
   * it has and adds an explicit caveat to `limitations`.
   *
   * `maxFileBytes` is present only if the caller supplied it EXPLICITLY (see the
   * H1 leftover 2 note from fix round 1): leaving it `undefined` when it is being
   * populated loses the difference between "this scan used the default size
   * limit" and "this is unknown because the report predates the field", unlike
   * `exclude`/`target` — but since `verifyOptionsFor` never passes `undefined`
   * on to `scanProjectInternal`, the behaviour is the same either way (the
   * package default is used).
   *
   * `exclude` does NOT COVER `.saglitzsecureignore`: that file is re-read from
   * disk on every scan (deliberately — see the `excluded.patterns` comparison in
   * `verify.ts`), and this field carries only the call's own `exclude` argument.
   */
  scanOptions?: { target: 'auto' | 'web' | 'apple'; exclude: string[]; maxFileBytes?: number };
}

export function countBySeverity(findings: readonly Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}

export interface ExitCodeOptions {
  failOn: Severity;
  /**
   * `tentative` findings do not close the gate by default: something the engine
   * flagged as "context I cannot see may invalidate this" must not silently
   * break anyone's build (spec §5.1).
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

/**
 * A rule throwing is a tool failure: that area has not been audited and its
 * result cannot count as "clean". `missing-capability`, by contrast, is the tool
 * honestly saying "not in this release" — an expected narrowing of scope, not a
 * failure.
 */
export function hasRuleFailure(report: ScanReport): boolean {
  return report.coverage.rulesNotRun.some((d) => d.reason === 'threw');
}
