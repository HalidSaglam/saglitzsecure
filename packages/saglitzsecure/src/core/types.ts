/**
 * The numbers in the rules' `asvs` fields belong to this version. ASVS 5.0.0
 * renumbered the sections: `V3.4.1` in 4.0.3 (the cookie `Secure` flag) maps to
 * HSTS in 5.0.0. A reference that does not state its version looks correct and
 * still sends the reader to a different requirement.
 */
import type { Fingerprint } from './fingerprint.js';

export const ASVS_VERSION = '5.0.0';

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
  /** Masked source excerpt. Secret values are never written out in full. */
  excerpt: string;
  note?: string;
}

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  /** At least one piece of evidence is required — an empty array is a type error. */
  evidence: [Evidence, ...Evidence[]];
  cwe: string[];
  asvs: string[];
  knowledgeId: string;
  remediationHint: string;
  scope: Scope;
  /** What the rule could not see while producing this finding. */
  limitations?: string[];
  /**
   * Set only by `verifyFixes`: this finding is in the "closed" set, but the
   * close is NOT PROVEN. Two separate causes can produce it:
   *
   * 1. The evidence file is still on disk but was not read in this scan — the
   *    close may be explained by the scanner no longer looking at the file
   *    (`.gitignore`, an exclusion pattern, ...) rather than by the file being
   *    deleted.
   * 2. This finding's rule THREW during this verification scan
   *    (`coverage.rulesNotRun`, `reason: 'threw'`) — the close may be explained
   *    by the rule never RUNNING AT ALL, not by the rule seeing the fix and
   *    confirming it.
   *
   * Both are "the scanner FAILED to look this round", not "it looked and saw
   * the fix" — which is why they carry the same flag. No rule ever sets this
   * field itself; its presence alone means "a caveat added by the verification
   * layer". Which cause(s) apply is named in `VerifyResult.limitations` (a file
   * path or a `ruleId`). Purely additive: when absent, behaviour is unchanged.
   */
  notProvenFixed?: true;
  /**
   * Identity across scans. Computed by the registry (`registry.ts`), NOT by the
   * rule — so a rule cannot skip it; no FRESHLY produced finding can be without
   * a fingerprint.
   *
   * This does NOT GUARANTEE that a report sitting on disk always carries
   * fingerprinted findings: the field became mandatory in `saglitzsecure` 0.2.0,
   * so a `.saglitzsecure/scans/` file written before that does not have it.
   * Rather than let `verify_fixes` read such a file from JSON and silently
   * collapse it onto an `undefined` key, `loadScan` rejects it loudly at load
   * time ("Could not read scan: ..."). The guarantee comes from that runtime
   * gate, not from the type.
   */
  fingerprint: Fingerprint;
}

export interface ScannedFile {
  /** Relative to the repo root, always with `/` separators. */
  path: string;
  source: string;
}

export interface SkippedFile {
  path: string;
  reason: string;
}

/**
 * Every value `ProjectProfile.packageManager` can carry. `PackageManager` is derived
 * FROM this array rather than restated beside it, so the runtime list and the type
 * cannot drift: anything that has to enumerate the managers at run time — the
 * knowledge base's idiom markers, say — reads this and gets exactly the union.
 */
export const PACKAGE_MANAGERS = ['npm', 'pnpm', 'yarn', 'bun'] as const;
export type PackageManager = (typeof PACKAGE_MANAGERS)[number];

export interface ProjectProfile {
  root: string;
  kinds: Array<'web' | 'apple'>;
  framework: string[];
  packageManager?: PackageManager;
}

/**
 * A finding as reported by a rule. The fingerprint is added by the registry, so
 * the rule does not carry it — and cannot.
 */
export type FindingInput = Omit<Finding, 'fingerprint'>;
