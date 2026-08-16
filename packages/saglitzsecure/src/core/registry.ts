import { fingerprintOf } from './fingerprint.js';
import type { Finding, FindingInput, ProjectProfile, ScannedFile, Scope } from './types.js';

/**
 * A capability a rule needs in order to run. In phase 0 only 'text' exists;
 * 'ir' arrives in phase 1, 'taint' in phase 3, 'network' in phase 4.
 *
 * A rule whose capability is missing is not skipped silently — it is reported as
 * "could not run", because "did not run" and "clean" are not the same thing
 * (spec §9).
 */
export type Capability = 'text' | 'ir' | 'taint' | 'network';

export interface RuleContext {
  readonly files: readonly ScannedFile[];
  readonly project: ProjectProfile;
  report(finding: FindingInput): void;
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
        message: `Required capability not available in this run: ${missing.join(', ')}`,
      });
      continue;
    }

    // Findings are collected into a buffer first. If the rule throws part-way
    // through, everything it produced is discarded: a half-finished rule run is
    // an incomplete result, and reporting an incomplete result as a complete one
    // is the single thing this tool must never do.
    const buffer: Finding[] = [];
    try {
      rule.run({
        files: input.files,
        project: input.project,
        report(finding) {
          if (finding.ruleId !== rule.id) {
            throw new Error(
              `Rule ${rule.id} reported a finding under another id: ${finding.ruleId}`,
            );
          }
          if (finding.evidence.length === 0) {
            throw new Error(`Rule ${rule.id} reported a finding with no evidence`);
          }
          const [first] = finding.evidence;
          buffer.push({
            ...finding,
            fingerprint: fingerprintOf({
              ruleId: finding.ruleId,
              file: first.file,
              excerpt: first.excerpt,
            }),
          });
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
