import { fingerprintOf } from './fingerprint.js';
import type { Finding, FindingInput, ProjectProfile, ScannedFile, Scope } from './types.js';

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
