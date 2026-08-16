import type { Finding, Severity } from '../types.js';
import { ASVS_VERSION, SEVERITY_ORDER } from '../types.js';
import { allRules } from '../rules/index.js';
import type { ScanReport } from './types.js';

function bySeverityDescending(a: Finding, b: Finding): number {
  return SEVERITY_ORDER.indexOf(b.severity) - SEVERITY_ORDER.indexOf(a.severity);
}

function severityLine(counts: Record<Severity, number>): string {
  return [...SEVERITY_ORDER]
    .reverse()
    .map((s) => `${s}: ${counts[s]}`)
    .join(' · ');
}

export function toMarkdown(report: ScanReport): string {
  const lines: string[] = [];

  lines.push(`# Security report — ${report.root}`, '');
  lines.push(`Scan: \`${report.scanId}\` · ${report.startedAt}`);
  lines.push(`Project: ${report.project.kinds.join(', ') || 'not detected'}` +
    (report.project.framework.length > 0 ? ` (${report.project.framework.join(', ')})` : ''));
  lines.push('', severityLine(report.counts), '');

  if (report.coverage.scannedFileCount === 0) {
    lines.push(
      '> **No files were read.** This scan examined no source file at all; the result',
      '> below is not a security assessment. Check the extension list in the coverage',
      '> statement — your project may not use any of the languages this release reads.',
      '',
    );
  }

  if (report.findings.length === 0) {
    lines.push('**No findings.** This means none of the rules that ran was triggered —');
    lines.push('read the coverage statement below for the areas that were not covered.', '');
  } else {
    lines.push('## Findings', '');
    for (const f of [...report.findings].sort(bySeverityDescending)) {
      lines.push(`### ${f.title}`, '');
      lines.push(`\`${f.ruleId}\` · **${f.severity}** · confidence: **${f.confidence}** · ` +
        `${f.cwe.join(', ')} · ASVS ${ASVS_VERSION} ${f.asvs.join(', ')}`, '');
      for (const e of f.evidence) {
        lines.push(`- \`${e.file}:${e.line}\` — \`${e.excerpt.trim()}\``);
        if (e.note !== undefined) lines.push(`  - ${e.note}`);
      }
      lines.push('', `**Fix:** ${f.remediationHint}`, '');
      if (f.limitations !== undefined && f.limitations.length > 0) {
        lines.push('**Limits of this finding:**');
        for (const l of f.limitations) lines.push(`- ${l}`);
        lines.push('');
      }
    }
  }

  lines.push('## Coverage statement', '');
  lines.push(`Files read: ${report.coverage.scannedFileCount}`, '');
  lines.push(
    `Rules run: ${report.coverage.ranRuleIds.length} / ${allRules.length}`,
    '',
  );

  if (report.coverage.excluded.count > 0) {
    const patterns = report.coverage.excluded.patterns.map((p) => `\`${p}\``).join(', ');
    lines.push(
      `Files excluded by user configuration: ${report.coverage.excluded.count} ` +
      `(patterns: ${patterns})`,
      '',
    );
  }

  if (report.coverage.skipped.length > 0) {
    lines.push('**Skipped files:**');
    for (const s of report.coverage.skipped) lines.push(`- \`${s.path}\` — ${s.reason}`);
    lines.push('');
  }

  if (report.coverage.rulesNotRun.length > 0) {
    lines.push('**Rules that could not run** (these areas were not audited; they are not clean):');
    for (const d of report.coverage.rulesNotRun) {
      lines.push(`- \`${d.ruleId}\` — ${d.message}`);
    }
    lines.push('');
  }

  for (const note of report.coverage.notes) lines.push(`- ${note}`);
  lines.push('');

  return lines.join('\n');
}
