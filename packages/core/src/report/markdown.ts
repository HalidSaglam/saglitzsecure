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

  lines.push(`# Güvenlik raporu — ${report.root}`, '');
  lines.push(`Tarama: \`${report.scanId}\` · ${report.startedAt}`);
  lines.push(`Proje: ${report.project.kinds.join(', ') || 'tespit edilemedi'}` +
    (report.project.framework.length > 0 ? ` (${report.project.framework.join(', ')})` : ''));
  lines.push('', severityLine(report.counts), '');

  if (report.coverage.scannedFileCount === 0) {
    lines.push(
      '> **Hiçbir dosya okunmadı.** Bu tarama hiçbir kaynak dosyayı incelemedi; aşağıdaki',
      '> sonuç bir güvenlik değerlendirmesi değildir. Kapsama beyanındaki uzantı listesine',
      '> bakın — projeniz bu sürümün okuduğu dillerden birini kullanmıyor olabilir.',
      '',
    );
  }

  if (report.findings.length === 0) {
    lines.push('**Bulgu yok.** Bu, çalıştırılan kuralların hiçbirinin tetiklenmediği');
    lines.push('anlamına gelir — kapsanmayan alanlar için aşağıdaki beyanı okuyun.', '');
  } else {
    lines.push('## Bulgular', '');
    for (const f of [...report.findings].sort(bySeverityDescending)) {
      lines.push(`### ${f.title}`, '');
      lines.push(`\`${f.ruleId}\` · **${f.severity}** · güven: **${f.confidence}** · ` +
        `${f.cwe.join(', ')} · ASVS ${ASVS_VERSION} ${f.asvs.join(', ')}`, '');
      for (const e of f.evidence) {
        lines.push(`- \`${e.file}:${e.line}\` — \`${e.excerpt.trim()}\``);
        if (e.note !== undefined) lines.push(`  - ${e.note}`);
      }
      lines.push('', `**Düzeltme:** ${f.remediationHint}`, '');
      if (f.limitations !== undefined && f.limitations.length > 0) {
        lines.push('**Bu bulgunun sınırları:**');
        for (const l of f.limitations) lines.push(`- ${l}`);
        lines.push('');
      }
    }
  }

  lines.push('## Kapsama beyanı', '');
  lines.push(`Okunan dosya sayısı: ${report.coverage.scannedFileCount}`, '');
  lines.push(
    `Çalıştırılan kural sayısı: ${report.coverage.ranRuleIds.length} / ${allRules.length}`,
    '',
  );

  if (report.coverage.excluded.count > 0) {
    const patterns = report.coverage.excluded.patterns.map((p) => `\`${p}\``).join(', ');
    lines.push(
      `Kullanıcı yapılandırmasıyla dışlanan dosya: ${report.coverage.excluded.count} ` +
      `(desenler: ${patterns})`,
      '',
    );
  }

  if (report.coverage.skipped.length > 0) {
    lines.push('**Atlanan dosyalar:**');
    for (const s of report.coverage.skipped) lines.push(`- \`${s.path}\` — ${s.reason}`);
    lines.push('');
  }

  if (report.coverage.rulesNotRun.length > 0) {
    lines.push('**Çalıştırılamayan kurallar** (bu alanlar denetlenmemiştir, temiz değildir):');
    for (const d of report.coverage.rulesNotRun) {
      lines.push(`- \`${d.ruleId}\` — ${d.message}`);
    }
    lines.push('');
  }

  for (const note of report.coverage.notes) lines.push(`- ${note}`);
  lines.push('');

  return lines.join('\n');
}
