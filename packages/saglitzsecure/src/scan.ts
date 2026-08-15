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

export const VERSION = '0.1.0';

export interface ScanOptions {
  root: string;
  target?: 'auto' | 'web' | 'apple';
  maxFileBytes?: number;
  /** Gitignore söz dizimli, kullanıcının bilinçli olarak dışladığı desenler. */
  exclude?: string[];
}

/** Faz 0'da yalnızca metin yeteneği vardır; 'ir' ve 'taint' sonraki fazlarda gelir. */
const CAPABILITIES: ReadonlySet<Capability> = new Set<Capability>(['text']);

export async function scanProject(options: ScanOptions): Promise<ScanReport> {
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

  return {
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
  };
}
