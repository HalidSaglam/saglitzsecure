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
 * Sabit bir dize yerine `package.json`dan okunur: sürüm tek bir kaynakta
 * (package.json) yaşar, burada ikinci bir kopyası tutulmaz. `dist/scan.js`
 * ve `src/scan.ts` paket kökünden aynı derinliktedir (`dist/`, `src/` ile
 * kardeş), bu yüzden `../package.json` ikisinde de aynı dosyaya çözümlenir —
 * derlenmiş pakette de, testte doğrudan kaynaktan çalışırken de. Bu rapora
 * damgalanan sürümün gerçekten paketin sürümü olduğunu build zamanı bir
 * eşleşme değil, tek kaynaktan okuma garanti eder; yine de gelecekte biri
 * bunu tekrar bir sabite çevirirse diye `scripts/preflight-release.mjs`
 * bunu ayrıca doğrular.
 */
const PACKAGE_JSON = JSON.parse(
  readFileSync(new URL('../package.json', import.meta.url), 'utf8'),
) as { version: string };

export const VERSION = PACKAGE_JSON.version;

export interface ScanOptions {
  root: string;
  target?: 'auto' | 'web' | 'apple';
  maxFileBytes?: number;
  /** Gitignore söz dizimli, kullanıcının bilinçli olarak dışladığı desenler. */
  exclude?: string[];
}

/** Faz 0'da yalnızca metin yeteneği vardır; 'ir' ve 'taint' sonraki fazlarda gelir. */
const CAPABILITIES: ReadonlySet<Capability> = new Set<Capability>(['text']);

export interface InternalScanResult {
  report: ScanReport;
  /**
   * Bu taramada gerçekten okunan dosyaların yolu (`discovery.files`'ın aynısı,
   * yalnızca `.path`). `ScanReport.coverage` bunu yalnızca sayı (`scannedFileCount`)
   * olarak taşır — tam listeyi her `scan_project` yanıtına eklemek her çağrının
   * yükünü (ve MCP'ye giden metni) projenin boyutuyla şişirir. `verifyFixes` bir
   * bulgunun dosyasının BU taramada okunup okunmadığını bilmek zorunda olduğu için
   * (ör. `.gitignore`'a eklenip görünmez olmuş bir dosya), zaten bellekte duran bu
   * listeye paket-içi bir yoldan erişir; ikinci bir keşif taraması yapılmaz.
   */
  scannedFiles: string[];
}

/**
 * `scanProject`'in gövdesi. Ayrı tutulmasının tek sebebi: `verifyFixes`'in
 * `discovery.files`'ın yol listesine ihtiyacı var ama bunu genel `ScanReport`
 * sözleşmesine (ve dolayısıyla her `scan_project` yanıtına) eklemeden.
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
    // `verifyFixes`'in bu taramayı bir sonraki doğrulama için AYNEN
    // tekrarlayabilmesi için (bkz. `ScanReport.scanOptions` belgesi).
    scanOptions: {
      target,
      exclude: [...(options.exclude ?? [])],
      ...(options.maxFileBytes === undefined ? {} : { maxFileBytes: options.maxFileBytes }),
    },
  };

  return { report, scannedFiles: discovery.files.map((f) => f.path) };
}

/**
 * Paket-içi kullanım için: rapor YANINDA taranan dosya yollarını da döner.
 * Dışa (index.ts üzerinden) açılmaz — yalnızca `verify.ts` kullanır.
 */
export async function scanProjectInternal(options: ScanOptions): Promise<InternalScanResult> {
  return runScan(options);
}

export async function scanProject(options: ScanOptions): Promise<ScanReport> {
  return (await runScan(options)).report;
}
