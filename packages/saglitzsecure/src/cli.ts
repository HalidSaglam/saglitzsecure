#!/usr/bin/env node
import { parseArgs } from 'node:util';
import {
  exitCodeFor, hasRuleFailure, ruleById, toJson, toMarkdown, toSarif, type Severity,
} from '@saglitz/security-core';
import { freshnessReport, loadKnowledge, KNOWLEDGE_DIR } from './knowledge.js';
import { scanProject } from './scan.js';
import { saveScan } from './scanstore.js';

type Write = (line: string) => void;

const USAGE = `saglitzsecure — güvenlik taraması

  saglitzsecure scan [dizin] [--target auto|web|apple] [--format text|json|sarif]
                             [--fail-on critical|high|medium|low|info] [--fail-on-tentative]
                             [--exclude <desen>]... [--no-cache]
  saglitzsecure explain <ruleId>
  saglitzsecure knowledge --freshness

Çıkış kodları: 0 eşiğin altında · 1 eşik aşıldı · 2 araç hatası`;

const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

function isSeverity(value: string): value is Severity {
  return (SEVERITIES as readonly string[]).includes(value);
}

async function scanCommand(argv: string[], write: Write): Promise<0 | 1 | 2> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      target: { type: 'string', default: 'auto' },
      format: { type: 'string', default: 'text' },
      'fail-on': { type: 'string', default: 'high' },
      'fail-on-tentative': { type: 'boolean', default: false },
      'no-cache': { type: 'boolean', default: false },
      exclude: { type: 'string', multiple: true, default: [] },
    },
  });

  const root = positionals[0] ?? process.cwd();
  const target = values.target as 'auto' | 'web' | 'apple';
  if (!['auto', 'web', 'apple'].includes(target)) {
    write(`Hata: bilinmeyen --target değeri: ${target}`);
    return 2;
  }

  const failOn = values['fail-on'] as string;
  if (!isSeverity(failOn)) {
    write(`Hata: bilinmeyen --fail-on değeri: ${failOn}`);
    return 2;
  }

  const report = await scanProject({ root, target, exclude: values.exclude as string[] });
  if (values['no-cache'] !== true) await saveScan(root, report);

  switch (values.format) {
    case 'json': write(toJson(report)); break;
    case 'sarif': write(toSarif(report)); break;
    case 'text': write(toMarkdown(report)); break;
    default:
      write(`Hata: bilinmeyen --format değeri: ${String(values.format)}`);
      return 2;
  }

  // Hiçbir dosya okunmamış bir tarama "temiz" değildir — hiçbir şeyin
  // denetlenmediği anlamına gelir. Bu, çöken bir kuralla aynı hata sınıfıdır
  // ve eşikten bağımsız olarak exit 2 döner; nedeni de adlandırılır: kullanıcının
  // kendi dışlama desenleri mi taramayı boşalttı, yoksa desteklenen türde hiç
  // dosya mı yok.
  if (report.coverage.scannedFileCount === 0) {
    if (report.coverage.excluded.count > 0) {
      write(
        `Hata: taranacak dosya kalmadı — dışlama desenleriniz taramayı boşalttı ` +
        `(desenler: ${report.coverage.excluded.patterns.join(', ')}).`,
      );
    } else {
      write(
        'Hata: desteklenen türde hiçbir dosya bulunamadı. Kapsama beyanındaki uzantı ' +
        'listesine bakın; bu "temiz" anlamına gelmez, hiçbir kaynak dosya incelenmedi.',
      );
    }
    return 2;
  }

  // Bir kuralın çökmesi araç hatasıdır: o alan denetlenmemiştir ve "temiz"
  // sayılamaz. Bu, bulgu eşiğinden bağımsız olarak exit 2 döner (spec §9).
  if (hasRuleFailure(report)) {
    const failed = report.coverage.rulesNotRun
      .filter((d) => d.reason === 'threw')
      .map((d) => d.ruleId);
    write(`Hata: şu kurallar çöktü ve o alanlar denetlenmedi: ${failed.join(', ')}`);
    return 2;
  }

  return exitCodeFor(report, {
    failOn,
    includeTentative: values['fail-on-tentative'] === true,
  });
}

async function explainCommand(argv: string[], write: Write): Promise<0 | 2> {
  const ruleId = argv[0];
  if (ruleId === undefined) { write('Hata: kural kimliği verilmedi'); return 2; }

  const rule = ruleById.get(ruleId);
  if (rule === undefined) { write(`Hata: bilinmeyen kural: ${ruleId}`); return 2; }

  const docs = await loadKnowledge(KNOWLEDGE_DIR);
  const doc = docs.get(rule.knowledgeId);
  if (doc === undefined) {
    write(`Hata: \`${rule.knowledgeId}\` bilgi bölümü bulunamadı`);
    return 2;
  }

  write(`# ${rule.title}`);
  write(`\`${rule.id}\` · ${rule.cwe.join(', ')} · ASVS ${rule.asvs.join(', ')} · kapsam: ${rule.scope}`);
  write(`Bilgi bölümü: \`${doc.id}\` (güncelleme: ${doc.updated}, güven: ${doc.confidence})`);
  write('');
  write(doc.body);
  return 0;
}

async function knowledgeCommand(argv: string[], write: Write): Promise<0 | 2> {
  const { values } = parseArgs({
    args: argv,
    options: { freshness: { type: 'boolean', default: false } },
  });
  if (values.freshness !== true) { write(USAGE); return 2; }

  const rows = freshnessReport(await loadKnowledge(KNOWLEDGE_DIR), new Date());
  write('Bilgi tabanı tazeliği (en eski önce):');
  for (const row of rows) {
    write(`  ${row.stale ? '!' : ' '} ${row.id.padEnd(46)} ${row.updated}  ` +
      `${String(row.ageDays).padStart(4)} gün  ${row.confidence}`);
  }
  return 0;
}

export async function runCli(argv: string[], write: Write): Promise<0 | 1 | 2> {
  try {
    const [command, ...rest] = argv;
    switch (command) {
      case 'scan': return await scanCommand(rest, write);
      case 'explain': return await explainCommand(rest, write);
      case 'knowledge': return await knowledgeCommand(rest, write);
      case undefined:
      case '--help':
      case '-h': write(USAGE); return 0;
      default: write(`Hata: bilinmeyen komut: ${command}\n\n${USAGE}`); return 2;
    }
  } catch (error) {
    // Araç hatası ile "kod temiz" asla aynı sinyali vermez (spec §9).
    write(`Hata: ${error instanceof Error ? error.message : String(error)}`);
    return 2;
  }
}

if (process.argv[1] !== undefined && import.meta.url === `file://${process.argv[1]}`) {
  process.exitCode = await runCli(process.argv.slice(2), (line) => { process.stdout.write(`${line}\n`); });
}
