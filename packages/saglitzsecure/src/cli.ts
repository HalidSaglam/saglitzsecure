#!/usr/bin/env node
import { parseArgs } from 'node:util';
import {
  exitCodeFor, hasRuleFailure, ruleById, toJson, toMarkdown, toSarif, type Severity,
} from './core/index.js';
import { isDirectEntrypoint } from './entrypoint.js';
import { freshnessReport, loadKnowledge, KNOWLEDGE_DIR } from './knowledge.js';
import { scanProject } from './scan.js';
import { saveScan } from './scanstore.js';
import { presentableBody } from './snippet.js';

type Write = (line: string) => void;

const USAGE = `saglitzsecure — security scan

  saglitzsecure scan [directory] [--target auto|web|apple] [--format text|json|sarif]
                                 [--fail-on critical|high|medium|low|info] [--fail-on-tentative]
                                 [--exclude <pattern>]... [--no-cache]
  saglitzsecure explain <ruleId>
  saglitzsecure knowledge --freshness

Exit codes: 0 below the threshold · 1 threshold exceeded · 2 tool failure`;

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
    write(`Error: unknown --target value: ${target}`);
    return 2;
  }

  const failOn = values['fail-on'] as string;
  if (!isSeverity(failOn)) {
    write(`Error: unknown --fail-on value: ${failOn}`);
    return 2;
  }

  const report = await scanProject({ root, target, exclude: values.exclude as string[] });
  if (values['no-cache'] !== true) await saveScan(root, report);

  switch (values.format) {
    case 'json': write(toJson(report)); break;
    case 'sarif': write(toSarif(report)); break;
    case 'text': write(toMarkdown(report)); break;
    default:
      write(`Error: unknown --format value: ${String(values.format)}`);
      return 2;
  }

  // A scan that read no files is not "clean" — it means nothing was audited.
  // This is the same class of failure as a rule throwing and returns exit 2
  // regardless of the threshold; the reason is named too: did the user's own
  // exclusion patterns empty the scan, or are there no files of a supported kind
  // at all.
  if (report.coverage.scannedFileCount === 0) {
    if (report.coverage.excluded.count > 0) {
      write(
        'Error: no files left to scan — your exclusion patterns emptied the scan ' +
        `(patterns: ${report.coverage.excluded.patterns.join(', ')}).`,
      );
    } else {
      write(
        'Error: no files of a supported kind were found. Check the extension list in the ' +
        'coverage statement; this does not mean "clean" — no source file was examined at all.',
      );
    }
    return 2;
  }

  // A rule throwing is a tool failure: that area was not audited and cannot
  // count as "clean". This returns exit 2 regardless of the finding threshold
  // (spec §9).
  if (hasRuleFailure(report)) {
    const failed = report.coverage.rulesNotRun
      .filter((d) => d.reason === 'threw')
      .map((d) => d.ruleId);
    write(`Error: these rules threw and their areas were not audited: ${failed.join(', ')}`);
    return 2;
  }

  return exitCodeFor(report, {
    failOn,
    includeTentative: values['fail-on-tentative'] === true,
  });
}

async function explainCommand(argv: string[], write: Write): Promise<0 | 2> {
  const ruleId = argv[0];
  if (ruleId === undefined) { write('Error: no rule id given'); return 2; }

  const rule = ruleById.get(ruleId);
  if (rule === undefined) { write(`Error: unknown rule: ${ruleId}`); return 2; }

  const docs = await loadKnowledge(KNOWLEDGE_DIR);
  const doc = docs.get(rule.knowledgeId);
  if (doc === undefined) {
    write(`Error: knowledge section \`${rule.knowledgeId}\` not found`);
    return 2;
  }

  write(`# ${rule.title}`);
  write(`\`${rule.id}\` · ${rule.cwe.join(', ')} · ASVS ${rule.asvs.join(', ')} · scope: ${rule.scope}`);
  write(`Knowledge section: \`${doc.id}\` (updated: ${doc.updated}, confidence: ${doc.confidence})`);
  write('');
  // A terminal does not render markdown: the idiom markers would print as themselves.
  write(presentableBody(doc.body));
  return 0;
}

async function knowledgeCommand(argv: string[], write: Write): Promise<0 | 2> {
  const { values } = parseArgs({
    args: argv,
    options: { freshness: { type: 'boolean', default: false } },
  });
  if (values.freshness !== true) { write(USAGE); return 2; }

  const rows = freshnessReport(await loadKnowledge(KNOWLEDGE_DIR), new Date());
  write('Knowledge base freshness (oldest first):');
  for (const row of rows) {
    // `1 day`, not `1 days` — the column is fixed-width, so the unit is padded
    // rather than the number+unit pair, and the plural is chosen per row.
    const unit = Math.abs(row.ageDays) === 1 ? 'day ' : 'days';
    write(`  ${row.stale ? '!' : ' '} ${row.id.padEnd(46)} ${row.updated}  ` +
      `${String(row.ageDays).padStart(4)} ${unit}  ${row.confidence}`);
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
      default: write(`Error: unknown command: ${command}\n\n${USAGE}`); return 2;
    }
  } catch (error) {
    // A tool failure and "the code is clean" never give the same signal (spec §9).
    write(`Error: ${error instanceof Error ? error.message : String(error)}`);
    return 2;
  }
}

// Resolved through `isDirectEntrypoint` rather than compared as raw strings: npm installs
// this bin as a symlink, and a raw comparison is false for every user who reaches the CLI
// through `npx saglitzsecure` — see the note on the function.
if (isDirectEntrypoint(import.meta.url, process.argv[1])) {
  process.exitCode = await runCli(process.argv.slice(2), (line) => { process.stdout.write(`${line}\n`); });
}
