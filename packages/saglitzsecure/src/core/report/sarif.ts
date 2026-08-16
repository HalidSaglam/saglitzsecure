import type { Finding, Severity } from '../types.js';
import { ASVS_VERSION } from '../types.js';
import type { ScanReport } from './types.js';

export function sarifLevelFor(severity: Severity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function ruleDescriptor(f: Finding): Record<string, unknown> {
  return {
    id: f.ruleId,
    name: f.ruleId.replace(/[^A-Za-z0-9]/g, ''),
    shortDescription: { text: f.title },
    fullDescription: { text: f.remediationHint },
    defaultConfiguration: { level: sarifLevelFor(f.severity) },
    properties: {
      // SARIF taxonomy fields vary by consumer; writing the CWE both as a tag
      // and as its own field keeps it visible in GitHub Code Scanning and Azure
      // DevOps alike.
      tags: [...f.cwe, ...f.asvs.map((a) => `ASVS-${ASVS_VERSION}-${a}`), f.scope],
      cwe: f.cwe,
      asvs: f.asvs,
      asvsVersion: ASVS_VERSION,
      knowledgeId: f.knowledgeId,
      'security-severity': securitySeverity(f.severity),
    },
  };
}

function securitySeverity(severity: Severity): string {
  switch (severity) {
    case 'critical': return '9.5';
    case 'high': return '7.5';
    case 'medium': return '5.0';
    case 'low': return '3.0';
    case 'info': return '1.0';
  }
}

export function toSarif(report: ScanReport): string {
  const seen = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    if (!seen.has(f.ruleId)) seen.set(f.ruleId, ruleDescriptor(f));
  }
  const rules = [...seen.values()];
  const ruleIndex = new Map([...seen.keys()].map((id, i) => [id, i]));

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    ruleIndex: ruleIndex.get(f.ruleId) ?? 0,
    level: sarifLevelFor(f.severity),
    message: { text: `${f.title} — ${f.remediationHint}` },
    locations: f.evidence.map((e) => ({
      physicalLocation: {
        artifactLocation: { uri: e.file },
        region: {
          startLine: e.line,
          ...(e.column === undefined ? {} : { startColumn: e.column }),
          snippet: { text: e.excerpt },
        },
      },
    })),
    // SARIF consumers (GitHub Code Scanning included) track findings across
    // commits through this field. One computation serves both purposes.
    partialFingerprints: { saglitzsecureFingerprint: f.fingerprint },
    properties: {
      confidence: f.confidence,
      severity: f.severity,
      ...(f.limitations === undefined ? {} : { limitations: f.limitations }),
    },
  }));

  const doc = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: report.tool.name,
            version: report.tool.version,
            informationUri: 'https://github.com/HalidSaglam/saglitzsecure',
            rules,
          },
        },
        results,
        properties: {
          scanId: report.scanId,
          // The coverage statement must not be lost in the machine-readable
          // format either: a CI dashboard consuming the SARIF should also be
          // able to see what was not audited.
          coverage: report.coverage,
        },
      },
    ],
  };

  return `${JSON.stringify(doc, null, 2)}\n`;
}
