import type { Rule } from '../registry.js';
import { evidenceAt } from '../text.js';

const HTTP_URL = /\bhttp:\/\/([A-Za-z0-9.-]+(?::\d+)?)/gi;

/**
 * `http://` is not a vulnerability everywhere it appears. XML namespaces
 * (`xmlns`), DTD identifiers and schema locations are *identifiers*: they are
 * never fetched, and switching them to HTTPS breaks the specification.
 * Reporting them would produce dozens of false findings in every project that
 * contains an SVG and make the rest of the report unreadable.
 */
const IDENTIFIER_HOSTS = [
  'www.w3.org', 'www.apple.com', 'schemas.microsoft.com', 'schemas.xmlsoap.org',
  'java.sun.com', 'xmlns.jcp.org', 'purl.org', 'ns.adobe.com', 'www.inkscape.org',
  'sodipodi.sourceforge.net', 'docbook.org', 'maven.apache.org',
];

const LOCAL_HOST = /^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|host\.docker\.internal)(?::\d+)?$/;
const LOCAL_TLD = /\.(?:local|test|localhost|internal|example)(?::\d+)?$/;

function isIdentifierOnly(host: string): boolean {
  const bare = host.replace(/:\d+$/, '');
  return IDENTIFIER_HOSTS.includes(bare);
}

const httpUrlInSource: Rule = {
  id: 'transport/http-url-in-source',
  title: 'Unencrypted HTTP address in source',
  scope: 'shared',
  requires: ['text'],
  knowledgeId: 'doctrine/transport-security',
  cwe: ['CWE-319'],
  asvs: ['V12.2.1'],
  run(ctx) {
    for (const file of ctx.files) {
      HTTP_URL.lastIndex = 0;
      const reportedHosts = new Set<string>();
      let match: RegExpExecArray | null;

      while ((match = HTTP_URL.exec(file.source)) !== null) {
        const host = match[1]!.toLowerCase();
        if (isIdentifierOnly(host)) continue;
        if (LOCAL_HOST.test(host)) continue;
        if (LOCAL_TLD.test(host)) continue;
        if (reportedHosts.has(host)) continue;
        reportedHosts.add(host);

        ctx.report({
          ruleId: httpUrlInSource.id,
          title: httpUrlInSource.title,
          severity: 'medium',
          confidence: 'firm',
          evidence: [evidenceAt(file.path, file.source, match.index,
            `An unencrypted connection is made to \`${host}\`.`)],
          cwe: httpUrlInSource.cwe,
          asvs: httpUrlInSource.asvs,
          knowledgeId: httpUrlInSource.knowledgeId,
          remediationHint:
            'Change the address to `https://`. If the target server does not offer HTTPS, ' +
            'every network hop in between can read and modify the traffic — this is a trust ' +
            'boundary, not a configuration preference. On Apple platforms ATS will block it ' +
            'anyway.',
          scope: 'shared',
          limitations: [
            'Whether this address is actually requested cannot be verified statically; it was only seen to occur in the source.',
          ],
        });
      }
    }
  },
};

export const transportRules: Rule[] = [httpUrlInSource];
