import type { Rule } from '../registry.js';
import { evidenceAt } from '../text.js';

const HTTP_URL = /\bhttp:\/\/([A-Za-z0-9.-]+(?::\d+)?)/gi;

/**
 * `http://` her geçtiği yerde bir güvenlik açığı değildir. XML ad alanları
 * (`xmlns`), DTD tanımlayıcıları ve şema konumları *tanımlayıcıdır*: hiçbir
 * zaman getirilmezler, HTTPS'e çevrilmeleri de spesifikasyonu bozar. Bunları
 * bildirmek her SVG içeren projeye onlarca yanlış bulgu üretir ve raporun
 * geri kalanını okunmaz kılar.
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
  title: 'Kaynakta şifrelenmemiş HTTP adresi',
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
            `\`${host}\` adresine şifrelenmemiş bağlantı kuruluyor.`)],
          cwe: httpUrlInSource.cwe,
          asvs: httpUrlInSource.asvs,
          knowledgeId: httpUrlInSource.knowledgeId,
          remediationHint:
            'Adresi `https://` yapın. Hedef sunucu HTTPS sunmuyorsa, aradaki her ağ düğümü ' +
            'trafiği okuyabilir ve değiştirebilir — bu bir yapılandırma tercihi değil, bir ' +
            'güven sınırıdır. Apple platformlarında ATS zaten engelleyecektir.',
          scope: 'shared',
          limitations: [
            'Bu adresin gerçekten çağrılıp çağrılmadığı statik olarak doğrulanamaz; yalnızca kaynakta geçtiği görülmüştür.',
          ],
        });
      }
    }
  },
};

export const transportRules: Rule[] = [httpUrlInSource];
