import type { Rule } from '../registry.js';
import { evidenceAt } from '../text.js';

const ALLOW_ORIGIN_WILDCARD =
  /Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*['"]|\borigin\s*:\s*['"]\*['"]/;

/** İsteğin kendi Origin'ini yansıtmak, `*` ile aynı sonucu verir ama kimlik bilgisiyle çalışır. */
const ALLOW_ORIGIN_REFLECTED =
  /Access-Control-Allow-Origin['"]?\s*[,:]\s*(?:req|request|ctx)\b[^,;\n)]*origin/i;

const ALLOW_CREDENTIALS =
  /Access-Control-Allow-Credentials['"]?\s*[,:]\s*['"]?true['"]?|\bcredentials\s*:\s*true\b/i;

const corsWildcardWithCredentials: Rule = {
  id: 'config/cors-wildcard-with-credentials',
  title: 'CORS: her kaynağa izin verilirken kimlik bilgisi de gönderiliyor',
  scope: 'web',
  requires: ['text'],
  knowledgeId: 'web/cors-and-cross-origin',
  cwe: ['CWE-942'],
  asvs: ['V14.5.3'],
  run(ctx) {
    for (const file of ctx.files) {
      if (!ALLOW_CREDENTIALS.test(file.source)) continue;

      const wildcard = file.source.search(ALLOW_ORIGIN_WILDCARD);
      const reflected = file.source.search(ALLOW_ORIGIN_REFLECTED);
      const at = wildcard >= 0 ? wildcard : reflected;
      if (at < 0) continue;

      ctx.report({
        ruleId: corsWildcardWithCredentials.id,
        title: corsWildcardWithCredentials.title,
        severity: 'critical',
        confidence: 'certain',
        evidence: [evidenceAt(file.path, file.source, at,
          wildcard >= 0
            ? 'Kaynak `*` olarak açılmış ve aynı dosyada kimlik bilgisi gönderimi etkin.'
            : 'Kaynak isteğin kendi Origin başlığından yansıtılıyor ve kimlik bilgisi gönderimi etkin.')],
        cwe: corsWildcardWithCredentials.cwe,
        asvs: corsWildcardWithCredentials.asvs,
        knowledgeId: corsWildcardWithCredentials.knowledgeId,
        remediationHint:
          'İzin verilen kaynakları açık bir listeye bağlayın ve gelen `Origin` değerini o listeye ' +
          'karşı doğrulayın; eşleşmiyorsa hiçbir CORS header\'ı göndermeyin. Kimlik bilgisi ' +
          'gerekmiyorsa `credentials` seçeneğini kapatın — o zaman `*` güvenlidir.',
        scope: 'web',
      });
    }
  },
};

const COOKIE_WRITE =
  /\b(?:res|reply|response)\.cookie\s*\(|\bcookies\(\)\.set\s*\(|\bcookieStore\.set\s*\(|\bresponse\.cookies\.set\s*\(|\bsetCookie\s*\(/g;

const SET_COOKIE_HEADER = /['"]Set-Cookie['"]\s*,/g;

const FLAGS = [
  { key: 'httpOnly', object: /\bhttpOnly\s*:\s*true\b/i, header: /;\s*HttpOnly\b/i },
  { key: 'secure', object: /\bsecure\s*:\s*true\b/i, header: /;\s*Secure\b/i },
  { key: 'sameSite', object: /\bsameSite\s*:/i, header: /;\s*SameSite\s*=/i },
] as const;

/** Yazma çağrısının argüman listesini kabaca çıkarır: parantez dengelemesi, en fazla 600 karakter. */
function argumentSlice(source: string, openParenIndex: number): string {
  let depth = 0;
  const end = Math.min(source.length, openParenIndex + 600);
  for (let i = openParenIndex; i < end; i += 1) {
    const c = source[i];
    if (c === '(') depth += 1;
    else if (c === ')') {
      depth -= 1;
      if (depth === 0) return source.slice(openParenIndex, i + 1);
    }
  }
  return source.slice(openParenIndex, end);
}

const cookieFlags: Rule = {
  id: 'config/cookie-missing-secure-httponly-samesite',
  title: 'Çerez güvenlik bayrakları eksik',
  scope: 'web',
  requires: ['text'],
  knowledgeId: 'doctrine/session-and-cookies',
  cwe: ['CWE-1004', 'CWE-614'],
  asvs: ['V3.4.1', 'V3.4.2', 'V3.4.3'],
  run(ctx) {
    for (const file of ctx.files) {
      const sites: Array<{ index: number; slice: string; isHeader: boolean }> = [];

      COOKIE_WRITE.lastIndex = 0;
      let write: RegExpExecArray | null;
      while ((write = COOKIE_WRITE.exec(file.source)) !== null) {
        const paren = file.source.indexOf('(', write.index);
        if (paren < 0) continue;
        sites.push({ index: write.index, slice: argumentSlice(file.source, paren), isHeader: false });
      }

      SET_COOKIE_HEADER.lastIndex = 0;
      let header: RegExpExecArray | null;
      while ((header = SET_COOKIE_HEADER.exec(file.source)) !== null) {
        sites.push({
          index: header.index,
          slice: file.source.slice(header.index, header.index + 600),
          isHeader: true,
        });
      }

      for (const site of sites) {
        const missing = FLAGS.filter((flag) =>
          !(site.isHeader ? flag.header : flag.object).test(site.slice) &&
          !(site.isHeader ? flag.object : flag.header).test(site.slice),
        ).map((flag) => flag.key);

        if (missing.length === 0) continue;

        ctx.report({
          ruleId: cookieFlags.id,
          title: cookieFlags.title,
          severity: 'high',
          confidence: 'firm',
          evidence: [evidenceAt(file.path, file.source, site.index,
            `Eksik bayraklar: ${missing.join(', ')}.`)],
          cwe: cookieFlags.cwe,
          asvs: cookieFlags.asvs,
          knowledgeId: cookieFlags.knowledgeId,
          remediationHint:
            'Oturum çerezlerine `httpOnly: true` (JavaScript okuyamaz), `secure: true` (yalnızca ' +
            'HTTPS) ve `sameSite: "lax"` veya `"strict"` (CSRF savunması) ekleyin. Üçüncü taraf ' +
            'bağlamda kullanılan bir çerez için `sameSite: "none"` gerekiyorsa `secure` zorunludur.',
          scope: 'web',
          limitations: [
            'Bayraklar bu çağrının argüman listesinde aranır; ortak bir yardımcı fonksiyonda merkezî olarak ekleniyorlarsa görülemezler.',
          ],
        });
      }
    }
  },
};

export const configRules: Rule[] = [corsWildcardWithCredentials, cookieFlags];
