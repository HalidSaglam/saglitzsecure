import type { Rule } from '../registry.js';
import { evidenceAt } from '../text.js';

const ALLOW_ORIGIN_WILDCARD =
  /Access-Control-Allow-Origin['"]?\s*[,:]\s*['"]\*['"]|\borigin\s*:\s*['"]\*['"]/;

/**
 * İsteğin kendi Origin'ini yansıtmak, `*` ile aynı kapıyı açar ama kimlik
 * bilgisiyle birlikte çalışır — asıl tehlike budur. `cors` paketinde
 * `origin: true` tam olarak bu anlama gelir ve gerçek dünyada bu hatanın
 * en yaygın yazımıdır.
 */
const ALLOW_ORIGIN_REFLECTED =
  /Access-Control-Allow-Origin['"]?\s*[,:]\s*(?:req|request|ctx)\b[^,;\n)]*origin|\borigin\s*:\s*true\b/i;

const ALLOW_CREDENTIALS =
  /Access-Control-Allow-Credentials['"]?\s*[,:]\s*['"]?true['"]?|\bcredentials\s*:\s*true\b/i;

const corsWildcardWithCredentials: Rule = {
  id: 'config/cors-wildcard-with-credentials',
  title: 'CORS: her kaynağa izin verilirken kimlik bilgisi de gönderiliyor',
  scope: 'web',
  requires: ['text'],
  knowledgeId: 'web/cors-and-cross-origin',
  cwe: ['CWE-942'],
  asvs: ['V3.4.2', 'V3.5.2'],
  run(ctx) {
    for (const file of ctx.files) {
      if (!ALLOW_CREDENTIALS.test(file.source)) continue;

      const wildcard = file.source.search(ALLOW_ORIGIN_WILDCARD);
      const reflected = file.source.search(ALLOW_ORIGIN_REFLECTED);
      const at = wildcard >= 0 ? wildcard : reflected;
      if (at < 0) continue;

      const credentialsAt = file.source.search(ALLOW_CREDENTIALS);

      // Aynı ifade içindeki ikili bir olgudur; dosyanın iki ucundaki ikili
      // bir çıkarımdır. Kural ikisini aynı güvenle bildiremez.
      const correlated = Math.abs(credentialsAt - at) <= 400;

      const originEvidence = evidenceAt(file.path, file.source, at,
        wildcard >= 0
          ? 'Kaynak `*` olarak açılmış ve aynı dosyada kimlik bilgisi gönderimi etkin.'
          : 'Kaynak isteğin kendi Origin başlığından yansıtılıyor ve kimlik bilgisi gönderimi etkin.');
      const credentialsEvidence = evidenceAt(file.path, file.source, credentialsAt,
        'Kimlik bilgisi gönderimi burada etkinleştirilmiş.');

      ctx.report({
        ruleId: corsWildcardWithCredentials.id,
        title: corsWildcardWithCredentials.title,
        severity: 'critical',
        confidence: correlated ? 'certain' : 'firm',
        evidence: [originEvidence, credentialsEvidence],
        cwe: corsWildcardWithCredentials.cwe,
        asvs: corsWildcardWithCredentials.asvs,
        knowledgeId: corsWildcardWithCredentials.knowledgeId,
        remediationHint:
          'İzin verilen kaynakları açık bir listeye bağlayın ve gelen `Origin` değerini o listeye ' +
          'karşı doğrulayın; eşleşmiyorsa hiçbir CORS header\'ı göndermeyin. Kimlik bilgisi ' +
          'gerekmiyorsa `credentials` seçeneğini kapatın — o zaman `*` güvenlidir.',
        scope: 'web',
        limitations: [
          'Bu bulgu dosya kapsamlıdır: iki ayar aynı dosyada bulunmuş olsa da aynı uç noktaya ait olmayabilir.',
          '`credentials: true` yazımı istemci tarafı bir istek seçeneğinden de gelebilir; bulgu iki konumu da gösterir, ikisini de doğrulayın.',
        ],
      });
    }
  },
};

const COOKIE_WRITE =
  /\b(?:res|reply|response)\.cookie\s*\(|\bcookies\(\)\.set\s*\(|\bcookieStore\.set\s*\(|\b(?:res|reply|response)\.cookies\.set\s*\(|\bsetCookie\s*\(/g;

const SET_COOKIE_HEADER = /['"]Set-Cookie['"]\s*,/g;

const FLAGS = [
  { key: 'httpOnly', object: /\bhttpOnly\s*:\s*true\b/i, header: /;\s*HttpOnly\b/i },
  { key: 'secure', object: /\bsecure\s*:\s*true\b/i, header: /;\s*Secure\b/i },
  { key: 'sameSite', object: /\bsameSite\s*:/i, header: /;\s*SameSite\s*=/i },
] as const;

/** Oturum taşıyan çerez adları — bunlarda eksik bayrak oturum çalınmasıdır. */
const SESSION_COOKIE_NAME = /\b(?:session|sess|sid|token|auth|jwt|refresh|csrf|remember)\b/i;

const MAX_ARGUMENT_SLICE = 4000;

/**
 * Yazma çağrısının argüman listesini parantez dengeleyerek çıkarır.
 * Dengeleyemezse `undefined` döner ve kural o çağrıyı BİLDİRMEZ.
 *
 * Kesilmiş bir dilim üzerinden "bayrak yok" demek, bayrakları eksiksiz
 * ayarlanmış güvenli bir çerezi güvensiz ilan etmek demektir — bir güvenlik
 * aracının yapabileceği en pahalı hata budur. Görememek, yokluk değildir.
 */
function argumentSlice(source: string, openParenIndex: number): string | undefined {
  let depth = 0;
  const end = Math.min(source.length, openParenIndex + MAX_ARGUMENT_SLICE);
  for (let i = openParenIndex; i < end; i += 1) {
    const c = source[i];
    if (c === '(') depth += 1;
    else if (c === ')') {
      depth -= 1;
      if (depth === 0) return source.slice(openParenIndex, i + 1);
    }
  }
  return undefined;
}

/**
 * Çerez adı yalnızca İLK argümandan okunur. Dilimdeki herhangi bir dize
 * sabitini kabul etmek, adı bir değişken olan bir çağrıda çerezin DEĞERİNİ
 * ad sanmaya yol açar — ve okunamayan ad için geçerli olan temkinli `high`
 * varsayılanı sessizce atlanır.
 *
 * Nesne biçimi (`cookies().set({ name: 's', … })`) ilk konumda bir dize
 * sabiti taşımaz; bu durumda da `undefined` döner ve `high`'a düşülür.
 * Bu, adın yanlış okunmasından daha güvenli bir sonuçtur.
 */
const FIRST_STRING_ARGUMENT = /^\(\s*(['"`])([^'"`\n]*)\1/;

/** `Set-Cookie` başlığının değeri dilimin en başındaki dize sabitidir. */
const FIRST_STRING_VALUE = /^\s*(['"`])([^'"`\n]*)\1/;

function cookieNameFrom(site: { slice: string; isHeader: boolean }): string | undefined {
  const pattern = site.isHeader ? FIRST_STRING_VALUE : FIRST_STRING_ARGUMENT;
  const match = pattern.exec(site.slice);
  if (match === null) return undefined;
  const content = match[2] ?? '';
  return site.isHeader ? content.split('=')[0] : content;
}

const cookieFlags: Rule = {
  id: 'config/cookie-missing-secure-httponly-samesite',
  title: 'Çerez güvenlik bayrakları eksik',
  scope: 'web',
  requires: ['text'],
  knowledgeId: 'doctrine/session-and-cookies',
  cwe: ['CWE-1004', 'CWE-614'],
  asvs: ['V3.3.1', 'V3.3.4', 'V3.3.2'],
  run(ctx) {
    for (const file of ctx.files) {
      const sites: Array<{ index: number; slice: string; isHeader: boolean }> = [];

      COOKIE_WRITE.lastIndex = 0;
      let write: RegExpExecArray | null;
      while ((write = COOKIE_WRITE.exec(file.source)) !== null) {
        // Her alternatif kendi `(` işaretiyle biter; eşleşmenin son karakteri
        // doğrudan çağrının açılış parantezidir. `indexOf` ile aramak,
        // `cookies()` gibi eşleşme İÇİNDE boş bir parantez çifti taşıyan
        // yazımlarda o boş çifti yakalar — bu yüzden konumu eşleşmenin
        // kendisinden türetiyoruz.
        const paren = write.index + write[0].length - 1;
        const slice = argumentSlice(file.source, paren);
        // Dengelenemeyen (ya da 4000 karakteri aşan) bir çağrı görülemez;
        // görülemeyen bir şey hakkında hüküm verilmez.
        if (slice === undefined) continue;
        sites.push({ index: write.index, slice, isHeader: false });
      }

      SET_COOKIE_HEADER.lastIndex = 0;
      let header: RegExpExecArray | null;
      while ((header = SET_COOKIE_HEADER.exec(file.source)) !== null) {
        const valueStart = header.index + header[0].length;
        const ahead = file.source.slice(valueStart, valueStart + 600);
        // Değer bir dize sabitiyle başlamıyorsa (yardımcı fonksiyon, değişken)
        // içeriği görülemez; görülemeyen bir şey hakkında hüküm verilmez.
        if (!/^\s*(['"`])[^'"`\n]*=/.test(ahead)) continue;
        sites.push({ index: header.index, slice: ahead, isHeader: true });
      }

      for (const site of sites) {
        const missing = FLAGS.filter((flag) =>
          !(site.isHeader ? flag.header : flag.object).test(site.slice) &&
          !(site.isHeader ? flag.object : flag.header).test(site.slice),
        ).map((flag) => flag.key);

        if (missing.length === 0) continue;

        const name = cookieNameFrom(site);
        // Ad okunamıyorsa ihtiyatlı yön `high`'dır: çerezin bir oturum
        // taşımadığını bilmiyoruz, taşımadığını varsaymak yanlış yönde bir hata olur.
        const severity = name === undefined || SESSION_COOKIE_NAME.test(name) ? 'high' : 'medium';

        ctx.report({
          ruleId: cookieFlags.id,
          title: cookieFlags.title,
          severity,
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
            'Çok uzun bir çağrı ifadesi (4000 karakterden fazla) çözümlenemez ve bildirilmez.',
            '`Set-Cookie` değeri bir yardımcı fonksiyondan geliyorsa içeriği görülemez ve bildirilmez.',
          ],
        });
      }
    }
  },
};

export const configRules: Rule[] = [corsWildcardWithCredentials, cookieFlags];
