import { isIgnored, parseGitignore } from '../discovery.js';
import type { Rule, RuleContext } from '../registry.js';
import { evidenceAt, lineNumberAt, lineTextAt } from '../text.js';
import type { ScannedFile } from '../types.js';

const KNOWN_TOKENS: readonly RegExp[] = [
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{8,}/g,
  /\bghp_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z\-_]{20,}/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}/g,
];

/**
 * Dokümantasyon örnekleri gerçek sır değildir. AWS'in `AKIAIOSFODNN7EXAMPLE`
 * anahtarı her AWS eğitiminde geçer; onu bildirmek raporun ilk cümlesini
 * yanlış yapar ve geri kalanını okunmaz kılar.
 */
const DOC_EXAMPLE = /EXAMPLE|SAMPLE|XXXXXX|000000/i;

const PLACEHOLDER =
  /^(?:your[_-]?|my[_-]?|the[_-]?|change[_-]?me|replace[_-]?me|todo|tbd|xxx+|\.{3}|<.*>|\$\{)/i;

const SECRET_NAME =
  /\b([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:SECRET|PRIVATE_KEY|API_KEY|ACCESS_KEY|AUTH_TOKEN|PASSWORD|PASSWD|CREDENTIALS)|(?:SECRET|PRIVATE_KEY|API_KEY|ACCESS_KEY|AUTH_TOKEN|PASSWORD)(?:_[A-Z0-9]+)*)\b/;

/** Adın kendisi örnek/doldurma olduğunu söylüyorsa değere bakmaya gerek yok. */
const DECLARED_NON_SECRET = /(?:^|_)(PLACEHOLDER|EXAMPLE|SAMPLE|DUMMY|FAKE|MOCK|TODO)(?:_|$)/;

const ASSIGNMENT = /\b([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*(['"`])([^'"`\n]{16,})\2/g;
const ENV_ASSIGNMENT = /^([A-Z][A-Z0-9_]*)=(.*)$/;

/** `clientSecret` → `CLIENT_SECRET`, böylece tek bir desen her iki yazımı da görür. */
function normaliseIdentifier(name: string): string {
  return name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toUpperCase();
}

function looksLikeUrl(value: string): boolean {
  return /^[a-z][a-z0-9+.-]*:\/\//i.test(value);
}

function isRealSecretValue(value: string): boolean {
  if (value.length < 16) return false;
  if (PLACEHOLDER.test(value)) return false;
  if (DOC_EXAMPLE.test(value)) return false;
  if (looksLikeUrl(value)) return false;
  if (/^process\.env\./.test(value)) return false;
  // Boşluk içeren bir değer parola değil, cümledir. Bu, ASCII olmayan
  // metinlerde de çalışır — `/^[A-Za-z ]+$/` Türkçe bir arayüz dizesini
  // sır sanıyordu.
  if (/\s/.test(value)) return false;
  // Tek karakterin tekrarı bir doldurmadır.
  if (/^(.)\1+$/.test(value)) return false;
  return true;
}

const hardcodedApiKey: Rule = {
  id: 'secret/hardcoded-api-key',
  title: 'Kaynakta gömülü API anahtarı',
  scope: 'shared',
  requires: ['text'],
  knowledgeId: 'doctrine/secrets-management',
  cwe: ['CWE-798'],
  asvs: ['V13.3.1'],
  run(ctx: RuleContext) {
    for (const file of ctx.files) {
      const reported = new Set<string>();

      for (const pattern of KNOWN_TOKENS) {
        pattern.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = pattern.exec(file.source)) !== null) {
          if (DOC_EXAMPLE.test(match[0])) continue;
          const line = lineNumberAt(file.source, match.index);
          const key = `${line}:${match[0]}`;
          if (reported.has(key)) continue;
          reported.add(key);
          ctx.report({
            ruleId: hardcodedApiKey.id,
            title: hardcodedApiKey.title,
            severity: 'critical',
            confidence: 'certain',
            evidence: [evidenceAt(file.path, file.source, match.index,
              'Bu değer tanınan bir sağlayıcı anahtarı biçimindedir.')],
            cwe: hardcodedApiKey.cwe,
            asvs: hardcodedApiKey.asvs,
            knowledgeId: hardcodedApiKey.knowledgeId,
            remediationHint:
              'Anahtarı kaynaktan çıkarın, sağlayıcı panelinden iptal edip yenisini üretin, ' +
              'yeni değeri yalnızca sunucu tarafında okunan bir ortam değişkeninde tutun. ' +
              'Anahtar git geçmişine girdiyse geçmişten de temizlenmelidir.',
            scope: 'shared',
            limitations: [
              '`.env.example` gibi örnek dosyalarda yalnızca tanınan sağlayıcı biçimleri aranır; ' +
                'biçimsiz bir değer orada bildirilmez.',
            ],
          });
        }
      }

      ASSIGNMENT.lastIndex = 0;
      let assign: RegExpExecArray | null;
      while ((assign = ASSIGNMENT.exec(file.source)) !== null) {
        const [, name = '', , value = ''] = assign;
        const normalisedName = normaliseIdentifier(name);
        if (!SECRET_NAME.test(normalisedName)) continue;
        if (DECLARED_NON_SECRET.test(normalisedName)) continue;
        if (!isRealSecretValue(value)) continue;
        const line = lineNumberAt(file.source, assign.index);
        const key = `${line}:${value}`;
        if (reported.has(key)) continue;
        reported.add(key);
        ctx.report({
          ruleId: hardcodedApiKey.id,
          title: hardcodedApiKey.title,
          severity: 'critical',
          confidence: 'firm',
          evidence: [evidenceAt(file.path, file.source, assign.index,
            `\`${name}\` adı bir sır taşıdığını, değer ise sabit yazıldığını gösteriyor.`,
            value)],
          cwe: hardcodedApiKey.cwe,
          asvs: hardcodedApiKey.asvs,
          knowledgeId: hardcodedApiKey.knowledgeId,
          remediationHint:
            'Değeri ortam değişkenine taşıyın ve yalnızca sunucu tarafında okuyun. ' +
            'Değer gerçekten bir sır değilse adını sır çağrıştırmayacak şekilde değiştirin.',
          scope: 'shared',
          limitations: [
            'Bu bulgu değişken adına ve değerin biçimine dayanır; değerin gerçekten bir sır olup olmadığı doğrulanamaz.',
          ],
        });
      }

      // .env dosyalarındaki `AD=değer` biçimi yukarıdaki ASSIGNMENT desenine
      // uymaz (tırnak yoktur), bu yüzden ayrıca taranır.
      if (!file.path.split('/').pop()!.startsWith('.env')) continue;
      if (isExampleEnv(file.path)) continue;
      file.source.split('\n').forEach((raw, index) => {
        const match = ENV_ASSIGNMENT.exec(raw.trim());
        if (match === null) return;
        const [, name = '', value = ''] = match;
        if (!SECRET_NAME.test(name)) return;
        if (DECLARED_NON_SECRET.test(name)) return;
        const trimmedValue = value.trim();
        if (!isRealSecretValue(trimmedValue)) return;
        const line = index + 1;
        const key = `${line}:${trimmedValue}`;
        if (reported.has(key)) return;
        reported.add(key);
        ctx.report({
          ruleId: hardcodedApiKey.id,
          title: hardcodedApiKey.title,
          severity: 'critical',
          confidence: 'firm',
          evidence: [evidenceAt(file.path, file.source,
            file.source.indexOf(raw), 'Ortam dosyasında sabit yazılmış sır değeri.',
            trimmedValue)],
          cwe: hardcodedApiKey.cwe,
          asvs: hardcodedApiKey.asvs,
          knowledgeId: hardcodedApiKey.knowledgeId,
          remediationHint:
            'Bu dosya depoya girmemelidir. `.gitignore` ile dışlayın, değeri iptal edip ' +
            'yenileyin ve dağıtım ortamının sır yönetimine taşıyın.',
          scope: 'shared',
        });
      });
    }
  },
};

function isExampleEnv(path: string): boolean {
  const base = path.split('/').pop() ?? '';
  return /^\.env\.(example|sample|template|dist)$/.test(base) || base === '.env.example';
}

const PRIVATE_KEY_BLOCK = /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/;
const PRIVATE_KEY_EXTENSION = /\.(?:pem|p12|pfx|key|jks|keystore)$/i;

const privateKeyFile: Rule = {
  id: 'secret/private-key-file-in-repo',
  title: 'Depoda özel anahtar dosyası',
  scope: 'shared',
  requires: ['text'],
  knowledgeId: 'doctrine/secrets-management',
  cwe: ['CWE-312', 'CWE-798'],
  asvs: ['V13.3.1'],
  run(ctx: RuleContext) {
    for (const file of ctx.files) {
      const blockAt = file.source.search(PRIVATE_KEY_BLOCK);
      const byExtension = PRIVATE_KEY_EXTENSION.test(file.path) && blockAt >= 0;
      if (blockAt < 0 && !byExtension) continue;

      ctx.report({
        ruleId: privateKeyFile.id,
        title: privateKeyFile.title,
        severity: 'critical',
        confidence: 'certain',
        evidence: [evidenceAt(file.path, file.source, Math.max(blockAt, 0),
          'Özel anahtar başlığı bu dosyada bulundu.')],
        cwe: privateKeyFile.cwe,
        asvs: privateKeyFile.asvs,
        knowledgeId: privateKeyFile.knowledgeId,
        remediationHint:
          'Anahtarı depodan çıkarın, geçersiz kılın ve yenisini üretin. Yeni anahtarı bir sır ' +
          'yöneticisinde (Vault, 1Password, platform sır deposu) tutun ve `.gitignore` ile dışlayın. ' +
          'Anahtar git geçmişinde kaldıysa geçmiş de temizlenmelidir.',
        scope: 'shared',
      });
    }
  },
};

const envFileNotIgnored: Rule = {
  id: 'secret/env-file-not-ignored',
  title: 'Ortam dosyası sürüm denetiminden dışlanmamış',
  scope: 'shared',
  requires: ['text'],
  knowledgeId: 'doctrine/secrets-management',
  cwe: ['CWE-538'],
  asvs: ['V13.3.1'],
  run(ctx: RuleContext) {
    const gitignore = ctx.files.find((f) => f.path === '.gitignore');
    const rules = gitignore === undefined ? [] : parseGitignore(gitignore.source);

    for (const file of ctx.files) {
      const base = file.path.split('/').pop() ?? '';
      if (!base.startsWith('.env')) continue;
      if (isExampleEnv(file.path)) continue;
      if (isIgnored(file.path, false, rules)) continue;

      // Bu bulgu dosyanın dışlanmadığı hakkındadır, içeriği hakkında değil —
      // ama kanıt satır 1'i gösterir ve tipik bir `.env` dosyasında ilk
      // satır zaten bir sırdır. `=` işaretinden sonrasını kanıttan sil.
      const firstLine = lineTextAt(file.source, 1);
      const equals = firstLine.indexOf('=');
      const firstValue = equals >= 0 ? firstLine.slice(equals + 1).trim() : '';

      ctx.report({
        ruleId: envFileNotIgnored.id,
        title: envFileNotIgnored.title,
        severity: 'critical',
        confidence: 'certain',
        evidence: [evidenceAt(file.path, file.source, 0,
          gitignore === undefined
            ? 'Depoda `.gitignore` bulunamadı.'
            : '`.gitignore` bu dosyayı dışlamıyor.',
          firstValue)],
        cwe: envFileNotIgnored.cwe,
        asvs: envFileNotIgnored.asvs,
        knowledgeId: envFileNotIgnored.knowledgeId,
        remediationHint:
          '`.gitignore` dosyasına `.env` ve `.env.*` satırlarını ekleyin (`!.env.example` ile ' +
          'örnek dosyayı hariç tutun). Dosya zaten commit edildiyse içindeki her değeri iptal ' +
          'edip yenileyin — dışlamak, geçmişe girmiş bir sırrı geri almaz.',
        scope: 'shared',
      });
    }
  },
};

const PUBLIC_PREFIX = /^(NEXT_PUBLIC_|VITE_|PUBLIC_|REACT_APP_|EXPO_PUBLIC_|GATSBY_)/;

const DANGEROUS_SEGMENT =
  /(?:^|_)(SECRET|PRIVATE|PASSWORD|PASSWD|CREDENTIALS|API_KEY|ACCESS_KEY|ACCESS_TOKEN|AUTH_TOKEN|SERVICE_ROLE)(?:_|$)/;

/**
 * Açıkça yayımlanmak üzere tasarlanmış anahtarlar. `PUBLIC_KEY` bir asimetrik
 * çiftin yayımlanan yarısıdır; `PUBLISHABLE_KEY` Stripe'ın istemci anahtarıdır;
 * `ANON_KEY` Supabase'in RLS arkasında çalışan istemci anahtarıdır. Bunları
 * bildirmek, doğru yapılmış işi hata gibi göstermektir.
 */
const INTENTIONALLY_PUBLIC = /(?:^|_)(PUBLIC_KEY|PUBLISHABLE_KEY|ANON_KEY|CLIENT_ID)(?:_|$)/;

const publicPrefixLeak: Rule = {
  id: 'secret/public-prefix-leak',
  title: 'Sır, istemciye gönderilen bir ortam değişkeninde',
  scope: 'web',
  requires: ['text'],
  knowledgeId: 'doctrine/secrets-management',
  cwe: ['CWE-200'],
  asvs: ['V13.3.1'],
  run(ctx: RuleContext) {
    const NAME = /\b([A-Z][A-Z0-9_]{3,})\b/g;
    for (const file of ctx.files) {
      NAME.lastIndex = 0;
      const reported = new Set<string>();
      let match: RegExpExecArray | null;
      while ((match = NAME.exec(file.source)) !== null) {
        const name = match[1]!;
        if (!PUBLIC_PREFIX.test(name)) continue;
        const rest = name.replace(PUBLIC_PREFIX, '');
        if (INTENTIONALLY_PUBLIC.test(rest)) continue;
        if (!DANGEROUS_SEGMENT.test(rest)) continue;
        if (reported.has(name)) continue;
        reported.add(name);

        const line = lineNumberAt(file.source, match.index);
        const lineText = lineTextAt(file.source, line);
        const eq = lineText.indexOf('=');
        const value = eq >= 0 ? lineText.slice(eq + 1).trim() : '';

        ctx.report({
          ruleId: publicPrefixLeak.id,
          title: publicPrefixLeak.title,
          severity: 'critical',
          confidence: 'certain',
          evidence: [evidenceAt(file.path, file.source, match.index,
            `\`${name}\` derleme sırasında istemci paketine gömülür ve herkes tarafından okunabilir.`,
            value)],
          cwe: publicPrefixLeak.cwe,
          asvs: publicPrefixLeak.asvs,
          knowledgeId: publicPrefixLeak.knowledgeId,
          remediationHint:
            'Genel önekini kaldırın ve değeri yalnızca sunucu tarafında okuyun. İstemcinin bu ' +
            'yeteneğe ihtiyacı varsa, sırrı taşımak yerine sunucuda bir uç nokta açıp yetkilendirin. ' +
            'Değer daha önce yayına çıktıysa iptal edilip yenilenmelidir.',
          scope: 'web',
          limitations: [
            'Eşleşme kaynak metninde geçen ada dayanır; yorum satırında veya belgede geçen bir ad da bildirilebilir.',
          ],
        });
      }
    }
  },
};

export const secretRules: Rule[] = [
  hardcodedApiKey,
  privateKeyFile,
  envFileNotIgnored,
  publicPrefixLeak,
];
