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
 * Documentation examples are not real secrets. AWS's `AKIAIOSFODNN7EXAMPLE` key
 * appears in every AWS tutorial; reporting it makes the report's first sentence
 * wrong and the rest of it unreadable.
 */
const DOC_EXAMPLE = /EXAMPLE|SAMPLE|XXXXXX|000000/i;

const PLACEHOLDER =
  /^(?:your[_-]?|my[_-]?|the[_-]?|change[_-]?me|replace[_-]?me|todo|tbd|xxx+|\.{3}|<.*>|\$\{)/i;

const SECRET_NAME =
  /\b([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:SECRET|PRIVATE_KEY|API_KEY|ACCESS_KEY|AUTH_TOKEN|PASSWORD|PASSWD|CREDENTIALS)|(?:SECRET|PRIVATE_KEY|API_KEY|ACCESS_KEY|AUTH_TOKEN|PASSWORD)(?:_[A-Z0-9]+)*)\b/;

/** If the name itself says example/placeholder, there is no need to look at the value. */
const DECLARED_NON_SECRET = /(?:^|_)(PLACEHOLDER|EXAMPLE|SAMPLE|DUMMY|FAKE|MOCK|TODO)(?:_|$)/;

const ASSIGNMENT = /\b([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*(['"`])([^'"`\n]{16,})\2/g;
const ENV_ASSIGNMENT = /^([A-Z][A-Z0-9_]*)=(.*)$/;

/** `clientSecret` → `CLIENT_SECRET`, so a single pattern sees both spellings. */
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
  // A value containing whitespace is a sentence, not a password. This also
  // works for non-ASCII text — `/^[A-Za-z ]+$/` used to mistake a non-English
  // UI string for a secret.
  if (/\s/.test(value)) return false;
  // A single repeated character is filler.
  if (/^(.)\1+$/.test(value)) return false;
  return true;
}

const hardcodedApiKey: Rule = {
  id: 'secret/hardcoded-api-key',
  title: 'API key embedded in source',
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
              'This value matches a recognised provider key format.')],
            cwe: hardcodedApiKey.cwe,
            asvs: hardcodedApiKey.asvs,
            knowledgeId: hardcodedApiKey.knowledgeId,
            remediationHint:
              'Remove the key from the source, revoke it in the provider console and issue a ' +
              'new one, then keep the new value in an environment variable that is read only ' +
              'on the server. If the key reached git history, the history must be cleaned too.',
            scope: 'shared',
            limitations: [
              'In example files such as `.env.example` only recognised provider formats are ' +
                'searched for; a value with no recognised format is not reported there.',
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
            `The name \`${name}\` says it holds a secret, and the value is written inline.`,
            value)],
          cwe: hardcodedApiKey.cwe,
          asvs: hardcodedApiKey.asvs,
          knowledgeId: hardcodedApiKey.knowledgeId,
          remediationHint:
            'Move the value to an environment variable and read it only on the server. ' +
            'If the value is not actually a secret, rename it so the name stops implying one.',
          scope: 'shared',
          limitations: [
            'This finding rests on the variable name and the shape of the value; whether the value really is a secret cannot be verified.',
          ],
        });
      }

      // The `NAME=value` form in .env files does not match the ASSIGNMENT
      // pattern above (there are no quotes), so it is scanned separately.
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
            file.source.indexOf(raw), 'Secret value written inline in an environment file.',
            trimmedValue)],
          cwe: hardcodedApiKey.cwe,
          asvs: hardcodedApiKey.asvs,
          knowledgeId: hardcodedApiKey.knowledgeId,
          remediationHint:
            'This file should not be in the repository. Exclude it with `.gitignore`, revoke ' +
            'and reissue the value, and move it into your deployment environment\'s secret ' +
            'management.',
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
  title: 'Private key file in the repository',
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
          'A private key header was found in this file.')],
        cwe: privateKeyFile.cwe,
        asvs: privateKeyFile.asvs,
        knowledgeId: privateKeyFile.knowledgeId,
        remediationHint:
          'Remove the key from the repository, revoke it and issue a new one. Keep the new key ' +
          'in a secret manager (Vault, 1Password, your platform\'s secret store) and exclude it ' +
          'with `.gitignore`. If the key remains in git history, the history must be cleaned too.',
        scope: 'shared',
      });
    }
  },
};

const envFileNotIgnored: Rule = {
  id: 'secret/env-file-not-ignored',
  title: 'Environment file not excluded from version control',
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

      // This finding is about the file not being excluded, not about its
      // contents — but the evidence points at line 1, and in a typical `.env`
      // file the first line is already a secret. Strip everything after the
      // `=` from the evidence.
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
            ? 'No `.gitignore` was found in the repository.'
            : '`.gitignore` does not exclude this file.',
          firstValue)],
        cwe: envFileNotIgnored.cwe,
        asvs: envFileNotIgnored.asvs,
        knowledgeId: envFileNotIgnored.knowledgeId,
        remediationHint:
          'Add `.env` and `.env.*` lines to `.gitignore` (keep the example file with ' +
          '`!.env.example`). If the file has already been committed, revoke and reissue every ' +
          'value in it — excluding it now does not take back a secret that reached history.',
        scope: 'shared',
      });
    }
  },
};

const PUBLIC_PREFIX = /^(NEXT_PUBLIC_|VITE_|PUBLIC_|REACT_APP_|EXPO_PUBLIC_|GATSBY_)/;

const DANGEROUS_SEGMENT =
  /(?:^|_)(SECRET|PRIVATE|PASSWORD|PASSWD|CREDENTIALS|API_KEY|ACCESS_KEY|ACCESS_TOKEN|AUTH_TOKEN|SERVICE_ROLE)(?:_|$)/;

/**
 * Keys designed to be published. `PUBLIC_KEY` is the published half of an
 * asymmetric pair; `PUBLISHABLE_KEY` is Stripe's client key; `ANON_KEY` is
 * Supabase's client key that operates behind RLS. Reporting these would present
 * work done correctly as a mistake.
 */
const INTENTIONALLY_PUBLIC = /(?:^|_)(PUBLIC_KEY|PUBLISHABLE_KEY|ANON_KEY|CLIENT_ID)(?:_|$)/;

const publicPrefixLeak: Rule = {
  id: 'secret/public-prefix-leak',
  title: 'Secret in an environment variable shipped to the client',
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
            `\`${name}\` is inlined into the client bundle at build time and is readable by anyone.`,
            value)],
          cwe: publicPrefixLeak.cwe,
          asvs: publicPrefixLeak.asvs,
          knowledgeId: publicPrefixLeak.knowledgeId,
          remediationHint:
            'Drop the public prefix and read the value only on the server. If the client needs ' +
            'this capability, expose an authorised endpoint on the server rather than shipping ' +
            'the secret. If the value has already shipped, it must be revoked and reissued.',
          scope: 'web',
          limitations: [
            'The match rests on the name as it occurs in the source text; a name appearing in a comment or in documentation can be reported too.',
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
