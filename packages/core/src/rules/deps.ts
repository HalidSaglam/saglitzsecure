import type { Rule } from '../registry.js';
import { evidenceAt } from '../text.js';
import type { ScannedFile } from '../types.js';

const LOCKFILES = ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'bun.lock'];
const DEPENDENCY_BLOCK = /"(?:dependencies|devDependencies|peerDependencies)"\s*:\s*\{\s*"/;

/** Bir kilit dosyası, bulunduğu dizini ve altındaki her şeyi kapsar. */
function lockfileDirectories(files: readonly ScannedFile[]): Set<string> {
  const directories = new Set<string>();
  for (const file of files) {
    const parts = file.path.split('/');
    const base = parts.pop() ?? '';
    if (!LOCKFILES.includes(base)) continue;
    directories.add(parts.join('/'));
  }
  return directories;
}

/**
 * Manifestin bulunduğu dizinden köke doğru yürüyerek kapsayan bir kilit
 * dosyası arar. Basename'e bakıp "ağaçta bir yerde kilit var" demek iki yönde
 * birden yanılır: fixture dizinindeki eski bir kilit gerçek kökü susturur,
 * kökte bağımlılığı olmayan bir monorepo ise alt paketini hiç denetletmez.
 */
function isCoveredByLockfile(manifestPath: string, lockDirs: ReadonlySet<string>): boolean {
  const parts = manifestPath.split('/');
  parts.pop();
  for (;;) {
    if (lockDirs.has(parts.join('/'))) return true;
    if (parts.length === 0) return false;
    parts.pop();
  }
}

const lockfileMissing: Rule = {
  id: 'deps/lockfile-missing',
  title: 'Bağımlılık kilit dosyası yok',
  scope: 'shared',
  requires: ['text'],
  knowledgeId: 'doctrine/supply-chain',
  cwe: ['CWE-1104'],
  asvs: ['V15.1.1', 'V15.2.1'],
  run(ctx) {
    if (!ctx.project.kinds.includes('web')) return;

    const lockDirs = lockfileDirectories(ctx.files);

    for (const manifest of ctx.files) {
      if ((manifest.path.split('/').pop() ?? '') !== 'package.json') continue;
      // Bağımlılığı olmayan bir manifestin kilitlenecek bir şeyi yoktur.
      if (!DEPENDENCY_BLOCK.test(manifest.source)) continue;
      if (isCoveredByLockfile(manifest.path, lockDirs)) continue;

      const match = DEPENDENCY_BLOCK.exec(manifest.source);
      const at = match?.index ?? 0;

      ctx.report({
        ruleId: lockfileMissing.id,
        title: lockfileMissing.title,
        severity: 'medium',
        confidence: 'certain',
        evidence: [evidenceAt(manifest.path, manifest.source, at,
          'Bağımlılıklar tanımlı ama hiçbir kilit dosyası bulunamadı.')],
        cwe: lockfileMissing.cwe,
        asvs: lockfileMissing.asvs,
        knowledgeId: lockfileMissing.knowledgeId,
        remediationHint:
          'Kilit dosyasını üretip (`npm install`, `pnpm install`, `yarn install`) depoya ekleyin. ' +
          'Kilit dosyası olmadan her kurulum farklı sürümler çekebilir: bir bağımlılığın ele ' +
          'geçirilmiş bir yaması sizin sürümünüz olmadan sizin derlemenize girebilir. CI\'da ' +
          '`npm ci` gibi kilit dosyasına sadık kurulum komutlarını kullanın.',
        scope: 'shared',
      });
    }
  },
};

export const depsRules: Rule[] = [lockfileMissing];
