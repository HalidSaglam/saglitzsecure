import type { Rule } from '../registry.js';
import { evidenceAt } from '../text.js';

const LOCKFILES = ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'bun.lock'];

const lockfileMissing: Rule = {
  id: 'deps/lockfile-missing',
  title: 'Bağımlılık kilit dosyası yok',
  scope: 'shared',
  requires: ['text'],
  knowledgeId: 'doctrine/supply-chain',
  cwe: ['CWE-1104'],
  asvs: ['V14.2.1'],
  run(ctx) {
    if (!ctx.project.kinds.includes('web')) return;

    const hasLockfile = ctx.files.some((f) => LOCKFILES.includes(f.path.split('/').pop() ?? ''));
    if (hasLockfile) return;

    const manifest = ctx.files.find((f) => f.path === 'package.json');
    if (manifest === undefined) return;

    // Bağımlılığı olmayan bir manifest kilitlenecek bir şey içermez; bunu
    // bildirmek boş bir paket için gürültü üretir.
    if (!/"(?:dependencies|devDependencies|peerDependencies)"\s*:\s*\{\s*"/.test(manifest.source)) return;

    ctx.report({
      ruleId: lockfileMissing.id,
      title: lockfileMissing.title,
      severity: 'medium',
      confidence: 'certain',
      evidence: [evidenceAt(manifest.path, manifest.source, 0,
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
  },
};

export const depsRules: Rule[] = [lockfileMissing];
