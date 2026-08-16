import type { Rule } from '../registry.js';
import { evidenceAt } from '../text.js';
import type { ScannedFile } from '../types.js';

const LOCKFILES = ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lockb', 'bun.lock'];
const DEPENDENCY_BLOCK = /"(?:dependencies|devDependencies|peerDependencies)"\s*:\s*\{\s*"/;

/** A lockfile covers the directory it sits in and everything beneath it. */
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
 * Walks from the manifest's directory up to the root looking for a lockfile that
 * covers it. Matching on basename and concluding "there is a lockfile somewhere
 * in the tree" is wrong in both directions: a stale lockfile in a fixture
 * directory would silence the real root, and a monorepo with no dependencies at
 * the root would leave its sub-packages unaudited.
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
  title: 'No dependency lockfile',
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
      // A manifest with no dependencies has nothing to lock.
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
          'Dependencies are declared but no lockfile was found.')],
        cwe: lockfileMissing.cwe,
        asvs: lockfileMissing.asvs,
        knowledgeId: lockfileMissing.knowledgeId,
        remediationHint:
          'Generate the lockfile (`npm install`, `pnpm install`, `yarn install`) and commit it. ' +
          'Without a lockfile every install can pull different versions: a compromised patch ' +
          'release of a dependency can enter your build without your version changing. In CI, ' +
          'use install commands that honour the lockfile, such as `npm ci`.',
        scope: 'shared',
      });
    }
  },
};

export const depsRules: Rule[] = [lockfileMissing];
