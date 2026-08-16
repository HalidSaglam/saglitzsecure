import { describe, expect, it } from 'vitest';
import { runRules } from '../src/core/registry.js';
import { depsRules } from '../src/core/rules/deps.js';
import type { ProjectProfile, ScannedFile } from '../src/core/types.js';

function run(files: ScannedFile[], project: ProjectProfile) {
  return runRules(depsRules, { files, project }, new Set(['text'])).findings;
}

const web = (pm?: ProjectProfile['packageManager']): ProjectProfile =>
  pm === undefined
    ? { root: '/r', kinds: ['web'], framework: [] }
    : { root: '/r', kinds: ['web'], framework: [], packageManager: pm };

describe('deps/lockfile-missing', () => {
  it('flags a node project with a manifest but no lockfile', () => {
    const f = run([{ path: 'package.json', source: '{"dependencies":{"react":"^19.0.0"}}' }], web());
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('medium');
    expect(f[0]!.confidence).toBe('certain');
  });

  // ── negatif fixture'lar ──
  it('does not flag when a lockfile is present', () => {
    expect(run([
      { path: 'package.json', source: '{"dependencies":{"react":"^19.0.0"}}' },
      { path: 'package-lock.json', source: '{"lockfileVersion":3}' },
    ], web('npm'))).toHaveLength(0);
  });

  it('does not flag a manifest with no dependencies at all', () => {
    expect(run([{ path: 'package.json', source: '{"name":"x","private":true}' }], web()))
      .toHaveLength(0);
  });

  it('does not flag a workspace root, where the lockfile lives once at the top', () => {
    expect(run([
      { path: 'package.json', source: '{"workspaces":["packages/*"]}' },
      { path: 'packages/a/package.json', source: '{"dependencies":{"react":"^19.0.0"}}' },
      { path: 'package-lock.json', source: '{"lockfileVersion":3}' },
    ], web('npm'))).toHaveLength(0);
  });

  it('does not run on a project that is not a node project', () => {
    expect(run([{ path: 'App.swift', source: 'import SwiftUI' }],
      { root: '/r', kinds: ['apple'], framework: [] })).toHaveLength(0);
  });

  it('flags a nested manifest when no lockfile covers it', () => {
    expect(run([
      { path: 'package.json', source: '{"private":true,"workspaces":["packages/*"]}' },
      { path: 'packages/a/package.json', source: '{"dependencies":{"react":"^19.0.0"}}' },
    ], web())).toHaveLength(1);
  });

  it('is not silenced by an unrelated lockfile elsewhere in the tree', () => {
    expect(run([
      { path: 'package.json', source: '{"dependencies":{"react":"^19.0.0"}}' },
      { path: 'test/fixtures/old/package-lock.json', source: '{"lockfileVersion":3}' },
    ], web())).toHaveLength(1);
  });

  it('accepts a root lockfile as covering a nested manifest', () => {
    expect(run([
      { path: 'package.json', source: '{"workspaces":["packages/*"]}' },
      { path: 'package-lock.json', source: '{"lockfileVersion":3}' },
      { path: 'packages/a/package.json', source: '{"dependencies":{"react":"^19.0.0"}}' },
    ], web('npm'))).toHaveLength(0);
  });

  it('accepts a lockfile beside the nested manifest', () => {
    expect(run([
      { path: 'packages/a/package.json', source: '{"dependencies":{"react":"^19.0.0"}}' },
      { path: 'packages/a/pnpm-lock.yaml', source: 'lockfileVersion: 9' },
    ], web('pnpm'))).toHaveLength(0);
  });

  it('points the evidence excerpt at the dependency block, not the opening brace', () => {
    const f = run([{
      path: 'package.json',
      source: '{\n  "name": "x",\n  "dependencies": {\n    "react": "^19.0.0"\n  }\n}',
    }], web());
    expect(f).toHaveLength(1);
    expect(f[0]!.evidence[0]!.excerpt).toContain('dependencies');
  });
});
