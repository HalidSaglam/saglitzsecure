import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

/**
 * The Claude Code plugin is the ONLY route by which the four skills under `skills/` ever reach a
 * user: Claude Code never looks inside an npm tarball, so shipping them in `files` delivers them
 * to nobody. That makes the three manifests below load-bearing, and each of them names things
 * that live somewhere else in this repository:
 *
 *   * `.claude-plugin/plugin.json`      — the plugin's identity and skill namespace;
 *   * `.claude-plugin/marketplace.json` — the catalogue entry, whose `source` points at a
 *                                          directory that must actually be a plugin;
 *   * `.mcp.json`                        — the MCP server command, whose last argument must be a
 *                                          bin that the published npm package actually declares.
 *
 * None of those cross-references is checked by `tsc` or by any other test: a renamed skill
 * directory, a mistyped bin name or a marketplace entry pointing at a directory that carries no
 * plugin manifest all BUILD FINE and all fail only at install time, on the user's machine. That
 * is what this file exists to catch.
 */
const ROOT = fileURLToPath(new URL('../../..', import.meta.url));
const readJson = (relPath: string): any => JSON.parse(readFileSync(join(ROOT, relPath), 'utf8'));

const PLUGIN_NAME = 'saglitzsecure';

function skillDirectories(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true })
    .filter((e) => e.isDirectory())
    .map((e) => e.name)
    .sort();
}

describe('plugin manifest', () => {
  it('identifies the plugin with the name that namespaces its skills', () => {
    const manifest = readJson('.claude-plugin/plugin.json');
    expect(manifest.name).toBe(PLUGIN_NAME);
    // The namespace prefix has to be a legal command segment: Claude Code builds
    // `/<name>:<skill>` out of it.
    expect(manifest.name).toMatch(/^[a-z0-9]+(-[a-z0-9]+)*$/);
    expect(typeof manifest.description).toBe('string');
    expect(manifest.description.length).toBeGreaterThan(0);
    expect(manifest.version).toMatch(/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/);
  });

  // The plugin carries no `skills` field, so Claude Code scans the default `skills/` directory at
  // the plugin root. This test pins that arrangement from BOTH ends: the directory the default
  // scan reads exists, and every skill in it is a real skill. If someone ever adds a `skills`
  // field, the second half of this test makes them list every skill in it — a partial list would
  // silently stop shipping the rest, because with a marketplace-root `source` the listed paths
  // are the COMPLETE set for the entry.
  it('ships every skill directory the manifest implies', () => {
    const manifest = readJson('.claude-plugin/plugin.json');
    const skillsDir = join(ROOT, 'skills');
    expect(existsSync(skillsDir), 'skills/ must exist for the default scan').toBe(true);

    const onDisk = skillDirectories(skillsDir);
    expect(onDisk.length).toBeGreaterThan(0);
    for (const name of onDisk) {
      expect(existsSync(join(skillsDir, name, 'SKILL.md')), `skills/${name}/SKILL.md`).toBe(true);
    }

    if (manifest.skills !== undefined) {
      const declared = (Array.isArray(manifest.skills) ? manifest.skills : [manifest.skills]) as string[];
      for (const entry of declared) {
        expect(existsSync(join(ROOT, entry)), `plugin.json skills: "${entry}"`).toBe(true);
      }
      // A declared list replaces the default scan, so it has to cover every skill on disk.
      const covered = declared.some((e) => /^\.\/?skills\/?$/.test(e) || e === './')
        ? onDisk
        : declared.map((e) => e.replace(/\/$/, '').split('/').pop()!).sort();
      expect(covered).toEqual(onDisk);
    }
  });
});

describe('marketplace manifest', () => {
  it('carries the fields the marketplace schema requires', () => {
    const marketplace = readJson('.claude-plugin/marketplace.json');
    expect(marketplace.name).toMatch(/^[a-z0-9]+(-[a-z0-9]+)*$/);
    expect(typeof marketplace.owner?.name).toBe('string');
    expect(marketplace.owner.name.length).toBeGreaterThan(0);
    expect(Array.isArray(marketplace.plugins)).toBe(true);
    expect(marketplace.plugins.length).toBeGreaterThan(0);
  });

  // A relative `source` resolves against the marketplace root, NOT against `.claude-plugin/`.
  // Getting that wrong produces a marketplace that adds cleanly and then fails at install.
  it('points every relative source at a directory that really is a plugin', () => {
    const marketplace = readJson('.claude-plugin/marketplace.json');
    for (const entry of marketplace.plugins as any[]) {
      expect(typeof entry.name, JSON.stringify(entry)).toBe('string');
      expect(entry.source, entry.name).toBeDefined();
      if (typeof entry.source !== 'string') continue; // github/url/npm sources are not ours to resolve
      expect(entry.source, entry.name).toMatch(/^\.\//);

      const pluginRoot = join(ROOT, entry.source);
      expect(statSync(pluginRoot).isDirectory(), `${entry.name} → ${entry.source}`).toBe(true);

      const manifestPath = join(pluginRoot, '.claude-plugin', 'plugin.json');
      expect(existsSync(manifestPath), `${entry.name} → ${entry.source} has no plugin.json`).toBe(true);
      // The marketplace entry's name is what users type after `@`; the plugin's own manifest is
      // what namespaces the skills. If those two disagree, `/plugin install <entry>@<marketplace>`
      // installs a plugin whose skills answer to a DIFFERENT prefix than the one documented.
      expect(JSON.parse(readFileSync(manifestPath, 'utf8')).name, entry.name).toBe(entry.name);
    }
  });
});

describe('bundled MCP server', () => {
  it('names a bin that the published package actually declares', () => {
    const mcp = readJson('.mcp.json');
    const pkg = readJson('packages/saglitzsecure/package.json');
    const servers = Object.entries(mcp.mcpServers ?? {}) as Array<[string, any]>;
    expect(servers.length).toBeGreaterThan(0);

    for (const [name, server] of servers) {
      expect(server.command, name).toBe('npx');
      const args = server.args as string[];
      expect(Array.isArray(args), name).toBe(true);

      // `npx -y --package=<pkg> <bin>`: the package is resolved from the registry at every run,
      // so `latest` is what the user gets — but only if BOTH halves are right. The package name
      // must be the one we publish, and the bin must be one the package declares, or the command
      // fails on the user's machine with a bin-not-found error we would never see here.
      const packageArg = args.find((a) => a.startsWith('--package='));
      expect(packageArg, `${name} must pin the npm package it runs`).toBeDefined();
      expect(packageArg!.slice('--package='.length)).toBe(pkg.name);

      const bin = args[args.length - 1]!;
      expect(Object.keys(pkg.bin ?? {}), `${name} → ${bin}`).toContain(bin);
    }
  });
});
