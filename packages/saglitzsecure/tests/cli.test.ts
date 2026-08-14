import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { runCli } from '../src/cli.js';

async function project(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'sgs-cli-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel);
    await mkdir(join(full, '..'), { recursive: true });
    await writeFile(full, content, 'utf8');
  }
  return root;
}

function capture() {
  const out: string[] = [];
  return { out, write: (line: string) => { out.push(line); } };
}

const CLEAN = {
  'package.json': '{"dependencies":{"next":"^16.0.0"}}',
  'package-lock.json': '{"lockfileVersion":3}',
  'next.config.js': `module.exports = { async headers() { return [{ source: '/(.*)', headers: [
    { key: 'Content-Security-Policy', value: "default-src 'self'; frame-ancestors 'none'" },
    { key: 'Strict-Transport-Security', value: 'max-age=63072000' },
    { key: 'X-Content-Type-Options', value: 'nosniff' },
  ]}]; } };`,
};

describe('runCli scan', () => {
  it('exits 1 when a critical finding is present', async () => {
    const root = await project({ ...CLEAN, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const sink = capture();
    expect(await runCli(['scan', root, '--fail-on', 'high'], sink.write)).toBe(1);
  });

  it('exits 0 on a project with nothing above the threshold', async () => {
    const root = await project(CLEAN);
    const sink = capture();
    expect(await runCli(['scan', root, '--fail-on', 'critical'], sink.write)).toBe(0);
  });

  it('emits valid JSON with --format json', async () => {
    const root = await project(CLEAN);
    const sink = capture();
    await runCli(['scan', root, '--format', 'json'], sink.write);
    expect(() => JSON.parse(sink.out.join('\n'))).not.toThrow();
  });

  it('emits a SARIF document with --format sarif', async () => {
    const root = await project(CLEAN);
    const sink = capture();
    await runCli(['scan', root, '--format', 'sarif'], sink.write);
    expect(JSON.parse(sink.out.join('\n')).version).toBe('2.1.0');
  });

  it('does not fail on a tentative finding unless asked', async () => {
    const root = await project({ 'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'package-lock.json': '{"lockfileVersion":3}' });
    const sink = capture();
    expect(await runCli(['scan', root, '--fail-on', 'high'], sink.write)).toBe(0);
    expect(await runCli(['scan', root, '--fail-on', 'high', '--fail-on-tentative'], sink.write)).toBe(1);
  });

  it('exits 2 — not 0 — when the target directory does not exist', async () => {
    const sink = capture();
    expect(await runCli(['scan', '/definitely/not/a/real/path'], sink.write)).toBe(2);
    expect(sink.out.join('\n')).toContain('Hata');
  });

  it('exits 2 on an unknown command rather than doing nothing quietly', async () => {
    const sink = capture();
    expect(await runCli(['frobnicate'], sink.write)).toBe(2);
  });
});

describe('runCli explain', () => {
  it('prints the knowledge section a rule is bound to', async () => {
    const sink = capture();
    expect(await runCli(['explain', 'secret/hardcoded-api-key'], sink.write)).toBe(0);
    const text = sink.out.join('\n');
    expect(text).toContain('CWE-798');
    expect(text).toContain('## Kısa cevap');
  });

  it('exits 2 for an unknown rule id', async () => {
    const sink = capture();
    expect(await runCli(['explain', 'nope/nope'], sink.write)).toBe(2);
  });
});

describe('runCli knowledge', () => {
  it('lists every section with its age', async () => {
    const sink = capture();
    expect(await runCli(['knowledge', '--freshness'], sink.write)).toBe(0);
    expect(sink.out.join('\n')).toContain('doctrine/secrets-management');
  });
});
