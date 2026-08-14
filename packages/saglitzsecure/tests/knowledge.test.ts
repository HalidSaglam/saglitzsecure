import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { ageInDays, freshnessReport, loadKnowledge, VOLATILE_MAX_AGE_DAYS } from '../src/knowledge.js';

const FIXTURES = fileURLToPath(new URL('./fixtures/knowledge', import.meta.url));
const NOW = new Date('2026-08-14T00:00:00.000Z');

describe('loadKnowledge', () => {
  it('loads every document keyed by its id', async () => {
    const docs = await loadKnowledge(FIXTURES);
    expect([...docs.keys()].sort()).toEqual(['doctrine/example', 'web/stale']);
  });

  it('parses frontmatter into typed fields', async () => {
    const doc = (await loadKnowledge(FIXTURES)).get('doctrine/example');
    expect(doc?.title).toBe('Örnek doktrin');
    expect(doc?.confidence).toBe('stable');
    expect(doc?.sources[0]?.url).toBe('https://example.org/spec');
    expect(doc?.body.trim()).toBe('Gövde metni.');
  });

  it('rejects a document whose id does not match its path', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'kb-'));
    await mkdir(join(dir, 'web'), { recursive: true });
    await writeFile(join(dir, 'web/a.md'),
      '---\nid: web/wrong\ntitle: T\nupdated: 2026-08-01\nconfidence: stable\n' +
      'sources:\n  - title: S\n    url: https://x\n    checked: 2026-08-01\n---\nb\n', 'utf8');
    await expect(loadKnowledge(dir)).rejects.toThrow(/web\/a/);
  });

  it('rejects a document with no sources, because an unsourced claim is not knowledge', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'kb-'));
    await mkdir(join(dir, 'web'), { recursive: true });
    await writeFile(join(dir, 'web/a.md'),
      '---\nid: web/a\ntitle: T\nupdated: 2026-08-01\nconfidence: stable\nsources: []\n---\nb\n', 'utf8');
    await expect(loadKnowledge(dir)).rejects.toThrow(/kaynak/i);
  });

  it('rejects a document with no frontmatter at all', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'kb-'));
    await mkdir(join(dir, 'web'), { recursive: true });
    await writeFile(join(dir, 'web/a.md'), 'just a body\n', 'utf8');
    await expect(loadKnowledge(dir)).rejects.toThrow(/frontmatter/i);
  });
});

describe('ageInDays', () => {
  it('counts whole days since the updated date', async () => {
    const docs = await loadKnowledge(FIXTURES);
    expect(ageInDays(docs.get('doctrine/example')!, NOW)).toBe(13);
  });
});

describe('freshnessReport', () => {
  it('marks a volatile document past the age limit as stale', async () => {
    const rows = freshnessReport(await loadKnowledge(FIXTURES), NOW);
    const stale = rows.find((r) => r.id === 'web/stale');
    expect(stale?.stale).toBe(true);
    expect(stale?.ageDays).toBeGreaterThan(VOLATILE_MAX_AGE_DAYS);
  });

  it('does not mark a stable document as stale at the same age', async () => {
    const rows = freshnessReport(await loadKnowledge(FIXTURES), NOW);
    expect(rows.find((r) => r.id === 'doctrine/example')?.stale).toBe(false);
  });

  it('sorts oldest first so the refresh queue reads top-down', async () => {
    const rows = freshnessReport(await loadKnowledge(FIXTURES), NOW);
    expect(rows[0]?.id).toBe('web/stale');
  });
});
