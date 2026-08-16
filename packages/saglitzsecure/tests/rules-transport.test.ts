import { describe, expect, it } from 'vitest';
import { runRules } from '../src/core/registry.js';
import { transportRules } from '../src/core/rules/transport.js';
import type { ProjectProfile, ScannedFile } from '../src/core/types.js';

const project: ProjectProfile = { root: '/r', kinds: ['web'], framework: [] };

function run(files: ScannedFile[]) {
  return runRules(transportRules, { files, project }, new Set(['text'])).findings;
}

describe('transport/http-url-in-source', () => {
  it('flags a plaintext HTTP endpoint', () => {
    const f = run([{ path: 'src/api.ts', source: "fetch('http://api.example.com/users');" }]);
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('medium');
    expect(f[0]!.confidence).toBe('firm');
  });

  it('reports each distinct host once, not each occurrence', () => {
    const f = run([{ path: 'src/api.ts', source:
      "fetch('http://api.example.com/a');\nfetch('http://api.example.com/b');" }]);
    expect(f).toHaveLength(1);
  });

  // ── negatif fixture'lar ──
  it('does not flag an XML namespace, which is an identifier and not an endpoint', () => {
    expect(run([{ path: 'src/Icon.tsx', source:
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" />' }])).toHaveLength(0);
  });

  it('does not flag localhost or loopback addresses', () => {
    expect(run([{ path: 'src/dev.ts', source:
      "const dev = 'http://localhost:3000';\nconst lo = 'http://127.0.0.1:8080';" }])).toHaveLength(0);
  });

  it('does not flag an https URL', () => {
    expect(run([{ path: 'src/api.ts', source: "fetch('https://api.example.com');" }])).toHaveLength(0);
  });

  it('does not flag a DTD or schema location', () => {
    expect(run([{ path: 'Info.plist', source:
      '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' }]))
      .toHaveLength(0);
  });

  it('does not flag a .test or .local development hostname', () => {
    expect(run([{ path: 'src/dev.ts', source: "const u = 'http://myapp.local/api';" }])).toHaveLength(0);
  });

  // ── fix round 1, item 3: scheme names are case-insensitive (RFC 3986) ──
  it('flags an uppercase HTTP scheme', () => {
    const f = run([{ path: 'src/api.ts', source: "fetch('HTTP://API.EXAMPLE.COM/x');" }]);
    expect(f).toHaveLength(1);
  });

  it('still treats an identifier host as an identifier regardless of casing', () => {
    expect(run([{ path: 'src/Icon.tsx', source:
      '<svg xmlns="HTTP://WWW.W3.ORG/2000/svg" viewBox="0 0 24 24" />' }])).toHaveLength(0);
  });
});
