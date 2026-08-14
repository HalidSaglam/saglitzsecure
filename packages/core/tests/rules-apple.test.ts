import { describe, expect, it } from 'vitest';
import { runRules } from '../src/registry.js';
import { appleRules } from '../src/rules/apple.js';
import type { ProjectProfile, ScannedFile } from '../src/types.js';

const project: ProjectProfile = { root: '/r', kinds: ['apple'], framework: [] };

function run(files: ScannedFile[], ruleId: string) {
  return runRules(appleRules.filter((r) => r.id === ruleId), { files, project },
    new Set(['text']));
}

function plist(body: string): ScannedFile {
  return { path: 'MyApp/Info.plist', source: `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
${body}
</dict>
</plist>
` };
}

describe('apple/ats-arbitrary-loads', () => {
  it('flags NSAllowsArbitraryLoads set to true', () => {
    const f = run([plist(`	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSAllowsArbitraryLoads</key>
		<true/>
	</dict>`)], 'apple/ats-arbitrary-loads').findings;
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('high');
    expect(f[0]!.confidence).toBe('certain');
    expect(f[0]!.evidence[0].line).toBe(6);
  });

  // ── negatif fixture'lar ──
  it('does not flag NSAllowsArbitraryLoads set to false', () => {
    expect(run([plist(`	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSAllowsArbitraryLoads</key>
		<false/>
	</dict>`)], 'apple/ats-arbitrary-loads').findings).toHaveLength(0);
  });

  it('does not flag a plist with no ATS dictionary at all', () => {
    expect(run([plist('	<key>CFBundleName</key>\n	<string>MyApp</string>')],
      'apple/ats-arbitrary-loads').findings).toHaveLength(0);
  });

  it('reports itself as not-run rather than clean when a plist cannot be parsed', () => {
    const result = run([{ path: 'MyApp/Info.plist', source: 'bplist00 binary junk' }],
      'apple/ats-arbitrary-loads');
    expect(result.findings).toHaveLength(0);
    expect(result.ranRuleIds).toHaveLength(0);
    expect(result.diagnostics[0]).toMatchObject({ reason: 'threw' });
    expect(result.diagnostics[0]!.message).toContain('Info.plist');
  });
});

describe('apple/missing-usage-description', () => {
  it('flags a usage description key with an empty value', () => {
    const f = run([plist('	<key>NSCameraUsageDescription</key>\n	<string></string>')],
      'apple/missing-usage-description').findings;
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('certain');
  });

  it('flags a placeholder usage description', () => {
    expect(run([plist('	<key>NSMicrophoneUsageDescription</key>\n	<string>TODO</string>')],
      'apple/missing-usage-description').findings).toHaveLength(1);
  });

  it('flags a permission-gated API used with no matching plist key', () => {
    const f = run([
      plist('	<key>CFBundleName</key>\n	<string>MyApp</string>'),
      { path: 'MyApp/Camera.swift', source: 'import AVFoundation\nlet d = AVCaptureDevice.default(for: .video)' },
    ], 'apple/missing-usage-description').findings;
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('firm');
    expect(f[0]!.title).toContain('İzin');
    expect(f[0]!.remediationHint).toContain('NSCameraUsageDescription');
  });

  // ── negatif fixture'lar ──
  it('does not flag a real usage description', () => {
    expect(run([plist(
      '	<key>NSCameraUsageDescription</key>\n	<string>Profil fotoğrafı çekmek için kameraya erişiyoruz.</string>')],
      'apple/missing-usage-description').findings).toHaveLength(0);
  });

  it('does not flag an API whose key is present', () => {
    expect(run([
      plist('	<key>NSCameraUsageDescription</key>\n	<string>Fotoğraf çekmek için.</string>'),
      { path: 'MyApp/Camera.swift', source: 'let d = AVCaptureDevice.default(for: .video)' },
    ], 'apple/missing-usage-description').findings).toHaveLength(0);
  });

  it('does not flag a Swift file when the project has no Info.plist to check against', () => {
    expect(run([{ path: 'MyApp/Camera.swift', source: 'let d = AVCaptureDevice.default(for: .video)' }],
      'apple/missing-usage-description').findings).toHaveLength(0);
  });
});
