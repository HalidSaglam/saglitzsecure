import { describe, expect, it } from 'vitest';
import { runRules } from '../src/core/registry.js';
import { appleRules } from '../src/core/rules/apple.js';
import type { ProjectProfile, ScannedFile } from '../src/core/types.js';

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

  it('reports an unreadable plist as a finding instead of discarding the whole rule', () => {
    const result = run([{ path: 'MyApp/Info.plist', source: 'bplist00 binary junk' }],
      'apple/ats-arbitrary-loads');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]!.severity).toBe('info');
    expect(result.findings[0]!.evidence[0].file).toBe('MyApp/Info.plist');
    expect(result.findings[0]!.evidence[0].note).toContain('Binary plist is not supported');
    expect(result.findings[0]!.remediationHint).toContain('cannot count as "clean"');
    expect(result.ranRuleIds).toEqual(['apple/ats-arbitrary-loads']);
  });

  it('keeps a real finding from one plist when a sibling plist cannot be read', () => {
    const f = run([
      plist(`	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSAllowsArbitraryLoads</key>
		<true/>
	</dict>`),
      { path: 'MyAppExt/Info.plist', source: 'bplist00 binary junk' },
    ], 'apple/ats-arbitrary-loads').findings;
    expect(f.filter((x) => x.severity === 'high')).toHaveLength(1);
    expect(f.filter((x) => x.severity === 'info')).toHaveLength(1);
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
    expect(f[0]!.title).toContain('camera permission');
    expect(f[0]!.remediationHint).toContain('NSCameraUsageDescription');
  });

  // ── negatif fixture'lar ──
  it('does not flag a real usage description', () => {
    expect(run([plist(
      '	<key>NSCameraUsageDescription</key>\n	<string>We use the camera so you can take a profile photo.</string>')],
      'apple/missing-usage-description').findings).toHaveLength(0);
  });

  it('does not flag an API whose key is present', () => {
    expect(run([
      plist('	<key>NSCameraUsageDescription</key>\n	<string>To take photos.</string>'),
      { path: 'MyApp/Camera.swift', source: 'let d = AVCaptureDevice.default(for: .video)' },
    ], 'apple/missing-usage-description').findings).toHaveLength(0);
  });

  it('does not flag a Swift file when the project has no Info.plist to check against', () => {
    expect(run([{ path: 'MyApp/Camera.swift', source: 'let d = AVCaptureDevice.default(for: .video)' }],
      'apple/missing-usage-description').findings).toHaveLength(0);
  });

  // ── fix round 2, I2: locality — one target's declaration must not silence
  // another target's undeclared use, the same defect fixed for lockfiles
  // in deps.ts's isCoveredByLockfile. ──
  it('flags an extension target using a permission-gated API when only a DIFFERENT target declares the key', () => {
    const f = run([
      { path: 'MyApp/Info.plist', source: `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>NSCameraUsageDescription</key>
	<string>We use the camera so you can take a profile photo.</string>
</dict>
</plist>
` },
      { path: 'AppExt/Info.plist', source: `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>CFBundleName</key>
	<string>AppExt</string>
</dict>
</plist>
` },
      { path: 'AppExt/Camera.swift', source: 'let d = AVCaptureDevice.default(for: .video)' },
    ], 'apple/missing-usage-description').findings;
    expect(f).toHaveLength(1);
    expect(f[0]!.evidence[0].file).toBe('AppExt/Camera.swift');
    expect(f[0]!.title).toContain('camera permission');
  });

  it('does not flag the single-target case where the API and its key live under the same plist', () => {
    expect(run([
      plist('	<key>NSCameraUsageDescription</key>\n	<string>To take photos.</string>'),
      { path: 'MyApp/Camera.swift', source: 'let d = AVCaptureDevice.default(for: .video)' },
    ], 'apple/missing-usage-description').findings).toHaveLength(0);
  });
});
