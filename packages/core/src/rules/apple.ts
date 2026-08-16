import { parsePlist, plistGet, type PlistOk } from '../plist.js';
import type { Rule, RuleContext } from '../registry.js';
import { evidenceAt } from '../text.js';
import type { Evidence, ScannedFile } from '../types.js';

function infoPlists(ctx: RuleContext): ScannedFile[] {
  return ctx.files.filter((f) => (f.path.split('/').pop() ?? '') === 'Info.plist');
}

/**
 * A plist that cannot be parsed is not a crash in the rule; it is a case the
 * rule expects to meet. Throwing would take the whole rule down and carry away
 * with it a vulnerability genuinely found in ANOTHER `Info.plist` in the same
 * run — common in an ordinary Apple project with an app target plus an
 * extension target.
 *
 * Instead every unreadable file is reported as an `info`-severity finding: the
 * user sees the file name and why it could not be read, and the real findings
 * from the other files stay in place. "Not looked at" and "clean" remain
 * separate — the distinction is now inside the report.
 */
function reportUnreadable(ctx: RuleContext, rule: Rule, file: ScannedFile, reason: string): void {
  ctx.report({
    ruleId: rule.id,
    title: `${rule.title} — file could not be read`,
    severity: 'info',
    confidence: 'certain',
    evidence: [{ file: file.path, line: 1, excerpt: '', note: reason }],
    cwe: rule.cwe,
    asvs: rule.asvs,
    knowledgeId: rule.knowledgeId,
    remediationHint:
      'This rule did not run over this file because the file could not be parsed — its result ' +
      'cannot count as "clean". If it is an XML plist, fix its format; if it is a binary ' +
      'plist, convert it with `plutil -convert xml1` and scan again.',
    scope: 'apple',
  });
}

function keyEvidence(file: ScannedFile, parsed: PlistOk, path: string, note: string): Evidence {
  const line = parsed.keyLines.get(path);
  if (line === undefined) return { file: file.path, line: 1, excerpt: '', note };
  const offset = file.source.split('\n').slice(0, line - 1).join('\n').length + (line > 1 ? 1 : 0);
  return evidenceAt(file.path, file.source, offset, note);
}

const atsArbitraryLoads: Rule = {
  id: 'apple/ats-arbitrary-loads',
  title: 'App Transport Security disabled entirely',
  scope: 'apple',
  requires: ['text'],
  knowledgeId: 'apple/ats-and-networking',
  cwe: ['CWE-319'],
  asvs: ['V12.2.1'],
  run(ctx) {
    for (const file of infoPlists(ctx)) {
      const result = parsePlist(file.source);
      if (!result.ok) {
        reportUnreadable(ctx, atsArbitraryLoads, file, result.reason);
        continue;
      }
      const parsed = result;
      const value = plistGet(parsed.value, 'NSAppTransportSecurity.NSAllowsArbitraryLoads');
      if (value !== true) continue;

      ctx.report({
        ruleId: atsArbitraryLoads.id,
        title: atsArbitraryLoads.title,
        severity: 'high',
        confidence: 'certain',
        evidence: [keyEvidence(file, parsed, 'NSAppTransportSecurity.NSAllowsArbitraryLoads',
          'This setting permits unencrypted HTTP connections across all of the app\'s network traffic.')],
        cwe: atsArbitraryLoads.cwe,
        asvs: atsArbitraryLoads.asvs,
        knowledgeId: atsArbitraryLoads.knowledgeId,
        remediationHint:
          'Remove `NSAllowsArbitraryLoads`. If one specific domain genuinely cannot serve HTTPS, ' +
          'declare a narrow exception for that domain alone under `NSExceptionDomains` and ' +
          'document the reason — App Store review may ask for it.',
        scope: 'apple',
      });
    }
  },
};

export const PERMISSION_APIS: ReadonlyArray<{ api: RegExp; key: string; label: string }> = [
  { api: /\bAVCaptureDevice\b|\bAVCaptureSession\b/, key: 'NSCameraUsageDescription', label: 'camera' },
  { api: /\bAVAudioRecorder\b|\brequestRecordPermission\b/, key: 'NSMicrophoneUsageDescription', label: 'microphone' },
  { api: /\bCLLocationManager\b/, key: 'NSLocationWhenInUseUsageDescription', label: 'location' },
  { api: /\bPHPhotoLibrary\b|\bPHPickerViewController\b/, key: 'NSPhotoLibraryUsageDescription', label: 'photo library' },
  { api: /\bCNContactStore\b/, key: 'NSContactsUsageDescription', label: 'contacts' },
  { api: /\bEKEventStore\b/, key: 'NSCalendarsUsageDescription', label: 'calendar' },
  { api: /\bCBCentralManager\b|\bCBPeripheralManager\b/, key: 'NSBluetoothAlwaysUsageDescription', label: 'Bluetooth' },
  { api: /\bLAContext\b/, key: 'NSFaceIDUsageDescription', label: 'Face ID' },
];

/**
 * Matched against a value the USER wrote in their own `Info.plist`, not against
 * anything this tool emits — so the alternatives are input tolerance, the same
 * category as the alias table in `advisory.ts`. `açıklama` is Turkish for
 * "description" and stays for that reason: dropping it would only lose a
 * detection for a Turkish-speaking developer, and costs nothing to keep.
 */
const PLACEHOLDER_DESCRIPTION = /^(?:|todo|tbd|xxx+|\.{2,}|description|açıklama|placeholder|n\/a|-)$/i;

/**
 * Walks from a Swift file's directory up to the root looking for the nearest
 * `Info.plist` that COVERS it — the same locality model as `isCoveredByLockfile`
 * in `deps.ts`. Merging the declared keys across the whole repository would let
 * an app target's `NSCameraUsageDescription` silence an extension target that
 * declares nothing in its own `Info.plist`.
 *
 * If there is no `Info.plist` anywhere above a Swift file, `undefined` is
 * returned: that is a limit of coverage, not a finding — the existing behaviour
 * is preserved.
 */
function nearestDeclaredKeys(
  swiftPath: string,
  plistDeclaredByDir: ReadonlyMap<string, ReadonlySet<string>>,
): ReadonlySet<string> | undefined {
  const parts = swiftPath.split('/');
  parts.pop();
  for (;;) {
    const dir = parts.join('/');
    const declared = plistDeclaredByDir.get(dir);
    if (declared !== undefined) return declared;
    if (parts.length === 0) return undefined;
    parts.pop();
  }
}

const missingUsageDescription: Rule = {
  id: 'apple/missing-usage-description',
  title: 'Permission justification missing or meaningless',
  scope: 'apple',
  requires: ['text'],
  knowledgeId: 'apple/privacy-manifest-and-permissions',
  cwe: ['CWE-359'],
  asvs: ['V14.1.1'],
  run(ctx) {
    const plists = infoPlists(ctx);
    // With no Info.plist to compare against, the second detection cannot run.
    // That is a limit of coverage, not a finding.
    if (plists.length === 0) return;

    /** The permission keys each `Info.plist` declares, keyed by its own directory. */
    const declaredByDir = new Map<string, Set<string>>();

    for (const file of plists) {
      const result = parsePlist(file.source);
      if (!result.ok) {
        reportUnreadable(ctx, missingUsageDescription, file, result.reason);
        continue;
      }
      const parsed = result;

      const parts = file.path.split('/');
      parts.pop();
      const dir = parts.join('/');
      const declared = declaredByDir.get(dir) ?? new Set<string>();
      declaredByDir.set(dir, declared);

      for (const [key, value] of Object.entries(parsed.value)) {
        if (!/^NS\w+UsageDescription$/.test(key)) continue;
        declared.add(key);
        if (typeof value !== 'string' || !PLACEHOLDER_DESCRIPTION.test(value.trim())) continue;

        ctx.report({
          ruleId: missingUsageDescription.id,
          title: missingUsageDescription.title,
          severity: 'medium',
          confidence: 'certain',
          evidence: [keyEvidence(file, parsed, key,
            `\`${key}\` is declared but carries no justification to show the user.`)],
          cwe: missingUsageDescription.cwe,
          asvs: missingUsageDescription.asvs,
          knowledgeId: missingUsageDescription.knowledgeId,
          remediationHint:
            'Write the text the user will see in the permission prompt: say in one sentence ' +
            'what data you access, what for, and for which specific feature. Empty or generic ' +
            'text gets rejected in App Store review, and it lowers your grant rate.',
          scope: 'apple',
        });
      }
    }

    const swift = ctx.files.filter((f) => f.path.endsWith('.swift'));
    for (const entry of PERMISSION_APIS) {
      const using = swift.find((f) => entry.api.test(f.source));
      if (using === undefined) continue;

      // Only the nearest covering Info.plist is consulted — a declaration by
      // ANOTHER target in the repository cannot silence this one. If there is no
      // Info.plist above it at all, that is a limit of coverage and nothing is
      // reported.
      const nearest = nearestDeclaredKeys(using.path, declaredByDir);
      if (nearest === undefined) continue;
      if (nearest.has(entry.key)) continue;

      const at = using.source.search(entry.api);
      ctx.report({
        ruleId: missingUsageDescription.id,
        title: `${missingUsageDescription.title} (${entry.label} permission)`,
        severity: 'medium',
        confidence: 'firm',
        evidence: [evidenceAt(using.path, using.source, at,
          `${entry.label} access is used but \`${entry.key}\` is absent from Info.plist.`)],
        cwe: missingUsageDescription.cwe,
        asvs: missingUsageDescription.asvs,
        knowledgeId: missingUsageDescription.knowledgeId,
        remediationHint:
          `Add the \`${entry.key}\` key to Info.plist along with the justification shown to the ` +
          'user. Without this key iOS terminates the app the moment permission is requested — ' +
          'not a warning, a certain crash at runtime.',
        scope: 'apple',
        limitations: [
          'The match rests on the API name occurring in the source; if the code sits in a dead branch, the permission may never be requested.',
          'If more than one file uses the same permission, only the first is shown.',
        ],
      });
    }
  },
};

export const appleRules: Rule[] = [atsArbitraryLoads, missingUsageDescription];
