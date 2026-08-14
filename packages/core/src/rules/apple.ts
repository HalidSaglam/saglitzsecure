import { parsePlist, plistGet, type PlistOk } from '../plist.js';
import type { Rule, RuleContext } from '../registry.js';
import { evidenceAt } from '../text.js';
import type { Evidence, ScannedFile } from '../types.js';

function infoPlists(ctx: RuleContext): ScannedFile[] {
  return ctx.files.filter((f) => (f.path.split('/').pop() ?? '') === 'Info.plist');
}

/**
 * Ayrıştırılamayan bir plist, kuralın çökmesi değil, kuralın karşılaşmayı
 * beklediği bir durumdur. Fırlatmak tüm kuralı düşürür ve o koşuda BAŞKA bir
 * `Info.plist`'te gerçekten bulunmuş bir açığı da beraberinde götürür — bir
 * uygulama + eklenti hedefi taşıyan sıradan bir Apple projesinde bu yaygın.
 *
 * Bunun yerine okunamayan her dosya `info` şiddetinde bir bulgu olarak
 * bildirilir: kullanıcı raporda dosya adını ve neden okunamadığını görür,
 * diğer dosyalardan gelen gerçek bulgular da yerinde kalır. "Bakılmadı" ile
 * "temiz" yine ayrı kalır — ayrım artık raporun içindedir.
 */
function reportUnreadable(ctx: RuleContext, rule: Rule, file: ScannedFile, reason: string): void {
  ctx.report({
    ruleId: rule.id,
    title: `${rule.title} — dosya okunamadı`,
    severity: 'info',
    confidence: 'certain',
    evidence: [{ file: file.path, line: 1, excerpt: '', note: reason }],
    cwe: rule.cwe,
    asvs: rule.asvs,
    knowledgeId: rule.knowledgeId,
    remediationHint:
      'Bu dosya çözümlenemediği için bu kural onun üzerinde çalışmadı — sonucu "temiz" ' +
      'sayılamaz. XML plist ise biçimini düzeltin; ikili plist ise `plutil -convert xml1` ' +
      'ile dönüştürüp yeniden tarayın.',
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
  title: 'App Transport Security tamamen devre dışı',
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
          'Bu ayar, uygulamanın tüm ağ trafiğinde şifrelenmemiş HTTP bağlantılarına izin verir.')],
        cwe: atsArbitraryLoads.cwe,
        asvs: atsArbitraryLoads.asvs,
        knowledgeId: atsArbitraryLoads.knowledgeId,
        remediationHint:
          '`NSAllowsArbitraryLoads` değerini kaldırın. Belirli bir alan adı gerçekten HTTPS ' +
          'sunamıyorsa yalnızca o alan için `NSExceptionDomains` altında dar bir istisna tanımlayın ' +
          've gerekçesini belgeleyin — App Store incelemesi bu gerekçeyi isteyebilir.',
        scope: 'apple',
      });
    }
  },
};

export const PERMISSION_APIS: ReadonlyArray<{ api: RegExp; key: string; label: string }> = [
  { api: /\bAVCaptureDevice\b|\bAVCaptureSession\b/, key: 'NSCameraUsageDescription', label: 'kamera' },
  { api: /\bAVAudioRecorder\b|\brequestRecordPermission\b/, key: 'NSMicrophoneUsageDescription', label: 'mikrofon' },
  { api: /\bCLLocationManager\b/, key: 'NSLocationWhenInUseUsageDescription', label: 'konum' },
  { api: /\bPHPhotoLibrary\b|\bPHPickerViewController\b/, key: 'NSPhotoLibraryUsageDescription', label: 'fotoğraf kitaplığı' },
  { api: /\bCNContactStore\b/, key: 'NSContactsUsageDescription', label: 'kişiler' },
  { api: /\bEKEventStore\b/, key: 'NSCalendarsUsageDescription', label: 'takvim' },
  { api: /\bCBCentralManager\b|\bCBPeripheralManager\b/, key: 'NSBluetoothAlwaysUsageDescription', label: 'Bluetooth' },
  { api: /\bLAContext\b/, key: 'NSFaceIDUsageDescription', label: 'Face ID' },
];

const PLACEHOLDER_DESCRIPTION = /^(?:|todo|tbd|xxx+|\.{2,}|description|açıklama|placeholder|n\/a|-)$/i;

/**
 * Bir Swift dosyasının dizininden köke doğru yürüyerek KAPSAYAN en yakın
 * `Info.plist`'i arar — `deps.ts`'teki `isCoveredByLockfile` ile aynı yerellik
 * modeli. Tüm depodaki bildirilen anahtarları birleştirmek, bir uygulama
 * hedefinin bildirdiği `NSCameraUsageDescription`'ın, kendi `Info.plist`'inde
 * hiçbir şey bildirmeyen bir eklenti hedefini susturmasına yol açar.
 *
 * Bir Swift dosyasının üstünde hiç `Info.plist` yoksa `undefined` döner: bu
 * bir bulgu değil, kapsam sınırıdır — mevcut davranış korunur.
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
  title: 'İzin gerekçesi eksik veya anlamsız',
  scope: 'apple',
  requires: ['text'],
  knowledgeId: 'apple/privacy-manifest-and-permissions',
  cwe: ['CWE-359'],
  asvs: ['V14.1.1'],
  run(ctx) {
    const plists = infoPlists(ctx);
    // Karşılaştırılacak bir Info.plist yoksa ikinci tespit yapılamaz. Bu bir
    // bulgu değil, bir kapsam sınırıdır.
    if (plists.length === 0) return;

    /** Her `Info.plist`'in kendi dizininde bildirdiği izin anahtarları. */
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
            `\`${key}\` tanımlı ama kullanıcıya gösterilecek bir gerekçe içermiyor.`)],
          cwe: missingUsageDescription.cwe,
          asvs: missingUsageDescription.asvs,
          knowledgeId: missingUsageDescription.knowledgeId,
          remediationHint:
            'Kullanıcının izin isteminde göreceği metni yazın: hangi veriye, ne için, hangi ' +
            'somut özellik uğruna eriştiğinizi bir cümlede söyleyin. Boş veya genel bir metin ' +
            'hem App Store incelemesinde reddedilir hem de izin verme oranını düşürür.',
          scope: 'apple',
        });
      }
    }

    const swift = ctx.files.filter((f) => f.path.endsWith('.swift'));
    for (const entry of PERMISSION_APIS) {
      const using = swift.find((f) => entry.api.test(f.source));
      if (using === undefined) continue;

      // En yakın kapsayan Info.plist'e bakılır — depodaki BAŞKA bir hedefin
      // bildirimi bu hedefi susturamaz. Üstünde hiç Info.plist yoksa bu bir
      // kapsam sınırıdır, bildirilmez.
      const nearest = nearestDeclaredKeys(using.path, declaredByDir);
      if (nearest === undefined) continue;
      if (nearest.has(entry.key)) continue;

      const at = using.source.search(entry.api);
      ctx.report({
        ruleId: missingUsageDescription.id,
        title: `${missingUsageDescription.title} (${entry.label} izni)`,
        severity: 'medium',
        confidence: 'firm',
        evidence: [evidenceAt(using.path, using.source, at,
          `${entry.label} erişimi kullanılıyor ama Info.plist'te \`${entry.key}\` yok.`)],
        cwe: missingUsageDescription.cwe,
        asvs: missingUsageDescription.asvs,
        knowledgeId: missingUsageDescription.knowledgeId,
        remediationHint:
          `Info.plist'e \`${entry.key}\` anahtarını ve kullanıcıya gösterilecek gerekçeyi ekleyin. ` +
          'Bu anahtar olmadan iOS, izin istendiği anda uygulamayı sonlandırır — bu bir uyarı değil, ' +
          'çalışma zamanında kesin çökmedir.',
        scope: 'apple',
        limitations: [
          'Eşleşme API adının kaynakta geçmesine dayanır; kod ölü bir dalda ise izin hiç istenmiyor olabilir.',
          'Aynı izni kullanan birden fazla dosya varsa yalnızca ilki gösterilir.',
        ],
      });
    }
  },
};

export const appleRules: Rule[] = [atsArbitraryLoads, missingUsageDescription];
