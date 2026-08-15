import { discover } from '@saglitz/security-core';
import { KNOWLEDGE_DIR, loadKnowledge } from './knowledge.js';

/**
 * `deep_review_protocol`'ün konuşabildiği alanlar. Her biri bir bilgi bölümüne
 * bağlıdır; bağlanamayan bir alan bu listede olamaz, çünkü o durumda araç
 * kaynağı olmayan bir yöntem öneriyor olurdu.
 */
export const REVIEW_AREAS = ['authz', 'tenant', 'business-logic', 'session'] as const;
export type ReviewArea = (typeof REVIEW_AREAS)[number];

const AREA_SECTION: Record<ReviewArea, string> = {
  authz: 'doctrine/authorization',
  tenant: 'doctrine/tenant-isolation',
  'business-logic': 'doctrine/business-logic-abuse',
  session: 'doctrine/session-and-cookies',
};

const AREA_STEPS: Record<ReviewArea, string[]> = {
  authz: [
    'Kimlik doğrulamanın YAPILDIĞI yeri değil, yetkilendirmenin yapılmadığı yeri ara: oturumu doğrulayıp kaynağın sahibini kontrol etmeyen her uç nokta.',
    'Kaynağı kimliğiyle çeken her sorguyu listele. Sorgunun kendisinde sahiplik koşulu var mı, yoksa sahiplik sonradan mı kontrol ediliyor (ya da hiç mi)?',
    'Rolün nereden okunduğunu izle. İstemciden gelen bir alandan okunuyorsa yetkilendirme yok demektir.',
    'Yazma uçlarını ayrıca gez: okuma korunup yazma unutulmuş olabilir.',
    'Varsayılanı belirle: yeni bir uç nokta eklendiğinde korumasız mı yoksa reddedilir mi?',
  ],
  tenant: [
    'Kiracı kimliğinin nereden geldiğini bul. İstemciden geliyorsa izolasyon yok.',
    'İzolasyonun hangi katmanda zorlandığını belirle: veri katmanı (RLS ya da zorunlu koşul) mı, uygulama kodu mu?',
    'Paylaşılan önbellek anahtarlarını incele: kiracı kimliği anahtarın parçası mı?',
    'Arka plan işlerini ve zamanlanmış görevleri gez — kiracı bağlamını taşıyorlar mı?',
    'Kiracılar arası bir testin var olup olmadığına bak. Yoksa izolasyon iddiası doğrulanmamıştır.',
  ],
  'business-logic': [
    'Para, miktar ve kredi taşıyan her alanı listele. Negatif ve sıfır değerler sunucuda reddediliyor mu?',
    'Çok adımlı akışları çıkar. Ortadaki bir adım doğrudan çağrılabiliyor mu?',
    'Tek kullanımlık her şeyi (kupon, davet, iade) bul ve iki kez kullanılmaya karşı nasıl korunduğunu belirle.',
    'Idempotency anahtarı olmayan durum değiştiren uçları işaretle.',
    'Aynı isteğin eşzamanlı iki kopyasının ne yapacağını sor — yarış koşulu bu alanın en sık istismarıdır.',
  ],
  session: [
    'Oturum kimliğinin girişte yenilenip yenilenmediğini kontrol et (session fixation).',
    'Çıkışta oturumun sunucu tarafında geçersiz kılınıp kılınmadığına bak; yalnızca çerezi silmek yetmez.',
    'Çerez bayraklarının merkezî bir yardımcıda mı yoksa her çağrıda mı ayarlandığını belirle.',
    'Oturum ömrünü ve yenileme akışını incele.',
  ],
};

const EVIDENCE_RULE =
  'Bu protokolle bulunan her bulgu dosya ve satır göstererek gerekçelendirilir. ' +
  'Kanıt gösteremiyorsan bu bir bulgu değil, bir sorudur; öyle yaz.';

const MIN_HINT_LENGTH = 3;

function normalizeAreaName(value: string): string {
  return value.toLocaleLowerCase('tr').replace(/[\s_-]+/g, '');
}

/**
 * `needle`'ın harfleri, sırası korunarak (ama bitişik olmak zorunda kalmadan)
 * `haystack` içinde geçiyor mu? Bu, hem kısaltmaları ('authorization' içinde
 * 'authz'in harfleri bu sırayla geçer) hem eksik yazımları ('tenan' → 'tenant')
 * yakalar; ilgisiz bir kelimede (ör. 'blockchain') harflerin gereken sırada
 * dizilme ihtimali düşüktür. Üçüncü taraf bir kütüphane gerektirmez.
 */
function isSubsequence(needle: string, haystack: string): boolean {
  let i = 0;
  for (const ch of haystack) {
    if (i < needle.length && ch === needle[i]) i += 1;
  }
  return i === needle.length;
}

/**
 * Bilinmeyen bir alan adı için en yakın kapsanan alanı bulmaya çalışır.
 * Bu bir tahmin motoru DEĞİLDİR: eşleşme yoksa `undefined` döner ve
 * `deepReviewProtocol` kapsamadığını olduğu gibi söylemeye devam eder — ipucu
 * yalnızca reddin ÜZERİNE eklenir, onu asla yumuşatmaz.
 */
function nearestArea(area: string): ReviewArea | undefined {
  const needle = normalizeAreaName(area);
  if (needle.length < MIN_HINT_LENGTH) return undefined;

  for (const candidate of REVIEW_AREAS) {
    const hay = normalizeAreaName(candidate);
    if (hay.length < MIN_HINT_LENGTH) continue;
    const [shorter, longer] = hay.length <= needle.length ? [hay, needle] : [needle, hay];
    if (isSubsequence(shorter, longer)) return candidate;
  }
  return undefined;
}

export interface ReviewProtocol {
  area: string;
  covered: boolean;
  knowledgeId: string;
  steps: string[];
  evidenceRule: string;
  message: string;
  availableAreas: string[];
}

export async function deepReviewProtocol(area: string): Promise<ReviewProtocol> {
  const known = (REVIEW_AREAS as readonly string[]).includes(area);
  if (!known) {
    // Kapsanmayan bir alanda yöntem uydurmak, kaynağı olmayan güvenlik
    // tavsiyesi vermenin protokol biçimidir (spec §8.2). İpucu bunun
    // istisnası değildir: yalnızca YAZIM benzerliğine bakar, kapsam
    // hakkında hiçbir şey iddia etmez ve reddi asla yumuşatmaz.
    const hint = nearestArea(area);
    return {
      area,
      covered: false,
      knowledgeId: '',
      steps: [],
      evidenceRule: EVIDENCE_RULE,
      message:
        `\`${area}\` bu sürümde kapsamda değil. Kapsanmayan bir alan için bu araç yöntem ` +
        'önermez; aşağıdaki alanlardan birini seçin.' +
        (hint === undefined ? '' : ` \`${hint}\` mi demek istediniz?`),
      availableAreas: [...REVIEW_AREAS],
    };
  }

  const typed = area as ReviewArea;
  const knowledgeId = AREA_SECTION[typed];
  const docs = await loadKnowledge(KNOWLEDGE_DIR);
  if (!docs.has(knowledgeId)) {
    throw new Error(`\`${area}\` alanının bilgi bölümü bulunamadı: ${knowledgeId}`);
  }

  return {
    area,
    covered: true,
    knowledgeId,
    steps: [...AREA_STEPS[typed]],
    evidenceRule: EVIDENCE_RULE,
    message: `\`${area}\` için denetim protokolü. Gerekçe \`${knowledgeId}\` bölümündedir.`,
    availableAreas: [...REVIEW_AREAS],
  };
}

export interface ThreatModel {
  root: string;
  kinds: string[];
  framework: string[];
  assets: string[];
  trustBoundaries: string[];
  attacker: string[];
  targetLevel: 'L1' | 'L2' | 'L3';
  path: Array<{ knowledgeId: string; why: string }>;
  notes: string[];
}

const WEB_PATH: Array<{ knowledgeId: string; why: string }> = [
  { knowledgeId: 'doctrine/secrets-management', why: 'Sır sızıntısı en ucuz ve en yaygın ilk adımdır.' },
  { knowledgeId: 'doctrine/authorization', why: 'Statik olarak denetlenemeyen ama en sık istismar edilen katman.' },
  { knowledgeId: 'doctrine/session-and-cookies', why: 'Oturum çalınması, yetkilendirmeyi baypas etmenin en kısa yolu.' },
  { knowledgeId: 'web/security-headers-csp', why: 'XSS ve çerçeveleme savunmasının taşıyıcısı.' },
  { knowledgeId: 'web/cors-and-cross-origin', why: 'Tarayıcıdan çağrılan API\'nin güven sınırı.' },
  { knowledgeId: 'doctrine/transport-security', why: 'Aradaki her düğüm, şifrelenmemiş trafiği okuyabilir.' },
  { knowledgeId: 'doctrine/supply-chain', why: 'Kendi kodunuz kadar bağımlılıklarınız da sizsiniz.' },
];

const APPLE_PATH: Array<{ knowledgeId: string; why: string }> = [
  { knowledgeId: 'apple/ats-and-networking', why: 'Cihazdan çıkan trafiğin şifreli olması ilk savunma.' },
  { knowledgeId: 'apple/privacy-manifest-and-permissions', why: 'İzin gerekçesi eksikse uygulama çalışma anında sonlanır.' },
  { knowledgeId: 'doctrine/secrets-management', why: 'İstemciye gömülen anahtar, yayınlandığı anda geneldir.' },
];

/**
 * Proje tipi tespit edilemediğinde başvurulan tür-bağımsız yol. Deponun
 * herhangi bir dosyası okunmadan da her yazılım için geçerlidir: girdi
 * doğrulama, kimlik/oturum, sırlar ve bağımlılıklar her yığında vardır.
 * Not metni bu modeli vaat ediyor; vaat edip boş bırakmak, phase 0'ın
 * "bulgu yok" raporuyla aynı kusur sınıfıdır — bu yüzden burada gerçek bir
 * model döndürülür.
 */
const GENERIC_PATH: Array<{ knowledgeId: string; why: string }> = [
  { knowledgeId: 'doctrine/secrets-management', why: 'Sır sızıntısı, yığından bağımsız olarak en ucuz ilk adımdır.' },
  { knowledgeId: 'doctrine/authorization', why: 'Yetkilendirme eksikliği, dili ya da çatıyı ne olursa olsun aynı biçimde istismar edilir.' },
  { knowledgeId: 'doctrine/supply-chain', why: 'Her yazılımın bağımlılıkları vardır; onlar da saldırı yüzeyinin parçasıdır.' },
];

/**
 * Bu modülün atıfta bulunabileceği HER bilgi bölümü kimliğinin birleşimi:
 * `WEB_PATH`, `APPLE_PATH`, `GENERIC_PATH` ve `AREA_SECTION`. Köklenme testi
 * bunu doğrudan `loadKnowledge(KNOWLEDGE_DIR)`'a karşı doğrular — dolaylı bir
 * yoldan (ör. `threatModel`'in ürettiği `path`) değil, çünkü aradaki bir
 * filtreleme adımı var olmayan bir kimliği testin görmeden önce eleyebilir.
 * YÜKÜMLÜLÜK: bilgi bölümü kimliği taşıyan yeni bir tablo eklendiğinde o
 * tablo BURAYA da eklenmelidir; eklenmezse köklenme testi o tabloyu artık
 * kapsamıyor demektir.
 */
export const ALL_KNOWLEDGE_IDS: readonly string[] = [...new Set([
  ...WEB_PATH.map((step) => step.knowledgeId),
  ...APPLE_PATH.map((step) => step.knowledgeId),
  ...GENERIC_PATH.map((step) => step.knowledgeId),
  ...Object.values(AREA_SECTION),
])];

export async function threatModel(root: string): Promise<ThreatModel> {
  const discovery = await discover(root);
  const { kinds, framework } = discovery.project;

  const assets: string[] = [];
  const trustBoundaries: string[] = [];
  const attacker: string[] = [];
  const notes: string[] = [];
  const path: Array<{ knowledgeId: string; why: string }> = [];

  if (kinds.includes('web')) {
    assets.push(
      'kullanıcı hesapları ve oturumları',
      'sunucu tarafı sırlar (API anahtarları, veritabanı kimlik bilgileri)',
      'kullanıcıya ait iş verisi',
    );
    trustBoundaries.push(
      'tarayıcı ↔ sunucu (istemciden gelen her şey düşman girdisidir)',
      'sunucu ↔ üçüncü taraf servisler',
      'derleme zamanı ↔ çalışma zamanı (istemci paketine giren her değer geneldir)',
    );
    attacker.push(
      'kimliği doğrulanmamış internet kullanıcısı',
      'kimliği doğrulanmış ama yetkisiz kullanıcı (en sık gözden kaçan)',
      'depoyu okuyabilen biri (açık kaynak, fork, sızmış yedek)',
    );
    path.push(...WEB_PATH);
  }

  if (kinds.includes('apple')) {
    assets.push(
      'cihazda saklanan kullanıcı verisi (Keychain, dosya sistemi)',
      'uygulama içi kimlik bilgileri ve oturum belirteçleri',
    );
    trustBoundaries.push(
      'uygulama ↔ ağ (ATS bu sınırı korur)',
      'uygulama ↔ işletim sistemi izinleri',
    );
    attacker.push(
      'cihaza fiziksel erişimi olan biri',
      'aynı ağdaki bir saldırgan',
      'uygulamayı tersine mühendislikle inceleyen biri (istemci kodu geneldir)',
    );
    path.push(...APPLE_PATH);
  }

  if (kinds.length === 0) {
    // Aşağıda gerçekten bir model var: proje tipi bilinmese de her yazılımda
    // ortak olan varlık/sınır/saldırgan kümesi ve buna dayanan bir okuma
    // yolu. Not metni bunu doğru yansıtır — boş dizilere işaret etmez.
    assets.push(
      'kimlik bilgileri ve gizli anahtarlar',
      'kullanıcıya ait veri (biçimi ve saklandığı yer bilinmiyor)',
    );
    trustBoundaries.push(
      'bu yazılım ↔ onu çağıran her şey (girdi kaynağı bilinmediği için güvenilmez sayılır)',
      'bu yazılım ↔ bağımlılıkları',
    );
    attacker.push(
      'bu yazılımı çalıştırabilen ya da ona girdi verebilen herhangi biri',
    );
    path.push(...GENERIC_PATH);
    notes.push(
      'Proje tipi tespit edilemedi: bu dizinde `package.json`, `Info.plist` ya da tanınan bir ' +
      'yapılandırma dosyası bulunamadı. Aşağıdaki model yalnızca her yazılımda ortak olan ' +
      'çekirdeği kapsar (sırlar, yetkilendirme, bağımlılıklar); projenize özgü varlık ve sınırlarla ' +
      'elle tamamlanmalıdır.',
    );
  }

  // L2 varsayılandır: L1 yalnızca güvenlik gereksinimi düşük, veri taşımayan
  // uygulamalar için savunulabilir ve bir tarayıcı bunu bilemez; L3 ise
  // düzenlemeye tabi ya da yüksek değerli sistemler içindir ve o kararı
  // kullanıcı verir, araç değil.
  const targetLevel = 'L2' as const;
  notes.push(
    'Hedef seviye ASVS L2 olarak önerildi. L1, veri taşımayan ve düşük riskli uygulamalar ' +
    'için; L3, düzenlemeye tabi ya da yüksek değerli sistemler için savunulabilir — bu karar ' +
    'sistemi bilen kişinindir, aracın değil.',
  );

  // Aynı bölüm hem web hem apple yolunda geçebilir; sıra korunarak tekilleştirilir.
  const seen = new Set<string>();
  const deduped = path.filter((step) => {
    if (seen.has(step.knowledgeId)) return false;
    seen.add(step.knowledgeId);
    return true;
  });

  return {
    root,
    kinds: [...kinds],
    framework: [...framework],
    assets,
    trustBoundaries,
    attacker,
    targetLevel,
    path: deduped,
    notes,
  };
}
