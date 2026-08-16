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

/**
 * Türkçe yerel ayarından bağımsız, ama Türkçe harfleri de İngilizce girdiyi
 * de DOĞRU küçülten tek bir küçültme adımı. Bu paketteki HER yerin
 * (`normalizeAreaName`, `security_guide`'ın konu araması) kullanması
 * gereken TEK küçültme fonksiyonu budur — bir üçüncüsü yazılmaz.
 *
 * Türkçe yerel ayarıyla küçültme (`toLocaleLowerCase('tr')`) BİLEREK
 * kullanılmaz: o kural ASCII `I` harfini noktasız `ı`ya çevirir, yani
 * 'BUSINESS-LOGIC' ya da 'SESSION' gibi sıradan İngilizce girdiler yanlış
 * eşleşmez hâle gelirdi (bu paketin kendi hatası — üç ayrı yerde tekrar
 * edildi, bkz. `mcp.ts`'teki `security_guide` düzeltmesi).
 *
 * Ama düz `toLowerCase()`'in KENDİ tuzağı var: Türkçe büyük noktalı I'yı
 * (`İ`, U+0130) yerel ayardan bağımsız küçültme, TEK bir `i` (U+0069)
 * değil, AYRIŞMIŞ `i` + üstünde birleştirici nokta (U+0069 U+0307) üretir.
 * 'YETKİLENDİRME' ya da caps-lock ile yazılmış 'BUSİNESS-LOGİC' bu yüzden
 * hiçbir kayıtla eşleşmezdi. Bu yüzden `İ` önce, `toLowerCase()`'den ÖNCE,
 * düz `i`'ye eşlenir; ardından küçültmeden sonra sağda kalabilecek yalnız
 * birleştirici nokta işareti temizlenir.
 */
export function safeLowerCase(value: string): string {
  // Türkçe harfler, kaynağa görünmez ya da yanlış bir Unicode karakterin
  // sessizce girmesini önlemek için `String.fromCodePoint(0xHEX)` ile AÇIKÇA
  // kod noktasından üretilir — dosyaya harfin kendisi hiç yazılmaz, bu
  // yüzden bir düzenleyicinin görsel olarak ayırt edemeyeceği bir karakterle
  // (ör. yanlışlıkla ASCII 'I' ya da başka bir dile ait bir varyant) sessizce
  // değiştirilme riski yoktur.
  const withPlainDottedI = value.replace(new RegExp(String.fromCodePoint(0x0130), 'g'), 'i');
  return withPlainDottedI.toLowerCase()
    .replace(new RegExp(String.fromCodePoint(0x0307), 'g'), ''); // stray combining dot above
}

/**
 * `safeLowerCase`'in KENDİ tuzağı — fix round 1'in bulduğu hata: düz
 * `toLowerCase()` yerel ayardan bağımsızdır ve ASCII büyük `I`'yı HER ZAMAN
 * noktalı `i`ye çevirir. Bir Türkçe kullanıcı caps-lock ile 'SIR' yazdığında
 * kastettiği harf noktasız `ı`dır (`SIR` → `sır`) — ama `safeLowerCase`
 * `toLocaleLowerCase('tr')` KULLANMADIĞI için bunu `sir` yapar; gövdedeki
 * `Sır yönetimi` ise kaynakta zaten noktasız `ı` ile yazılı olduğundan
 * `safeLowerCase` sonrası `sır yönetimi` olarak kalır. İkisi ASCII `I`'nın
 * hangi Türkçe harfe karşılık geldiğini FARKLI okur ve hiçbir zaman
 * eşleşmez — `safeLowerCase` tek başına, hangi yöne kayarsa kaysın, bu
 * belirsizliği çözemez.
 *
 * Çözüm belirsizliği ORTADAN KALDIRMAK: noktalı `i` ile noktasız `ı`yı AYNI
 * ASCII `i`ye katlamak. Bu adım hem `safeLowerCase` çıktısının zaten `i`
 * olduğu tarafta (değişiklik yok) hem `ı` tarafında (bu fonksiyon `ı`yı da
 * `i`ye katlar) tek bir harfe iner — hangi taraf hangi klavye/yazım
 * alışkanlığıyla üretilmiş olursa olsun, ikisi de aynı anahtara düşer.
 * Diğer Türkçe harfler (`ğ ş ç ö ü`) için böyle bir belirsizlik yok (ASCII
 * köklerine tek yönlü katlanırlar) ama tutarlılık için aynı yerde katlanır.
 *
 * `normalizeAreaName` VE `security_guide`'ın konu araması TARAFINDAN
 * PAYLAŞILIR — bu fonksiyonun kendisi bir üçüncü varyantı önler. Ayırıcı
 * (boşluk/tire/alt çizgi) temizliği burada YAPILMAZ: bu yalnızca
 * `normalizeAreaName`'e özgüdür (bkz. onun belgesi) ve çok kelimeli serbest
 * metin aramasını kırar.
 */
export function foldTurkishDiacritics(value: string): string {
  return value
    .replace(new RegExp(String.fromCodePoint(0x0131), 'g'), 'i') // dotless i
    .replace(new RegExp(String.fromCodePoint(0x011f), 'g'), 'g') // g with breve
    .replace(new RegExp(String.fromCodePoint(0x015f), 'g'), 's') // s with cedilla
    .replace(new RegExp(String.fromCodePoint(0x00e7), 'g'), 'c') // c with cedilla
    .replace(new RegExp(String.fromCodePoint(0x00f6), 'g'), 'o') // o with diaeresis
    .replace(new RegExp(String.fromCodePoint(0x00fc), 'g'), 'u'); // u with diaeresis
}

/**
 * Bilinen bir alan adının farklı yazımlarını (büyük/küçük harf, baştaki/
 * sondaki boşluk, boşluk/tire/alt çizgi ayırıcıları, Türkçe aksan işaretleri)
 * tek bir karşılaştırma anahtarına indirger. Bu SADECE yazım farkını yutar,
 * kelimeyi değiştirmez: 'AUTHZ', 'business_logic' ya da 'business logic' bu
 * sayede kendi kapsanan alanının doğrudan aynısı olarak çözülür —
 * reddedilip sonra kendisine geri önerilmez.
 *
 * Küçültme `safeLowerCase`'e, diyakritik katlama `foldTurkishDiacritics`'e
 * bırakılır (ikisi de `security_guide`'ın konu aramasıyla PAYLAŞILIR — bkz.
 * o fonksiyonların belgesi). Burada eklenen tek şey ayırıcı (boşluk/tire/alt
 * çizgi) temizliğidir. Bu, tabloda hem 'kiracı' hem 'kiraci' gibi iki ayrı
 * girdi tutma zorunluluğunu kaldırır ve elle sayılmamış yazımları da kapsar
 * — bu yüzden `AREA_ALIASES` artık yalnızca aksanlı doğru yazımı tutar (bkz.
 * çakışma kontrolü testi: dört alan ve tüm eşanlamlılar için normalize
 * edilmiş anahtarların hiçbiri farklı bir alanla çakışmaz).
 *
 * Ayırıcı temizliği `security_guide`'ın serbest metin araması için KASITLI
 * olarak devralınmaz: sabit sayıda alan adını eşleştirmek başka, çok
 * kelimeli bir konu dizesini bir belge gövdesinde ARAMAK başkadır —
 * ayırıcıları silmek çok kelimeli bir aramayı kırar (bkz. `mcp.ts`).
 */
// Test tarafından doğrudan sınanır (`advisory.test.ts`): `AREA_ALIASES` ve
// `REVIEW_AREAS`'ın normalize edilmiş anahtarları arasında bir çakışma
// olmadığı, bu fonksiyonun KENDİSİ çağrılarak doğrudan doğrulanır.
export function normalizeAreaName(value: string): string {
  const folded = foldTurkishDiacritics(safeLowerCase(value.trim()));
  return folded.replace(/[\s_-]+/g, '');
}

const CANONICAL_BY_NORMALIZED: ReadonlyMap<string, ReviewArea> = new Map(
  REVIEW_AREAS.map((candidate) => [normalizeAreaName(candidate), candidate]),
);

/**
 * Kısaltmalar, çeviriler ve ilişkili terimler için elle derlenmiş, SONLU bir
 * eşanlamlı tablosu — bir benzerlik ÖLÇÜTÜ değil. Dört sabit alan olduğu
 * için olası kaçırma biçimleri sayılabilir ve elle yazılabilir; bu yüzden
 * bulanık bir metrik (düzenleme mesafesi, alt dizi kontrolü, ...) yerine
 * tercih edilir. Böyle bir metriğin neden işe yaramadığı elle doğrulandı:
 * 'authz' ile 'authorization' arasındaki normalize edilmiş düzenleme
 * mesafesi 13 karakterlik dizenin ~%62'si kadardır (8/13) — bunu yakalayacak
 * kadar gevşek bir eşik, sıradan düz yazıyı da yakalar (bkz. testler).
 * İlişki yazım YAKINLIĞI değil KISALTMA/ÇEVİRİdir; bunu hiçbir string
 * ölçütü kurtarmaz, yalnızca kelimenin kendisini bilmek kurtarır.
 *
 * Eşleşme yoksa sessiz kalınır: düz metinde bu aracın söyleyecek bir şeyi
 * yoktur ve varmış gibi davranmamalıdır.
 */
// Test tarafından doğrudan sınanır (`advisory.test.ts`): her girdinin kendi
// alanına çözüldüğü, tablonun kendisiyle karşılaştırılarak doğrulanır — testin
// elle kopyaladığı ayrı bir liste, tablo değiştiğinde sessizce eskimez.
//
// Türkçe girdiler yalnızca aksanlı DOĞRU yazımıyla tutulur (ör. 'kiracı',
// 'iş mantığı'); ASCII'ye düşürülmüş ikinci bir kopya ('kiraci', 'is
// mantigi') artık YOKTUR — `normalizeAreaName` bu katlamayı zaten yapar, o
// yüzden ikinci kopya hem gereksizdi hem de elle sayılmamış başka yazımları
// (ör. 'Kİracı') kapsamıyordu. Bu tablo değiştiğinde `advisory.test.ts`
// içindeki çakışma testi, normalize edilmiş hiçbir anahtarın farklı bir
// alanla ya da bir kanonik alan adıyla ÇAKIŞMADIĞINI otomatik doğrular.
export const AREA_ALIASES: Record<ReviewArea, readonly string[]> = {
  authz: ['authorization', 'authorisation', 'authorization-check', 'yetkilendirme', 'yetki'],
  tenant: ['tenant-isolation', 'multi-tenant', 'multitenancy', 'kiracı', 'kiracı-izolasyonu'],
  'business-logic': ['iş mantığı'],
  session: ['sessions', 'session-management', 'cookies', 'oturum', 'çerez'],
};

const HINT_BY_NORMALIZED: ReadonlyMap<string, ReviewArea> = new Map(
  Object.entries(AREA_ALIASES).flatMap(([reviewArea, aliases]) => aliases
    .map((alias) => [normalizeAreaName(alias), reviewArea as ReviewArea] as const)),
);

/**
 * Bilinmeyen bir alan adı için, YALNIZCA elle derlenmiş eşanlamlı
 * tablosunda TAM bir eşleşme varsa bir ipucu döner. `deepReviewProtocol`
 * kapsamadığını olduğu gibi söylemeye devam eder — ipucu yalnızca reddin
 * ÜZERİNE eklenir, onu asla yumuşatmaz.
 */
function aliasedArea(area: string): ReviewArea | undefined {
  return HINT_BY_NORMALIZED.get(normalizeAreaName(area));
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
  // Yazım farkı (büyük/küçük harf, ayırıcı) bir alanın KENDİSİdir, farklı
  // bir kelime değil — bu yüzden doğrudan kapsanan alan olarak çözülür.
  const canonical = CANONICAL_BY_NORMALIZED.get(normalizeAreaName(area));
  if (canonical === undefined) {
    // Kapsanmayan bir alanda yöntem uydurmak, kaynağı olmayan güvenlik
    // tavsiyesi vermenin protokol biçimidir (spec §8.2). İpucu bunun
    // istisnası değildir: yalnızca elle derlenmiş eşanlamlı tablosuna bakar,
    // kapsam hakkında hiçbir şey iddia etmez ve reddi asla yumuşatmaz.
    const hint = aliasedArea(area);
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

  const typed = canonical;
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
