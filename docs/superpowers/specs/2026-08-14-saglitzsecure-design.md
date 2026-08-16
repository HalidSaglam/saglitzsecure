# SaglitzSecure — Tasarım Dokümanı

**Tarih:** 2026-08-14
**Durum:** Onaylandı (brainstorming çıktısı)
**Kapsam:** Genel mimari + Faz 0 spesifikasyonu

---

## 1. Amaç

SaglitzSecure, yazılım sistemlerinin güvenliğini denetleyen ve **düzelten** bir araçtır.
Hedef kullanıcı: web sitesi, backend API, iOS/macOS uygulaması veya bunların birleşimini
geliştiren yazılımcı. Kullanıcı ya MCP üzerinden Claude'a bağlanır ("şu projemin güvenlik
analizini ve düzeltmelerini istiyorum"), ya da CLI'ı doğrudan CI/CD hattında kapı bekçisi
olarak çalıştırır.

Araç iki şey yapar:

1. **Bulur** — kaynak kodda, yapılandırmada ve proje yapısında güvenlik açıklarını,
   kanıta dayalı olarak tespit eder.
2. **Düzeltir** — her bulgu için bilgi tabanına dayalı bir düzeltme planı üretir, Claude
   bunu uygular, araç düzeltmeyi yeniden tarayarak doğrular.

Ayırt edici iddia: her tavsiye tarihli bir birincil kaynağa bağlıdır ve her bulgu dosya +
satır kanıtı taşır. Kaynağı olmayan iddia üretilmez.

### 1.1 Kapsam dışı (bilinçli)

- Sızma testi, exploit üretimi, saldırı aracı. Araç savunma tarafındadır.
- İzinsiz hedeflere karşı ağ taraması. Canlı hedef testi (Faz 4) yalnızca kullanıcının
  sahibi olduğunu beyan ettiği hedeflere karşıdır.
- Çalışma zamanı koruması (RASP, WAF). Araç statik analiz + danışmanlıktır.

---

## 2. Kararlar özeti

| Karar | Seçim | Gerekçe |
|---|---|---|
| v1 hedef tipleri | Web + backend kaynak kodu **ve** Apple platformları (iOS/macOS), ikisi de derin | Kullanıcı kararı |
| Bilgi hattı | Hibrit: offline tarihli doktrin + opt-in canlı besleme (OSV/NVD/KEV) | Doktrin yavaş değişir ve denetlenebilir olmalı; CVE hızlı değişir |
| Analiz motoru | Deterministik AST kuralları + Claude derin inceleme protokolü + taint/dataflow | İş mantığı açıkları (IDOR, bozuk yetkilendirme) yalnızca kural motoruyla yakalanamaz |
| SaglitzDesign çakışması | Paylaşılan hafif `core` paketi, her iki sunucu da gömer | Kimse iki paket indirmek zorunda kalmamalı; kural tek yerde yaşamalı |
| Çalışma şekli | Kütüphane önce; MCP ve CLI birer ince kabuk | CI kapısı olabilmeli, ileride UI aynı motora bağlanmalı |
| Sıralama | Dikey dilim önce (Faz 0), sonra derinleşme | Erken geri bildirim; taint motoru gerçek kod görmeden doğru tasarlanamaz |

---

## 3. Mimari

Tek repo, npm workspaces, dört paket.

```
┌─ saglitzsecure ────────────────────────────────────────┐
│  bilgi tabanı · remediation planlayıcı · rapor         │
│  bin: `saglitzsecure` (CLI) + `saglitzsecure-mcp`      │
└───────────────┬───────────────────────┬────────────────┘
                │                       │
   ┌────────────▼─────────────┐  ┌──────▼──────────────────┐
   │ @saglitz/security-engine │  │ @saglitz/security-apple │
   │ ortak IR · TS/JS ön ucu  │  │ tree-sitter-swift ön ucu│
   │ sembol tablosu · CFG     │  │ plist/entitlements      │
   │ taint motoru · web kural.│  │ Apple kuralları         │
   └────────────┬─────────────┘  └──────┬──────────────────┘
                └───────────┬───────────┘
                ┌───────────▼──────────────┐
                │ @saglitz/security-core   │ ← SaglitzDesign bunu gömer
                │ bulgu/kanıt/önem/güven   │
                │ rapor (JSON + SARIF)     │
                │ parser'sız kurallar      │
                │ ağır bağımlılık: yok     │
                └──────────────────────────┘
```

### 3.1 Paket sınırları

**`@saglitz/security-core`** — Bulgu, kanıt, önem, güven tipleri; kural kayıt defteri
(registry); rapor serileştirme (JSON + SARIF 2.1.0); ve parser gerektirmeyen kural ailesi
(header/CSP, sır taraması, cookie/CORS yapılandırması, plist temel denetimleri, lockfile
varlığı). Ağır bağımlılığı yoktur — yalnızca `zod`.

Bu paketin hafif kalması bir tercih değil, bir kısıttır: SaglitzDesign onu gömecek ve o
sunucunun bugünkü bağımlılık ayak izi `@modelcontextprotocol/sdk` + `zod`'dan ibarettir.
TypeScript compiler API'sini (~60MB) veya tree-sitter WASM'ını oraya taşımak kabul edilemez.

**`@saglitz/security-engine`** — Ortak IR tanımı ve IR üreticisi; TypeScript/JavaScript ön
ucu (TypeScript compiler API üzerinden, tip bilgisiyle); sembol tablosu; çağrı grafiği;
temel blok/CFG; taint motoru; ve IR üzerinde çalışan derin web/backend kuralları.

**`@saglitz/security-apple`** — tree-sitter-swift ön ucu (aynı IR'a çevirir); Info.plist,
entitlements, xcodeproj/Package.swift okuyucuları; Apple platformuna özgü kurallar.
`saglitzsecure` bunu isteğe bağlı bağımlılık olarak taşır.

**`saglitzsecure`** — Bilgi tabanı (tarihli markdown + loader + opt-in canlı besleme);
remediation planlayıcı; rapor sunumu; iki çalıştırılabilir giriş: `saglitzsecure` (CLI) ve
`saglitzsecure-mcp` (MCP sunucusu).

### 3.2 Yönlülük kuralı

Alt katman üst katmanı bilmez. `core`, `engine`'i import edemez. Kural yazarı yalnızca
ortak IR'ı ve `core` tiplerini görür; parser'ı asla görmez.

Bunun bedeli bir soyutlama katmanı; kazancı, dil-üstü kuralların tek kez yazılması. "Gömülü
sır", "zayıf kripto (MD5/SHA1/DES/ECB)", "TLS sertifika doğrulaması devre dışı", "güvensiz
rastgelelik (Math.random ile token üretimi)" kuralları hem TypeScript hem Swift IR'ında aynı
kodla çalışır.

---

## 4. Ortak IR sözleşmesi

IR, Faz 0'da tanımlanır ve Faz 1–4 boyunca **genişletilir ama kırılmaz**. Faz 0'da IR
üreticisi yoktur (parser'sız kurallar IR kullanmaz); tanımlanan şey sözleşmedir. Bunu
Faz 0'a koymamızın sebebi: taint motoru sonradan eklenebilen bir şey değildir, IR ona göre
tasarlanmalıdır.

```ts
type NodeId = number;              // dosya içinde kararlı, artan

interface Span {
  file: string;                    // repo köküne göreli
  startLine: number;               // 1-tabanlı
  startColumn: number;             // 1-tabanlı
  endLine: number;
  endColumn: number;
}

type IrKind =
  | 'module' | 'function' | 'class' | 'block'
  | 'call' | 'member' | 'identifier' | 'literal'
  | 'assign' | 'return' | 'if' | 'loop' | 'try' | 'throw'
  | 'import' | 'export' | 'decorator'
  | 'unknown';                     // ön ucun eşleyemediği düğüm — kaybolmaz

interface IrNode {
  id: NodeId;
  kind: IrKind;
  span: Span;
  parent: NodeId | null;
  children: NodeId[];
  /** Ön uca özgü orijinal düğüm tipi adı — yalnızca teşhis ve kural hata ayıklaması için. */
  nativeKind: string;
  /** identifier/literal için çözülmüş metin değeri. */
  text?: string;
  /** Faz 1'de dolar: bu düğümün bağlandığı sembol. */
  symbol?: SymbolId;
}

interface IrFile {
  path: string;
  language: 'ts' | 'tsx' | 'js' | 'jsx' | 'swift';
  root: NodeId;
  nodes: ReadonlyMap<NodeId, IrNode>;
  /** Faz 1'de dolar. Faz 0'da boş tablo — sözleşme baştan var. */
  symbols: SymbolTable;
  /** Faz 3'te dolar. */
  blocks?: readonly BasicBlock[];
  /** Faz 3'te dolar. */
  callGraph?: CallGraphRef;
}
```

Üç tasarım kararı:

- **`unknown` düğümü kaybolmaz.** Ön uç eşleyemediği bir yapıyla karşılaştığında düğümü
  atmaz, `kind: 'unknown'` + `nativeKind` ile korur. Atılan düğüm, o kod parçasının analiz
  edilmemesi ve bunun kimseye söylenmemesi demektir.
- **`NodeId` dosya içinde kararlıdır.** Aynı içerik aynı kimlikleri üretir; bu, artımlı
  tarama önbelleğini ve bulgu tekilleştirmesini mümkün kılar.
- **`symbols` ve `blocks` alanları baştan sözleşmede.** Faz 1 ve 3'te doldurulurlar; kural
  API'sinin imzası değişmez.

---

## 5. Bulgu veri modeli

```ts
type Severity   = 'critical' | 'high' | 'medium' | 'low' | 'info';
type Confidence = 'certain' | 'firm' | 'tentative';

interface Evidence {
  file: string;
  line: number;
  column?: number;
  /** Maskelenmiş kaynak alıntısı. Sır değerleri asla tam yazılmaz. */
  excerpt: string;
  note?: string;
}

interface Finding {
  ruleId: string;              // 'secret/hardcoded-api-key'
  title: string;
  severity: Severity;
  confidence: Confidence;
  /** En az bir kanıt zorunlu. Kanıtsız bulgu üretilemez (tip düzeyinde ve çalışma anında). */
  evidence: [Evidence, ...Evidence[]];
  cwe: string[];               // ['CWE-798']
  asvs: string[];              // ['V2.10.4']
  /** Bilgi tabanı bölümü kimliği. Zorunlu — açıklamanın kaynağı budur. */
  knowledgeId: string;
  remediationHint: string;
  scope: 'web' | 'apple' | 'shared';
  /** Kural bu bulguyu üretirken neyi göremediğini burada beyan eder. */
  limitations?: string[];
}
```

### 5.1 Önem ve güven neden ayrı eksenler

"Sıfır false positive" bir dilek değil, bir mekanizma olmalıdır.

- `certain` — kaynakta doğrudan, bağlamdan bağımsız kanıt. CI'ı kırar.
- `firm` — kanıt güçlü, ancak makul olmayan bir yapılandırma bunu geçersiz kılabilir.
  Varsayılan eşikte CI'ı kırar; `--fail-on` ile ayarlanabilir.
- `tentative` — motorun göremediği bir bağlam (reverse proxy header'ı, çalışma anında
  enjekte edilen politika) bunu geçersiz kılabilir. Rapora girer, kapıyı kapatmaz ve
  `limitations` alanında **neyi göremediğini açıkça yazar**.

Bir false positive yalnızca gürültü eklemez; raporun güvenilmez olduğunu öğretir ve bir
sonraki koşudaki gerçek bulgu da geri kalanla birlikte atlanır.

**`--fail-on` iki eksene birden bakar.** `--fail-on high` şu anlama gelir: *önemi* `high` veya
üstü **ve** *güveni* `firm` veya üstü olan en az bir bulgu varsa çıkış kodu 1. `tentative`
bulgular hiçbir eşikte kapıyı kapatmaz; onları da dahil etmek için ayrı bir bayrak vardır
(`--fail-on-tentative`). Böylece motorun "göremediğim bir bağlam bunu geçersiz kılabilir"
dediği bir şey, kimsenin derlemesini sessizce kırmaz.

### 5.2 Maskeleme

`Evidence.excerpt` alanına yazılan her satır, sır deseni eşleşen bölümleri maskelenmiş
olarak yazılır (`sk_live_51H...` → `sk_live_51H***`). Rapor dosyaları, log'lar ve MCP
yanıtları aynı maskeleyiciden geçer. Bir güvenlik aracının raporu, sırların ikinci kopyası
olmamalıdır.

---

## 6. Veri akışı

```
hedef dizin
   │
   ├─▶ 1. KEŞİF      proje tipi tespiti (package.json/next.config → web,
   │                 *.xcodeproj/Package.swift/Info.plist → apple)
   │                 .gitignore + node_modules/Pods/dist/.build/.next hariç
   │
   ├─▶ 2. ALIM       dosya → ön uç → IR (Faz 1+)
   │                 parse edilemeyen dosya "atlandı" olarak kaydedilir
   │
   ├─▶ 3. KATMAN 1   parser'sız kurallar (config, .env, plist, header, CSP, sır)
   ├─▶ 4. KATMAN 2   IR/AST kuralları                              [Faz 1–2]
   ├─▶ 5. KATMAN 3   taint: kaynak → sanitizer → sink zinciri      [Faz 3–4]
   ├─▶ 6. KATMAN 4   Claude derin inceleme protokolü               [Faz 1]
   │
   ├─▶ 7. BİRLEŞTİR  tekilleştirme + kök neden gruplaması
   ├─▶ 8. PUANLA     önem × güven
   └─▶ 9. RAPOR      JSON / SARIF / markdown + CLI exit code
                                │
                                ▼
                    10. REMEDIATION (istenirse)                     [Faz 1]
                        düzeltme planı → Claude uygular → yeniden tara
```

### 6.1 Değişmez kısıtlar

**Analiz asla kod çalıştırmaz.** `next.config.js`, `vite.config.ts`, `Package.swift`,
`tailwind.config.js` — hepsi metin olarak okunur, hiçbiri değerlendirilmez. Tarattığı
repodan kod çalıştıran bir güvenlik aracı, kendisi bir saldırı yüzeyidir.

**Tarama ağ kullanmaz.** Kaynak kod hiçbir koşulda makineden çıkmaz. Tek istisna kullanıcının
açıkça etkinleştirdiği bağımlılık beslemesidir; o da yalnızca *paket adı + sürüm* gönderir.

**Yazma yok.** Tarayıcı hiçbir dosyayı değiştirmez. Tek yazdığı yer `.saglitzsecure/`
önbellek ve rapor dizinidir; o da `--no-cache` ile kapatılabilir. Düzeltmeleri Claude veya
kullanıcı uygular.

---

## 7. Kural sistemi

```ts
interface RuleContext {
  files: readonly ScannedFile[];      // maskelenmiş, ham metin
  ir?: readonly IrFile[];             // Faz 1+
  project: ProjectProfile;            // tespit edilen framework, hedef platform, sürümler
  report(finding: Finding): void;
}

interface Rule {
  id: string;
  scope: 'web' | 'apple' | 'shared';
  /** Bu kuralın çalışması için gereken yetenek. Yoksa kural "çalıştırılamadı" sayılır. */
  requires: Array<'text' | 'ir' | 'taint' | 'network'>;
  knowledgeId: string;
  cwe: string[];
  asvs: string[];
  run(ctx: RuleContext): void;
}
```

**Kural izolasyonu:** her `run` bir hata sınırı içinde çağrılır. Atılan exception taramayı
düşürmez; `diagnostics` kaydına girer ve o kuralın sonucu **"çalıştırılamadı"** olur —
"temiz" değil. Bu ayrım, kapsama beyanının (§9) doğruluğunun temelidir.

**Kimlik kararlılığı:** `ruleId` yayınlandıktan sonra değişmez. SARIF tüketicileri, bastırma
listeleri (suppression) ve CI geçmişi buna bağlıdır. Bir kural emekliye ayrılırsa kimliği
`deprecated` işaretlenir, yeniden kullanılmaz.

---

## 8. Bilgi tabanı

```
knowledge/
  doctrine/    tehdit modelleme · güvenli varsayılanlar · kriptografi · authn/authz
               · sır yönetimi · girdi doğrulama · oturum ve çerezler · tedarik zinciri
  web/         OWASP ASVS · Top 10 · header/CSP · Next.js server action yetkilendirmesi
               · Node/Python backend · API yetkilendirme · SSRF · dosya yükleme
               · rate limiting ve kötüye kullanım · LLM/AI özellik güvenliği
  apple/       Apple Platform Security · Keychain & Data Protection · ATS
               · entitlements & sandbox · privacy manifest & izinler · WKWebView
               & deeplink · tamper direnci · App Store güvenlik incelemesi
  research/    akademik makale ve tez sentezleri
  standards/   CWE eşlemesi · NIST SSDF · CVSS · ASVS seviye tanımları
```

Her dosya tarihli ve kaynaklı frontmatter taşır:

```yaml
---
id: apple/keychain-and-data-protection
title: Keychain ve Data Protection
updated: 2026-08-14
confidence: stable            # stable | evolving | volatile
sources:
  - title: Apple Platform Security Guide
    url: https://support.apple.com/guide/security/
    checked: 2026-08-14
  - title: "CWE-312: Cleartext Storage of Sensitive Information"
    url: https://cwe.mitre.org/data/definitions/312.html
    checked: 2026-08-14
---
```

### 8.1 Kural ↔ bilgi bağı

Her kural bir `knowledgeId`, en az bir CWE ve en az bir ASVS maddesi taşır. `explain_finding`
cevabını **yalnızca** o bölümden üretir. Sonuç: profesör cevabı modelin hafızasından değil,
denetlenmiş ve tarihlenmiş bir dosyadan gelir.

Bu bağ derleme zamanında doğrulanır: `knowledgeId`'si var olmayan bir bölüme işaret eden
kural, testleri kırar.

### 8.2 Uydurma yasağı

`security_guide`, bilgi tabanında karşılığı olmayan bir konu sorulduğunda "bu konu henüz
kapsamda değil" der ve en yakın kapsanan konuları listeler. Boşluğu doldurmaz.

Bir güvenlik aracında makul görünen yanlış tavsiye, hiç tavsiye vermemekten kesinlikle daha
kötüdür: kullanıcı ona güvenip konuyu kapatır.

### 8.3 Tazelik

Doktrin **asla** canlı çekilmez — yavaş değişir ve canlı çekilen doktrin denetlenemez.
Hızlı değişen veri (CVE, vendor advisory, CISA KEV) yalnızca opt-in beslemeden gelir ve
`.saglitzsecure/cache/` altında önbelleklenir.

`confidence: volatile` işaretli bir bölüm 90 günü aştığında, o bölüme dayanan her bulguya
"bu bilgi N gün önce doğrulandı" notu eklenir. `knowledge_freshness` aracı tüm bölümlerin
yaşını listeler.

Yenileme protokolü `scripts/refresh-knowledge.md` dosyasında yaşar: birincil kaynakları
tekrar okuma, değişiklikleri tespit etme, `updated` ve `checked` tarihlerini yenileme
adımları. Periyodik olarak elle çalıştırılır, sonuç paket sürümüyle yayınlanır.

---

## 9. Hata modeli ve kapsama dürüstlüğü

Bir güvenlik aracının en tehlikeli hata modu çökmek değil, **bakmadığı yeri bakmış gibi
göstermek**tir.

- **Kural izole çalışır** (§7). Exception taramayı düşürmez, "çalıştırılamadı" üretir.
- **Parse hatası kayıt bırakır.** Ayrıştırılamayan dosya "atlandı" listesine düşer.
- **Eksik yetenek açıkça yazılır.** `@saglitz/security-apple` kurulu değilse, `.env`
  okunamıyorsa, `requires: ['ir']` olan bir kural Faz 0'da çalışamıyorsa — hepsi raporun
  "kapsanmadı" bölümünde adlarıyla listelenir.
- **Ağ hatası taramayı durdurmaz.** Opt-in besleme başarısız olursa o bölüm "veri alınamadı,
  N gün önceki önbellek kullanıldı" der.

**Her rapor bir kapsama beyanıyla biter:** neye bakıldı, neye bakılamadı, hangi varsayımla.
Örnek: "Bu denetim ağ isteği yapmaz. Bir CDN veya ters vekil sunucu tarafından eklenen
güvenlik header'ları görülemez; `header/*` bulguları yalnızca depodaki yapılandırmayı yansıtır."

Çıkış kodları: `0` eşiğin altında · `1` eşik aşıldı · `2` araç hatası. "Tarayıcı çöktü" ile
"kod temiz" asla aynı sinyali vermez.

---

## 10. Araç yüzeyi

Motor bir kütüphanedir; üstüne **dört yüz** oturur. Hiçbiri diğerinin sarmalayıcısı değildir —
hepsi aynı kütüphane API'sini çağırır.

| Yüz | Ne için | Faz |
|---|---|---|
| **MCP sunucusu** | Claude ile konuşarak denetim ve düzeltme | 0 |
| **CLI** | CI/CD kapı bekçisi, pre-commit, betikleme | 0 |
| **Claude Skills** | Claude'un aracı *ne zaman ve nasıl* kullanacağını bilmesi | 0 |
| **macOS uygulaması** | Claude kullanmayan geliştirici için görsel arayüz | 5 |

### 10.1 MCP araçları

| Araç | Girdi | Çıktı | Faz |
|---|---|---|---|
| `scan_project` | `path`, `target` (auto/web/apple), `depth` (fast/standard/deep), `minSeverity`, `scanId?`, `cursor?` | Özet sayımlar + önem sırasına göre bulgular + `scanId` + kapsama beyanı | 0 |
| `explain_finding` | `ruleId` veya `findingId` | Neden tehlikeli, istismar senaryosu, birincil kaynak + tarih | 0 |
| `remediation_plan` | `scanId`, `findingIds[]` | Dosya+satır hedefli düzeltme adımları, güvenli varsayılan kod, sıra, kırılma riski | 1 |
| `verify_fixes` | `scanId` | Kapanan / kapanmayan / yeni ortaya çıkan bulgular | 1 |
| `deep_review_protocol` | `path`, `area` (authz/tenant/business-logic/…) | Claude için katı denetim protokolü + kanıt zorunluluğu | 1 |
| `threat_model` | `path` veya proje tanımı | Tehdit modeli + hedef ASVS seviyesi + o seviyeye giden yol | 1 |
| `security_guide` | `topic` | Tarihli, birincil kaynaklı rehber | 0 |
| `check_dependencies` | `path` | CVE/advisory eşleşmeleri (opt-in ağ) | 4 |
| `knowledge_freshness` | — | Bölüm başına `updated` tarihi ve yaş | 0 |

### 10.2 Token bütçesi

Orta boy bir repo yüzlerce bulgu üretir. Tümünü tek MCP yanıtına basmak bağlamı boğar ve
Claude'un düzeltme yapacak yeri kalmaz.

`scan_project` şunu döner: özet sayımlar + önem sırasına göre ilk N bulgu (varsayılan 20) +
`scanId` + kapsama beyanı. Kalanı aynı `scanId` ve bir `cursor` ile sayfalanarak alınır. Tam
sonuç her zaman `.saglitzsecure/scans/<scanId>.json` içinde durur; CLI ve ileride UI hiçbir
şey kaybetmez.

### 10.3 CLI

```
saglitzsecure scan .  --target auto --depth deep --format sarif --fail-on high
saglitzsecure verify  --since .saglitzsecure/last-scan.json
saglitzsecure explain secret/hardcoded-api-key
saglitzsecure knowledge --freshness
```

CLI ve MCP, motorun iki ayrı kabuğudur. CLI, MCP'nin sarmalayıcısı değildir; ikisi de aynı
kütüphane API'sini çağırır.

### 10.4 Claude Skills

MCP araçları Claude'a *ne yapabileceğini* söyler; skill'ler *ne zaman ve hangi sırayla*
yapacağını söyler. Araç açıklaması bir cümledir; bir denetim ise bir yöntemdir — hangi
dosyalara hangi sırayla bakılacağı, hangi bulgunun hangi bulguyu geçersiz kıldığı, kanıt
zorunluluğu, raporun nasıl sunulacağı. Bu, araç şemasına sığmaz.

Paket `skills/` dizinini yayınlar. Faz 0'da iki skill:

- **`security-audit`** — "şu projemin güvenlik analizini istiyorum" isteğinin karşılığı.
  `scan_project` → önem sırasına göre okuma → `explain_finding` ile derinleştirme →
  kullanıcıya sunum. Kanıtsız iddia yasağı ve kapsama beyanının kullanıcıya mutlaka
  aktarılması bu skill'de zorlanır.
- **`secure-by-default`** — henüz yazılmamış kod için. Kullanıcı yeni bir özellik yazarken
  (auth akışı, dosya yükleme, API uç noktası, Keychain kullanımı) hangi güvenli varsayılanların
  baştan uygulanacağını bilgi tabanından okur. Denetim değil, önleme.

Sonraki fazlarda eklenecekler: `remediation` (Faz 1), `apple-app-hardening` (Faz 2),
`threat-modeling` (Faz 1).

### 10.5 macOS uygulaması (Faz 5)

Hedef kullanıcı: Claude kullanmayan ya da görsel bir rapor isteyen geliştirici. Native SwiftUI,
App Store veya doğrudan dağıtım.

Bu fazın **tek gerçek mimari sorusu** motor köprüsüdür — motor TypeScript, uygulama Swift.
Üç seçenek vardır ve karar Faz 5'in kendi spec'ine aittir, şimdi verilmez:

1. Uygulama, paketlenmiş Node çalışma zamanı + CLI'ı alt süreç olarak çalıştırır ve JSON okur.
   En az iş, motor tek yerde kalır; bedeli uygulama boyutu ve Node'un uygulamaya gömülmesi.
2. Uygulama yerel bir arka plan servisi başlatır ve HTTP/IPC ile konuşur. Artımlı tarama ve
   canlı izleme için daha uygun; bedeli bir servis yaşam döngüsü.
3. Motorun Swift'e taşınması. Reddedilmesi muhtemel: iki motor iki doğruluk demektir ve bu
   aracın tek satılık iddiası tutarlılıktır.

Faz 0'ın kütüphane-önce kararı üç seçeneğin de önünü açık tutar; bu yüzden karar şimdi
verilmek zorunda değildir.

### 10.6 SaglitzDesign ile birlikte kurulum

Kod düzeyinde çakışma yoktur: her iki sunucu da aynı `core` kurallarını çalıştırır ve aynı
`ruleId`'leri üretir, dolayısıyla ikisini birden çalıştırmak çelişkili değil yalnızca
gereksizdir.

Araç açıklamaları yönlendirmeyi yapar: SaglitzDesign'ın `audit_security` açıklaması "frontend
yüzeyi (CSP, header, SRI); sunucu tarafı, veri akışı ve Apple platform analizi için
SaglitzSecure `scan_project`" der.

---

## 11. Remediation ve doğrulama (Faz 1 sözleşmesi)

> Bu bölüm Faz 0'ın HEDEF tasarımıdır, Faz 1a'da neyin TESLİM EDİLDİĞİNİN kaydı değildir;
> teslim durumu için `docs/superpowers/specs/2026-08-15-faz-1a-remediation-design.md` §2/§5/§5.1'e bakın.

`remediation_plan` her bulgu için şunu üretir:

- **Hedef:** dosya + satır aralığı.
- **Değişiklik:** güvenli varsayılan kod, projenin kendi kalıbına uydurulmuş (framework,
  dil sürümü, mevcut yardımcı fonksiyonlar dikkate alınarak).
- **Gerekçe:** bilgi tabanı bölümüne bağlı, tarihli.
- **Kırılma riski:** bu değişikliğin neyi bozabileceği ve nasıl doğrulanacağı.
- **Sıra:** birbirine bağlı düzeltmelerde uygulama sırası.

Claude planı uygular. Ardından `verify_fixes` aynı motoru yeniden çalıştırır ve üç kümeyi
ayırır: kapanan, kapanmayan, **yeni ortaya çıkan**. Üçüncüsü önemlidir — bir düzeltme yeni
bir açık açabilir.

"Düzeltildi" iddiası yalnızca motorun bulguyu artık üretmediği gösterilerek kurulur.

---

## 12. Test stratejisi

- **Her kural için iki fixture zorunlu:** tetiklenmesi gereken kod *ve* tetiklenmemesi
  gereken benzer kod. Negatif fixture opsiyonel değildir — false positive'e karşı tek gerçek
  savunma budur.
- **Taint için zincir fixture çiftleri** (Faz 3): aynı kaynak→sink yolunun sanitizer'lı ve
  sanitizer'sız hali. Sanitizer'lı olan bulgu üretmemelidir.
- **Gerçek repo corpus'u:** birkaç açık kaynak proje üzerinde bulgu sayısı snapshot testi;
  kural değişikliklerinin sessiz regresyonunu yakalar.
- **Bütünlük testleri:** her kuralın `knowledgeId`'si var olan bir bölüme işaret etmeli; her
  kural en az bir CWE ve bir ASVS maddesi taşımalı; her `Finding` en az bir kanıt taşımalı;
  her bilgi dosyası geçerli frontmatter taşımalı. Bunlar test olarak zorlanır.
- **SARIF şema doğrulaması:** üretilen rapor SARIF 2.1.0 şemasına karşı doğrulanır.
- **Ölçülebilir iddia** (Faz 3+): OWASP Benchmark ve Juliet test suite alt kümesi üzerinde
  precision/recall ölçülür ve CHANGELOG'a yazılır.

Altyapı: `vitest`, SaglitzDesign'daki kalıbın aynısı.

---

## 13. Faz planı

| Faz | İçerik | Çıktı |
|---|---|---|
| **0** | Repo iskeleti · `core` paketi · IR sözleşmesi · 15 kural uçtan uca · CLI + MCP kabukları · 2 Claude skill · rapor (JSON/SARIF/markdown) · bilgi tabanı çekirdeği · test altyapısı | Çalışan ilk sürüm |
| 1 | `engine` paketi: TS/JS ön ucu, IR üreticisi, sembol tablosu · derin web/backend kuralları · `remediation_plan` · `verify_fixes` · `deep_review_protocol` · `threat_model` · `remediation` ve `threat-modeling` skill'leri | Web tarafı tam derinlik |
| 2 | `apple` paketi: tree-sitter-swift ön ucu · plist/entitlements/xcodeproj okuyucuları · Apple kuralları · bilgi tabanı apple bölümü · `apple-app-hardening` skill'i | Apple tarafı tam derinlik |
| 3 | Taint/dataflow motoru — TS/JS · CFG · çağrı grafiği · sanitizer modeli | Anlamsal derinlik |
| 4 | Taint — Swift · tedarik zinciri (`check_dependencies`) · canlı hedef testi | Tam analiz kapsamı |
| 5 | macOS uygulaması (SwiftUI) · motor köprüsü kararı (§10.5) · görsel rapor, proje geçmişi, düzeltme akışı | Claude'suz kullanılabilir ürün |

Her faz kendi spec'ini ve implementasyon planını alır. Bu doküman Faz 0'ı bağlar; sonraki
fazlar için yalnızca yön belirtir.

---

## 14. Faz 0 spesifikasyonu

### 14.1 Teslim edilecekler

1. npm workspaces repo iskeleti; `@saglitz/security-core` ve `saglitzsecure` paketleri.
   (`engine` ve `apple` paketleri Faz 0'da oluşturulmaz.)
2. Bulgu veri modeli (§5), kural sistemi (§7), IR sözleşme tipleri (§4 — yalnızca tipler).
3. Keşif katmanı: proje tipi tespiti, dosya envanteri, `.gitignore` ve varsayılan dışlama
   listesi.
4. Aşağıdaki 15 kural, hepsi parser'sız, hepsi pozitif + negatif fixture'lı.
5. Rapor üretimi: JSON, SARIF 2.1.0, insan okunur markdown. Kapsama beyanı dahil.
6. CLI: `scan`, `explain`, `knowledge --freshness`. Çıkış kodları §9'daki gibi.
7. MCP sunucusu: `scan_project`, `explain_finding`, `security_guide`, `knowledge_freshness`.
8. Bilgi tabanı çekirdeği: 15 kuralın bağlandığı bölümler + loader + frontmatter doğrulayıcı.
9. İki Claude skill'i: `security-audit` ve `secure-by-default` (§10.4).
10. Test altyapısı ve §12'deki bütünlük testleri.

### 14.2 Faz 0 kural listesi

| # | `ruleId` | Kapsam | Önem |
|---|---|---|---|
| 1 | `secret/hardcoded-api-key` | shared | critical |
| 2 | `secret/private-key-file-in-repo` | shared | critical |
| 3 | `secret/env-file-not-ignored` | shared | critical |
| 4 | `secret/public-prefix-leak` (`NEXT_PUBLIC_`/`VITE_` altında sır adı deseni) | web | critical |
| 5 | `header/csp-missing` | web | high |
| 6 | `header/csp-unsafe-inline` | web | high |
| 7 | `header/hsts-missing` | web | medium |
| 8 | `header/x-content-type-options-missing` | web | low |
| 9 | `header/frame-ancestors-missing` | web | medium |
| 10 | `transport/http-url-in-source` | shared | medium |
| 11 | `config/cors-wildcard-with-credentials` | web | critical |
| 12 | `config/cookie-missing-secure-httponly-samesite` | web | high |
| 13 | `apple/ats-arbitrary-loads` (`NSAllowsArbitraryLoads`) | apple | high |
| 14 | `apple/missing-usage-description` (izin anahtarı var, açıklama yok) | apple | medium |
| 15 | `deps/lockfile-missing` | shared | medium |

Bu 15 kural bilinçli olarak hem web hem Apple tarafına dokunur: Faz 0 çıktısı her iki hedef
kitleye de ilk günden gerçek bir sonuç verir.

Kurallar 1–12 ve 15 için mevcut SaglitzDesign `security.ts` uygulaması başlangıç noktasıdır;
oradaki nitelik okuma (attribute reader) ve maskeleme mantığı `core`'a taşınır ve
genelleştirilir.

13–14 yeni yazılır. Bunlar `Info.plist` okumayı gerektirir; `core`'un yalnızca `zod`'a bağlı
kalması kısıtı (§14.3) gereği XML ayrıştırıcı bağımlılık olarak eklenmez. Bunun yerine
`core` içinde, XML plist'in bu iki kuralın ihtiyaç duyduğu alt kümesini okuyan dar kapsamlı
bir okuyucu yazılır: anahtar/değer çiftleri, iç içe sözlükler ve boolean/string değerler.
Okuyucu, ayrıştıramadığı bir plist için sessizce boş sonuç dönmez — dosyayı "atlandı"
listesine yazar (§9). İkili (binary) plist Faz 0'da desteklenmez ve bu da aynı listeye yazılır.

### 14.3 Kabul kriterleri

Faz 0, aşağıdakilerin tamamı doğru olduğunda biter:

- `npx saglitzsecure scan <dizin>` gerçek bir Next.js projesinde ve gerçek bir iOS
  projesinde çalışır, bulgu üretir ve kapsama beyanıyla biter.
- MCP sunucusu Claude Code'a bağlanır; `scan_project` sayfalanmış sonuç döner.
- 15 kuralın her biri için pozitif ve negatif fixture testi geçer.
- Bütünlük testleri geçer: her kuralın bilgi bölümü, CWE'si ve ASVS maddesi vardır.
- Üretilen SARIF, şema doğrulamasını geçer.
- `@saglitz/security-core` bağımlılıkları yalnızca `zod`'dur.
- Sır değeri içeren hiçbir çıktı maskesiz alıntı içermez (test ile zorlanır).
- Çıkış kodları: temiz → 0, eşik aşıldı → 1, araç hatası → 2.

### 14.4 Faz 0'da bilinçli olarak yapılmayanlar

IR üreticisi, TypeScript ön ucu, taint motoru, Swift/plist derin analizi, remediation
üretimi, canlı besleme, macOS uygulaması. Bunların hepsi sonraki fazlara aittir ve Faz 0'ın
sözleşmeleri onları engellemeyecek şekilde tasarlanmıştır.

---

## 15. Lisans ve yayın

SaglitzDesign kalıbının devamı: MIT, npm'de açık yayın, `server.json` ile MCP kayıt defteri
girişi, `CHANGELOG.md`, `RELEASING.md`, yayın öncesi preflight betiği.
