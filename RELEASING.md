# Yayınlama

Bir SaglitzSecure sürümü üç yerde durur, üçü de aynı fikirde olmalı:

| Nerede | Ne | Kaymanın bedeli |
| --- | --- | --- |
| **npm — `@saglitz/security-core`** | `saglitzsecure`'un çalışma zamanı bağımlılığı | önce bu yayınlanmazsa `saglitzsecure` kurulumu kırılır ya da eski bir sürümü sessizce çeker |
| **npm — `saglitzsecure`** | kullanıcının kurduğu paket (CLI + MCP sunucusu) | kullanıcı eski kodu alır |
| **MCP Registry** | istemcilerin bizi bulduğu kayıt | kart, kimsenin kuramayacağı bir sürümü tarif eder |

SaglitzDesign'dan farkı: orada tek paket var ve `npm version` tek komutla
her şeyi senkronlar. Burada **iki** paket var ve aralarında npm'in
kendiliğinden fark edemeyeceği bir sıralama var — `saglitzsecure`,
`@saglitz/security-core`'u bir aralıkla değil **tam sürümle** bağımlılık
olarak taşır (`packages/saglitzsecure/package.json` →
`dependencies["@saglitz/security-core"]`). `core` yayınlanmadan
`saglitzsecure` yayınlanırsa iki şeyden biri olur: kurulum hatası (o tam
sürüm registry'de yok) ya da — sürümler kayarsa — YANLIŞ ama VAR OLAN bir
sürümün sessizce kurulması. İkisi de yayından SONRA fark edilir, çünkü npm
ve MCP Registry bir sürümü asla yeniden yayınlamaya izin vermez.

Bu depoda henüz tek bir komutla iki bağımsız npm paketini birden
yayınlayan bir otomasyon (SaglitzDesign'daki `npm version` + tag push +
GitHub Actions zinciri) yok — repo henüz bir GitHub uzak sunucusuna
bağlı değil ve ilk sürüm elle, sahibinin makinesinden yayınlanıyor. Bu
dosya SaglitzDesign'ın üç kapısını (build+test, paketleyip kurarak
doğrulama, sürüm tutarlılığı) korur, ama tetikleyici bir `npm version`
komutu değil, aşağıdaki elle izlenen sıradır. `scripts/preflight-release.mjs`
sıralamayı ve tutarlılığı KENDİSİ zorunlu kılar, yani bu sıra yanlış
uygulansa bile yayın öncesi kapıda yakalanır.

## Sıra

### 1. Sürümü yükselt

Üç dosyada, elle:

1. `packages/core/package.json` → `"version"`.
2. `packages/saglitzsecure/package.json` → `"version"` VE
   `dependencies["@saglitz/security-core"]` — ikisi de aynı yeni sürüme,
   ikinci alan tam sürüm olarak (`^`/`~` YOK).
3. `server.json` → kök `"version"` VE `packages[0].version` (npm paket
   girdisi).

`CHANGELOG.md`'ye yeni sürüm için bir bölüm ekle — ne değişti, kısaca.

### 2. Preflight'ı elle çalıştır

```bash
node scripts/preflight-release.mjs
```

Şunları doğrular: çalışma ağacı temiz mi, `tsc --build` ve `npx vitest run`
yeşil mi, iki paketin sürümü birbiriyle ve bağımlılık pininin core'un
sürümüyle eşleşiyor mu, `@saglitz/security-core`'un tek çalışma zamanı
bağımlılığının hâlâ yalnızca `zod` olduğu, her paketin `files` dizisindeki
her yolun (saglitzsecure için `knowledge`/`skills` kökten kopyalanacağı için
kökteki kaynağın) var olduğu, `knowledge/`'ın on bir bölüm ve `skills/`'in dört
skill taşıdığı, `server.json`'ın sürümünün eşleştiği. Herhangi biri
tutarsızsa çıkış kodu sıfır değildir ve hiçbir şey yayınlanmaz — bunu elle
çalıştırmak, `npm publish` adımına gelmeden önce aynı denetimi tekrar
görmek demektir (ikisi de zaten `prepublishOnly` ile bağlı, bkz. §3).

Sonuç temizse commit et:

```bash
git add packages/core/package.json packages/saglitzsecure/package.json server.json CHANGELOG.md
git commit -m "release: vX.Y.Z"
```

### 3. Bilgi tabanını tazele (gerekirse)

Sürüm bir yayına gidiyorsa, bilgi tabanının o anki hâli de gidiyor demektir.
`scripts/refresh-knowledge.md`'deki kontrol listesini çalıştır — özellikle
`confidence: volatile` işaretli bölümler 90 günü aştıysa
(`npx saglitzsecure knowledge --freshness` bunu söyler). Değişiklik varsa
adım 1-2'yi tekrar et.

### 4. Önce `core`'u yayınla

```bash
cd packages/core
npm publish
```

`prepublishOnly` betiği (`node ../../scripts/preflight-release.mjs`) yine
çalışır — cwd farklı olsa da yol çözümü betiğin kendi konumuna göre
yapıldığından kök doğru bulunur. `@saglitz/security-core` scoped bir paket
olduğu için `package.json`'daki `publishConfig.access: "public"` bunun
özel değil herkese açık yayınlanmasını sağlar; ayrıca elle `--access public`
vermeye gerek yoktur.

**Bu adım tamamlanmadan 5'e geçme.** `saglitzsecure`'un kurulumu, tam olarak
bu sürümün registry'de var olmasına bağlıdır.

Yayının göründüğünü doğrula (registry'nin tutarlı görünüm sağlaması birkaç
saniye sürebilir):

```bash
npm view @saglitz/security-core version
```

### 5. Sonra `saglitzsecure`'u yayınla

```bash
cd packages/saglitzsecure
npm publish
```

`prepublishOnly` yine tam preflight'ı çalıştırır. Ayrıca npm'in kendi
yaşam döngüsü `prepack`'i tetikler: `knowledge/` ve `skills/`'i kökten
paketin içine kopyalar (bkz. `package.json`), tarbal oluşturulduktan sonra
`postpack` bu kopyaları siler — depo `knowledge/`/`skills/` altında hiçbir
zaman iki kopya taşımaz (`.gitignore`, `packages/saglitzsecure/knowledge/`
ve `packages/saglitzsecure/skills/`'i bilerek dışlar).

### 6. MCP Registry'ye yayınla

Bu adım npm'den SONRA gelir çünkü registry, girdiyi doğrularken npm paketinin
gerçekten var olduğunu ve `mcpName`'in eşleştiğini kontrol eder.

Bir kerelik kurulum (ilk yayından önce, bu makinede):

```bash
npm install -g @modelcontextprotocol/registry-cli  # ya da mcp-publisher'ı ikili olarak indir
mcp-publisher login github     # GitHub OAuth cihaz akışı — interaktif, bu makineye özel
```

Her yayında:

```bash
mcp-publisher publish
```

`server.json`'ın kökte durması ve `version`/`packages[0].version`'ın
`saglitzsecure`'un az önce yayınlanan sürümüyle eşleşmesi yeterlidir —
adım 1'de zaten senkron edildi, adım 2'de zaten doğrulandı.

*(SaglitzDesign'ın GitHub Actions üzerinden OIDC ile — depoda hiçbir kalıcı
kimlik bilgisi tutmadan — otomatik yayınlaması bu depoda henüz kurulmadı;
repo henüz bir uzak sunucuya bağlı değil ve "sahibi kendi elleriyle
yayınlıyor" aşamasında. İleride bir GitHub deposu bağlanırsa, SaglitzDesign'ın
`.github/workflows/release.yml`'i ile `mcp-publisher login github-oidc`'e
geçmek doğrudan uygulanabilir bir sonraki adımdır.)*

### 7. Yayınlanan paketi doğrula

Depodan bağımsız bir dizinde, gerçek kullanıcının yapacağı şeyi yap:

```bash
mkdir -p /tmp/saglitzsecure-smoke && cd /tmp/saglitzsecure-smoke
npx saglitzsecure@latest scan .
```

Beklenen: araç çalışır, bir kapsama beyanıyla biter (bu dizin muhtemelen
desteklenen hiçbir dosya türünü taşımadığı için `2` çıkış koduyla ve
"hiçbir şey denetlenmedi" mesajıyla bitmesi de GEÇERLİ bir sonuçtur — spec
§9'un istediği tam olarak budur: "tarayıcı çöktü" ile "kod temiz" asla aynı
sinyali vermemeli). Gerçek bir dosya ağacına karşı denemek için depodaki
herhangi bir projeyi (ya da SaglitzSecure'un kendisini) hedef göster:

```bash
npx saglitzsecure@latest scan /path/to/some/real/project
```

MCP tarafını doğrulamak için:

```bash
claude mcp add saglitzsecure -- npx -y --package=saglitzsecure saglitzsecure-mcp
```

(Paket adı `saglitzsecure`, MCP bin'i `saglitzsecure-mcp` — ikisi farklı
olduğu için `npx`'e `--package` ile paket açıkça söylenir; bare
`npx -y saglitzsecure-mcp`, npm registry'sinde tam olarak o adı taşıyan
BAŞKA bir paket arar ve bulamaz. Bkz. kök `README.md`.)

### 8. Git'i etiketle

```bash
git tag vX.Y.Z
git push && git push --tags   # uzak sunucu bağlandığında
```

## `npm audit` kararı

İlk yayın hazırlığında tam `npm audit` 5 açık bildirdi (1 critical, 1 high,
3 moderate), hepsi tek bir zincirden: dev bağımlılığı `vitest` →
`vite`/`vite-node`/`@vitest/mocker` → `esbuild`. Tek düzeltme
`vitest@4.1.10`'a majör bir sürüm atlaması (`npm audit fix --force`); bu
atlama olmadan hiçbiri kapanmıyor.

Bu açıklar test araç zincirine hapsolmuş durumda. Yayınlanan paketleri
kuran kullanıcı ne `vitest`'i ne de onun altındaki ağacı kurar — bu yüzden
`npm audit --omit=dev`, yani kullanıcının GERÇEKTEN aldığı şeyi tarif eden
sayı, düzeltmeden ÖNCE de sonra da sıfırdı. İstismar yolu `vitest --ui`'dir;
bu depoda hiçbir betik bunu çağırmaz. İlk yayından hemen önce `vitest@4`'e
geçmek, kullanıcıya hiçbir kazanç sağlamadan 329 geçen testi riske atardı,
bu yüzden ayrı bir işe ertelendi.

**`npm audit --omit=dev`'in sıfır dönmesi bir yayın kapısıdır; tam `npm
audit` sayısı değildir.** `scripts/preflight-release.mjs` bunu zorunlu kılar
— tam ağaçtaki açıklar yalnızca bilgilendirme amaçlıdır, yayını durdurmaz.

## Bir şey ters giderse

Yayınlanmış bir npm sürümü değiştirilemez, yalnızca `npm deprecate` ile
işaretlenip bir sonraki patch ile geçersiz kılınabilir. MCP Registry için de
aynısı geçerli. Kapıların (adım 2) yayından ÖNCE çalışması ve sıranın —
`core`, sonra `saglitzsecure`, sonra registry — asla tersine çevrilmemesi bu
yüzden: yayın, olması gereken bir şey değil, karar verilerek yapılan bir
şeydir.
