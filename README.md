# SaglitzSecure

Ayrıştırıcı (parser) gerektirmeyen, statik bir güvenlik tarayıcısı: web/backend
kaynak kodu ve Apple platform yapılandırması (`Info.plist`) üzerinde çalışır,
her bulguyu dosya + satır kanıtına ve tarihli, birincil kaynaklı bir bilgi
tabanına bağlar. Hem komut satırından hem de bir MCP sunucusu olarak kullanılır
— Claude'a bağlanıp "şu projenin güvenlik analizini yap" diyebilir, ya da
CI/CD hattında bir kapı bekçisi olarak çalıştırabilirsiniz.

Ayırt edici iddia: **kaynağı olmayan tavsiye üretilmez.** Bir konu bilgi
tabanında yoksa araç susar ve en yakın kapsanan konuları listeler; makul
görünen ama uydurma bir tavsiye, hiç tavsiye vermemekten kesinlikle daha
kötüdür.

## Hangi paket?

Bu bir workspace deposudur, iki paket barındırır:

| İstediğiniz | Paket |
| --- | --- |
| Bir projeyi CLI'dan ya da MCP üzerinden taramak | [`saglitzsecure`](./packages/saglitzsecure) |
| Kural motorunu, bulgu modelini veya rapor üreticilerini kendi aracınıza gömmek | [`@saglitz/security-core`](./packages/core) |

Çoğu okuyucu birincisini ister. `core`, `saglitzsecure`'un altında çalışan
bağımsız bir kütüphanedir (tek çalışma zamanı bağımlılığı `zod`) ve
`saglitzdesign-mcp` tarafından da gömülür — kural tek yerde yaşasın diye.

## Kurulum ve kullanım

### CLI

```bash
npx saglitzsecure scan .
npx saglitzsecure scan . --target apple --format sarif --fail-on high
npx saglitzsecure explain apple/ats-arbitrary-loads
npx saglitzsecure knowledge --freshness
```

Çıkış kodları: `0` eşiğin altında · `1` eşik aşıldı · `2` araç hatası
(geçersiz argüman, okunamayan dizin, hiçbir şey denetlenmedi). "Tarayıcı
çöktü" ile "kod temiz" asla aynı sinyali vermez.

### MCP

```bash
claude mcp add saglitzsecure -- npx -y --package=saglitzsecure saglitzsecure-mcp
```

Paket adı (`saglitzsecure`) ile MCP sunucusunun bin adı (`saglitzsecure-mcp`)
farklı olduğu için `npx`'e `--package` ile hangi paketin kurulacağı açıkça
söylenir; `--package` olmadan bare `npx -y saglitzsecure-mcp`, npm
registry'sinde tam olarak o adı taşıyan (var olmayan) BAŞKA bir paket arar ve
başarısız olur. Sunucu sekiz araç sunar: `scan_project`, `explain_finding`,
`security_guide`, `knowledge_freshness`, ve bir düzeltme döngüsü kuran
`remediation_plan`, `verify_fixes`, `threat_model`, `deep_review_protocol`
— ayrıntı ve döngünün nasıl kullanıldığı için
[`packages/saglitzsecure/README.md`](./packages/saglitzsecure/README.md).

## Bu sürüm (Faz 0) ne yapmaz

Bu, "temiz" çıkan bir taramanın ne anlama GELMEDİĞİni bilerek okumanız için
var — bir güvenlik aracının en tehlikeli hata modu çökmek değil, bakmadığı
yeri bakmış gibi göstermektir:

- **Veri akışı (taint) analizi yok.** Girdiden tehlikeli bir hedefe uzanan
  zincirler değerlendirilmez; kurallar tek dosya/tek desen düzeyinde çalışır.
- **Bağımlılık CVE eşleştirmesi yok.** Bir kilit dosyasının (`package-lock.json`
  vb.) VAR OLUP OLMADIĞI denetlenir, içindeki paketlerin bilinen açıkları
  taranmaz.
- **Canlı hedef testi yok.** Araç hiçbir ağ isteği yapmaz; yalnızca depodaki
  dosyaları metin olarak okur. Bir CDN veya ters vekil sunucunun eklediği
  güvenlik header'ları görülemez — `header/*` bulguları yalnızca depodaki
  yapılandırmayı yansıtır.
- **Yalnızca keşif katmanının tanıdığı dosya türleri taranır.** Web/backend
  kaynağı (belirli uzantılar) ve Apple platform yapılandırması
  (`Info.plist`) okunur; Python, Go, Ruby, PHP, Java gibi diğer dillerdeki
  kaynaklar bu sürümde HİÇ taranmaz. Kurallar dil bağımsızdır ama keşif
  katmanı bunları hiçbir zaman kurallara ulaştırmaz — **bir projede bulgu
  çıkmaması, o projenin desteklenmeyen bir dilde yazıldığı durumda "temiz"
  anlamına gelmez.**

Bulgular test ve fixture dosyalarını da kapsar: bu sürüm kasıtlı olarak
güvensiz bir örnek ile gerçek bir açığı ayırt edemez. CI eşiklerinizi
(`--fail-on`) buna göre belirleyin, ya da kapsamı `.saglitzsecureignore`
ile daraltın.

Her rapor bir **kapsama beyanıyla** biter: neye bakıldı, neye bakılamadı,
hangi varsayımla. Bu beyan araçtan ayrı bir belge değil, her taramanın
zorunlu bir parçasıdır.

### Taramadan dosya çıkarma

Varsayılan olarak hiçbir şey dışlanmaz — kendi test/fixture dizinleriniz
dahil, her dosya taranır. Kapsamı daraltmak tercihinizdir ve asla sessiz
değildir: dışladığınız her şey kapsama beyanında sayı ve desenle görünür.

- **`.saglitzsecureignore`** — tarama kökünde, `.gitignore` söz dizimiyle
  (yorumlar, `!` olumsuzlama, `/` dizin eki, joker karakterler) bir dosya.
  Depoya commit edilir, takımca paylaşılır.
- **`--exclude <desen>`** — tekrarlanabilir bir CLI bayrağı, tek seferlik
  kullanım için; `.saglitzsecureignore`'daki bir kuralı üzerine yazabilir.

Ayrıntı ve örnekler için [`packages/saglitzsecure/README.md`](./packages/saglitzsecure/README.md#dosyaları-taramadan-çıkarma).

## Depo yapısı

```
packages/
  core/          @saglitz/security-core — kural motoru, bulgu modeli, rapor üreticileri
  saglitzsecure/ saglitzsecure — CLI (dist/cli.js) + MCP sunucusu (dist/mcp.js)
knowledge/       11 bölümlük, tarihli ve birincil kaynaklı bilgi tabanı
skills/          Claude skill'leri (security-audit, secure-by-default, threat-modeling, remediation)
```

## Yayınlama

Bu depodan yayın yapıyorsanız `RELEASING.md`'ye bakın — iki paketin
yayınlanma sırası (`core` önce) ve neden önemli olduğu orada.

## Lisans

MIT — bkz. [`LICENSE`](./LICENSE).
