---
id: doctrine/supply-chain
title: Bağımlılık ve tedarik zinciri
updated: 2026-08-15
confidence: stable
sources:
  - title: "GitHub Advisory Database — GHSA-pjwm-rvh2-c87w: Embedded malware in ua-parser-js"
    url: https://github.com/advisories/GHSA-pjwm-rvh2-c87w
    checked: 2026-08-15
  - title: "ua-parser-js #536 — Security issue: compromised npm packages of ua-parser-js (0.7.29, 0.8.0, 1.0.0)"
    url: https://github.com/faisalman/ua-parser-js/issues/536
    checked: 2026-08-15
  - title: "NIST SP 800-218 — Secure Software Development Framework (SSDF) v1.1, PW.4 (yeniden kullanılan yazılımın doğrulanması)"
    url: https://csrc.nist.gov/pubs/sp/800/218/final
    checked: 2026-08-14
  - title: "SLSA — Supply-chain Levels for Software Artifacts, spesifikasyon v1.2"
    url: https://slsa.dev/spec/v1.2/about
    checked: 2026-08-14
  - title: "OpenSSF Scorecard — açık kaynak projeler için güvenlik sağlığı ölçütleri"
    url: https://github.com/ossf/scorecard
    checked: 2026-08-14
  - title: "CWE-1104: Use of Unmaintained Third Party Components"
    url: https://cwe.mitre.org/data/definitions/1104.html
    checked: 2026-08-14
---

## Kısa cevap

Kilit dosyası (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`) depoya girer ve orada kalır; CI kurulumu kilit dosyasına sadık yapar (`npm ci`, `pnpm install --frozen-lockfile`). Yeni bir bağımlılık eklemek bir güven kararıdır: paketin bakım durumu, yayıncısı ve indirdiği alt bağımlılıklar eklemeden önce bakılır. `postinstall` gibi kurulum betikleri, makinenizde çalışan yabancı koddur — bir yürütme yüzeyidir.

## Neden önemli

Kilit dosyası olmayan bir projede `package.json` içindeki `"lodash": "^4.17.20"` ifadesi bir sürüm değil, bir **aralıktır**. Bu, aynı deponun farklı zamanlarda farklı kod kurması demektir ve iki ayrı soruna yol açar.

Somut senaryo — kilit dosyası olmayan bir ekip:

1. Geliştirici makinesinde `npm install` çalışır, `lodash@4.17.20` kurulur, testler geçer, iş biter.
2. Üç hafta sonra CI aynı komutu çalıştırır. Bu arada `4.17.21` yayınlanmıştır ve aralığa uyduğu için o kurulur. Kimse bunu istemedi, kimse fark etmedi.
3. Asıl tehlike burada: aralığa uyan yeni sürüm zararlıysa, CI'da ve üretim derlemesinde otomatik olarak kurulur. Bunun iki ayrı yolu vardır ve npm ekosisteminde ikisi de yaşanmıştır:
   - **Doğrudan bağımlılığın kendisi ele geçirilir.** Ekim 2021'de `ua-parser-js` bakımcısının npm hesabı ele geçirildi ve paketin **kendi adı altında** zararlı `0.7.29`, `0.8.0` ve `1.0.0` sürümleri yayınlandı; bu sürümler bir kripto madencisi ve bir kimlik bilgisi hırsızı taşıyordu. Paket bakımsız da değildi, adı bilinmeyen de: haftada milyonlarca kez indirilen, tanınmış bir bağımlılıktı. `"^0.7.28"` yazan her proje, hiçbir şey yapmadan `0.7.29`'u aldı.
   - **Ağacın derinlerindeki bir alt bağımlılık ele geçirilir.** 2018'de `event-stream` olayında zararlı kod doğrudan eklediğiniz pakette değil, ona `3.3.6` sürümüyle birlikte eklenen `flatmap-stream` alt bağımlılığında duruyordu — adını kimsenin bilmediği bir pakette.

   Bu ikisi farklı savunma ister ve bu yüzden ayırt edilmeleri gerekir. Alt bağımlılık durumunda inceleyecek bir ad bile yoktur; çare bağımlılık ağacını daraltmak ve gördüğünüz yüzeyi küçültmektir. Hesap ele geçirme durumundaysa **güvendiğiniz paketin yayıncısı** düşmüştür: "tanınmış ve bakımlı paket seç" ölçütü burada hiçbir şey vermez, çünkü paket gerçekten tanınmış ve bakımlıydı — düşen şey paketin kalitesi değil, kimlik doğrulamasıydı. Kilit dosyası ikisini de aynı yerden keser: yeni sürüm, siz kararı verene kadar hiçbir makineye inmez.
4. Kod, kurulum sırasında `postinstall` betiğiyle çalışır. Yani `npm test` bile çalıştırmadan, sadece kurulum yaparak ortam değişkenlerinizi — CI sırlarınızı, npm token'ınızı, bulut kimlik bilgilerinizi — dışarı gönderebilir.

Kilit dosyası bu zincirin **üçüncü adımını** kırar: yayınlanan yeni sürüm, siz kilit dosyasını bilinçli olarak güncelleyene kadar hiçbir makineye kurulmaz. Böylece güncelleme bir kaza olmaktan çıkıp bir karara dönüşür — ve bir karar incelenebilir, geri alınabilir, tarihlenebilir.

İkinci mesele bakımsızlıktır (CWE-1104): iki yıldır commit almayan, tek bakımcılı, açık güvenlik sorunu raporları cevapsız duran bir paket, bugün zararlı olmasa bile yarın yama alamayacak bir pakettir. Bir açık bulunduğunda düzeltmeyi yazacak kimse yoktur.

## Doğru yapılandırma

Kilit dosyası asla yok sayılmaz — `.gitignore` içinde bu satırlar **bulunmamalıdır**:

```gitignore
# YANLIŞ — bu satırlar kilit dosyasını devre dışı bırakır
# package-lock.json
# pnpm-lock.yaml
```

CI, kilit dosyasına sadık kurulum yapar. `npm install` kilit dosyasını **değiştirebilir**; `npm ci` değiştiremez, uyuşmazlık varsa hata verir:

```yaml
# .github/workflows/ci.yml
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
          cache: 'npm'
      - run: npm ci            # `npm install` DEĞİL: kilit dosyası tek doğrudur
      - run: npm audit --audit-level=high
      - run: npm test
```

pnpm ve yarn karşılıkları:

```bash
pnpm install --frozen-lockfile
yarn install --immutable
```

Kurulum betiklerini kapatmak, tedarik zinciri saldırılarının en yaygın yürütme yolunu kapatır:

```
# .npmrc
ignore-scripts=true
```

Bu ayar bazı paketleri (native derleme gerektirenler) bozar; o paketler için betiği bilinçli ve tek tek çalıştırın:

```bash
npm rebuild better-sqlite3
```

Yeni bir bağımlılık eklemeden önce üç dakikalık bir kontrol:

```bash
npm view <paket> maintainers time.modified dist.tarball
npm view <paket> dependencies      # taşıdığı alt bağımlılık yüzeyi
npx @socketsecurity/cli info <paket> || true
```

## Sık yapılan hatalar

- **Kilit dosyasını "çakışma çıkarıyor" diye `.gitignore`'a eklemek.** Çakışma çözülebilir bir sorundur (`npm install` ile yeniden üretilir); kilit dosyasız derleme ise tekrarlanabilir olmayan bir derlemedir.
- **CI'da `npm install` kullanmak.** Bu komut kilit dosyasını sessizce güncelleyebilir ve tam da önlemeye çalıştığınız sürüm sürprizini geri getirir.
- **Kütüphane deposunda kilit dosyasının davranışını yanlış anlamak.** Yayınlanan bir kütüphanenin kilit dosyası tüketicileri bağlamaz (npm paketlerinde `package-lock.json` yayınlanmaz), ama kütüphanenin **kendi CI'ını** bağlar ve orada değerlidir.
- **`npm audit` çıktısını kilit dosyasının yerine koymak.** `audit` bilinen açıkları listeler; kilit dosyası ise bilinmeyen değişikliği engeller. Farklı işler yaparlar.
- **Bağımlılığı sürüm sabitleyip (`"4.17.21"`) kilit dosyasız bırakmak.** Doğrudan bağımlılığı sabitlemek alt bağımlılıkları sabitlemez; asıl risk yüzeyi olan geçişli ağaç yine serbesttir.
- **Yazım hatası (typosquatting) risklerini yok saymak.** `crossenv`, `lodahs`, `reakt` gibi isimler gerçek paketlere bir harf uzaklıktadır ve tam olarak bu yüzden yayınlanmışlardır. Paket adı elle yazıldığında bir kez daha okunmalıdır.

## Sınırlar

**Kilit dosyası bilinen bir açığa karşı koruma sağlamaz.** Yaptığı tek şey sürüm sürprizini önlemektir: bağımlılık ağacını dondurur. Eğer donmuş sürümde zaten bir güvenlik açığı varsa, kilit dosyası o açığı sadakatle korur ve her makinede aynen yeniden kurar. Bu iki yetenek — *tekrarlanabilirlik* ve *açık tespiti* — birbirinin yerine geçmez; ikincisi bir güvenlik açığı veritabanıyla (OSV, GitHub Advisory Database) eşleştirme gerektirir ve **bu sürümde mevcut değildir**. SaglitzSecure Faz 0, kilit dosyasının varlığını görür; içindeki sürümlerin CVE durumunu görmez. Bir projenin bu kuraldan temiz geçmesi, bağımlılıklarının güvenli olduğu anlamına gelmez.

İkinci sınır ekosisteme dairdir: burada anlatılan kilit dosyası mantığı npm/Node ekosistemine göre yazılmıştır. Swift Package Manager'da `Package.resolved`, Ruby'de `Gemfile.lock`, Python'da `poetry.lock` veya `uv.lock` benzer rol oynar, ama uygulama davranışları farklıdır — örneğin bazı ekosistemlerde kilit dosyası uygulama depolarında beklenirken kütüphane depolarında beklenmez ve orada eksikliği bir bulgu değildir.

Üçüncü sınır: kilit dosyası, kaynak koddan derlenen bir yapının **kaynağını** doğrulamaz. Kayıt defterinden (registry) inen tarball'ın gerçekten o depodaki koddan üretildiğini garanti eden şey provenans/attestation'dır (SLSA'nın konusu), kilit dosyasındaki bütünlük özeti değil — özet, indirilen dosyanın değişmediğini söyler, o dosyanın en başta doğru dosya olduğunu değil.

## Kaynaklar

- **NIST SP 800-218 — Secure Software Development Framework (SSDF) v1.1, PW.4** (Şubat 2022) — yeniden kullanılan yazılım bileşenlerinin doğrulanması ve bağımlılıkların güvenliğinin sürdürülmesi. <https://csrc.nist.gov/pubs/sp/800/218/final> (kontrol: 2026-08-14)
- **SLSA — Supply-chain Levels for Software Artifacts, spesifikasyon v1.2** — derleme provenansı ve tedarik zinciri bütünlüğü seviyeleri. <https://slsa.dev/spec/v1.2/about> (kontrol: 2026-08-14)
- **OpenSSF Scorecard** — bir bağımlılığın bakım durumunu ve güvenlik uygulamalarını ölçen otomatik kontroller. <https://github.com/ossf/scorecard> (kontrol: 2026-08-14)
- **CWE-1104: Use of Unmaintained Third Party Components** — bakımı yapılmayan üçüncü taraf bileşen zayıflığının kanonik tanımı. <https://cwe.mitre.org/data/definitions/1104.html> (kontrol: 2026-08-14)
- **GitHub Advisory Database — GHSA-pjwm-rvh2-c87w, "Embedded malware in ua-parser-js"** (CVE-2021-4229) — zararlı kodun `ua-parser-js` paketinin **kendi** `0.7.29`, `0.8.0` ve `1.0.0` sürümlerinde yayınlandığını ve yamalı sürümlerin `0.7.30`, `0.8.1`, `1.0.1` olduğunu belirtir. <https://github.com/advisories/GHSA-pjwm-rvh2-c87w> (kontrol: 2026-08-15)
- **ua-parser-js #536 — "Security issue: compromised npm packages of ua-parser-js (0.7.29, 0.8.0, 1.0.0)"** (22 Ekim 2021) — bakımcının kendi olay kaydı: npm hesabının ele geçirildiğini ve zararlı sürümlerin o hesaptan yayınlandığını birinci ağızdan anlatır; mekanizmanın hesap ele geçirme olduğunun birincil kanıtıdır. <https://github.com/faisalman/ua-parser-js/issues/536> (kontrol: 2026-08-15)
