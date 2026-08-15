# saglitzsecure

Ayrıştırıcı (parser) gerektirmeyen, statik bir güvenlik tarayıcısı: web/backend kaynağı ve Apple
platform yapılandırması üzerinde çalışır, her bulguyu tarihli birincil kaynaklara bağlı bir bilgi
tabanına dayandırır. Hem komut satırından hem de bir MCP sunucusu olarak kullanılır.

## Kurulum ve kullanım

```bash
npx saglitzsecure scan .
npx saglitzsecure scan . --target apple --format sarif --fail-on high
npx saglitzsecure scan . --exclude 'tests/**' --exclude '*.fixture.ts'
npx saglitzsecure explain apple/ats-arbitrary-loads
npx saglitzsecure knowledge --freshness
```

## Dosyaları taramadan çıkarma

Varsayılan olarak hiçbir şey dışlanmaz — kendi test/fixture dizinleriniz dahil, her dosya taranır ve
raporlanır. Kapsamı daraltmak tamamen sizin tercihinizdir ve **asla sessiz değildir**: dışladığınız
her şey kapsama beyanında sayı ve desenle birlikte görünür. Tarama, dışlama desenleri kalan her
dosyayı yutarsa (veya proje zaten desteklenen türde hiçbir dosya içermiyorsa) `0` değil `2` çıkış
koduyla biter — "hiçbir şey denetlenmedi" bir başarı değildir.

İki yol vardır, ikisi de aynı `.gitignore` söz dizimini (yorumlar, `!` olumsuzlama, `/` dizin eki,
`*`/`**` joker karakterleri) kullanır ve birlikte kullanılabilir:

- **`.saglitzsecureignore`** — tarama kökünde, `.gitignore` gibi bir dosya. Depoya commit edilir,
  pull request'te gözden geçirilebilir, takımca paylaşılır.
- **`--exclude <desen>`** — tekrarlanabilir bir bayrak, tek seferlik kullanım için.

Kurallar sırayla, `.saglitzsecureignore` önce ve `--exclude` sonra uygulanır; git'in "son eşleşen
kural kazanır" kuralı gereği bu, **`--exclude` her zaman dosyayı geçersiz kılar** anlamına gelir.
Örneğin depodaki `.saglitzsecureignore`:

```
tests/**
```

her şeyi `tests/` altında dışlarken, tek seferlik bir çalıştırmada

```bash
npx saglitzsecure scan . --exclude '!tests/keep.ts'
```

yalnızca `tests/keep.ts`'i geri kapsama alır — dosyadaki geniş kural kalır, bayrak yalnızca o tek
dosya için üzerine yazar.

Bu, `.gitignore`'un sessiz davranışından kasıtlı olarak farklıdır: `.gitignore` deponuzdaki normal
dışlamalar için sessiz kalmaya devam eder, ama `.saglitzsecureignore`/`--exclude` ile dışladığınız
her dosya kapsama beyanında `Kullanıcı yapılandırmasıyla dışlanan dosya: N (desenler: ...)` satırıyla
raporlanır — dışlamanın kendisi, hangi bulguların gözden kaçtığı gibi kullanıcının bilmesi gereken
bir bilgidir.

## MCP yapılandırması

```bash
claude mcp add saglitzsecure -- npx -y --package=saglitzsecure saglitzsecure-mcp
```

Paket adı (`saglitzsecure`) ile MCP sunucusunun bin adı (`saglitzsecure-mcp`) farklı olduğu için
`npx`'e `--package` ile hangi paketin kurulacağı açıkça söylenir; `--package` olmadan bare
`npx -y saglitzsecure-mcp`, npm registry'sinde tam olarak o adı taşıyan (var olmayan) BAŞKA bir
paket arar ve başarısız olur.

Sunucu dört araç sunar:

| Araç | Ne yapar |
| --- | --- |
| `scan_project` | Bir proje dizinini tarar; bulguları önem sırasına göre sayfalanmış olarak, sayım, `scanId` ve kapsama beyanıyla döner. Sonraki sayfa aynı `scanId` ve dönen `cursor` ile istenir. İsteğe bağlı `exclude` dizisi (gitignore söz dizimi) taramadan bilinçli olarak çıkarılacak desenleri verir; dışlananlar sessiz değildir, dönen kapsama beyanındaki `excluded` alanında sayı ve desenlerle raporlanır. |
| `explain_finding` | Bir kural kimliğini, bağlı olduğu bilgi tabanı bölümünden açıklar: istismar senaryosu, doğru yapılandırma, tarihli kaynaklar. Bilinmeyen bir kural için hata fırlatır. |
| `security_guide` | Bir güvenlik konusunda tarihli, birincil kaynaklı rehber döner. Konu bilgi tabanında yoksa tavsiye üretmez, kapsanmadığını ve mevcut başlıkları söyler. |
| `knowledge_freshness` | Bilgi tabanının her bölümünün son güncelleme tarihini ve yaşını listeler. |

## Çıkış kodları

| Kod | Anlamı |
| --- | --- |
| `0` | Tarama tamamlandı, `--fail-on` eşiğini aşan bulgu yok. |
| `1` | Tarama tamamlandı, en az bir bulgu eşiği aştı. |
| `2` | Araç hatası (geçersiz argüman, okunamayan dizin, vb.) — "temiz" ile karıştırılmamalıdır. |

## Kapsam beyanı

Bu sürüm (Faz 0) şunları kapsar: parser gerektirmeyen 15 kural, web/backend kaynağı (güvenlik
header'ları, çerez bayrakları, CORS, gömülü sırlar, HTTP adresleri, kilit dosyası) ve Apple platform
yapılandırması (`Info.plist` üzerinden App Transport Security ve izin gerekçeleri).

Bu sürüm **şunları kapsamaz**:

- **Veri akışı (taint) analizi** — girdiden tehlikeli bir hedefe uzanan zincirler değerlendirilmez.
- **Bağımlılık CVE eşleştirmesi** — bir kilit dosyasının varlığı denetlenir, içindeki paketlerin
  bilinen açıkları taranmaz.
- **Canlı hedef testi** — hiçbir ağ isteği yapılmaz; yalnızca depodaki dosyalar metin olarak okunur.
- **Python, Go, Ruby, PHP, Java gibi diğer diller** — yalnızca kapsama beyanındaki uzantı listesi
  okunur; bu dillerdeki bir proje bulgu üretmeden `0` çıkış koduyla biter, ama bu "temiz" anlamına
  gelmez — hiçbir kaynak dosya incelenmemiştir.

Bulgular test ve fixture dosyalarını da kapsar: bu sürüm kasıtlı olarak güvensiz bir örnek ile
gerçek bir açığı ayırt edemez. CI eşiklerinizi buna göre belirleyin.

## Lisans

MIT — bkz. [`LICENSE`](./LICENSE).
