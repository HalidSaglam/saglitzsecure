# SaglitzSecure skill'leri

MCP araç açıklaması Claude'a *ne çağırabileceğini* söyler; skill *ne zaman, hangi sırayla* ve
sonuçla *ne yapmasının yasak olduğunu* söyler. Bu dizindeki her skill bir `SKILL.md`
dosyasıdır ve içindeki her araç adı, kural kimliği ve bilgi bölümü kimliği
`packages/saglitzsecure/tests/skills.test.ts` tarafından doğrulanır: var olmayan bir yeteneğe
yönlendiren skill, hiç skill olmamasından kötüdür.

## Faz 0'da yayınlananlar

| Skill | Ne zaman devreye girer |
|---|---|
| `security-audit` | Kullanıcı yazılmış bir projenin güvenlik analizini, denetimini ya da "güvenli mi" sorusunun cevabını istediğinde. Tarar, önce kapsama beyanını okur, bulguları güven düzeyine sadık kalarak kanıtla sunar, neye bakılmadığını söyleyerek bitirir. |
| `secure-by-default` | Kullanıcı kodu **yazmadan önce**: oturum akışı, API uç noktası, dosya yükleme, çerez, Keychain, dış servis çağrısı. Konuyu bilgi tabanına bağlar, kapsanmayan konuda uydurmaz, yazılan kodu taramayla doğrular. |

Ayrım nettir: `security-audit` var olanı denetler, `secure-by-default` yazılacak olanı
biçimlendirir. Bir istek ikisine birden benziyorsa sıra önce `secure-by-default` (karar),
sonra `security-audit` (doğrulama) şeklindedir.

## Sonraki fazlarda gelecekler

| Skill | Faz | Neyi getirir |
|---|---|---|
| `remediation` | Faz 1 | Bulguyu düzeltmeyi öneriden yürütmeye taşır: değişikliği uygular ve yeniden taramayla kapandığını kanıtlar. |
| `threat-modeling` | Faz 1 | Kod öncesi tehdit modeli: varlıklar, güven sınırları, saldırgan yetenekleri. |
| `apple-app-hardening` | Faz 2 | iOS/macOS uygulamalarına özgü sertleştirme: hak (entitlement) yüzeyi, Keychain sınıfları, dağıtım yapılandırması. |

Bu üçü bu depoda **yoktur** ve Faz 0'da yazılmaz; kendi spec'leri ve planlarıyla gelirler.
Faz 0 testi `skills/` altında tam olarak iki dizin bulunmasını şart koşar, yani buraya
erkenden eklenen bir taslak testi kırar.
