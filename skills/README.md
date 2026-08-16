# SaglitzSecure skill'leri

MCP araç açıklaması Claude'a *ne çağırabileceğini* söyler; skill *ne zaman, hangi sırayla* ve
sonuçla *ne yapmasının yasak olduğunu* söyler. Bu dizindeki her skill bir `SKILL.md`
dosyasıdır ve içindeki her araç adı, kural kimliği ve bilgi bölümü kimliği
`packages/saglitzsecure/tests/skills.test.ts` tarafından doğrulanır: var olmayan bir yeteneğe
yönlendiren skill, hiç skill olmamasından kötüdür.

## Faz 0 + Faz 1a'da yayınlananlar

| Skill | Ne zaman devreye girer |
|---|---|
| `threat-modeling` | Yeni bir projeye başlarken, bir mimari kararı vermeden önce, ya da "bu sistem yeterince güvenli mi" sorusu sorulduğunda. Kod okumaz; varlıkları, güven sınırlarını, saldırgan modelini ve hedeflenecek ASVS seviyesi için kullanıcıya sorulacak soruyu çıkarır. |
| `secure-by-default` | Kullanıcı kodu **yazmadan önce**: oturum akışı, API uç noktası, dosya yükleme, çerez, Keychain, dış servis çağrısı. Konuyu bilgi tabanına bağlar, kapsanmayan konuda uydurmaz, yazılan kodu taramayla doğrular. |
| `security-audit` | Kullanıcı yazılmış bir projenin güvenlik analizini, denetimini ya da "güvenli mi" sorusunun cevabını istediğinde. Tarar, önce kapsama beyanını okur, bulguları güven düzeyine sadık kalarak kanıtla sunar, neye bakılmadığını söyleyerek bitirir. |
| `remediation` | Kullanıcı bulunan açıkların düzeltilmesini istediğinde — bir denetim raporundan sonraki her düzeltme isteği. Planı sırasıyla uygular ve `verify_fixes` ile düzeltmenin gerçekten işe yaradığını, yeni bir açık açmadığını kanıtlar — `closed` kümesinde görünmesi ve `notProvenFixed` işareti taşımaması koşuluyla; taşıyorsa kanıt eksiktir, skill'in kendisi bunu söyler. |

Sıra genelde şöyle işler: `threat-modeling` neye bakılacağına karar verir, `secure-by-default`
yazılacak kodun varsayılanını belirler, `security-audit` yazılmış olanı denetler,
`remediation` denetimde bulunanı kapatır. Bir istek birden fazlasına benziyorsa bu sıra
korunur — örneğin düzeltme isteği önce denetimle başlar, çünkü düzeltilecek bulgunun kanıtı
oradan gelir.

## Sonraki fazda gelecek

| Skill | Faz | Neyi getirir |
|---|---|---|
| `apple-app-hardening` | Faz 2 | iOS/macOS uygulamalarına özgü sertleştirme: hak (entitlement) yüzeyi, Keychain sınıfları, dağıtım yapılandırması. |

Bu skill bu depoda **yoktur** ve bu fazda yazılmaz; kendi spec'i ve planıyla gelir. Test
`skills/` altında tam olarak dört dizin bulunmasını şart koşar, yani buraya erkenden eklenen
bir taslak testi kırar.
