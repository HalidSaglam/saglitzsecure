---
name: secure-by-default
description: Kullanıcı yeni bir özellik yazarken — oturum açma akışı, API uç noktası, dosya yükleme, çerez yönetimi, Keychain kullanımı, dış servis çağrısı — hangi güvenli varsayılanların baştan uygulanacağını belirlemek için kullanılır. Denetim değil, önleme; kod yazılmadan önce devreye girer.
---

# Güvenli varsayılanlar

Bu skill kod **yazılmadan önce** devreye girer. Yazılmış kodu denetlemek için değil, doğru
varsayılanı ilk seferde koymak içindir: sonradan düzeltilen bir güvenlik kararı, çoktan
üretime çıkmış bir sürümü de beraberinde getirir.

**Tetikleyen anlar** — kullanıcı bunlardan birine başladığında, kod yazmaya başlamadan önce
1. adımı uygula: oturum açma/çıkma akışı, parola veya token doğrulama, yeni bir API uç
noktası, çerez veya oturum saklama, dosya yükleme, dış servise giden istek, webhook alma,
API anahtarı veya ortam değişkeni ekleme, yeni bağımlılık kurma, tarayıcıdan çağrılan bir
uç noktaya CORS açma, sayfa şablonu veya script yükleme, iOS/macOS ağ çağrısı, Keychain
kullanımı, kamera/konum/mikrofon/kişiler/Face ID erişimi.

## 1. Konuyu bilgi tabanına bağla

Kod önermeden önce `security_guide` çağır. `topic` alanına kullanıcının yaptığı işi tarif
eden kısa bir ifade ver (örneğin "çerez", "CORS", "API anahtarı"). Dönen bölüm tarihlidir ve
birincil kaynak taşır; tavsiye oradan alınır, hafızadan değil.

Dönen `matches` listesindeki `id` alanını aşağıdaki tabloyla karşılaştır. Beklediğin bölüm
dönmediyse konuyu daha dar bir kelimeyle yeniden sor; yine dönmüyorsa 2. adım geçerlidir.

## 2. Konu kapsanmıyorsa uydurma

`security_guide` "bu konu bilgi tabanında henüz kapsamda değil" dediğinde (ya da `matches`
boş döndüğünde) cevabın da bunu söyler:

> Bu konu bu aracın bilgi tabanında kapsanmıyor. Aşağıdakiler genel ilkelerdir, tarihli bir
> kaynağa dayanmaz — kritik bir karar veriyorsanız birincil kaynaktan doğrulayın.

Ardından yalnızca genel ilkelerle sınırlı kal: en az yetki, varsayılan olarak reddet, girdiyi
sınırda doğrula, sırrı koddan ayır, taşımayı şifrele. Sürüm numarası, yapılandırma anahtarı,
başlık adı, algoritma parametresi gibi **somut ayrıntıları uydurma**. Bir güvenlik aracında
makul görünen yanlış tavsiye, hiç tavsiye vermemekten kesinlikle daha kötüdür: kullanıcı ona
güvenip konuyu kapatır ve bir daha açmaz.

Aracın kapsamadığı ama sık gelen konular (kimlik doğrulama protokolleri, şifreleme algoritma
seçimi, hız sınırlama, dosya yükleme doğrulaması) bu kuralın en çok geçerli olduğu yerlerdir.

## 3. Yazılan kodu hemen doğrula

Özellik yazıldıktan sonra `scan_project` çalıştır ve yeni kodun kural ihlali üretmediğini
göster. "Rehbere uydum" bir doğrulama değildir; rapor doğrulamadır.

Tarama bulgu ürettiyse, kodu bırakıp devam etme: bulguyu düzelt ve yeniden tara. Tarama
temiz döndüyse bile kapsamı olduğu gibi aktar — `coverage` alanı bu koşuda hangi kuralların
çalışmadığını söyler ve çalışmamış bir kural "geçti" demek değildir.

## Konu → okunacak bilgi bölümü

| Kullanıcı ne yazıyor | Okunacak bölüm |
|---|---|
| API anahtarı, dış servis kimlik bilgisi, ortam değişkeni | `doctrine/secrets-management` |
| Oturum, çerez, giriş/çıkış akışı | `doctrine/session-and-cookies` |
| Dış servis çağrısı, webhook, üçüncü taraf API | `doctrine/transport-security` |
| Tarayıcıdan çağrılan API, farklı origin | `web/cors-and-cross-origin` |
| Sayfa şablonu, script yükleme, gömülü içerik | `web/security-headers-csp` |
| Yeni bağımlılık, paket kurulumu | `doctrine/supply-chain` |
| iOS/macOS ağ çağrısı | `apple/ats-and-networking` |
| Kamera, konum, mikrofon, kişiler, Face ID erişimi | `apple/privacy-manifest-and-permissions` |

Tabloda karşılığı olmayan bir konu, kapsanmayan konudur; 2. adım uygulanır.

## Bir bölümün neden karşılığı olduğunu görmek istersen

Bir bölümün hangi kuralı beslediğini merak eden kullanıcıya `explain_finding` ile cevap
verilebilir: örneğin `doctrine/secrets-management` bölümü `secret/hardcoded-api-key`
kuralının dayanağıdır, `web/cors-and-cross-origin` ise
`config/cors-wildcard-with-credentials` kuralının. Böylece "bu tavsiyeye uymazsam ne olur"
sorusunun cevabı, taramada karşına çıkacak bulgunun ta kendisi olur.

## Yasaklar

- **Rehber okumadan güvenlik kodu önerme.** Tablodaki bir konuya dokunuyorsan önce
  `security_guide`.
- **Kapsanmayan konuda somut ayrıntı üretme.** Kaynağı olmayan bir yapılandırma satırı
  yazma.
- **Doğrulamayı atlama.** Kod yazıldı ve taranmadıysa iş bitmemiştir.
- **Güvenli varsayılanı "sonra ekleriz" diye erteleme.** Çerezin bayrakları, isteğin şeması,
  sırrın konumu ilk yazımda belirlenir.
