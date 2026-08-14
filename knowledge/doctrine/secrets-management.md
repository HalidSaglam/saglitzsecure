---
id: doctrine/secrets-management
title: Sır yönetimi
updated: 2026-08-14
confidence: stable
sources:
  - title: "OWASP ASVS 5.0.0 — V13.3 Secret Management"
    url: https://owasp.org/www-project-application-security-verification-standard/
    checked: 2026-08-14
  - title: "CWE-798: Use of Hard-coded Credentials"
    url: https://cwe.mitre.org/data/definitions/798.html
    checked: 2026-08-14
  - title: "NIST SP 800-218 — Secure Software Development Framework (SSDF) v1.1, PW.4 ve PW.9"
    url: https://csrc.nist.gov/pubs/sp/800/218/final
    checked: 2026-08-14
---

## Kısa cevap

Bir sır; kaynak kodunda, git geçmişinde ve tarayıcıya inen istemci paketinde bulunmaz. Çalışma anında ortam değişkeninden ya da bir sır yöneticisinden (key vault) okunur, ve her sırrın **iptal edilebilir ve döndürülebilir** olması tasarımın parçasıdır — sonradan eklenen bir önlem değil. "Bu anahtar sızarsa ne yaparım?" sorusunun cevabı yazılmadan önce bir sır üretilmiş sayılmaz.

## Neden önemli

Depoya giren bir anahtarın maliyeti "gizlilik ihlali" değildir; asıl maliyet **anahtarın süresiz geçerli kalmasıdır**. Bir dosyayı silmek onu geçmişten çıkarmaz: commit nesnesi depoda kalır, her fork'ta kalır, her klonlanmış CI çalışma alanında kalır, build log'larında kalır.

Somut senaryo, sıklıkla şu sırayla ilerler:

1. Bir geliştirici hızlı bir düzeltme yaparken `.env` dosyasını commit eder. Depo özeldir, kimse fark etmez.
2. Sekiz ay sonra proje açık kaynağa çevrilir ya da bir örnek olarak herkese açık hâle getirilir. `HEAD`'de `.env` yoktur — çünkü aradan geçen sürede birisi onu silip `.gitignore`'a eklemiştir. Ama commit geçmişinde durmaktadır.
3. GitHub'ın olay akışını (public events API) izleyen tarama botları yeni açılan depoyu dakikalar içinde çeker, tüm geçmişi tarar ve anahtarı bulur. Bu botlar insan değildir; "küçük bir proje" ayrımı yapmazlar, sadece desen eşleştirirler.
4. Bulunan anahtar bir ödeme sağlayıcısına, bir bulut hesabına veya bir LLM API'sine aitse, ilk kullanım genelde fatura üretmek içindir; veri erişimi ikinci adımdır.

Aynı hikâyenin istemci tarafı sürümü daha da sessizdir: `NEXT_PUBLIC_` veya `VITE_` önekli bir değişken **derleme zamanında** JavaScript paketine gömülür. Sunucuda tutulduğu sanılan servis rolü anahtarı, aslında siteyi ziyaret eden herkesin `main.js` dosyasında düz metin olarak durur. Burada "sızma" diye bir olay yoktur; yayınlamanın kendisi sızmadır.

## Doğru yapılandırma

`.gitignore` — negatif desen `!` ile örnek dosyayı geri almak, ekibin şablonu görmesini sağlar:

```gitignore
# Sırlar
.env
.env.*
*.pem
*.p12
*.keystore
# Şablon dosyası sır içermez ve depoda kalır
!.env.example
```

`.env.example` yalnızca **anahtar adlarını** taşır, değerleri değil:

```dotenv
DATABASE_URL=
STRIPE_SECRET_KEY=
NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=
```

Sunucu/istemci ayrımı, sırrı okuyan kodun nerede çalıştığıyla belirlenir:

```ts
// app/api/checkout/route.ts — yalnızca sunucuda çalışır
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

// components/PayButton.tsx — tarayıcıda çalışır, buraya yalnızca genel anahtar girer
const publishable = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY!;
```

Önek kuralının ne yaptığını görmek için derleme çıktısına bakmak yeter:

```bash
npm run build
grep -r "sk_live" .next/static/ && echo "SIR PAKETE GİRDİ"
```

Bir sır depoya girdiyse, sıralama şudur — **önce iptal, sonra temizlik**:

```bash
# 1. Anahtarı sağlayıcının panelinden HEMEN iptal et ve yenisini üret.
# 2. Yalnızca bundan sonra geçmişi temizlemek anlamlıdır:
git filter-repo --path .env --invert-paths
# 3. Zorunlu itme sonrası tüm fork ve klonların hâlâ eski geçmişi taşıdığını varsay.
```

## Sık yapılan hatalar

- **`.gitignore`'a eklemenin geçmişi temizlediğini sanmak.** `.gitignore` yalnızca *izlenmeyen* dosyalar için çalışır; zaten commit edilmiş bir dosya izlenmeye devam eder ve geçmişteki kopyası hiçbir koşulda kaybolmaz.
- **Anahtarı iptal etmeden yalnızca dosyadan silmek.** Temizlik, sızmış bir anahtarı geçersiz kılmaz. Sırrı gören taraf onu çoktan kopyalamıştır; tek gerçek çözüm rotasyondur.
- **"Depo özel, sorun yok" varsayımı.** Depo görünürlüğü zamanla değişen bir ayardır; sırrın geçerliliği değişmez. Ayrıca özel depoya erişimi olan herkes (eski çalışanlar, CI entegrasyonları, yedekler) sırra da erişir.
- **`NEXT_PUBLIC_` / `VITE_` önekini "değişken okunmuyordu, önek ekleyince çalıştı" diye eklemek.** Bu önek bir erişim düzeltmesi değil, bir **yayınlama kararıdır**. Değişken sunucuda okunmuyorsa sorun kodun çalıştığı yerdedir; öneki eklemek sorunu çözmez, sırrı herkese açar.
- **Test/staging anahtarlarını zararsız saymak.** Test anahtarı çoğu zaman gerçek hesabın alt kimliğidir, gerçek müşteri verisine bakan bir staging veritabanına bağlıdır ve saldırgana ortamın yapısını anlatır. Ayrıca alışkanlık taşınır: bugün test anahtarını commit eden ekip, yarın üretim anahtarını da commit eder.
- **Sırrı CI ayarlarına koyup log'ları unutmak.** `echo $API_KEY`, `set -x` veya hata ayıklama amaçlı bir `console.log(process.env)`, sırrı build log'una yazar; log'lar genelde koddan daha uzun süre ve daha geniş erişimle saklanır.

## Sınırlar

Bazı anahtarlar **tasarım gereği geneldir** ve bunları sır saymak, doğru yapılmış işi hata gibi gösterir. Stripe publishable key (`pk_live_…`), Supabase anon key, Web Push VAPID public key, Firebase web config, OAuth client id — hepsi istemciye gitmek üzere üretilmiştir ve tek başlarına yetki taşımazlar; arkalarındaki güvenlik sunucudaki yetkilendirmeden (Stripe'ta secret key, Supabase'de RLS politikaları) gelir.

Ayırt edici soru şudur: **bu değeri bilen biri, sunucunun yetkilendirmesini atlayabilir mi?** Cevap hayırsa, o değer bir sır değildir ve depoda durması normaldir. Bu ayrım Supabase'de özellikle kritiktir: anon key genel olmakla birlikte, RLS kapalıysa o anahtar fiilen tam veritabanı erişimine dönüşür — yani "genel anahtar" güvenliği anahtarın kendisinden değil, sunucu tarafındaki politikadan alır.

İkinci sınır: bu bölüm sırların *depoya girmemesini* anlatır; sırların *çalışma anında korunmasını* (bellekte tutulma süresi, log maskeleme, HSM destekli imzalama, çok kiracılı ortamda izolasyon) kapsamaz. ASVS L3 seviyesinde donanım destekli bir çözüm beklenir ve bu, ortam değişkeni yaklaşımının yeterli olmadığı bir durumdur.

## Kaynaklar

- **OWASP ASVS 5.0.0 — V13.3 Secret Management** — sırların kaynak kodunda ve build çıktısında bulunmaması, bir key vault kullanımı ve rotasyon takvimi gereksinimleri. <https://owasp.org/www-project-application-security-verification-standard/> (kontrol: 2026-08-14)
- **CWE-798: Use of Hard-coded Credentials** — gömülü kimlik bilgisi zayıflığının kanonik tanımı. <https://cwe.mitre.org/data/definitions/798.html> (kontrol: 2026-08-14)
- **NIST SP 800-218 — Secure Software Development Framework (SSDF) v1.1, PW.4 ve PW.9** — güvenli varsayılanlarla yapılandırma ve yeniden kullanılan bileşenlerin denetimi. <https://csrc.nist.gov/pubs/sp/800/218/final> (kontrol: 2026-08-14)
