---
id: doctrine/transport-security
title: Taşıma katmanı güvenliği
updated: 2026-08-14
confidence: stable
sources:
  - title: "RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3, Ağustos 2018"
    url: https://www.rfc-editor.org/rfc/rfc8446
    checked: 2026-08-14
  - title: "OWASP Cheat Sheet Series — Transport Layer Security Cheat Sheet"
    url: https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html
    checked: 2026-08-14
  - title: "CWE-319: Cleartext Transmission of Sensitive Information"
    url: https://cwe.mitre.org/data/definitions/319.html
    checked: 2026-08-14
---

## Kısa cevap

Ağ üzerinden yapılan her dış çağrı TLS ile korunur; kaynak kodunda `http://` ile başlayan bir istek adresi, yerel geliştirme dışında bir hatadır. Sertifika doğrulaması hiçbir gerekçeyle kapatılmaz — ne "sertifika hatası veriyordu" diye, ne de "sadece iç ağ" diye. TLS'in verdiği üç güvenceden (gizlilik, bütünlük, kimlik doğrulama) doğrulamayı kapatmak ikincisini ve üçüncüsünü tamamen siler.

## Neden önemli

Düz HTTP'nin asıl sorunu okunabilir olması değil, **değiştirilebilir olmasıdır**. Gizlilik kaybı görünür bir zarardır; bütünlük kaybı görünmez bir zarardır.

Somut senaryo: bir mobil uygulama uygulama içi güncelleme bildirimlerini `http://api.sirket.example/v1/config` adresinden çekiyor. Kullanıcı bir havalimanı Wi-Fi'ına bağlanıyor. Aynı ağdaki bir saldırgan (ARP zehirleme veya sahte erişim noktası ile) bu isteği yakalıyor:

1. İstek düz metin olduğu için saldırgan `Authorization` başlığındaki oturum token'ını okur. Bu tek başına hesabı ele geçirmeye yeter.
2. Ama daha kalıcı olan ikinci adımdır: saldırgan yanıtı **değiştirir**. `config` yanıtındaki `updateUrl` alanını kendi sunucusuna çevirir, ya da `apiBaseUrl` alanını kendi vekil sunucusuna yönlendirir. Kullanıcı ağdan ayrıldıktan sonra bile uygulama artık saldırganın adresine bağlanmaya devam eder.
3. Kullanıcı hiçbir uyarı görmez. Tarayıcıda olsa adres çubuğunda bir işaret olurdu; uygulama içinde böyle bir gösterge yoktur.

Sertifika doğrulamasını kapatmak (`rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `curl -k`, `verify=False`) aynı sonucu daha sinsi bir yoldan üretir: bağlantı şifrelidir, adres `https://` ile başlar, kod incelemesinde her şey doğru görünür — ama şifreleme **saldırganla** kurulmuştur. Kimlik doğrulaması olmayan şifreleme, kiminle konuştuğunu bilmeden fısıldamaktır.

"İç ağ güvenlidir" varsayımı da aynı yerden çöker: iç ağda çalışan bir CI runner, ele geçirilmiş bir geliştirici makinesi, yanlış yapılandırılmış bir konteyner ağı ya da bulut sağlayıcıdaki bir komşu kiracı, o "iç" trafiği görebilir. Ağ konumu bir kimlik değildir.

## Doğru yapılandırma

İstemci tarafı — adresler `https://` ile başlar ve ortamdan gelir:

```ts
const BASE_URL = process.env.API_BASE_URL ?? 'https://api.sirket.example';

const response = await fetch(`${BASE_URL}/v1/config`, {
  headers: { authorization: `Bearer ${token}` },
});
```

Yerel geliştirme, ayrı ve açıkça işaretlenmiş bir daldır:

```ts
// Yerel adres yalnızca geliştirme ortamında ve yalnızca loopback için kabul edilir.
const BASE_URL = process.env.NODE_ENV === 'development'
  ? 'http://localhost:3000'
  : requireHttps(process.env.API_BASE_URL);

function requireHttps(url: string | undefined): string {
  if (url === undefined) throw new Error('API_BASE_URL tanımlı değil');
  if (!url.startsWith('https://')) {
    throw new Error(`Üretimde HTTPS zorunludur, bulunan: ${url}`);
  }
  return url;
}
```

Sunucu tarafı — düz HTTP'yi kabul etmek yerine kalıcı olarak yönlendir:

```nginx
server {
  listen 80;
  server_name sirket.example www.sirket.example;
  return 308 https://$host$request_uri;
}

server {
  listen 443 ssl;
  server_name sirket.example;
  ssl_protocols TLSv1.3 TLSv1.2;
  ssl_prefer_server_ciphers off;
  add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
}
```

Geliştirme ortamında sertifika hatası alıyorsanız doğru çözüm doğrulamayı kapatmak değil, yerel bir CA kurmaktır:

```bash
mkcert -install
mkcert localhost 127.0.0.1 ::1
# Üretilen sertifika yerel sunucuya verilir; hiçbir yerde doğrulama kapatılmaz.
```

## Sık yapılan hatalar

- **`http://` adresini "nasılsa iç ağ" diye bırakmak.** İç ağ bir güvenlik sınırı değildir; TLS'in maliyeti sıfıra yakınken bu istisna yalnızca alışkanlık üretir.
- **Sertifika doğrulamasını global olarak kapatmak.** `NODE_TLS_REJECT_UNAUTHORIZED=0` süreçteki **tüm** bağlantıları etkiler — sorunlu tek servisi değil, ödeme sağlayıcınızı da. Ortam değişkeni bir kez `.env`'e girdiğinde üretime taşınması an meselesidir.
- **Sertifikayı doğrulamak yerine sabitlemeyi (pinning) ilk çözüm sanmak.** Sertifika sabitleme ileri bir tekniktir ve yanlış yapıldığında sertifika yenilendiği gün uygulamayı tamamen çalışamaz hâle getirir; önce doğrulama doğru çalışmalıdır.
- **Karışık içerik (mixed content) bırakmak.** HTTPS bir sayfanın içinden `http://` ile yüklenen bir script veya iframe, sayfanın tüm güvencesini bozar; tarayıcılar aktif karışık içeriği zaten engeller ve özellik sessizce çalışmaz.
- **Yönlendirmeyi HTTPS'e yapıp `Strict-Transport-Security` göndermemek.** Yönlendirme her seferinde bir düz HTTP isteği demektir; HSTS o ilk isteği ortadan kaldırır.
- **Web kancası (webhook) adreslerini HTTP olarak vermek.** Gelen webhook'lar imzalı olsa bile içerikleri okunabilir ve tekrar oynatılabilir; ayrıca imza doğrulaması genelde atlanır.

## Sınırlar

`http://` ile başlayan her dizge bir ağ isteği değildir. XML ad alanları (`http://www.w3.org/2000/svg`, `http://schemas.android.com/apk/res/android`, `http://www.w3.org/XML/1998/namespace`) ve DTD/şema tanımlayıcıları **getirilmez**; bunlar yalnızca birer benzersiz tanımlayıcıdır ve URL gibi görünmeleri tarihsel bir tercihtir. Bu adresleri "güvenlik için" HTTPS'e çevirmek ad alanı eşleşmesini bozar, yani belgeyi veya derlemeyi geçersiz kılar. Aynı şey bazı lisans tanımlayıcıları ve `xmlns` öznitelikleri için de geçerlidir.

İkinci istisna geliştirme ortamıdır: `http://localhost`, `http://127.0.0.1`, `[::1]` ve `.local` / `.test` altındaki adlar geliştirici makinesinden çıkmaz. Tarayıcılar da bu ayrımı yapar ve `localhost`'u güvenli bir bağlam (secure context) sayar. Bu adreslerin HTTPS olmasını beklemek, düzeltilmesi gereken bir sorun üretmez — yalnızca gürültü üretir.

Üçüncü sınır kapsamdır: bu bölüm bağlantının **kurulmasını** anlatır, TLS'in *yapılandırma kalitesini* (şifre takımları, anahtar uzunluğu, OCSP stapling, sertifika şeffaflığı) kapsamaz. Bir uç nokta `https://` olabilir ve yine de TLS 1.0 ile zayıf şifre takımları sunuyor olabilir; bunu görmek ağ üzerinden aktif tarama gerektirir ve kaynak kodu okuyan bir araç bunu tespit edemez.

## Kaynaklar

- **RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3, Ağustos 2018** — TLS 1.3'ün normatif tanımı; el sıkışmanın kimlik doğrulama güvencesi. <https://www.rfc-editor.org/rfc/rfc8446> (kontrol: 2026-08-14)
- **OWASP Cheat Sheet Series — Transport Layer Security Cheat Sheet** — sunucu yapılandırması, sertifika yönetimi ve uygulama katmanı önerileri (TLS 1.3 varsayılan, TLS 1.2 uyumluluk için). <https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html> (kontrol: 2026-08-14)
- **CWE-319: Cleartext Transmission of Sensitive Information** — düz metin iletim zayıflığının kanonik tanımı. <https://cwe.mitre.org/data/definitions/319.html> (kontrol: 2026-08-14)
