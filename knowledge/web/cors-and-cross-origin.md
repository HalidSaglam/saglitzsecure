---
id: web/cors-and-cross-origin
title: CORS ve kaynaklar arası erişim
updated: 2026-08-14
confidence: stable
sources:
  - title: "MDN — Cross-Origin Resource Sharing (CORS)"
    url: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS
    checked: 2026-08-14
  - title: "WHATWG Fetch Living Standard — CORS protokolü"
    url: https://fetch.spec.whatwg.org/
    checked: 2026-08-14
  - title: "CWE-942: Permissive Cross-domain Security Policy with Untrusted Domains"
    url: https://cwe.mitre.org/data/definitions/942.html
    checked: 2026-08-14
---

## Kısa cevap

İzin verilen kaynaklar (origin) açık ve sonlu bir listeye bağlanır; gelen `Origin` başlığı doğrulanmadan yanıta yansıtılmaz. Kimlik bilgisi taşıyan uç noktalarda (`Access-Control-Allow-Credentials: true`) joker `*` tarayıcı tarafından zaten reddedilir — asıl tehlike, o `*`'ın yerine **gelen Origin'in körlemesine yansıtılmasıdır**, çünkü bu kombinasyon reddedilmez ve tam yetkiyle çalışır. Kaynak yansıtan her yanıt `Vary: Origin` taşımalıdır.

## Neden önemli

CORS'un mantığı çoğu zaman ters anlaşılır: CORS bir **kısıtlama** mekanizması değil, tarayıcının varsayılan kısıtlamasını **gevşetme** mekanizmasıdır. Yani bir CORS başlığı eklemek daima güvenliği azaltır; soru yalnızca ne kadar azalttığıdır.

Somut senaryo — "geliştirme sırasında CORS hatası alıyorduk, düzelttik":

```ts
// Bir uç noktada, hatayı susturmak için yazılmış hâli
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin ?? '*');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  next();
});
```

Bu üç satır şunu yapar:

1. Saldırgan `https://kotu-site.example` adresinde bir sayfa yayınlar ve kurbanı oraya çeker (bir reklam, bir forum bağlantısı, bir e-posta yeter).
2. Sayfa, kurbanın tarayıcısından `fetch('https://app.sirket.example/api/me', { credentials: 'include' })` çağrısını yapar. Tarayıcı kurbanın oturum çerezini ekler — çünkü istek kurbanın tarayıcısından gidiyor ve çerez o alana ait.
3. Sunucu `Origin: https://kotu-site.example` başlığını görür, onu **olduğu gibi** `Access-Control-Allow-Origin` olarak geri yazar ve `Allow-Credentials: true` ekler.
4. Tarayıcı bu kombinasyonu geçerli sayar ve yanıtı saldırganın script'ine **okutur**. Kurbanın e-postası, adresi, API token'ı, ne varsa saldırganın sunucusuna gider.

Kritik ayrım burada: `Allow-Origin: *` + `Allow-Credentials: true` yazıldığında tarayıcı isteği **reddeder** ve geliştirici hemen fark eder. Yansıtma yapıldığında ise hiçbir hata çıkmaz; sistem sorunsuz çalışıyor görünür. Yani daha "düzgün" görünen çözüm, daha tehlikeli olanıdır.

`Vary: Origin` eksikliğinin senaryosu ise önbellekten gelir: bir CDN ya da ara vekil sunucu, `Origin: https://ortak.example` için üretilmiş `Access-Control-Allow-Origin: https://ortak.example` yanıtını önbelleğe alır ve aynı yanıtı **başka bir origin'den** gelen isteğe servis eder. Sunucu doğru davranmıştır; önbellek yanlış eşleştirmiştir.

## Doğru yapılandırma

Beyaz liste kesin ve kapalıdır; eşleşme yoksa CORS başlığı **hiç gönderilmez**:

```ts
const ALLOWED_ORIGINS = new Set([
  'https://app.sirket.example',
  'https://admin.sirket.example',
]);

app.use((req, res, next) => {
  const origin = req.headers.origin;

  // Vary daima gönderilir: yanıt Origin'e göre değişiyorsa, önbellek bunu bilmelidir.
  // `res.vary()` mevcut Vary değerine EKLER; `res.setHeader('Vary', …)` ise
  // başka bir katmanın (sıkıştırma için `Accept-Encoding` gibi) yazdığı değeri
  // sessizce siler ve yeni bir önbellek hatası açar.
  res.vary('Origin');

  if (origin !== undefined && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PATCH,DELETE');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
    res.setHeader('Access-Control-Max-Age', '600');
  }

  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});
```

Kimlik bilgisi taşımayan, gerçekten herkese açık bir uç nokta (örneğin bir fiyat listesi) sade kalır — burada `*` doğru cevaptır:

```ts
res.setHeader('Access-Control-Allow-Origin', '*');
// Allow-Credentials YOK. Çerez YOK. Authorization YOK.
```

Next.js Route Handler için aynı yapı:

```ts
const ALLOWED = new Set(['https://app.sirket.example']);

export async function GET(request: Request) {
  const origin = request.headers.get('origin');
  const headers = new Headers({ Vary: 'Origin' });

  if (origin !== null && ALLOWED.has(origin)) {
    headers.set('Access-Control-Allow-Origin', origin);
    headers.set('Access-Control-Allow-Credentials', 'true');
  }

  return Response.json(await currentUser(), { headers });
}
```

## Sık yapılan hatalar

- **Gelen `Origin`'i doğrulamadan yansıtmak.** Bu, "her kaynağa izin ver" ile aynı şeydir — üstelik `credentials` ile birlikte çalıştığı için daha kötüsüdür.
- **Alan adını `endsWith` veya `includes` ile kontrol etmek.** `origin.endsWith('sirket.example')` kontrolünü `https://kotusirket.example` geçer; `origin.includes('sirket.example')` kontrolünü `https://sirket.example.kotu.example` geçer. Karşılaştırma tam dizge eşitliğiyle, şema ve port dahil yapılmalıdır.
- **Alt alan adlarını düzenli ifadeyle açmak.** `^https://.*\.sirket\.example$` gibi bir desen, ele geçirilmiş ya da kullanıcı içeriği barındıran her alt alanı (`musteri123.sirket.example`) API'nize tam erişimle bağlar.
- **`null` origin'e izin vermek.** `Origin: null` bir kimlik değildir; `data:` URI'leri, sandbox'lı iframe'ler ve `file://` sayfaları bu değeri gönderir. Beyaz listeye `'null'` eklemek, saldırganın kolayca üretebileceği bir bağlamı yetkilendirir.
- **`Vary: Origin` göndermemek.** Sunucu doğru çalışsa bile önbellek yanlış origin'e doğru yanıtı servis eder; bu bir önbellek zehirlenmesidir.
- **Ön kontrol (preflight) isteğini yetkilendirme noktası sanmak.** `OPTIONS` yanıtı yalnızca tarayıcıya bilgi verir; asıl isteği yetkilendiren şey sunucudaki oturum kontrolüdür.

## Sınırlar

**CORS bir yetkilendirme mekanizması değildir ve bu bölümdeki hiçbir tavsiye sunucu tarafı yetkilendirmenin yerine geçmez.** CORS'u uygulayan taraf tarayıcıdır; tarayıcı olmayan hiçbir istemci onu uygulamaz. `curl`, Postman, bir Python betiği, bir mobil uygulama, bir sunucudan sunucuya çağrı ya da başka bir sunucudaki basit bir vekil — hepsi CORS başlıklarını tamamen yok sayar ve uç noktanıza doğrudan erişir. Yani bir uç noktayı "CORS ile kapattık" demek, yalnızca "tarayıcıdaki başka sayfaların script'lerine kapattık" demektir; verinin kendisi hâlâ kimlik doğrulama ve yetkilendirmeyle korunmalıdır.

İkinci sınır: CORS yalnızca **yanıtın okunmasını** sınırlar, isteğin **gönderilmesini** değil. Basit bir istek (örneğin `POST` + `application/x-www-form-urlencoded`) ön kontrol tetiklemez ve sunucuya ulaşır; tarayıcı yalnızca yanıtı script'ten gizler. Yan etkisi olan bir uç nokta için bu hiçbir şey ifade etmez — CSRF savunması (`SameSite` çerezleri ve CSRF token'ları) ayrıca gereklidir.

Üçüncü sınır tespitle ilgilidir: CORS yapılandırması sıklıkla uygulama kodunda değil, bir API gateway'de, bir CDN kuralında, bir `vercel.json` dosyasında ya da bir bulut sağlayıcının konsol ayarında durur. Kaynak kodda görünen bir `cors()` çağrısı, üretimde geçerli olan tek yapılandırma olmayabilir.

## Kaynaklar

- **MDN — Cross-Origin Resource Sharing (CORS)** — basit ve ön kontrollü istekler, kimlik bilgili istekler ve `Access-Control-*` başlıklarının davranışı; kimlik bilgili isteklerde joker `*` kullanılamayacağı. <https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS> (kontrol: 2026-08-14)
- **WHATWG Fetch Living Standard — CORS protokolü** — CORS'un normatif tanımı; hangi isteklerin ön kontrol tetiklediği ve kimlik bilgisi modu kuralları (Living Standard, son güncelleme 2 Temmuz 2026). <https://fetch.spec.whatwg.org/> (kontrol: 2026-08-14)
- **CWE-942: Permissive Cross-domain Security Policy with Untrusted Domains** — aşırı geniş kaynaklar arası politika zayıflığının kanonik tanımı. <https://cwe.mitre.org/data/definitions/942.html> (kontrol: 2026-08-14)
