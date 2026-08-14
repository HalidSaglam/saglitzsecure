---
id: doctrine/session-and-cookies
title: Oturum yönetimi ve çerez bayrakları
updated: 2026-08-14
confidence: evolving
sources:
  - title: "IETF draft-ietf-httpbis-rfc6265bis — Cookies: HTTP State Management Mechanism (RFC 6265'in yerini alacak taslak)"
    url: https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/
    checked: 2026-08-14
  - title: "OWASP Cheat Sheet Series — Session Management Cheat Sheet"
    url: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
    checked: 2026-08-14
  - title: "CWE-1004: Sensitive Cookie Without 'HttpOnly' Flag"
    url: https://cwe.mitre.org/data/definitions/1004.html
    checked: 2026-08-14
  - title: "CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute"
    url: https://cwe.mitre.org/data/definitions/614.html
    checked: 2026-08-14
---

## Kısa cevap

Oturum çerezi üç bayrağı birlikte taşır: `HttpOnly`, `Secure` ve `SameSite=Lax` (gerekiyorsa `Strict`). `SameSite=None` yalnızca çerez gerçekten üçüncü taraf bağlamda gerekiyorsa ve yalnızca `Secure` ile birlikte kullanılır. Oturum kimliği **girişte yenilenir** ve **çıkışta sunucu tarafında geçersiz kılınır**; çerezi silmek oturumu kapatmaz.

## Neden önemli

Her bayrağın engellediği ayrı bir olay vardır; üçünü tek bir "iyi uygulama" başlığı altında toplamak hangisinin ne yaptığını gizler.

**`HttpOnly` yoksa — XSS oturumu kalıcı hâle getirir.** Bir yorum alanından enjekte edilen script `document.cookie` değerini okuyup dışarı gönderir. Saldırgan artık kullanıcının parolasını bilmeden, hatta kullanıcı siteyi kapattıktan sonra bile o oturumu kendi tarayıcısına yükleyip kullanabilir. `HttpOnly` ile çerez JavaScript'ten görünmez; XSS hâlâ kullanıcı adına istek atabilir ama oturumu **taşıyamaz** — saldırı, kurbanın sekmesi açık kaldığı süreyle sınırlanır.

**`Secure` yoksa — tek bir düz HTTP isteği yeter.** Kullanıcı halka açık bir Wi-Fi'da adres çubuğuna `site.example` yazar. Tarayıcı önce `http://` dener, ve o istekte çerezi **gönderir**. Site anında HTTPS'e yönlendirse bile geç kalmıştır: çerez düz metin olarak ağa çıkmıştır. Saldırganın sadece dinlemesi yeterlidir. HTTPS'e yönlendirme bu deliği kapatmaz; kapatan şey `Secure` bayrağı ve HSTS'tir.

**`SameSite` yoksa — CSRF.** Saldırgan kendi sayfasına şunu koyar:

```html
<form action="https://banka.example/transfer" method="POST" id="f">
  <input type="hidden" name="alici" value="saldirgan">
  <input type="hidden" name="tutar" value="5000">
</form>
<script>document.getElementById('f').submit()</script>
```

Kurban o sayfayı açtığı anda tarayıcı isteği gönderir ve — `SameSite` yoksa — oturum çerezini de ekler. Sunucu isteği geçerli sayar; çünkü gerçekten geçerli bir oturumdan gelmektedir. `SameSite=Lax` varsayılanı, çerezin siteler arası `POST` isteklerine eklenmesini engeller ve bu senaryoyu kapatır.

**Oturum kimliği girişte yenilenmezse — session fixation.** Saldırgan siteye girmemiş bir kullanıcıya bilinen bir oturum kimliği yerleştirir (örneğin bir bağlantı veya alt alan adı üzerinden). Kullanıcı o kimlikle giriş yapar; sunucu aynı kimliği yetkili hâle getirir. Saldırgan zaten o kimliği bildiği için artık kullanıcının hesabındadır.

## Doğru yapılandırma

Express / Node — çerezi doğrudan ayarlarken:

```ts
res.cookie('session', sessionId, {
  httpOnly: true,
  secure: true,
  sameSite: 'lax',
  path: '/',
  maxAge: 1000 * 60 * 60 * 8, // 8 saat
});
```

Next.js — sunucu tarafı çerez API'si:

```ts
import { cookies } from 'next/headers';

const store = await cookies();
store.set('session', sessionId, {
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'lax',
  path: '/',
  maxAge: 60 * 60 * 8,
});
```

Ham `Set-Cookie` başlığının gitmesi gereken hâli:

```http
Set-Cookie: session=…; Path=/; Max-Age=28800; HttpOnly; Secure; SameSite=Lax
```

Giriş akışı — eski oturum kimliği yetkilendirme öncesinde atılır:

```ts
import { randomBytes } from 'node:crypto';

/** 32 bayt = 256 bit entropi. OWASP'ın tabanı 64 bittir; burada fazlasının maliyeti yok.
 *  Not: `crypto.randomUUID()` 128 bitlik bir değerdir ama 6 biti sürüm/varyant
 *  işaretidir, yani 122 bit rastgelelik taşır — yine tabanın çok üstünde, ama
 *  "128 bit" demek yanlış olur. */
function yeniOturumKimligi(): string {
  return randomBytes(32).toString('base64url');
}

/** `oncekiOturumKimligi`, giriş isteğiyle gelen çerezden okunur; yoksa undefined. */
export async function login(user: User, oncekiOturumKimligi: string | undefined) {
  // Fixation'a karşı: giriş öncesinde taşınan kimlik, yetkilendirilmeden önce ölür.
  if (oncekiOturumKimligi !== undefined) {
    await sessionStore.destroy(oncekiOturumKimligi);
  }
  const sessionId = yeniOturumKimligi();
  await sessionStore.create(sessionId, { userId: user.id, createdAt: Date.now() });
  setSessionCookie(sessionId);
}

export async function logout(sessionId: string) {
  await sessionStore.destroy(sessionId);          // sunucu tarafında geçersiz kılma
  clearSessionCookie();                           // çerezi silmek TEK BAŞINA yetmez
}
```

Üçüncü taraf bağlam gerçekten gerekiyorsa (gömülü bir widget, farklı alan adındaki bir SSO), tek doğru biçim şudur — `None` her zaman `Secure` ile gelir:

```http
Set-Cookie: session=…; Path=/; HttpOnly; Secure; SameSite=None
```

## Sık yapılan hatalar

- **`secure: true`'yu geliştirme ortamı bozuluyor diye tamamen kaldırmak.** Ortama göre koşullamak (`process.env.NODE_ENV === 'production'`) doğru yaklaşımdır; bayrağı kodun tamamından silmek üretimi de savunmasız bırakır.
- **`SameSite=None` yazıp `Secure` eklememek.** Modern tarayıcılar bu çerezi tamamen **reddeder**. Sonuç bir güvenlik açığı değil, sessiz bir işlev kaybıdır: oturum hiç kurulmaz ve sebep genelde saatlerce aranır.
- **`SameSite=Strict`'i her yerde kullanmak.** Kullanıcı başka bir siteden gelen bağlantıyla girdiğinde çerez gönderilmez ve oturum açıkken bile çıkış yapmış görünür. Oturum çerezi için `Lax` genelde doğru dengedir; `Strict` yalnızca yüksek riskli işlemler için ikinci bir çereze uygulanır.
- **Çıkışta yalnızca çerezi silmek.** Çerezi silmek istemcideki kopyayı kaldırır; oturum kimliği sunucuda hâlâ geçerlidir. Kimliği daha önce kopyalamış bir saldırgan (veya paylaşılan bir bilgisayardaki bir sonraki kullanıcı) onu kullanmaya devam eder.
- **JWT'yi `localStorage`'da tutup "çerez sorunumuz yok" demek.** `localStorage` JavaScript'e tamamen açıktır; bu, `HttpOnly`'nin engellediği tam olarak o senaryodur. CSRF'den kaçarken XSS'e karşı korumasız kalmak bir takas değil, bir gerilemedir.
- **Oturum süresi tanımlamamak.** Süresiz bir oturum, bir kez çalınan kimliğin süresiz geçerli olması demektir. Mutlak süre (absolute timeout) ve hareketsizlik süresi (idle timeout) birlikte tanımlanmalıdır.

## Sınırlar

`SameSite=Lax` **CSRF'ye karşı tam bir savunma değildir**. Üç bilinen boşluk vardır:

1. **Durum değiştiren `GET` uç noktaları.** `Lax`, üst düzey gezinme (top-level navigation) `GET` isteklerine çerezi bilerek ekler — kullanıcının bağlantıya tıklayıp oturumu açık bulması için. `GET /hesap/sil?id=5` gibi bir uç nokta bu yüzden hâlâ savunmasızdır. Çözüm bayrak değil, `GET`'i idempotent tutmaktır.
2. **Aynı sitedeki alt alan adları.** `SameSite` "same-site" ile çalışır, "same-origin" ile değil. Ele geçirilmiş bir `blog.site.example`, `app.site.example`'a karşı site-içi sayılır ve çerez gönderilir.
3. **Tarayıcı farkları.** Varsayılan `Lax` davranışı ve `POST` istisnaları tarayıcılar arasında ve sürümler arasında farklılık göstermiştir; kritik işlemler için ayrıca bir CSRF token'ı (senkronizasyon token'ı veya çift gönderim çerezi) gerekir.

İkinci sınır kaynağın kendisindedir ve bu belgenin `confidence` değerinin `evolving` olmasının sebebidir: buradaki normatif dayanak yayınlanmış bir RFC değil, RFC Editor kuyruğunda son incelemede bekleyen bir taslaktır (`draft-ietf-httpbis-rfc6265bis`). Taslak bir RFC numarası aldığında hem numara hem kanonik URL değişecek, ayrıca tarayıcıların `SameSite` varsayılanları ve üçüncü taraf çerez politikaları (bu belge yazılırken hâlâ hareket hâlinde olan bir alan) taslaktan bağımsız olarak değişmeye devam edecektir. Bu bölümdeki bayrak tavsiyesi sağlamdır; tarayıcı davranışına dair her ayrıntı aynı ölçüde sağlam değildir.

Üçüncü sınır tespitle ilgilidir: çerez bayrakları çoğu projede çağrı yerinde görünmez. `setSessionCookie()` gibi merkezî bir yardımcı, bir kimlik doğrulama kütüphanesi (NextAuth/Auth.js, Lucia, `express-session`), bir framework varsayılanı veya bir ters vekil sunucu bayrakları ekliyor olabilir. Kaynak kodda `res.cookie(...)` çağrısının yanında `httpOnly` görmemek, bayrağın olmadığı anlamına gelmez — yalnızca o satırda görünmediği anlamına gelir. Kesin cevap, gerçek yanıttaki `Set-Cookie` başlığına bakmaktır.

## Kaynaklar

- **IETF draft-ietf-httpbis-rfc6265bis — Cookies: HTTP State Management Mechanism** — `SameSite`, `Secure` ve `HttpOnly` özniteliklerinin güncel normatif tanımı; RFC 6265'in yerini almak üzere IESG incelemesinde (taslak -22, 1 Aralık 2025). <https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/> (kontrol: 2026-08-14)
- **OWASP Cheat Sheet Series — Session Management Cheat Sheet** — oturum kimliği entropisi (en az 64 bit), yenileme, süre sonu ve çerez öznitelikleri. <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> (kontrol: 2026-08-14)
- **CWE-1004: Sensitive Cookie Without 'HttpOnly' Flag** — `HttpOnly` eksikliğinin kanonik tanımı. <https://cwe.mitre.org/data/definitions/1004.html> (kontrol: 2026-08-14)
- **CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute** — `Secure` eksikliğinin kanonik tanımı. <https://cwe.mitre.org/data/definitions/614.html> (kontrol: 2026-08-14)
