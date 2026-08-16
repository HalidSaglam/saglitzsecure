---
id: doctrine/authorization
title: Yetkilendirme
updated: 2026-08-15
confidence: stable
sources:
  - title: "OWASP ASVS 5.0.0 — V8 Authorization"
    url: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
    checked: 2026-08-15
  - title: "CWE-285: Improper Authorization"
    url: https://cwe.mitre.org/data/definitions/285.html
    checked: 2026-08-15
  - title: "CWE-639: Authorization Bypass Through User-Controlled Key"
    url: https://cwe.mitre.org/data/definitions/639.html
    checked: 2026-08-15
  - title: "OWASP API Security Top 10 (2023) — API1:2023 Broken Object Level Authorization"
    url: https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/
    checked: 2026-08-15
---

## Kısa cevap

Yetkilendirme **her istekte**, **sunucuda** ve **kaynağın kendisi üzerinde** yapılır. Kimlik doğrulama "kimsin" sorusunu yanıtlar; yetkilendirme "sen bu kayda erişebilir misin" sorusunu yanıtlar. İkincisi atlanırsa birincisi hiçbir şeyi korumaz — oturumu doğrulanmış bir kullanıcı, kimliği doğrulanmış bir saldırgandan başka bir şey değildir.

Bu üç sıfatın hiçbiri süs değildir. **Her istekte**: bir kez, giriş anında verilen karar sonraki isteklerde geçerli sayılamaz; yetki arada değişmiş olabilir. **Sunucuda**: istemcinin gönderdiği hiçbir alan (rol, kiracı, sahip kimliği) yetkilendirme girdisi olamaz. **Kaynağın kendisi üzerinde**: "bu kullanıcı faturaları görebilir" ile "bu kullanıcı **bu** faturayı görebilir" farklı iki sorudur ve ikincisi çoğu uygulamada hiç sorulmaz.

## Neden önemli

Somut senaryo. `/api/invoices/1042` uç noktası oturumu doğruluyor: giriş yapmamış biri 401 alıyor, kod doğru görünüyor, test yeşil. Fakat sorgu şöyle:

```ts
const invoice = await db.invoice.findUnique({ where: { id: params.id } });
return Response.json(invoice);
```

Kullanıcı adres çubuğundaki `1042`'yi `1041` yapar ve başka bir müşterinin faturasını okur. Adı, adresi, vergi numarası, satın aldığı kalemler — hepsi.

Bu senaryonun asıl dersi, saldırının ne kadar sıradan göründüğüdür:

1. İstek **geçerlidir**: doğru yöntem, doğru yol, doğru içerik tipi.
2. Oturum **geçerlidir**: gerçek bir kullanıcının gerçek çerezi, gerçek bir tarayıcıdan.
3. Kod **çalışmaktadır**: hiçbir istisna fırlatılmaz, hiçbir hata log'a düşmez, yanıt 200'dür.
4. Sunucudaki erişim log'unda bu satır, meşru bir fatura görüntülemeden **ayırt edilemez**. Fark yalnızca `1042` ile `1041` arasındadır ve log bu ikisini aynı biçimde yazar.

Eksik olan şey bir kütüphane, bir başlık ya da bir yapılandırma değil — **bir karşılaştırmadır**. `invoice.ownerId === session.userId` satırı yazılmamıştır. Bu yüzden hiçbir tarayıcı, hiçbir sözdizimi denetleyicisi ve hiçbir bağımlılık denetimi bunu göremez: eksik olan kod, var olan kodun içinde bir iz bırakmaz.

Ölçek de bu yüzden büyüktür. Bir SQL enjeksiyonu bir yükü doğru kurmayı gerektirir; buysa bir sayıyı bir artırmayı gerektirir. Saldırgan `for (let i = 1; i < 100000; i++)` yazdığında ve uç nokta bir hız sınırı taşımadığında, ortaya çıkan şey tek bir kaydın sızması değil, **tablonun tamamının** sızmasıdır. OWASP API Security Top 10'un birinci maddesinin (API1:2023 Broken Object Level Authorization) bu madde olması tesadüf değildir; nesne kimliğini istekte alan ve onu yetkilendirmeden kullanan her uç nokta aynı sınıftadır.

İki kardeş hata aynı kökten çıkar ve aynı ölçüde görünmezdir:

- **İşlev düzeyi:** `/api/admin/users` uç noktası arayüzde yalnızca yöneticilere gösterilir, ama sunucuda rol kontrolü yoktur. Menüde bağlantı görünmemesi bir erişim denetimi değildir; uç nokta hâlâ oradadır ve `curl` menüye bakmaz.
- **Alan düzeyi:** Kullanıcı kendi profilini güncelleyebilir, ama `PATCH /api/me` gövdesindeki alanlar süzülmez. `{"name": "…", "role": "admin"}` gönderildiğinde ORM tüm alanları yazar. Kullanıcı kendi kaydına yazma yetkisine sahiptir; o kaydın **hangi alanına** yazabileceği hiç sorulmamıştır.

## Doğru yapılandırma

Yetkilendirmenin doğru yapılandırması üç kurala dayanır: sahiplik **sorgunun kendisinde** zorlanır, rol kontrolü **tek bir merkezî yardımcıda** toplanır, ve varsayılan **reddetmektir**.

**1. Kaynak sahipliği sorgunun KENDİSİNDE zorlanır.** Kaydı çekip sonra kontrol etmek yerine, sahiplik koşulu `where` yan tümcesinin parçası olur. Böylece "kontrolü yazmayı unutmak" mümkün olmaz; unutulduğunda sorgu kaydı hiç getirmez.

```ts
// Prisma — sahiplik koşulu sorgunun içinde, ayrı bir kontrol değil.
const invoice = await db.invoice.findFirst({
  where: { id: params.id, ownerId: session.userId },
});
// Kayıt yoksa VEYA başkasınınsa sonuç aynıdır: null.
// 404 döndürülür, 403 değil — 403 kaydın var olduğunu doğrular ve
// saldırgana kimlik alanını haritalama imkânı verir.
if (invoice === null) return new Response(null, { status: 404 });
```

```sql
-- Ham SQL karşılığı: sahiplik WHERE'in parçasıdır, uygulamadaki bir `if` değil.
SELECT * FROM invoices WHERE id = $1 AND owner_id = $2;
```

Aynı koşul **yazma** işlemlerinde de zorunludur; okuma korunup yazmanın açık bırakılması sık görülen bir asimetridir:

```ts
// `updateMany`/`deleteMany` koşullu çalışır ve etkilenen satır sayısını döndürür;
// `update({ where: { id } })` ise sahibi kontrol etmeden yazar.
const { count } = await db.invoice.updateMany({
  where: { id: params.id, ownerId: session.userId },
  data: { note: body.note },
});
if (count === 0) return new Response(null, { status: 404 });
```

**2. Rol ve izin kontrolü tek bir merkezî yardımcıda toplanır.** Her uç noktaya elle yazılan bir `if` dizisi, kaçınılmaz olarak bir uç noktada eksik kalır. Karar tek yerde verilir, çağrı yeri yalnızca niyeti bildirir.

```ts
// lib/authz.ts — tüm yetkilendirme kararlarının tek adresi.
const PERMISSIONS = {
  admin: ['invoice:read', 'invoice:write', 'user:manage'],
  member: ['invoice:read', 'invoice:write'],
  viewer: ['invoice:read'],
} as const;

type Permission = (typeof PERMISSIONS)[keyof typeof PERMISSIONS][number];

export function requirePermission(session: Session, permission: Permission): void {
  // Rol OTURUMDAN okunur; istek gövdesinden, sorgu dizesinden ya da bir
  // başlıktan değil. Oturumdaki rol de her istekte kaynağından tazelenir —
  // yetkisi alınmış bir kullanıcı, elindeki eski oturumla çalışmaya devam
  // edemez (ASVS 8.3.2: yetki kararına giren değerler ANINDA yansır).
  //
  // Tip açıklaması ZORUNLUDUR, süs değil: `PERMISSIONS[session.role]` üç
  // ayrı `as const` demetinin birleşimidir ve `.includes()` o birleşimde
  // parametresini demetlerin KESİŞİMİNE daraltır — yani yalnızca her üç
  // rolde de bulunan izne. `readonly string[]` demeden bu satır derlenmez
  // (TS2345) ve bir kullanıcıya "güvenli kod" olarak verilemez.
  const granted: readonly string[] = PERMISSIONS[session.role] ?? [];
  if (!granted.includes(permission)) {
    throw new ForbiddenError();
  }
}
```

**3. Varsayılan "reddet"tir.** Yeni eklenen bir uç nokta, kimse ona bir kural yazmayı hatırlamadığı için açık olmamalıdır. Kapıyı açık bırakan şey kötü bir kural değil, hiç kural olmamasıdır.

```ts
// middleware.ts — açık liste (allow-list) mantığı: burada adı geçmeyen
// her yol kimlik doğrulaması ister. Kara liste (deny-list) tersini yapar
// ve listeye eklenmeyi unutan her yeni yol açık kalır.
const PUBLIC_PATHS = ['/', '/login', '/api/health'];

export function middleware(request: Request): Response | undefined {
  const { pathname } = new URL(request.url);
  if (PUBLIC_PATHS.includes(pathname)) return undefined;
  if (getSession(request) === null) return new Response(null, { status: 401 });
  return undefined;
}
```

**Middleware tek başına bir yetkilendirme katmanı değildir ve öyle kullanılmamalıdır.** Next.js middleware'i kaba bir ilk süzgeçtir: yalnızca kimliğin var olup olmadığına bakar, `matcher` yapılandırmasının kapsamadığı yolları hiç görmez ve kaynağın sahibini bilmez. Yetkilendirme kararı, veriye gerçekten dokunan yerde — route handler'da, sunucu eyleminde ya da veri erişim katmanında — **ayrıca** verilmelidir; yukarıdaki 1. ve 2. maddeler bu yüzden middleware'in yerine değil, ona **ek olarak** vardır.

Bu üç kural, ASVS 5.0.0'ın V8 bölümündeki üç iddianın kod karşılığıdır: veri düzeyi erişimin açık izinle sınırlanması (8.2.2), yetkilendirme kurallarının **güvenilen bir servis katmanında** zorlanması (8.3.1) ve yetki kararına giren değerlerin değişiminin anında yansıması (8.3.2).

Son olarak: yetkilendirme, testi yazılabilen bir davranıştır ve yazılmalıdır. Her kaynak türü için "başkasının kaydı 404 döner" testi, bu bölümdeki her şeyin tek somut güvencesidir.

```ts
it('başka kullanıcının faturasını döndürmez', async () => {
  const response = await request(app)
    .get(`/api/invoices/${baskaKullanicininFaturaId}`)
    .set('Cookie', ayseninOturumu);
  expect(response.status).toBe(404);
});
```

## Sık yapılan hatalar

- **Yetkilendirmeyi yalnızca arayüzde yapmak.** Bir düğmeyi gizlemek, bir menü öğesini kaldırmak ya da bir yolu React tarafında korumak erişimi kısıtlamaz; uç nokta hâlâ oradadır. Tarayıcı istemcinin tamamı saldırganın denetimindedir — arayüz kodu bir tavsiyedir, bir sınır değil.
- **Nesne kimliğini tahmin edilemez sanmak.** UUID bir yetkilendirme değildir. Kimlikler URL'lerde, `Referer` başlıklarında, paylaşılan bağlantılarda, e-posta bildirimlerinde, tarayıcı geçmişinde, sunucu log'larında ve çoğu zaman uygulamanın kendi listeleme uç noktasında görünür. Tahmin edilemezlik derinlemesine savunmanın bir katmanıdır; kontrolün yerine geçmez.
- **Rolü istemciden gelen bir alandan okumak.** `body.role`, `?admin=true`, `X-User-Role` başlığı ya da JWT'nin imzası doğrulanmadan okunmuş bir talebi (claim) — hepsi saldırganın yazdığı metindir. Rol sunucudaki oturum kaydından ya da imzası doğrulanmış bir token'dan gelir.
- **Yalnızca `GET` uçlarını korumak.** Okuma korunurken `PATCH`, `PUT` ve `DELETE`'in aynı kontrolü taşımaması sık rastlanan bir asimetridir; üstelik yazma tarafındaki bir IDOR okuma tarafındakinden daha pahalıdır — veri sızmaz, **değişir**.
- **Kaydı çekip sonra kontrol etmek, ama kontrol etmeden döndürmek.** `findUnique` ile kaydı alıp `if (invoice.ownerId !== userId)` yazmak doğrudur; ancak bu kontrolün bir kod yolunda (bir erken `return`, bir `catch`, bir önbellek isabeti) atlanması mümkündür. Koşul sorgunun içindeyse atlanamaz.
- **Toplu uç noktaları unutmak.** Tek kayıt uç noktası korunurken `/api/invoices?ids=1,2,3`, bir GraphQL sorgusu, bir dışa aktarma (export) işlevi ya da bir arama uç noktası aynı filtreyi taşımayabilir. Yetkilendirme, kaynağa açılan **her** kapıda tekrarlanmalıdır.
- **403 ile 404'ü karıştırmak.** Var olan ama erişilemeyen bir kayda 403 dönmek, kaydın varlığını doğrular. Saldırgan bunu bir varlık kâşifi olarak kullanır: hangi kimliklerin gerçek olduğunu 403/404 farkından okur.

## Sınırlar

**Bu bölüm statik olarak denetlenemez ve SaglitzSecure'un hiçbir kuralı yetkilendirme eksikliğini bulamaz.** Bu bir eksiklik değil, bir sınıf farkıdır: statik bir kural bir metnin **varlığını** arar, yetkilendirme hatasıysa bir karşılaştırmanın **yokluğudur**. Yokluk bir desene benzemez. Faz 3'ün planlanan taint motoru da bunu bulamayacaktır; taint analizi kirli verinin tehlikeli bir çıkışa ulaşmasını izler, oysa burada veri kirli değildir — kullanıcının kendi oturumundan gelen tamamen geçerli bir kimliktir ve gittiği yer tamamen meşru bir sorgudur. Aradaki fark yalnızca **kime ait olduğudur** ve "ait olma" ilişkisi kodda değil, uygulamanın veri modelinde yaşar. Bir araç `ownerId` alanının hangi tabloda hangi anlama geldiğini bilmeden bu ilişkiyi kuramaz.

İkinci sınır, doğrulanabilirlikle ilgilidir: yetkilendirmenin doğru olduğu **ancak bir testle** gösterilir — iki farklı kullanıcıyla, birinin kaynağına diğerinin oturumuyla erişmeyi deneyerek. Kod okumak bunu göstermez, çünkü doğru görünen kod yanlış olabilir (yanlış alan karşılaştırılmıştır) ve yanlış görünen kod doğru olabilir (kontrol bir katman yukarıda yapılmıştır). `deep_review_protocol` bu bölüme dayanarak bir **yöntem** verir: hangi soruların sorulacağını, hangi uç noktaların listeleneceğini, hangi karşılaştırmanın aranacağını. Verdiği şey bir garanti değildir ve öyle sunulmamalıdır.

Üçüncü sınır kapsamdır: bu bölüm uygulama içi yetkilendirmeyi anlatır. Altyapı düzeyindeki yetkilendirme (bulut IAM politikaları, veritabanı kullanıcı hakları, servisler arası mTLS) ve yetki devri protokolleri (OAuth kapsamları, OIDC) ayrı alanlardır ve burada kapsanmaz. Çok kiracılı uygulamalarda kiracı sınırı bu bölümün özel bir hâlidir ve `doctrine/tenant-isolation` bölümünde ayrıca ele alınır.

## Kaynaklar

- **OWASP ASVS 5.0.0 — V8 Authorization** — 8.2.2 (veri düzeyi erişimin açık izne bağlanması; IDOR ve BOLA'nın azaltılması), 8.2.3 (alan düzeyi erişim, BOPLA), 8.3.1 (kuralların güvenilen bir servis katmanında zorlanması, istemcinin oynayabileceği denetimlere dayanılmaması), 8.3.2 (yetki kararına giren değer değişikliklerinin anında uygulanması), 8.3.3 (erişimin araya giren servisin değil, asıl öznenin izinlerine dayanması). Sürüm etiketine sabitlenmiş kalıcı bağlantı. <https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md> (kontrol: 2026-08-15)
- **CWE-285: Improper Authorization** — alanın üst düzey tanımı: ürün, bir aktör bir kaynağa erişmeye ya da bir eylemi gerçekleştirmeye çalıştığında yetkilendirme kontrolünü yapmaz ya da yanlış yapar. **Eşleme durumu DISCOURAGED'dır**: MITRE bunu bir Pillar'ın çocuğu olan 1. seviye Class sayar ("CWE-285 is high-level and lower-level CWEs can frequently be used instead") ve yerine daha alt seviye kimliklerin kullanılmasını önerir — **CWE-862 (Missing Authorization)**, **CWE-863 (Incorrect Authorization)**, CWE-732. Belirli bir bulguya kimlik verilecekse 285 değil, bu alt kimliklerden biri (ya da bu bölümdeki IDOR senaryosu için CWE-639) kullanılmalıdır. <https://cwe.mitre.org/data/definitions/285.html> (kontrol: 2026-08-15)
- **CWE-639: Authorization Bypass Through User-Controlled Key** — IDOR'un kanonik tanımı (Base seviyesi, ebeveyni CWE-863): kaydı tanımlayan anahtar değeri değiştirilerek bir kullanıcının başka bir kullanıcının verisine erişmesi. Saldırganın kimliği doğrulanmış bir kullanıcı olması gerektiğini ve eksik olanın veri erişim işlemindeki yetki kontrolü olduğunu açıkça belirtir. <https://cwe.mitre.org/data/definitions/639.html> (kontrol: 2026-08-15)
- **OWASP API Security Top 10 (2023) — API1:2023 Broken Object Level Authorization** — istekte gönderilen nesne kimliğinin oynanmasıyla sömürü; önleme olarak istemci girdisiyle kayda erişen **her** işlevde yetki doğrulaması, tahmin edilemez kimlikler ve yetkilendirme mekanizmasını sınayan testlerin sürdürülmesi. <https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/> (kontrol: 2026-08-15)
