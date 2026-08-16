---
id: doctrine/business-logic-abuse
title: İş mantığı istismarı
updated: 2026-08-15
confidence: stable
sources:
  - title: "OWASP Web Security Testing Guide (Stable) — 4.10 Business Logic Testing"
    url: https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/README
    checked: 2026-08-15
  - title: "CWE-840: Business Logic Errors (kategori)"
    url: https://cwe.mitre.org/data/definitions/840.html
    checked: 2026-08-15
  - title: "CWE-841: Improper Enforcement of Behavioral Workflow"
    url: https://cwe.mitre.org/data/definitions/841.html
    checked: 2026-08-15
  - title: "OWASP API Security Top 10 (2023) — API4:2023 Unrestricted Resource Consumption"
    url: https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/
    checked: 2026-08-15
  - title: "OWASP ASVS 5.0.0 — V2 Validation and Business Logic, V2.3 Business Logic Security"
    url: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md
    checked: 2026-08-15
---

## Kısa cevap

İş mantığı istismarı **geçerli isteklerle** yapılır. Girdi doğru biçimdedir, tipler doğrudur, şema geçerlidir, kullanıcının o uç noktaya erişme yetkisi vardır — sömürülen şey uygulamanın **kurallarıdır**, girdinin biçimi değil. Bu yüzden hiçbir girdi doğrulaması, hiçbir WAF ve hiçbir şema denetleyicisi bunu yakalamaz.

Savunma üç yerdedir: **durum geçişleri sunucuda zorlanır** (bir siparişin `ödendi` olmadan `kargolandı` olamaması gibi), **idempotency anahtarları** tekrar ve yarış koşullarını etkisiz kılar, ve **para/sayı alanları iş kuralı düzeyinde sınırlanır** (tip düzeyinde değil: `-5` geçerli bir tam sayıdır, geçersiz bir iade miktarıdır).

## Neden önemli

Somut senaryolar, hepsi tek tek tamamen geçerli isteklerle:

**1. Negatif miktarla iade.** İade uç noktası `amount` alanını sayı olarak doğrular, kullanıcının siparişin sahibi olduğunu kontrol eder ve bakiyeye ekler.

```ts
// amount: -500 gönderilir. Sayıdır, şemayı geçer, sahiplik doğrudur.
await db.balance.update({
  where: { userId },
  data: { cents: { increment: refund.amount } },
});
```

Aynı kalıbın kardeşi, sepette negatif adet ile toplamı düşürmek ya da bir para transferinde negatif tutarla ters yönde para çekmektir. Hiçbirinde geçersiz bir girdi yoktur; yalnızca yazılmamış bir iş kuralı vardır.

**2. Kuponun tekrar tekrar uygulanması.** `%20 indirim` kuponu bir kez uygulanmak üzere tasarlanmıştır, ama uç nokta her çağrıldığında toplamı yeniden çarpar. Aynı istek on kez gönderildiğinde sipariş bedava olur. İstek her seferinde geçerlidir; eksik olan "bu kupon bu sepete zaten uygulandı mı" sorusudur.

**3. Çok adımlı bir akışın ortasından başlamak.** Ödeme akışı üç adımdır: sepet → ödeme → onay. Kullanıcı doğrudan `POST /api/orders/confirm` çağırır ve ödeme adımını atlar. Sunucu siparişi oluşturur, çünkü hiçbir yerde "bu siparişin durumu `ödeme_alındı` olmalı" kontrolü yoktur. CWE-841 bunu tam olarak şöyle tanımlar: aktörün gerekli sırayı izlemesinin sağlanmaması; beklenmeyen sırada eylemler yaparak ya da adımları atlayarak saldırgan iş mantığını yönlendirebilir veya uygulamayı geçersiz bir duruma sokabilir.

**4. Yarış koşuluyla tek kullanımlık bir hakkın iki kez harcanması.** Kod doğru görünür:

```ts
const coupon = await db.coupon.findUnique({ where: { code } });
if (coupon.used) throw new Error('Kupon kullanılmış');
await db.coupon.update({ where: { code }, data: { used: true } });
```

Aynı isteği eşzamanlı olarak yirmi kez gönderin: yirmisi de `used: false` okur, yirmisi de kontrolü geçer, yirmi indirim uygulanır. Okuma ile yazma arasındaki boşluk tek kullanıcılı testlerde hiç görünmez. Aynı desen bakiye düşme, stok azaltma, davet kotası ve oy kullanma işlemlerinde de vardır.

**5. Kaynak tüketimiyle istismar.** Bir uç nokta `?limit=1000000` kabul eder, bir GraphQL sorgusu tek istekte binlerce işlem toplar (batching), bir dışa aktarma işlevi sınırsız satır üretir, ya da her çağrıda ücretli bir üçüncü taraf API'sine istek atılır. Saldırının maliyeti bir betiktir; savunanın maliyeti bir faturadır. OWASP API Security Top 10 bunu ayrı bir madde olarak sayar (API4:2023) ve sömürünün "basit API istekleri" gerektirdiğini, tek bir bilgisayardan ya da bulut kaynaklarından eşzamanlı olarak yapılabildiğini söyler.

Bu beş senaryonun ortak yanı şudur: hiçbirinde bozuk bir girdi yoktur, hiçbirinde bir yetkilendirme atlanmamıştır, hiçbirinde bir istisna fırlatılmaz. Uygulama tam olarak yazıldığı gibi çalışır — **yazılmayan kural** eksiktir. Bir tarayıcının aradığı şey desendir; buradaki hata ise uygulamanın kendi kurallarının bilgisidir ve o bilgi kodda değil, işin kendisindedir.

## Doğru yapılandırma

İş mantığı savunması genel bir kütüphaneyle kurulmaz; üç desenle kurulur ve üçü de uygulamanın kendi kurallarını **sunucuda açıkça yazılı hâle getirmeyi** gerektirir.

**1. Durum geçişleri sunucuda, açık bir tabloyla zorlanır.** İzin verilen geçişler tek bir yerde listelenir; listede olmayan her geçiş reddedilir. Böylece yeni bir durum eklendiğinde ona giden yolun düşünülmesi zorunlu olur.

```ts
// lib/order-state.ts — izin verilen geçişlerin tek adresi.
const TRANSITIONS = {
  taslak: ['odeme_bekliyor', 'iptal'],
  odeme_bekliyor: ['odendi', 'iptal'],
  odendi: ['kargolandi', 'iade_edildi'],
  kargolandi: ['teslim_edildi', 'iade_edildi'],
  teslim_edildi: ['iade_edildi'],
  iptal: [],
  iade_edildi: [],
} as const;

type OrderState = keyof typeof TRANSITIONS;

export function assertTransition(from: OrderState, to: OrderState): void {
  // Varsayılan REDDETMEKTİR: tabloda olmayan geçiş yoktur.
  if (!(TRANSITIONS[from] as readonly string[]).includes(to)) {
    throw new InvalidTransitionError(`${from} → ${to} geçişi tanımlı değil`);
  }
}
```

Geçiş **koşullu bir güncellemeyle** yazılır; okuyup kontrol edip yazmak yarışa açıktır, tek bir koşullu `UPDATE` ise atomiktir:

```sql
-- Beklenen mevcut durum WHERE'in parçasıdır. Başka bir istek araya
-- girdiyse bu güncelleme 0 satır etkiler ve uygulama bunu hata sayar.
UPDATE orders SET state = 'kargolandi'
 WHERE id = $1 AND state = 'odendi';
```

**2. Tekrarı ve yarışı idempotency anahtarları ile veritabanı kısıtları etkisiz kılar.** İstemci her mantıksal işlem için bir anahtar üretir; sunucu o anahtarı **kullanıcıyla birlikte benzersiz** olacak biçimde — yani `(user_id, idempotency_key)` bileşik anahtarıyla — saklar. İkinci deneme yeni bir işlem yaratmaz, ilkinin sonucunu döndürür.

```sql
CREATE TABLE refund_attempts (
  user_id         uuid NOT NULL,
  idempotency_key text NOT NULL,
  order_id        uuid NOT NULL,
  response        jsonb NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  -- Anahtar KULLANICIYLA BİRLİKTE benzersizdir. Yalnızca
  -- `idempotency_key text PRIMARY KEY` yazmak onu küresel olarak benzersiz
  -- kılar; anahtarı istemci ürettiği için iki kullanıcının anahtarı
  -- çakışabilir ve ikinci kullanıcıya BİRİNCİNİN saklanmış yanıtı döner.
  -- Tahmin edilemez bir anahtar bunu düzeltmez: bir kimliğin tahmin
  -- edilemez olması onu bir yetkilendirme yapmaz.
  PRIMARY KEY (user_id, idempotency_key)
);

-- Tek kullanımlık hak, uygulama koduyla değil kısıtla korunur:
CREATE UNIQUE INDEX coupon_once_per_user ON coupon_redemptions (coupon_id, user_id);
```

```ts
// Yarışı önleyen şey `if` değil, benzersizlik kısıtının kendisidir:
// eşzamanlı yirmi istekten yalnızca biri satırı ekleyebilir.
try {
  await db.couponRedemption.create({ data: { couponId, userId } });
} catch (error) {
  if (isUniqueViolation(error)) throw new AlreadyRedeemedError();
  throw error;
}
```

Sınırlı bir kaynak (stok, koltuk, teslimat aralığı) için kilit ya da koşullu düşüm kullanılır; iki kez satılmayı önleyen şey sunucudaki kilit mekanizmasıdır:

```sql
-- Koşul, stokun negatife düşmesini veritabanı seviyesinde imkânsız kılar.
UPDATE inventory SET stock = stock - $2
 WHERE sku = $1 AND stock >= $2;
```

**3. Para ve sayı alanları iş kuralı düzeyinde sınırlanır.** Tip doğrulaması yetmez: `-500` geçerli bir tam sayıdır. Sınırlar işin kuralından gelir ve sunucuda yazılır.

```ts
// İade tutarı: pozitif, tam sayı kuruş, ve ödenen tutarı AŞAMAZ.
// Üst sınır sabit bir sayı değil, siparişin kendi verisinden gelir.
const RefundSchema = z.object({
  orderId: z.string().uuid(),
  amountCents: z.number().int().positive(),
  idempotencyKey: z.string().min(16),
});

// Ham sorgunun döndürdüğü satırın biçimi AÇIKÇA yazılır; aşağıdaki
// `$queryRaw<OrderRow[]>` bu tipe dayanır.
type OrderRow = { id: string; state: OrderState; paid_cents: number };

export async function refund(input: unknown, session: Session) {
  const data = RefundSchema.parse(input);

  // HER ŞEY işlemin içinde. Kuralı işlemin DIŞINDA okuyup içeride yazmak,
  // bu belgenin "oku-kontrol-et-yaz" diye adlandırdığı hatanın ta kendisidir:
  // eşzamanlı iki iade isteği aynı `alreadyRefunded` değerini okur, ikisi de
  // kontrolü geçer ve sipariş iki kez iade edilir.
  return db.$transaction(async (tx: typeof db) => {
    // 1. Tekrar denetimi: bu anahtar daha önce işlendiyse yeni bir iade
    //    üretilmez, ilk çağrının sonucu aynen döndürülür.
    //
    //    Bu bir OKU-SONRA-YAZ'dır ve yarışa karşı güvenliği bu `if`'ten
    //    GELMEZ: eşzamanlı iki istek de `null` okuyabilir. Güvenliği veren
    //    şey, 4. adımdaki yazmayı `(user_id, idempotency_key)` bileşik
    //    birincil anahtarının reddetmesidir — kupon örneğindeki kuralın
    //    aynısı. Bu kısıt kaldırılırsa buradaki kontrol bir savunma değil,
    //    yalnızca bir hızlı yoldur ve çift iade geri gelir.
    const replay = await tx.refundAttempt.findUnique({
      where: {
        userId_idempotencyKey: {
          userId: session.userId,
          idempotencyKey: data.idempotencyKey,
        },
      },
    });
    if (replay !== null) return replay.response;

    // 2. Siparişi KİLİTLE. Kilit, bu siparişe ait tüm iadeleri sıraya sokar;
    //    sonraki okuma artık yarışa açık değildir. Sahiplik koşulu da burada,
    //    sorgunun kendisindedir.
    //    Tip argümanı ZORUNLUDUR, süs değil: tip verilmeyen bir `$queryRaw`
    //    `unknown` döndürür ve aşağıdaki `order.state` / `order.paid_cents`
    //    erişimleri derlenmez.
    const rows = await tx.$queryRaw<OrderRow[]>`
      SELECT id, state, paid_cents FROM orders
       WHERE id = ${data.orderId} AND owner_id = ${session.userId}
       FOR UPDATE`;
    const order = rows[0];
    if (order === undefined) throw new NotFoundError();

    // 3. Kurallar kilidin ARDINDAN ve aynı işlemin içinde değerlendirilir.
    assertTransition(order.state, 'iade_edildi');
    const alreadyRefunded = await refundedTotal(tx, order.id);
    if (data.amountCents > order.paid_cents - alreadyRefunded) {
      throw new BusinessRuleError('İade tutarı ödenen tutarı aşamaz');
    }

    const created = await tx.refund.create({
      data: { orderId: order.id, amountCents: data.amountCents },
    });

    // 4. Anahtar SONUÇLA birlikte yazılır — yazılmazsa 1. adım hiçbir zaman
    //    isabet etmez ve idempotency alanı şemada durup işlevsiz kalır.
    await tx.refundAttempt.create({
      data: {
        userId: session.userId,
        idempotencyKey: data.idempotencyKey,
        orderId: order.id,
        response: created,
      },
    });
    return created;
  });
}
```

Kaynak tüketimi de bir iş kuralıdır ve aynı yerde sınırlanır: sayfa başına kayıt sayısına üst sınır, tek istekte toplanabilecek işlem sayısına (GraphQL batching gibi) üst sınır, yükleme boyutuna üst sınır, ve ücretli üçüncü taraf entegrasyonlarının her birine harcama limiti.

```ts
// Sayfa boyutu istemciden gelir ama SUNUCUDA kırpılır — İKİ YÖNDE birden.
// Yalnızca `Math.min(..., 100)` yazmak üst sınırı koyar ve altını açık
// bırakır: "-5" → -5 (Prisma'da ters yönde sayfalama), "abc" → NaN (sorgu
// hata verir), "" ve "0" → 0. Bu belgenin "Sıfırı ve boş kümeyi unutmak"
// maddesi tam olarak bu satır içindir.
const DEFAULT_LIMIT = 25;
const MAX_LIMIT = 100;

const raw = Number(searchParams.get('limit') ?? DEFAULT_LIMIT);
const take = Number.isFinite(raw)
  ? Math.min(Math.max(Math.trunc(raw), 1), MAX_LIMIT)  // alt sınır 1, üst sınır 100
  : DEFAULT_LIMIT;                                      // NaN → varsayılana dön
```

**4. Her iş kuralı bir testle yazılır.** Bu bölümdeki hiçbir şey bir tarayıcı tarafından doğrulanamayacağı için, kuralların tek kanıtı testlerdir: negatif tutar reddedilir, kupon ikinci kez uygulanmaz, ödeme adımı atlanamaz, ve eşzamanlı yirmi istek tek bir sonuç üretir.

```ts
it('eşzamanlı yirmi istek kuponu yalnızca bir kez harcar', async () => {
  const sonuclar = await Promise.allSettled(
    Array.from({ length: 20 }, () => redeem(couponId, userId)),
  );
  expect(sonuclar.filter((s) => s.status === 'fulfilled')).toHaveLength(1);
});
```

## Sık yapılan hatalar

- **Girdi doğrulamasını iş kuralı sanmak.** `z.number()` bir tipi doğrular, bir kuralı değil. `-500`, `0`, `999999999` ve `0.001` hepsi geçerli sayılardır; hangilerinin geçerli **tutar** olduğu yalnızca işten öğrenilir.
- **Kuralı yalnızca istemcide zorlamak.** Arayüzdeki `min="1"` niteliği, devre dışı bırakılmış bir düğme ya da adımları sırayla gösteren bir sihirbaz hiçbir şeyi kısıtlamaz; API'ye doğrudan istek atmak bir tarayıcı bile gerektirmez.
- **Oku-kontrol-et-yaz üçlüsünü atomik sanmak.** Kontrolü geçen kod, kontrolün doğru olduğunu **yazma anında** garanti etmez. Yarış koşulunu önleyen şey koşullu güncelleme, benzersizlik kısıtı ya da açık bir kilittir; okumadan sonraki bir `if` değil.
- **İşlem (transaction) sınırlarını yanlış çizmek.** Ödemeyi alıp siparişi ayrı bir işlemde güncellemek, arada bir hata olduğunda parası alınmış ama siparişi olmayan bir kullanıcı bırakır. ASVS 2.3.3 bunu açıkça ister: iş mantığı işlemi ya bütünüyle başarılı olur ya da önceki doğru duruma geri alınır.
- **Yalnızca "mutlu yolu" test etmek.** Testler kullanıcının yapması **beklenen** sırayı kontrol eder; saldırgan tam olarak beklenmeyen sırayı dener. Adım atlama, adımı tekrar etme ve akışın ortasında geri dönme ayrıca test edilmelidir.
- **Hız sınırını yalnızca giriş sayfasına koymak.** Pahalı sorgular, dışa aktarma uç noktaları, arama, rapor üretimi ve ücretli API çağrısı yapan her uç nokta ayrıca sınırlanmalıdır; bunlar giriş denemesinden daha maliyetlidir.
- **Sıfırı ve boş kümeyi unutmak.** `amount: 0`, boş bir sepetle ödeme, sıfır adetli bir sipariş ve boş bir toplu işlem çoğu kontrolü geçer ve sayaçları, faturaları ya da bildirimleri beklenmedik durumlara sokar.
- **Zamanı istemciden almak.** Kampanya bitiş kontrolü istemcinin gönderdiği tarihe bakıyorsa, süresi dolmuş her indirim süresiz olarak geçerlidir. Zaman sunucudan okunur.

## Sınırlar

**Bu alan tanım gereği uygulamaya özgüdür; genel bir kural listesi yazılamaz.** Bir e-ticaret uygulamasında "iade tutarı ödenen tutarı aşamaz" bir kuraldır; bir muhasebe uygulamasında negatif bir tutar tam olarak beklenen şeydir ve onu engellemek işlevi bozar. Bir kuponun bir kez kullanılması bir kuraldır, ama "her ayın ilk siparişinde geçerli" başka bir kuraldır ve ikisi aynı koda benzer. Bu yüzden hiçbir statik kural iş mantığı hatası bulamaz: bulmak için uygulamanın **ne yapması gerektiğini** bilmek gerekir ve o bilgi kodda yazmaz. Kodda yazan şey uygulamanın ne yaptığıdır; hata tam olarak bu ikisinin farkındadır.

Bu, SaglitzSecure'un burada neden kural değil **protokol** sunduğunu açıklar. `deep_review_protocol` bir bulgu listesi üretmez; hangi soruların sorulacağını, hangi akışların yazılı hâle getirileceğini ve hangi geçişlerin sunucuda aranacağını söyler. Bu bölümdeki senaryolar bir kontrol listesi değil, bir **düşünme kalıbıdır**: benzerlerini kendi işinizde aramak için örnektir. Bir uygulamada bu bölümün hiçbir örneğinin geçerli olmaması tamamen mümkündür ve o durumda doğru cevap "temiz" değil, "bu uygulamanın kendi kuralları ayrıca çıkarılmalıdır"dır.

İkinci sınır kaynakla ilgilidir ve dürüstlük gerektirir: **CWE-840 bir kategoridir, bir zayıflık değildir**, ve MITRE 2019'dan beri kategorilerin eşleme için kullanılmasını önermemektedir — sayfası bu kimliğin gerçek dünya açıklarına eşlenmesini açıkça yasaklar (mapping status: PROHIBITED) ve kök neden analizi yapılıp üye zayıflıklara bakılmasını ister. Bu bölüm CWE-840'ı alanın adlandırılması için anar; belirli bir bulguya kimlik verilecekse CWE-841 (davranışsal iş akışının zorlanmaması) gibi eşlenebilir bir zayıflık kullanılmalıdır.

Üçüncü sınır kapsamdır: bu bölüm iş kurallarının **sunucuda zorlanmasını** anlatır. Kuralların ne olduğunun belirlenmesi (tehdit modelleme, kötüye kullanım senaryolarının çıkarılması), dolandırıcılık tespiti, davranışsal anomali analizi ve kimlik doğrulama sonrası risk puanlaması ayrı alanlardır ve burada kapsanmaz.

## Kaynaklar

- **OWASP Web Security Testing Guide (Stable) — 4.10 Business Logic Testing** — iş mantığı testinin dokuz alt testi: WSTG-BUSL-01 Test Business Logic Data Validation, -02 Test Ability to Forge Requests, -03 Test Integrity Checks, -04 Test for Process Timing, -05 Test Number of Times a Function Can Be Used Limits, -06 Testing for the Circumvention of Work Flows, -07 Test Defenses Against Application Misuse, -08 Test Upload of Unexpected File Types, -09 Test Upload of Malicious Files. <https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/README> (kontrol: 2026-08-15)
- **CWE-840: Business Logic Errors (kategori)** — alanın kanonik adlandırması: saldırganın bir uygulamanın iş mantığını yönlendirmesine olanak veren temel sorunları toplayan kategori. **Bir zayıflık değil kategoridir** ve MITRE bu kimliğin gerçek dünya açıklarına eşlenmesini yasaklamıştır; eşleme için üye zayıflıklara başvurulmalıdır. <https://cwe.mitre.org/data/definitions/840.html> (kontrol: 2026-08-15)
- **CWE-841: Improper Enforcement of Behavioral Workflow** — eşlenebilir (mapping: ALLOWED), Class seviyesinde zayıflık: birden fazla davranışın yapılması gereken bir oturumda, aktörün bu davranışları gerekli sırada yapmasının sağlanamaması; beklenmeyen sırada eylemlerle ya da adımları atlayarak iş mantığının yönlendirilmesi veya uygulamanın geçersiz bir duruma sokulması. Ebeveyni CWE-691 (Insufficient Control Flow Management). <https://cwe.mitre.org/data/definitions/841.html> (kontrol: 2026-08-15)
- **OWASP API Security Top 10 (2023) — API4:2023 Unrestricted Resource Consumption** — sömürünün basit API istekleriyle ve tek bir makineden ya da bulut kaynaklarından eşzamanlı olarak yapılabildiği; eksik ya da yanlış yapılandırıldığında açık bırakan sınırlar (yürütme zaman aşımı, azami bellek, yükleme boyutu, tek istekte yapılacak işlem sayısı — örneğin GraphQL batching —, sayfa başına kayıt sayısı, üçüncü taraf sağlayıcıların harcama limiti); önleme olarak tüm gelen parametre ve yüklerde azami boyutun tanımlanması, iş ihtiyacına göre ayarlanmış hız sınırlama ve tüm servis sağlayıcılar için harcama limiti. <https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/> (kontrol: 2026-08-15)
- **OWASP ASVS 5.0.0 — V2 Validation and Business Logic, V2.3 Business Logic Security** — 2.3.1 (akışların yalnızca beklenen sıralı adım düzeninde ve adım atlanmadan işlenmesi), 2.3.2 (belgelenmiş iş mantığı sınırlarının uygulanması), 2.3.3 (iş mantığı işlemlerinin ya bütünüyle başarılı olması ya da önceki doğru duruma geri alınması), 2.3.4 (sınırlı sayıdaki kaynakların — koltuk, teslimat aralığı — mantık oynanarak iki kez ayrılamaması için kilit mekanizmaları), ayrıca V2.4 Anti-automation 2.4.1 (aşırı çağrıya karşı otomasyon karşıtı denetimler). Sürüm etiketine sabitlenmiş kalıcı bağlantı. <https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md> (kontrol: 2026-08-15)
