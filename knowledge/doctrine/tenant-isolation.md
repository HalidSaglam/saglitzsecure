---
id: doctrine/tenant-isolation
title: Kiracı izolasyonu
updated: 2026-08-15
confidence: stable
sources:
  - title: "OWASP ASVS 5.0.0 — V8 Authorization, 8.4.1 (kiracılar arası denetimler)"
    url: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
    checked: 2026-08-15
  - title: "CWE-566: Authorization Bypass Through User-Controlled SQL Primary Key"
    url: https://cwe.mitre.org/data/definitions/566.html
    checked: 2026-08-15
  - title: "PostgreSQL Belgeleri — 5.9. Row Security Policies"
    url: https://www.postgresql.org/docs/current/ddl-rowsecurity.html
    checked: 2026-08-15
---

## Kısa cevap

Kiracı kimliği **istemciden değil oturumdan** gelir, ve izolasyon **veri katmanında** zorlanır — uygulama katmanında değil. Pratikte bu iki şeyden birini gerektirir: veritabanı düzeyinde satır seviyesi güvenlik (PostgreSQL'de RLS), ya da hiçbir sorgunun kaçamayacağı biçimde zorunlu kılınmış bir `tenantId` koşulu.

Bu kural iki yere daha uzanır ve unutulan yerler genellikle bu ikisidir: **paylaşılan önbellek anahtarları kiracı kimliğini içermek zorundadır**, ve **arka plan işleri de kiracı bağlamını taşır**. Bir kuyruk görevi, bir zamanlanmış rapor ya da bir webhook işleyicisi HTTP oturumu olmadan çalışır; kiracı bağlamı oraya elle taşınmazsa o kod yolu tüm kiracıları görür.

## Neden önemli

Çok kiracılı bir uygulamada tek bir eksik `WHERE` koşulu, tek bir kullanıcının verisini değil **başka bir şirketin tüm verisini** açar. Zarar tek kayıt değil, tek müşteridir; ve çoğu SaaS sözleşmesinde bu, düzeltilebilir bir hata değil, feshedilebilir bir ihlaldir.

Somut senaryo — kiracı kimliğinin istemciden alınması:

```ts
// İstek: GET /api/reports?tenantId=42
const tenantId = request.nextUrl.searchParams.get('tenantId');
const reports = await db.report.findMany({ where: { tenantId } });
```

Bu kod, kullanıcı yalnızca kendi kiracısının bağlantılarına tıkladığı sürece doğru çalışır. Ama `tenantId=43` yazmak bir saldırı aracı gerektirmez; adres çubuğu yeter. Aynı hata daha sinsi biçimlerde de görünür: kiracıyı bir `X-Tenant-Id` başlığından, bir gizli form alanından, `localStorage`'dan okunup gövdeye eklenmiş bir alandan ya da imzası doğrulanmadan çözülmüş bir JWT'nin talebinden almak. Hepsinin ortak yanı, değerin **saldırganın yazabildiği bir yerden** gelmesidir.

İkinci senaryo daha yaygındır ve kod incelemesinde daha zor görülür — kiracı oturumdan gelir, ama tek bir sorgu koşulu unutur:

```ts
// Doğru: liste uç noktası kiracıyı filtreler.
const invoices = await db.invoice.findMany({ where: { tenantId: session.tenantId } });

// Yanlış: tekil kayıt uç noktası yalnızca birincil anahtarla sorgular.
const invoice = await db.invoice.findUnique({ where: { id: params.id } });
```

İkinci satır, CWE-566'nın tarif ettiği durumun tam kendisidir: aktörün denetleyebildiği bir birincil anahtarla, o aktörün erişmemesi gereken kayıtları içeren bir tabloya sorgu çalıştırılır. Yüz uç noktalı bir uygulamada doksan dokuzunun doğru olması bir şey ifade etmez; izolasyon, en zayıf sorgunun seviyesindedir.

Üçüncü senaryo, uygulama katmanına güvenmenin neden yetmediğini gösterir. Sorgular bir servis katmanından geçtiği ve o katman `tenantId` eklediği için sistem güvenli sayılır. Sonra biri şunları yazar: bir veri taşıma (migration) betiği, bir yönetim paneli sorgusu, bir `psql` ile çalıştırılan destek sorgusu, bir analitik dışa aktarma işi, bir ORM'in ham SQL kaçış kapısı (`db.$queryRaw`). Bunların hiçbiri o servis katmanından geçmez. Uygulama katmanındaki izolasyon **her yeni kod yolunun kendini hatırlamasına** bağlıdır; veri katmanındaki izolasyon ise unutmayı imkânsız kılar.

Dördüncü senaryo sessizdir ve genellikle üretimde, yük altında ortaya çıkar — paylaşılan önbellek:

```ts
// Anahtar kiracıyı içermiyor: ilk isteği yapan kiracının raporu
// önbelleğe girer ve sonraki her kiracıya AYNI yanıt servis edilir.
const cached = await redis.get(`report:monthly:${month}`);
```

Burada uygulama kodu, veritabanı sorgusu ve yetkilendirme kontrollerinin hepsi doğrudur. Sızıntı önbellekte olur ve hiçbir sorgu log'unda görünmez. Aynı hatanın HTTP kenarındaki sürümü, kiracıya özel bir yanıtın `Cache-Control: public` ile bir CDN'e verilmesidir.

## Doğru yapılandırma

Kiracı izolasyonu üç katmanda birden kurulur: kimliğin **kaynağı**, sorgunun **zorlanması**, ve oturum dışında çalışan kod yollarının **bağlam taşıması**.

**1. Kiracı kimliği yalnızca sunucu tarafı oturumdan okunur.** İstemciden gelen hiçbir alan bu değerin kaynağı olamaz; alt alan adı ya da yol parametresi gibi görünür bir gösterge varsa, o gösterge oturumdaki değere karşı **doğrulanır**, ona güvenilmez.

```ts
// lib/tenant.ts — kiracı kimliğinin tek meşru kaynağı.
export async function currentTenantId(request: Request): Promise<string> {
  const session = await getServerSession(request);
  if (session === null) throw new UnauthorizedError();

  // URL'deki kiracı yalnızca bir GÖSTERGEDİR, bir kimlik değil.
  // Oturumdakiyle uyuşmuyorsa istek reddedilir; sessizce oturumdaki
  // değere düşmek, saldırgana hangi kiracıların var olduğunu söyler.
  const fromUrl = new URL(request.url).searchParams.get('tenant');
  if (fromUrl !== null && fromUrl !== session.tenantId) {
    throw new ForbiddenError();
  }
  return session.tenantId;
}
```

**2a. Tercih edilen yol — veri katmanında satır seviyesi güvenlik (PostgreSQL RLS).** Bir tabloda satır güvenliği açıldığında, satır seçen ya da değiştiren her normal erişimin bir politika tarafından **açıkça izinli kılınması** gerekir; hiç politika yoksa varsayılan olarak reddedilir ve hiçbir satır görünmez. Unutmanın sonucu "her şeyi görmek" değil, "hiçbir şeyi görmemek"tir — sessiz sızıntı yerine gürültülü bir arıza.

```sql
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;

-- Tablo sahibi normalde RLS'i ATLAR. Uygulama tablonun sahibi olan
-- rolle bağlanıyorsa (çoğu kurulum böyledir) bu satır olmadan politika
-- hiç uygulanmaz ve izolasyon var sanılırken yoktur.
ALTER TABLE invoices FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON invoices
  USING (tenant_id = current_setting('app.tenant_id')::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id')::uuid);
-- USING okumayı ve mevcut satırların değiştirilmesini süzer;
-- WITH CHECK yazılan/eklenen satırın başka bir kiracıya AİT OLMASINI
-- engeller. Yalnızca USING yazmak, veri çalınmasını önlerken veri
-- YERLEŞTİRİLMESİNİ önlemez.
```

Kiracı bağlamı, her isteğin başında ve **işlemin (transaction) içinde** ayarlanır. Bağlantı havuzu (connection pool) bağlantıları istekler arasında paylaştırır; `SET` yerine `set_config(..., true)` kullanılırsa değer işlem sonunda düşer ve bir sonraki isteğe sızmaz:

```sql
SELECT set_config('app.tenant_id', $1, true);  -- üçüncü argüman: yalnızca bu işlem boyunca
```

Uygulamanın bağlandığı rolün `BYPASSRLS` yetkisi olmamalı ve süper kullanıcı olmamalıdır; süper kullanıcılar ve `BYPASSRLS` özniteliği taşıyan roller satır güvenliğini her koşulda atlar.

**2b. RLS mümkün değilse — sorgu düzeyinde zorunlu koşul.** Koşul her çağrı yerinde elle yazılmaz; kiracı kapsamını **tek bir yardımcının** ürettiği bir nesneden alır ve veri erişimi yalnızca o yardımcının döndürdüğü nesne üzerinden yapılır.

Burada ORM'in "her sorguya `where` enjekte et" tarzı genel bir kancasını **bilerek kullanmıyoruz**: ekleme (`create`, `createMany`) işlemleri `where` argümanı kabul etmez, dolayısıyla her işleme körlemesine `where` ekleyen bir kanca tam olarak kiracı koşulunun en kritik olduğu yerde — satır **yazılırken** — hata verir. Kapsam açıkça, işlem türüne göre yazılır:

```ts
// lib/scoped-db.ts — kiracıya bağlı veri erişiminin tek adresi.
// `where` kabul EDEN işlemlerde koşul otomatik eklenir; `create` gibi
// kabul ETMEYEN işlemlerde kiracı, verinin kendisine yazılır.
export function scopedDb(tenantId: string) {
  // Tek yardımcı hem `where` hem `data` için kullanılır ve kiracı kimliğini
  // DAİMA sona yazar — yani çağıranın gönderdiği bir `tenantId` her iki
  // tarafta da ezilir. `data`'yı kapsamsız bırakmak sessiz bir kaçış yolu
  // açardı: `updateMany(..., { tenantId: 'baska' })` satırı kiracının
  // DIŞINA taşır ve `where` koşulu bunu engellemez, çünkü koşul satırın
  // taşınmadan ÖNCEKİ hâline bakar.
  const withTenant = <T extends object>(value?: T) => ({ ...(value ?? {}), tenantId });

  return {
    // Okuma ve koşullu yazma: kapsam `where`'e girer.
    findMany: (where?: object) => db.invoice.findMany({ where: withTenant(where) }),
    findOne: (where: object) => db.invoice.findFirst({ where: withTenant(where) }),
    count: (where?: object) => db.invoice.count({ where: withTenant(where) }),
    updateMany: (where: object, data: object) =>
      db.invoice.updateMany({ where: withTenant(where), data: withTenant(data) }),
    deleteMany: (where: object) => db.invoice.deleteMany({ where: withTenant(where) }),

    // Ekleme: `where` YOKTUR. Kiracı kimliği verinin parçası olarak
    // yazılır ve çağıranın gönderdiği bir `tenantId` varsa EZİLİR —
    // istemciden gelen bir kiracı değeri asla kaydedilmez.
    create: (data: object) => db.invoice.create({ data: withTenant(data) }),
    createMany: (rows: object[]) =>
      db.invoice.createMany({ data: rows.map((r) => withTenant(r)) }),
  };
}
```

Bu kalıbın iki bilinen boşluğu vardır ve ikisi de kapatılmak zorundadır: **ham SQL** (`$queryRaw`, `$executeRaw` ya da doğrudan sürücü çağrıları) bu yardımcıdan geçmez ve koşulu kendisi taşımalıdır; **tekil kayıt sorguları** (`findUnique`, birincil anahtarla `update`/`delete`) çoğu ORM'de yalnızca benzersiz alan kabul ettiği için kiracı koşulunu `where`'e almayabilir — bu yüzden yukarıda `findFirst`/`updateMany`/`deleteMany` tercih edilmiştir; bunlar rastgele bir koşul kabul eder ve kiracıya ait olmayan bir kayıt için sıfır satır döndürür. Genel olarak: **bu katman bir kolaylıktır, bir garanti değildir.** Garanti veren tek katman 2a'daki RLS'tir; 2b yalnızca RLS'in mümkün olmadığı yerde ikinci en iyi seçenektir.

**3. Önbellek anahtarları ve arka plan işleri kiracıyı taşır.** Paylaşılan her anahtar alanı kiracıyla parçalanır; oturumu olmayan her yürütme bağlamına kiracı kimliği açık bir argüman olarak geçirilir.

```ts
// Önbellek anahtarı: kiracı öneki, isteğe bağlı bir ayrıntı değil.
const key = `tenant:${tenantId}:report:monthly:${month}`;

// Kuyruk görevi: kiracı iş yüküne yazılır ve işleyicide oturum yerine
// ondan okunur. Görev kaydedilirken doğrulanan kiracı, çalışırken
// yeniden doğrulanır — kiracı bu arada askıya alınmış olabilir.
await queue.add('monthly-report', { tenantId, month });
```

Kiracıya özel hiçbir HTTP yanıtı paylaşılan bir önbelleğe girmemelidir:

```http
Cache-Control: private, no-store
Vary: Cookie
```

**4. İzolasyonun kanıtı bir testtir.** Her kaynak türü için, A kiracısının oturumuyla B kiracısının kaydına erişmeyi deneyen bir test yazılır. Bu test, bu bölümdeki her şeyin tek somut güvencesidir.

```ts
it('A kiracısı B kiracısının faturasını göremez', async () => {
  const response = await request(app)
    .get(`/api/invoices/${bKiracisininFaturaId}`)
    .set('Cookie', aKiracisininOturumu);
  expect(response.status).toBe(404);
});
```

## Sık yapılan hatalar

- **Kiracı kimliğini istekten okumak.** Sorgu dizesi, yol parametresi, istek gövdesi, özel bir başlık ya da imzası doğrulanmamış bir token talebi — hepsi saldırganın yazdığı metindir. Alt alan adı da (`musteri-a.uygulama.example`) tek başına bir kimlik değildir; oturumdaki değere karşı doğrulanmalıdır.
- **İzolasyonu yalnızca uygulama katmanında kurmak.** Servis katmanına güvenmek, o katmandan geçmeyen her kod yolunu (migration'lar, yönetim betikleri, analitik işleri, ham SQL, destek sorguları) izolasyonun dışında bırakır.
- **RLS'i açıp `FORCE ROW LEVEL SECURITY` yazmamak.** Uygulama tablonun sahibi olan rolle bağlanıyorsa politikalar hiç uygulanmaz. Kurulum doğru görünür, testler geçer, izolasyon yoktur.
- **Kiracı bağlamını işlem dışında ayarlamak.** Bağlantı havuzunda `SET app.tenant_id` bağlantı ömrü boyunca kalır; bağlantı bir sonraki isteğe verildiğinde önceki kiracının bağlamı hâlâ oradadır. Bu, izolasyon hatalarının en zor teşhis edilen türüdür: yalnızca yük altında ve rastgele görünür.
- **Önbellek anahtarında kiracıyı unutmak.** Redis, bellek içi bir `Map`, bir CDN ya da bir HTTP önbelleği — paylaşılan her anahtar alanı kiracıyla parçalanmalıdır. Bu sızıntı hiçbir sorgu log'unda görünmez.
- **Arka plan işlerini kapsam dışı saymak.** Zamanlanmış raporlar, webhook işleyicileri, dışa aktarma işleri ve yeniden deneme kuyrukları HTTP oturumu olmadan çalışır; kiracı bağlamı elle taşınmazsa bu kod yolları tüm kiracıları görür.
- **Toplam ve sayaç sorgularını unutmak.** `count`, `sum` ve gösterge paneli toplamları çoğu zaman ayrı yazılır ve kiracı koşulunu almaz. Sonuç tek tek kayıtları sızdırmaz ama başka kiracıların hacmini, cirosunu ve büyümesini sızdırır.
- **Dosya depolamayı ayrı düşünmek.** S3 nesne yolları, yüklenen dosya adları ve imzalı URL'ler de kiracıyla ayrılmalıdır; veritabanı izolasyonu nesne deposunu kapsamaz.

## Sınırlar

**Tek kiracılı bir uygulamada bu bölüm geçerli değildir.** Bir kurulumun tek bir müşteriye hizmet ettiği, her müşteriye ayrı bir veritabanı ve ayrı bir dağıtım verildiği mimarilerde burada anlatılan hiçbir denetim gerekmez; `tenantId` kolonu aramak ve bulamamak bir bulgu değildir. Bu bölümü bir uygulamaya uygulamadan önce sorulacak soru şudur: aynı veritabanı, aynı önbellek ya da aynı nesne deposu birden fazla müşterinin verisini taşıyor mu? Cevap hayırsa bölüm kapsam dışıdır ve öyle söylenmelidir.

**İkinci ve daha önemli sınır: izolasyonun doğruluğu ancak kiracılar arası bir testle gösterilir — kod okumakla değil.** Bir insan ya da bir araç, sorguların doğru göründüğünü okuyabilir; okuyamayacağı şey, o okumayı yapmadığı yüzüncü kod yoludur. Kanıt, A kiracısının oturumuyla B kiracısının kaynağına erişmeyi deneyen ve reddedildiğini gören bir testtir. Bu test yazılmadıysa izolasyon **bilinmiyor** demektir; "muhtemelen doğru" demek değil.

Üçüncü sınır SaglitzSecure'un kendisiyle ilgilidir: bu bölüm statik olarak denetlenemez. Aracın hiçbir kuralı eksik bir kiracı koşulunu bulamaz ve bulmayı denemesi de doğru olmaz — hangi kolonun kiracıyı temsil ettiği (`tenantId`, `org_id`, `workspace`, `account_id`) ve hangi tabloların kiracıya ait olduğu tamamen uygulamaya özgüdür. Bir kolon adı desenine bakan bir kural, kiracıya ait olmayan paylaşılan sözlük tablolarında yanlış alarm üretir ve adı beklenene benzemeyen gerçek kiracı tablolarını kaçırır. `deep_review_protocol` burada bir kural değil, bir soru listesi sunar.

Dördüncü sınır kapsamdır: bu bölüm mantıksal izolasyonu anlatır. Fiziksel/kiracı başına altyapı izolasyonu, şifreleme anahtarlarının kiracı başına ayrılması, kaynak kotaları ve gürültülü komşu (noisy neighbour) sorunları burada kapsanmaz; bunlar mimari kararlardır ve ayrı bir değerlendirme gerektirir.

## Kaynaklar

- **OWASP ASVS 5.0.0 — V8 Authorization, 8.4.1 (kiracılar arası denetimler)** — 8.4.1: çok kiracılı uygulamaların, tüketici işlemlerinin etkileşim izni olmayan kiracıları **asla** etkilememesini sağlayan kiracılar arası denetimler kullanması. Ayrıca 8.2.2 (veri düzeyi erişimin açık izne bağlanması) ve 8.3.1 (kuralların güvenilen bir servis katmanında zorlanması) bu bölümün veri katmanı iddiasını destekler. Sürüm etiketine sabitlenmiş kalıcı bağlantı. <https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md> (kontrol: 2026-08-15)
- **CWE-566: Authorization Bypass Through User-Controlled SQL Primary Key** — CWE-639'un veri katmanına özgü varyantı: ürün, bir aktörün erişmemesi gereken kayıtları içeren bir tabloyu kullanır ama SQL ifadesini o aktörün denetleyebildiği bir birincil anahtarla çalıştırır. Kiracı koşulu eksik bir tekil kayıt sorgusunun kanonik tanımıdır. <https://cwe.mitre.org/data/definitions/566.html> (kontrol: 2026-08-15)
- **PostgreSQL Belgeleri — 5.9. Row Security Policies** — `ALTER TABLE … ENABLE ROW LEVEL SECURITY` sonrası satır seçen ya da değiştiren her normal erişimin bir politikayla izinli kılınması gerektiği; politika yoksa varsayılan-reddet davranışı (hiçbir satır görünmez ve değiştirilemez); tablo sahibinin RLS'i normalde atladığı ve `FORCE ROW LEVEL SECURITY` ile kendini politikalara tabi kılabildiği; süper kullanıcıların ve `BYPASSRLS` özniteliği taşıyan rollerin satır güvenliğini her zaman atladığı. <https://www.postgresql.org/docs/current/ddl-rowsecurity.html> (kontrol: 2026-08-15)
