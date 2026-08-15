---
id: doctrine/secrets-management
title: Sır yönetimi
updated: 2026-08-15
confidence: stable
sources:
  - title: "OWASP ASVS 5.0.0 — V13 Configuration, V13.3 Secret Management"
    url: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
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

**Özel anahtar dosyaları bu hikâyenin en pahalı sürümüdür.** Bir `.pem`, `.p12`, `.key`, `.jks` veya `id_rsa` dosyası depoya girdiğinde kaybedilen şey tek bir hesabın erişimi değil, bir **kimliktir** — ve kimlik, API anahtarı gibi bir panelden iki tıkla değiştirilemez.

Somut senaryo: bir ekip dağıtımı kolaylaştırmak için sunucuya bağlanan CI anahtarını (`deploy_key`) depoya koyar. Aradan bir yıl geçer, ekip değişir, kimse dosyanın orada olduğunu hatırlamaz. Bir stajyer deponun bir kopyasını kendi GitHub hesabına iter. Artık:

- O anahtarı taşıyan herkes üretim sunucusuna `deploy` kullanıcısı olarak girebilir. Sunucudaki log'larda bu, meşru bir dağıtımdan ayırt edilemez.
- Anahtarı "iptal etmek" diye bir işlem yoktur; sunuculardaki `authorized_keys` dosyalarından tek tek çıkarılması, tüm makinelerde bunun doğrulanması ve yenisinin dağıtılması gerekir. Bir makine atlanırsa kapı açık kalır.

Anahtar türü değiştikçe temizlik maliyeti de değişir ve hiçbiri "sağlayıcı panelinden iptal et" değildir:

- **TLS özel anahtarı** (`.key`, `.pem`): sertifikanın iptal edilmesi (revocation) ve yeniden düzenlenmesi gerekir. İptal listelerinin yayılması anlıksa değildir; bu arada saldırgan alan adınız adına geçerli TLS sunabilir.
- **Kod/uygulama imzalama anahtarı** (`.p12`, `.jks`, `.keystore`): saldırgan sizin adınıza imzalı yazılım üretebilir — kullanıcılar için bu, sizin yayınladığınız güncellemeden ayırt edilemez. Anahtar döndürüldükten sonra dağıtılmış tüm yapıların yeniden imzalanması, bazı durumlarda (Android upload key gibi) mağazadan anahtar sıfırlaması istenmesi gerekir.
- **SSH özel anahtarı** (`id_rsa`, `id_ed25519`, `deploy_key`): tüm sunucularda `authorized_keys` girdisinin kaldırılması ve yeni anahtarın dağıtılması gerekir.
- **JWT/token imzalama anahtarı**: saldırgan istediği kullanıcı için geçerli token üretebilir. Anahtar döndürülünce **tüm oturumlar** geçersiz olur; yani düzeltmenin kendisi bir kesintidir.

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

Sızan şey bir **özel anahtar dosyasıysa** birinci adım türe göre değişir; sırayı bozmayın, önce kimliği geçersiz kılın:

```bash
# SSH anahtarı — "iptal" diye bir işlem yoktur: her sunucudaki `authorized_keys`
# girdisi tek tek kaldırılır. Eşleşme PARMAK İZİ üzerinden yapılamaz; parmak izi
# (`ssh-keygen -lf`) `authorized_keys` içinde hiç geçmez, orada duran şey base64
# anahtar gövdesidir. O yüzden önce özel anahtardan açık anahtar türetilir:
ssh-keygen -y -f ./deploy_key > ./deploy_key.pub
KEY_BODY=$(awk '{print $2}' ./deploy_key.pub)

# Kaldırma, anahtar gövdesi üzerinden ve SABİT DİZE olarak yapılır (`grep -F`):
# base64 gövdedeki `/` ve `+` karakterleri bir regex'te ya da bir `sed` adresinde
# ayrıca kaçırılmak zorundadır. Yönlendirme dosyayı boşaltacağı için önce kopya
# alınır; `&&` sayesinde kopya alınamazsa hedef dosyaya dokunulmaz.
for host in web1 web2 db1; do
  ssh "$host" "cp ~/.ssh/authorized_keys ~/.ssh/authorized_keys.bak && \
    grep -vF '$KEY_BODY' ~/.ssh/authorized_keys.bak > ~/.ssh/authorized_keys"
done

# Yenisini üret, dağıt ve HER makinede girdinin gittiğini ayrıca doğrula —
# atlanan tek bir sunucu, kapının açık kalması demektir.
ssh-keygen -t ed25519 -C "deploy@ci" -f ./deploy_key_yeni
for host in web1 web2 db1; do
  echo -n "$host: "; ssh "$host" "grep -cF '$KEY_BODY' ~/.ssh/authorized_keys || true"  # 0 beklenir
done

# TLS anahtarı — sertifikayı iptal et ve yeniden düzenle (örnek: certbot)
certbot revoke --cert-path /etc/letsencrypt/live/site.example/cert.pem --reason keyCompromise
certbot certonly --force-renewal -d site.example

# İmzalama anahtarı (Android upload key) — mağazadan anahtar sıfırlaması istenir,
# ardından dağıtılmış yapılar yeni anahtarla yeniden imzalanır.
keytool -genkeypair -v -keystore yeni-upload.jks -keyalg RSA -keysize 4096 -validity 10000
```

Anahtarın hiç depoya girmemesi için kaynak yerine **referans** commit edilir:

```dotenv
# .env.example — dosya yolu ya da vault yolu commit edilir, içerik değil
TLS_KEY_PATH=/etc/ssl/private/site.key
SIGNING_KEY_REF=vault://kv/prod/signing-key
```

## Sık yapılan hatalar

- **`.gitignore`'a eklemenin geçmişi temizlediğini sanmak.** `.gitignore` yalnızca *izlenmeyen* dosyalar için çalışır; zaten commit edilmiş bir dosya izlenmeye devam eder ve geçmişteki kopyası hiçbir koşulda kaybolmaz.
- **Anahtarı iptal etmeden yalnızca dosyadan silmek.** Temizlik, sızmış bir anahtarı geçersiz kılmaz. Sırrı gören taraf onu çoktan kopyalamıştır; tek gerçek çözüm rotasyondur.
- **"Depo özel, sorun yok" varsayımı.** Depo görünürlüğü zamanla değişen bir ayardır; sırrın geçerliliği değişmez. Ayrıca özel depoya erişimi olan herkes (eski çalışanlar, CI entegrasyonları, yedekler) sırra da erişir.
- **`NEXT_PUBLIC_` / `VITE_` önekini "değişken okunmuyordu, önek ekleyince çalıştı" diye eklemek.** Bu önek bir erişim düzeltmesi değil, bir **yayınlama kararıdır**. Değişken sunucuda okunmuyorsa sorun kodun çalıştığı yerdedir; öneki eklemek sorunu çözmez, sırrı herkese açar.
- **Test/staging anahtarlarını zararsız saymak.** Test anahtarı çoğu zaman gerçek hesabın alt kimliğidir, gerçek müşteri verisine bakan bir staging veritabanına bağlıdır ve saldırgana ortamın yapısını anlatır. Ayrıca alışkanlık taşınır: bugün test anahtarını commit eden ekip, yarın üretim anahtarını da commit eder.
- **Özel anahtar dosyasını "parola korumalı" diye commit etmek.** Bir `.p12` ya da şifreli `.pem`, yalnızca üzerindeki parola kadar güçlüdür; dosya elde olduğunda parola çevrimdışı ve sınırsız denenebilir. Ayrıca o parola çoğu zaman aynı depodaki bir CI yapılandırmasında durur.
- **Sırrı CI ayarlarına koyup log'ları unutmak.** `echo $API_KEY`, `set -x` veya hata ayıklama amaçlı bir `console.log(process.env)`, sırrı build log'una yazar; log'lar genelde koddan daha uzun süre ve daha geniş erişimle saklanır.

## Sınırlar

Bazı anahtarlar **tasarım gereği geneldir** ve bunları sır saymak, doğru yapılmış işi hata gibi gösterir. Stripe publishable key (`pk_live_…`), Supabase anon key, Web Push VAPID public key, Firebase web config, OAuth client id — hepsi istemciye gitmek üzere üretilmiştir ve tek başlarına yetki taşımazlar; arkalarındaki güvenlik sunucudaki yetkilendirmeden (Stripe'ta secret key, Supabase'de RLS politikaları) gelir.

Ayırt edici soru şudur: **bu değeri bilen biri, sunucunun yetkilendirmesini atlayabilir mi?** Cevap hayırsa, o değer bir sır değildir ve depoda durması normaldir. Bu ayrım Supabase'de özellikle kritiktir: anon key genel olmakla birlikte, RLS kapalıysa o anahtar fiilen tam veritabanı erişimine dönüşür — yani "genel anahtar" güvenliği anahtarın kendisinden değil, sunucu tarafındaki politikadan alır.

Aynı mantık anahtar **dosyalarının** yarısı için de geçerlidir: bir anahtar çiftinin genel yarısı yayılmak üzere üretilmiştir. `id_rsa.pub`, `id_ed25519.pub`, `authorized_keys`, `known_hosts`, `*.crt`, `*.cer` ve `fullchain.pem` gibi sertifika dosyaları depoda bulunabilir ve bulunmaları normaldir — bir TLS sertifikası zaten her ziyaretçiye gönderilir, bir SSH genel anahtarı zaten sunucuya konulmak içindir. Bunları bulgu saymak, `pk_live_` ve Supabase anon key örneğindeki hatanın aynısıdır: doğru yapılmış işi hata gibi göstermek.

Sınır burada incelir ve bu bölümün kapsayamadığı yer başlar: `.pem` uzantısı tek başına hiçbir şey söylemez — aynı uzantı hem genel sertifika (`-----BEGIN CERTIFICATE-----`) hem özel anahtar (`-----BEGIN PRIVATE KEY-----`, `-----BEGIN RSA PRIVATE KEY-----`, `-----BEGIN OPENSSH PRIVATE KEY-----`) taşır. Ayrım dosya adında değil, **içerikteki PEM başlığındadır**; yalnızca dosya adına bakan bir kontrol iki yönde de yanılır. Ayrıca test sabitleri (test fixture) olarak commit edilmiş, hiçbir yerde kullanılmayan anahtarlar gerçek bir açık değildir — ama bir insanın bunu doğrulaması gerekir, çünkü "bu test anahtarı" cümlesi tam olarak üretim anahtarları için de kurulan cümledir.

Üçüncü sınır: bu bölüm sırların *depoya girmemesini* anlatır; sırların *çalışma anında korunmasını* (bellekte tutulma süresi, log maskeleme, HSM destekli imzalama, çok kiracılı ortamda izolasyon) kapsamaz. ASVS L3 seviyesinde donanım destekli bir çözüm beklenir ve bu, ortam değişkeni yaklaşımının yeterli olmadığı bir durumdur.

## Kaynaklar

- **OWASP ASVS 5.0.0 — V13 Configuration, V13.3 Secret Management** — 13.3.1 (key vault kullanımı; sırlar kaynak kodunda ve build çıktısında bulunmaz), 13.3.2 (en az yetki), 13.3.3 (izole güvenlik modülü / HSM), 13.3.4 (süre sonu ve rotasyon). Sürüm etiketine sabitlenmiş kalıcı bağlantı. <https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md> (kontrol: 2026-08-14)
- **CWE-798: Use of Hard-coded Credentials** — gömülü kimlik bilgisi zayıflığının kanonik tanımı. <https://cwe.mitre.org/data/definitions/798.html> (kontrol: 2026-08-14)
- **NIST SP 800-218 — Secure Software Development Framework (SSDF) v1.1, PW.4 ve PW.9** — güvenli varsayılanlarla yapılandırma ve yeniden kullanılan bileşenlerin denetimi. <https://csrc.nist.gov/pubs/sp/800/218/final> (kontrol: 2026-08-14)
