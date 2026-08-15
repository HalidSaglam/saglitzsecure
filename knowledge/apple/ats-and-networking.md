---
id: apple/ats-and-networking
title: App Transport Security ve ağ bağlantıları
updated: 2026-08-14
confidence: stable
sources:
  - title: "Apple Developer — Preventing Insecure Network Connections (NSAppTransportSecurity)"
    url: https://developer.apple.com/documentation/security/preventing-insecure-network-connections
    checked: 2026-08-14
  - title: "Apple Developer — Information Property List (NSAppTransportSecurity ve NSExceptionDomains anahtarları)"
    url: https://developer.apple.com/documentation/bundleresources/information-property-list
    checked: 2026-08-14
  - title: "Apple Platform Security"
    url: https://support.apple.com/guide/security/welcome/web
    checked: 2026-08-14
  - title: "CWE-319: Cleartext Transmission of Sensitive Information"
    url: https://cwe.mitre.org/data/definitions/319.html
    checked: 2026-08-14
---

## Kısa cevap

App Transport Security (ATS) iOS, iPadOS, macOS, tvOS, watchOS ve visionOS'ta **varsayılan olarak açıktır** ve açık kalmalıdır: uygulamanın `URLSession` üzerinden yaptığı bağlantılar HTTPS ve modern TLS gerektirir. `NSAllowsArbitraryLoads: true`, bu korumayı tek bir satırla uygulamanın **tüm** trafiği için kapatır. Gerçekten HTTPS sunamayan bir alan varsa, çözüm `NSExceptionDomains` altında yalnızca o alanı kapsayan dar bir istisnadır.

## Neden önemli

`NSAllowsArbitraryLoads` bir "geliştirme kolaylığı" gibi görünür, çünkü genelde şöyle eklenir: yerel test sunucusu HTTPS sunmuyordur, uygulama bağlanamaz, hızlı bir arama sonucu bu anahtarı gösterir, sorun çözülür ve anahtar `Info.plist`'te kalır.

Sonra şu olur: uygulama App Store'a çıkar. Kullanıcı bir kafenin ya da otelin Wi-Fi'ına bağlanır. Uygulama analiz olaylarını, kimlik doğrulama isteklerini, profil verilerini gönderir. ATS kapalı olduğu için:

1. Sunucu tarafındaki bir yapılandırma hatası veya bir HTTP yönlendirmesi, isteğin düz metin gitmesine yol açar ve **hiçbir uyarı çıkmaz** — ATS açık olsaydı bağlantı reddedilir, geliştirici bunu ilk testte görürdü.
2. Aynı ağdaki bir saldırgan trafiği yakalar. `Authorization` başlığındaki token'ı okur.
3. Daha kalıcı olanı: yanıtı değiştirir. Uygulamanın sunucudan çektiği yapılandırmadaki uç nokta adresini kendi sunucusuna çevirir. Kullanıcı o ağdan ayrıldıktan sonra bile uygulama saldırganla konuşmaya devam eder.
4. Kullanıcının bunu fark etmesinin hiçbir yolu yoktur. Tarayıcıda kilit simgesi vardır; uygulama içinde hiçbir gösterge yoktur.

ATS'in asıl değeri, güvenliği **varsayılan** yapmasıdır: geliştirici hiçbir şey yapmadığında doğru davranış oluşur, yanlış davranış ise açık bir beyan gerektirir. `NSAllowsArbitraryLoads` tam olarak bu beyandır — ve bir kez yazıldığında, aylar sonra kimse onun neden orada olduğunu hatırlamaz. Tek bir alan için eklenmiş bir istisna, uygulamanın konuştuğu tüm sunucuları kapsar hâle gelir.

## Doğru yapılandırma

Varsayılan hâl en iyisidir: `Info.plist` içinde `NSAppTransportSecurity` sözlüğü **hiç bulunmaz**. Bir istisna gerçekten zorunluysa, kapsamı tek bir alan adıyla sınırlanır:

```xml
<key>NSAppTransportSecurity</key>
<dict>
    <key>NSExceptionDomains</key>
    <dict>
        <key>eski-servis.ornek.com</key>
        <dict>
            <!-- Yalnızca bu alan için düz HTTP'ye izin verilir -->
            <key>NSExceptionAllowsInsecureHTTPLoads</key>
            <true/>
            <!-- Alt alan adlarına yayılmaz -->
            <key>NSIncludesSubdomains</key>
            <false/>
        </dict>
    </dict>
</dict>
```

TLS sunan ama yalnızca eski bir sürümü destekleyen bir alan için, HTTP'ye izin vermek yerine TLS taban sürümünü düşürmek daha dar bir istisnadır:

```xml
<key>NSExceptionDomains</key>
<dict>
    <key>eski-servis.ornek.com</key>
    <dict>
        <key>NSExceptionMinimumTLSVersion</key>
        <string>TLSv1.2</string>
    </dict>
</dict>
```

Yerel geliştirme, üretim yapılandırmasını kirletmeden çözülür — ayrı bir `Info.plist` ya da yalnızca Debug yapılandırmasına uygulanan bir ayar kullanılır:

```
// Debug.xcconfig — yalnızca Debug hedefinde geçerli
INFOPLIST_FILE = Uygulama/Info-Debug.plist
```

`Info-Debug.plist` içinde istisna `localhost` ile sınırlıdır:

```xml
<key>NSAppTransportSecurity</key>
<dict>
    <key>NSExceptionDomains</key>
    <dict>
        <key>localhost</key>
        <dict>
            <key>NSExceptionAllowsInsecureHTTPLoads</key>
            <true/>
        </dict>
    </dict>
</dict>
```

Ağ kodu tarafında `URLSession` varsayılanları değiştirilmeden kullanılır; `URLSessionDelegate` içinde sertifika doğrulamasını atlayan bir `urlSession(_:didReceive:completionHandler:)` uygulaması **yazılmaz** — böyle bir uygulama ATS açıkken bile korumayı devre dışı bırakır:

```swift
let url = URL(string: "https://api.ornek.com/v1/profil")!
var request = URLRequest(url: url)
request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")

let (data, response) = try await URLSession.shared.data(for: request)
```

## Sık yapılan hatalar

- **Yerel geliştirme için `NSAllowsArbitraryLoads: true` ekleyip üretimde bırakmak.** Bu, tek bir sunucu için açılmış bir kapının tüm trafiğe uygulanmasıdır; istisna `localhost` ile sınırlanmalıydı.
- **`NSAllowsArbitraryLoads: true` ile birlikte `NSExceptionDomains` tanımlamak ve korunduğunu sanmak.** Bu kombinasyonda `NSExceptionDomains` altındaki alanlar ATS korumasına geri döner, listelenmeyen **her şey** açık kalır. Yani liste bir izin listesi değil, bir muafiyet listesidir; tersini varsaymak yaygın bir yanlış okumadır.
- **`NSIncludesSubdomains: true` ile istisnayı gereksiz genişletmek.** Tek bir eski uç nokta için tüm alt alan ağacını açmak, kapsamı gerekenden kat kat büyütür.
- **`NSAllowsArbitraryLoadsInWebContent` ile `NSAllowsArbitraryLoads`'u karıştırmak.** Birincisi yalnızca `WKWebView` içeriğini kapsar ve gömülü tarayıcıda üçüncü taraf içerik gösteren uygulamalar için makul olabilir; ikincisi uygulamanın kendi API çağrılarını da açar. İkisi çok farklı yüzeylerdir.
- **`URLSessionDelegate` içinde sertifika doğrulamasını atlamak.** `completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))` yazan bir delegate, ATS'in kalan tüm korumasını anlamsız kılar; bağlantı şifrelidir ama karşı taraf doğrulanmamıştır.
- **Üçüncü taraf SDK'nın gereksinimini uygulamanın tamamına yaymak.** SDK yalnızca kendi alanı için HTTP istiyorsa, istisna o alana yazılır.

## Sınırlar

**ATS yalnızca `URLSession` ve onun üzerine kurulu API'leri kapsar.** `URLSession`, `WKWebView` (kendi kuralları ile) ve `URLSession` kullanan üçüncü taraf kütüphaneler (Alamofire gibi) ATS'i görür. Görmeyenler şunlardır: BSD soketleri, `Network.framework`'ün düşük seviyeli `NWConnection` kullanımı, C ile yazılmış gömülü kütüphaneler (kendi TLS yığınını taşıyan bir `libcurl` veya `OpenSSL` kopyası), doğrudan `CFNetwork` alt katmanlarını çağıran kod ve çoğu oyun motorunun kendi ağ katmanı. Bu yollarla yapılan düz metin bağlantılar ATS açıkken de çalışır ve `Info.plist`'te hiçbir iz bırakmaz. Yani temiz bir `Info.plist`, uygulamanın tüm trafiğinin şifreli olduğunu **kanıtlamaz**.

İkinci sınır: ATS bağlantının şifreli ve sertifikanın geçerli olduğunu doğrular; sunucunun **doğru sunucu** olduğunu iş mantığı düzeyinde doğrulamaz. Bir saldırgan geçerli bir sertifikaya sahip kendi alan adına yönlendirme yapabilirse ATS bunu engellemez.

Üçüncü sınır süreçle ilgilidir: App Store incelemesi geniş ATS istisnaları için gerekçe isteyebilir, ama incelemeden geçmek bir güvenlik onayı değildir. `NSAllowsArbitraryLoads` taşıyan uygulamalar mağazada yayınlanmaktadır; "kabul edildi" ile "güvenli" aynı şey değildir.

## Kaynaklar

- **Apple Developer — Preventing Insecure Network Connections** — ATS'in varsayılan davranışı, `NSAppTransportSecurity` sözlüğü ve istisna anahtarlarının anlamı. <https://developer.apple.com/documentation/security/preventing-insecure-network-connections> (kontrol: 2026-08-14)
- **Apple Developer — Information Property List** — `NSAppTransportSecurity`, `NSAllowsArbitraryLoads`, `NSExceptionDomains`, `NSExceptionMinimumTLSVersion` anahtarlarının referansı. <https://developer.apple.com/documentation/bundleresources/information-property-list> (kontrol: 2026-08-14)
- **Apple Platform Security** — Apple platformlarında ağ ve uygulama güvenliği mimarisi. <https://support.apple.com/guide/security/welcome/web> (kontrol: 2026-08-14)
- **CWE-319: Cleartext Transmission of Sensitive Information** — düz metin iletim zayıflığının kanonik tanımı. <https://cwe.mitre.org/data/definitions/319.html> (kontrol: 2026-08-14)
