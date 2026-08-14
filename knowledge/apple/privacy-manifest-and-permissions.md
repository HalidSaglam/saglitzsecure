---
id: apple/privacy-manifest-and-permissions
title: Gizlilik bildirimi ve izin gerekçeleri
updated: 2026-08-14
confidence: evolving
sources:
  - title: "Apple Developer — Information Property List (NS…UsageDescription anahtarları)"
    url: https://developer.apple.com/documentation/bundleresources/information-property-list
    checked: 2026-08-14
  - title: "Apple Developer — Privacy manifest files (PrivacyInfo.xcprivacy)"
    url: https://developer.apple.com/documentation/bundleresources/privacy-manifest-files
    checked: 2026-08-14
  - title: "Apple Platform Security"
    url: https://support.apple.com/guide/security/welcome/web
    checked: 2026-08-14
  - title: "CWE-359: Exposure of Private Personal Information to an Unauthorized Actor"
    url: https://cwe.mitre.org/data/definitions/359.html
    checked: 2026-08-14
---

## Kısa cevap

İzin gerektiren her API için `Info.plist` içinde karşılık gelen `NS…UsageDescription` anahtarı bulunmalıdır — anahtar yoksa iOS, izin istendiği anda uygulamayı **sonlandırır**. Metin somut olmalıdır: hangi veri, ne için, hangi özellik. Bunun yanında gizlilik bildirimi (`PrivacyInfo.xcprivacy`) toplanan veri türlerini ve gerekçe gerektiren API kullanımlarını ayrıca beyan eder; bu iki dosya farklı işler yapar ve biri diğerinin yerine geçmez.

## Neden önemli

Eksik `NS…UsageDescription` anahtarının sonucu bir uyarı değil, bir **çökmedir** — ve bu çökme geliştiricinin göremeyeceği bir yerde olur.

Somut senaryo: bir uygulamaya profil fotoğrafı yükleme özelliği ekleniyor. Geliştirici fotoğraf kütüphanesine erişen kodu yazıyor, kendi cihazında test ediyor ve her şey çalışıyor — çünkü o cihazda izin daha önce verilmiş, ya da proje ayarlarında anahtar başka bir hedef (target) için tanımlı. Uygulama yayınlanıyor.

Kullanıcı tarafında olan şudur:

1. Kullanıcı "Fotoğraf seç" butonuna basar.
2. İşletim sistemi izin istemini göstermeye hazırlanır ve gösterilecek açıklamayı `Info.plist`'ten okumaya çalışır.
3. `NSPhotoLibraryUsageDescription` anahtarı yoktur. iOS, kullanıcıya gerekçesiz izin istemi göstermek yerine uygulamayı anında sonlandırır.
4. Kullanıcı için bu, "uygulama fotoğrafa basınca kapanıyor" demektir. Hata raporu genelde gelmez; kullanıcı uygulamayı siler.

Bu, "unutulursa küçük bir eksiklik" değil, tam işlev kaybıdır — ve yalnızca o özelliği kullanan kullanıcılarda görülür, yani QA'da kolayca kaçar.

Gerekçe metninin kalitesi ise ayrı bir mesele. `"İzin gerekli"`, `"Uygulama kamerayı kullanır"` veya boş bir dize teknik olarak çökmeyi önler ama kullanıcıya karar verebileceği hiçbir bilgi vermez. Kullanıcı ne olduğunu anlamadığında ya reddeder (özellik çalışmaz) ya da anlamadan kabul eder (rıza gerçek bir rıza değildir). App Store incelemesi de anlamsız gerekçeleri reddedebilir.

Gizlilik bildirimi tarafında ise mesele beyandır: `PrivacyInfo.xcprivacy`, uygulamanın hangi veri türlerini topladığını, izleme (tracking) yapıp yapmadığını ve gerekçe gerektiren belirli API'leri (dosya zaman damgaları, sistem boot süresi, disk alanı, `UserDefaults` gibi parmak izi çıkarmaya elverişli API'ler) hangi sebeple çağırdığını bildirir. Eksik bildirim, uygulamanın veya içindeki bir SDK'nın mağazaya kabul edilmemesine yol açar.

## Doğru yapılandırma

`Info.plist` — her anahtar, kullanıcının okuyacağı bir cümle taşır:

```xml
<key>NSCameraUsageDescription</key>
<string>Belgelerinizi taratıp forma eklemek için kameraya erişiyoruz. Fotoğraflar yalnızca cihazınızda işlenir.</string>

<key>NSPhotoLibraryUsageDescription</key>
<string>Profil fotoğrafınızı seçebilmeniz için fotoğraf kütüphanenize erişim gerekiyor.</string>

<key>NSLocationWhenInUseUsageDescription</key>
<string>Size en yakın şubeleri sıralamak için yalnızca uygulamayı kullanırken konumunuza bakıyoruz.</string>

<key>NSMicrophoneUsageDescription</key>
<string>Sesli not eklemek için mikrofona erişiyoruz; kayıtlar siz göndermedikçe cihazınızdan çıkmaz.</string>

<key>NSContactsUsageDescription</key>
<string>Rehberinizdeki kişileri davet edebilmeniz için kişilerinize erişim istiyoruz.</string>
```

İzin, kullanıcının o özelliği istediği anda ve bağlam verildikten sonra istenir — uygulama açılışında topluca değil:

```swift
import AVFoundation

func belgeTara() async {
    let durum = AVCaptureDevice.authorizationStatus(for: .video)
    switch durum {
    case .notDetermined:
        // Kullanıcı "Belge tara" butonuna bastıktan SONRA istenir.
        guard await AVCaptureDevice.requestAccess(for: .video) else { return }
        tarayiciyiAc()
    case .authorized:
        tarayiciyiAc()
    case .denied, .restricted:
        // Reddedildiğinde uygulama çalışmaya devam eder ve alternatif sunar.
        dosyadanYuklemeyiOner()
    @unknown default:
        dosyadanYuklemeyiOner()
    }
}
```

`PrivacyInfo.xcprivacy` — toplanan veri ve gerekçeli API kullanımı beyanı:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>NSPrivacyTracking</key>
    <false/>
    <key>NSPrivacyCollectedDataTypes</key>
    <array>
        <dict>
            <key>NSPrivacyCollectedDataType</key>
            <string>NSPrivacyCollectedDataTypeEmailAddress</string>
            <key>NSPrivacyCollectedDataTypeLinked</key>
            <true/>
            <key>NSPrivacyCollectedDataTypeTracking</key>
            <false/>
            <key>NSPrivacyCollectedDataTypePurposes</key>
            <array>
                <string>NSPrivacyCollectedDataTypePurposeAppFunctionality</string>
            </array>
        </dict>
    </array>
    <key>NSPrivacyAccessedAPITypes</key>
    <array>
        <dict>
            <key>NSPrivacyAccessedAPIType</key>
            <string>NSPrivacyAccessedAPICategoryUserDefaults</string>
            <key>NSPrivacyAccessedAPITypeReasons</key>
            <array>
                <string>CA92.1</string>
            </array>
        </dict>
    </array>
</dict>
</plist>
```

## Sık yapılan hatalar

- **Anahtarı yalnızca bir hedefe eklemek.** Uzantılar (app extension, widget, watch app) kendi `Info.plist` dosyalarını taşır; ana uygulamada tanımlı bir anahtar uzantıyı kapsamaz ve uzantı aynı şekilde sonlandırılır.
- **Boş veya anlamsız gerekçe yazmak.** `<string></string>`, `"gerekli"`, `"izin"` gibi metinler çökmeyi önler ama kullanıcıya karar verecek bilgi vermez ve inceleme aşamasında reddedilebilir.
- **Konum anahtarlarını karıştırmak.** `NSLocationWhenInUseUsageDescription` ile `NSLocationAlwaysAndWhenInUseUsageDescription` farklı yetkiler içindir; arka planda konum istiyorsanız yalnızca ilkini tanımlamak yetmez.
- **Tüm izinleri açılışta topluca istemek.** Bağlamı olmayan bir izin istemi büyük olasılıkla reddedilir, ve iOS'ta reddedilen bir izin bir daha istem göstermez — kullanıcı Ayarlar'a gitmek zorunda kalır.
- **İzin reddedildiğinde uygulamayı kullanılamaz hâle getirmek.** Reddetme geçerli bir cevaptır; uygulama alternatif bir yol sunmalı ya da o özelliği kapatıp çalışmaya devam etmelidir.
- **Gizlilik bildirimini yalnızca ana uygulamaya eklemek.** Üçüncü taraf SDK'ların kendi `PrivacyInfo.xcprivacy` dosyalarını ve imzalarını taşıması beklenir; eksik bir SDK, sizin bildiriminiz doğru olsa bile gönderiminizi engelleyebilir.
- **`Info.plist` gerekçesini gizlilik bildirimi yerine saymak.** İlki çalışma anındaki izin istemine metin sağlar; ikincisi mağazaya yapılan bir beyandır. İkisi farklı denetimlerden geçer.

## Sınırlar

Bu bölüm izin **beyanını** kapsar; izin **akışının** kalitesini kapsamaz. `Info.plist`'te doğru anahtarın bulunması, iznin doğru anda istendiğini, kullanıcıya yeterli bağlam verildiğini, reddedilme durumunun düzgün ele alındığını veya toplanan verinin gerçekten gerekli olduğunu göstermez. Bir uygulama tüm anahtarları eksiksiz tanımlayıp yine de kötü bir gizlilik pratiğine sahip olabilir — statik bir kontrol bunu göremez.

İkinci sınır tersinden gelir: bir `NS…UsageDescription` anahtarının **eksik** olması da tek başına bir hata olmayabilir. İlgili API hiç çağrılmıyorsa anahtara gerek yoktur; anahtarı "ne olur ne olmaz" diye eklemek ise ters etki yapar — App Store, kullanılmayan izinler için gerekçe sorabilir. Doğru eşleşme "çağrılan API ↔ tanımlı anahtar" ilişkisidir ve bunu görmek kaynak kodunda API kullanımını izlemeyi gerektirir; `Info.plist`'e tek başına bakan bir kontrol bu ilişkiyi doğrulayamaz.

Üçüncü ve en önemli sınır tazelikle ilgilidir: **gizlilik bildirimi gereksinimleri sabit değildir.** Gerekçe gerektiren API kategorileri, kabul edilen gerekçe kodları (`CA92.1` gibi) ve imzalı bildirim taşıması beklenen SDK'ların listesi Apple tarafından güncellenir; yeni bir SDK listeye eklenebilir, bir gerekçe kodu geçersiz kılınabilir. Bu belgenin `confidence` değeri bu yüzden `evolving`'dir: burada verilen örnekler yapıyı gösterir, güncel listenin yerine geçmez. Gönderim öncesinde Apple'ın kendi belgesindeki güncel kategori ve gerekçe listesi kontrol edilmelidir.

## Kaynaklar

- **Apple Developer — Information Property List** — `NSCameraUsageDescription`, `NSPhotoLibraryUsageDescription`, `NSLocationWhenInUseUsageDescription` ve diğer `NS…UsageDescription` anahtarlarının referansı. <https://developer.apple.com/documentation/bundleresources/information-property-list> (kontrol: 2026-08-14)
- **Apple Developer — Privacy manifest files (PrivacyInfo.xcprivacy)** — toplanan veri türleri, izleme beyanı ve gerekçe gerektiren API kategorileri. <https://developer.apple.com/documentation/bundleresources/privacy-manifest-files> (kontrol: 2026-08-14)
- **Apple Platform Security** — platform düzeyinde veri koruma ve izin mimarisi. <https://support.apple.com/guide/security/welcome/web> (kontrol: 2026-08-14)
- **CWE-359: Exposure of Private Personal Information to an Unauthorized Actor** — kişisel verinin yetkisiz tarafa açılması zayıflığının kanonik tanımı. <https://cwe.mitre.org/data/definitions/359.html> (kontrol: 2026-08-14)
