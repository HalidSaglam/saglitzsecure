---
id: apple/privacy-manifest-and-permissions
title: Privacy manifest and permission purpose strings
updated: 2026-08-14
confidence: evolving
sources:
  - title: "Apple Developer — Information Property List (the NS…UsageDescription keys)"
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

## Short answer

Every API that requires permission must have its corresponding `NS…UsageDescription` key in `Info.plist` — if the key is missing, iOS **terminates** the app the moment permission is requested. The text must be concrete: which data, for what, for which feature. Alongside that, the privacy manifest (`PrivacyInfo.xcprivacy`) separately declares the data types collected and the API uses that require a reason; these two files do different jobs and neither replaces the other.

## Why it matters

The consequence of a missing `NS…UsageDescription` key is not a warning but a **crash** — and that crash happens somewhere the developer cannot see it.

A concrete scenario: a profile photo upload feature is added to an app. The developer writes the code that reaches the photo library, tests it on their own device, and everything works — because permission was already granted on that device, or the key is defined for a different target in the project settings. The app ships.

What happens on the user's side is this:

1. The user taps the "Choose photo" button.
2. The operating system prepares to show the permission prompt and tries to read the explanation from `Info.plist`.
3. The `NSPhotoLibraryUsageDescription` key is not there. Rather than showing the user a prompt with no justification, iOS terminates the app instantly.
4. To the user this means "the app closes when I tap on photos". A crash report usually never arrives; the user deletes the app.

This is not "a small omission if forgotten" but a total loss of function — and it is seen only by the users who use that feature, which means it slips through QA easily.

The quality of the purpose string is a separate matter. `"Permission required"`, `"The app uses the camera"` or an empty string technically prevent the crash but give the user nothing to decide with. When the user does not understand what is happening they either refuse (the feature does not work) or accept without understanding (the consent is not real consent). App Store review can also reject meaningless justifications.

On the privacy manifest side the matter is declaration: `PrivacyInfo.xcprivacy` declares which data types the app collects, whether it performs tracking, and for what reason it calls specific APIs that require a justification (file timestamps, system boot time, disk space, `UserDefaults` — APIs amenable to fingerprinting). A missing declaration can get the app, or an SDK inside it, rejected from the store.

## Correct configuration

`Info.plist` — every key carries a sentence the user will read:

```xml
<key>NSCameraUsageDescription</key>
<string>We use the camera so you can scan documents and attach them to a form. Photos are processed only on your device.</string>

<key>NSPhotoLibraryUsageDescription</key>
<string>We need access to your photo library so you can choose a profile photo.</string>

<key>NSLocationWhenInUseUsageDescription</key>
<string>We look at your location only while you are using the app, to list the branches nearest to you.</string>

<key>NSMicrophoneUsageDescription</key>
<string>We use the microphone so you can add voice notes; recordings do not leave your device unless you send them.</string>

<key>NSContactsUsageDescription</key>
<string>We ask for access to your contacts so you can invite people from your address book.</string>
```

Permission is requested at the moment the user asks for the feature and after context has been given — not all at once at app launch:

```swift
import AVFoundation

func scanDocument() async {
    let status = AVCaptureDevice.authorizationStatus(for: .video)
    switch status {
    case .notDetermined:
        // Requested AFTER the user taps the "Scan document" button.
        guard await AVCaptureDevice.requestAccess(for: .video) else { return }
        openScanner()
    case .authorized:
        openScanner()
    case .denied, .restricted:
        // When refused, the app keeps working and offers an alternative.
        offerFileUpload()
    @unknown default:
        offerFileUpload()
    }
}
```

`PrivacyInfo.xcprivacy` — the declaration of collected data and of API uses requiring a reason:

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

## Common mistakes

- **Adding the key to only one target.** Extensions (app extensions, widgets, watch apps) carry their own `Info.plist` files; a key defined in the main app does not cover an extension, and the extension is terminated in the same way.
- **Writing an empty or meaningless justification.** Text such as `<string></string>`, `"required"` or `"permission"` prevents the crash but gives the user nothing to decide with, and can be rejected at review.
- **Mixing up the location keys.** `NSLocationWhenInUseUsageDescription` and `NSLocationAlwaysAndWhenInUseUsageDescription` are for different entitlements; if you want location in the background, defining only the first is not enough.
- **Requesting every permission at launch.** A permission prompt without context will most likely be refused, and on iOS a refused permission never shows the prompt again — the user has to go to Settings.
- **Making the app unusable when permission is refused.** Refusal is a valid answer; the app must offer an alternative path, or disable that feature and keep working.
- **Adding the privacy manifest only to the main app.** Third-party SDKs are expected to carry their own `PrivacyInfo.xcprivacy` files and signatures; a missing one in an SDK can block your submission even when your own declaration is correct.
- **Treating the `Info.plist` justification as the privacy manifest.** The first supplies text for the runtime permission prompt; the second is a declaration made to the store. They go through different reviews.

## Limits

This section covers the **declaration** of permissions; it does not cover the quality of the permission **flow**. Having the right key in `Info.plist` does not show that permission is requested at the right moment, that the user is given enough context, that refusal is handled properly, or that the data collected is genuinely necessary. An app can define every key completely and still have poor privacy practice — a static check cannot see that.

The second limit comes from the opposite direction: a **missing** `NS…UsageDescription` key may not be a defect on its own either. If the relevant API is never called, the key is not needed; and adding a key "just in case" backfires — the App Store may ask for a justification for permissions that are not used. The correct pairing is the "API called ↔ key defined" relation, and seeing it requires tracing API usage in the source code; a check that looks only at `Info.plist` cannot verify that relation.

The third and most important limit concerns freshness: **privacy manifest requirements are not fixed.** The API categories that require a reason, the accepted reason codes (such as `CA92.1`) and the list of SDKs expected to carry a signed manifest are updated by Apple; a new SDK can be added to the list, a reason code can be invalidated. That is why this document's `confidence` is `evolving`: the examples given here show the structure, they do not replace the current list. Before submitting, check the current category and reason lists in Apple's own documentation.

## Sources

- **Apple Developer — Information Property List** — the reference for `NSCameraUsageDescription`, `NSPhotoLibraryUsageDescription`, `NSLocationWhenInUseUsageDescription` and the other `NS…UsageDescription` keys. <https://developer.apple.com/documentation/bundleresources/information-property-list> (checked: 2026-08-14)
- **Apple Developer — Privacy manifest files (PrivacyInfo.xcprivacy)** — collected data types, the tracking declaration and the API categories that require a reason. <https://developer.apple.com/documentation/bundleresources/privacy-manifest-files> (checked: 2026-08-14)
- **Apple Platform Security** — data protection and the permission architecture at the platform level. <https://support.apple.com/guide/security/welcome/web> (checked: 2026-08-14)
- **CWE-359: Exposure of Private Personal Information to an Unauthorized Actor** — the canonical definition of the weakness of exposing personal data to an unauthorized party. <https://cwe.mitre.org/data/definitions/359.html> (checked: 2026-08-14)
