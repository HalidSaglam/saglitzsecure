---
id: apple/ats-and-networking
title: App Transport Security and network connections
updated: 2026-08-14
confidence: stable
sources:
  - title: "Apple Developer — Preventing Insecure Network Connections (NSAppTransportSecurity)"
    url: https://developer.apple.com/documentation/security/preventing-insecure-network-connections
    checked: 2026-08-14
  - title: "Apple Developer — Information Property List (the NSAppTransportSecurity and NSExceptionDomains keys)"
    url: https://developer.apple.com/documentation/bundleresources/information-property-list
    checked: 2026-08-14
  - title: "Apple Platform Security"
    url: https://support.apple.com/guide/security/welcome/web
    checked: 2026-08-14
  - title: "CWE-319: Cleartext Transmission of Sensitive Information"
    url: https://cwe.mitre.org/data/definitions/319.html
    checked: 2026-08-14
---

## Short answer

App Transport Security (ATS) is **on by default** on iOS, iPadOS, macOS, tvOS, watchOS and visionOS, and it should stay on: connections the app makes through `URLSession` require HTTPS and modern TLS. `NSAllowsArbitraryLoads: true` turns this protection off, in a single line, for **all** of the app's traffic. If there really is a domain that cannot serve HTTPS, the answer is a narrow exception under `NSExceptionDomains` covering only that domain.

## Why it matters

`NSAllowsArbitraryLoads` looks like a "development convenience", because it usually gets added like this: the local test server does not serve HTTPS, the app cannot connect, a quick search result shows this key, the problem goes away, and the key stays in `Info.plist`.

Then this happens: the app ships to the App Store. The user connects to a café's or a hotel's Wi-Fi. The app sends analytics events, authentication requests, profile data. Because ATS is off:

1. A misconfiguration on the server side, or an HTTP redirect, causes the request to go out in plain text and **no warning appears** — with ATS on, the connection would have been refused and the developer would have seen it in the first test.
2. An attacker on the same network captures the traffic. They read the token in the `Authorization` header.
3. The more lasting one: they modify the response. They change the endpoint address in the configuration the app fetches from the server to their own server. Even after the user leaves that network, the app keeps talking to the attacker.
4. There is no way for the user to notice. In a browser there is a lock icon; inside an app there is no indicator at all.

The real value of ATS is that it makes security the **default**: when the developer does nothing, the correct behaviour happens, and the wrong behaviour requires an explicit declaration. `NSAllowsArbitraryLoads` is exactly that declaration — and once it is written, months later nobody remembers why it is there. An exception added for a single domain ends up covering every server the app talks to.

## Correct configuration

The default state is the best one: no `NSAppTransportSecurity` dictionary in `Info.plist` **at all**. If an exception really is unavoidable, its scope is limited to a single domain:

```xml
<key>NSAppTransportSecurity</key>
<dict>
    <key>NSExceptionDomains</key>
    <dict>
        <key>legacy-service.example.com</key>
        <dict>
            <!-- Plain HTTP is permitted for this domain only -->
            <key>NSExceptionAllowsInsecureHTTPLoads</key>
            <true/>
            <!-- Does not extend to subdomains -->
            <key>NSIncludesSubdomains</key>
            <false/>
        </dict>
    </dict>
</dict>
```

For a domain that does serve TLS but supports only an older version, lowering the TLS floor is a narrower exception than allowing HTTP:

```xml
<key>NSExceptionDomains</key>
<dict>
    <key>legacy-service.example.com</key>
    <dict>
        <key>NSExceptionMinimumTLSVersion</key>
        <string>TLSv1.2</string>
    </dict>
</dict>
```

Local development is solved without polluting the production configuration — use a separate `Info.plist` or a setting applied only to the Debug configuration:

```
// Debug.xcconfig — applies to the Debug target only
INFOPLIST_FILE = App/Info-Debug.plist
```

Inside `Info-Debug.plist` the exception is limited to `localhost`:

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

On the networking side, `URLSession` is used with its defaults unchanged; a `urlSession(_:didReceive:completionHandler:)` implementation in a `URLSessionDelegate` that skips certificate validation is **not written** — such an implementation disables the protection even while ATS is on:

```swift
let url = URL(string: "https://api.example.com/v1/profile")!
var request = URLRequest(url: url)
request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")

let (data, response) = try await URLSession.shared.data(for: request)
```

## Common mistakes

- **Adding `NSAllowsArbitraryLoads: true` for local development and leaving it in production.** This applies a door opened for a single server to all traffic; the exception should have been limited to `localhost`.
- **Defining `NSExceptionDomains` together with `NSAllowsArbitraryLoads: true` and believing you are protected.** In that combination the domains under `NSExceptionDomains` return to ATS protection, and **everything** not listed stays open. That is, the list is not an allow-list but an exemption list; assuming the opposite is a common misreading.
- **Widening the exception unnecessarily with `NSIncludesSubdomains: true`.** Opening the whole subdomain tree for a single legacy endpoint enlarges the scope many times over.
- **Confusing `NSAllowsArbitraryLoadsInWebContent` with `NSAllowsArbitraryLoads`.** The first covers only `WKWebView` content and can be reasonable for apps that show third-party content in an embedded browser; the second also opens up the app's own API calls. They are very different surfaces.
- **Skipping certificate validation in a `URLSessionDelegate`.** A delegate that writes `completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))` renders all of ATS's remaining protection meaningless; the connection is encrypted but the other party has not been authenticated.
- **Spreading a third-party SDK's requirement across the whole app.** If the SDK only needs HTTP for its own domain, the exception is written for that domain.

## Limits

**ATS covers only `URLSession` and the APIs built on top of it.** `URLSession`, `WKWebView` (with its own rules) and third-party libraries that use `URLSession` (such as Alamofire) see ATS. What does not see it: BSD sockets, low-level `NWConnection` usage in `Network.framework`, embedded libraries written in C (a copy of `libcurl` or `OpenSSL` carrying its own TLS stack), code calling `CFNetwork` sub-layers directly, and most game engines' own networking layers. Cleartext connections made through these paths work even with ATS on and leave no trace in `Info.plist`. In other words, a clean `Info.plist` does **not prove** that all of the app's traffic is encrypted.

Second limit: ATS verifies that the connection is encrypted and the certificate is valid; it does not verify at the business-logic level that the server is the **right server**. If an attacker can redirect to their own domain holding a valid certificate, ATS does not prevent it.

The third limit is about process: App Store review may ask for a justification for broad ATS exceptions, but passing review is not a security approval. Apps carrying `NSAllowsArbitraryLoads` are published on the store; "accepted" and "safe" are not the same thing.

## Sources

- **Apple Developer — Preventing Insecure Network Connections** — ATS's default behaviour, the `NSAppTransportSecurity` dictionary and the meaning of the exception keys. <https://developer.apple.com/documentation/security/preventing-insecure-network-connections> (checked: 2026-08-14)
- **Apple Developer — Information Property List** — the reference for the `NSAppTransportSecurity`, `NSAllowsArbitraryLoads`, `NSExceptionDomains` and `NSExceptionMinimumTLSVersion` keys. <https://developer.apple.com/documentation/bundleresources/information-property-list> (checked: 2026-08-14)
- **Apple Platform Security** — the network and application security architecture of Apple platforms. <https://support.apple.com/guide/security/welcome/web> (checked: 2026-08-14)
- **CWE-319: Cleartext Transmission of Sensitive Information** — the canonical definition of the cleartext transmission weakness. <https://cwe.mitre.org/data/definitions/319.html> (checked: 2026-08-14)
