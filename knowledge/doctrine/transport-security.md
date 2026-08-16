---
id: doctrine/transport-security
title: Transport layer security
updated: 2026-08-14
confidence: stable
sources:
  - title: "RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3, August 2018"
    url: https://www.rfc-editor.org/rfc/rfc8446
    checked: 2026-08-14
  - title: "OWASP Cheat Sheet Series — Transport Layer Security Cheat Sheet"
    url: https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html
    checked: 2026-08-14
  - title: "CWE-319: Cleartext Transmission of Sensitive Information"
    url: https://cwe.mitre.org/data/definitions/319.html
    checked: 2026-08-14
---

## Short answer

Every outbound call over the network is protected with TLS; a request address beginning with `http://` in source code is a defect outside local development. Certificate validation is never turned off for any reason — not because "it was throwing a certificate error", and not because "it's only the internal network". Of the three guarantees TLS provides (confidentiality, integrity, authentication), turning off validation erases the second and the third entirely.

## Why it matters

The real problem with plain HTTP is not that it is readable but that it is **modifiable**. A loss of confidentiality is visible damage; a loss of integrity is invisible damage.

A concrete scenario: a mobile app fetches its in-app update notifications from `http://api.company.example/v1/config`. The user connects to an airport Wi-Fi. An attacker on the same network (via ARP poisoning or a rogue access point) intercepts the request:

1. Because the request is in plain text, the attacker reads the session token in the `Authorization` header. That alone is enough to take over the account.
2. But the more lasting step is the second: the attacker **modifies the response**. They point the `updateUrl` field of the `config` response at their own server, or redirect the `apiBaseUrl` field to their own proxy. Even after the user leaves that network, the app keeps connecting to the attacker's address.
3. The user has no way of noticing. In a browser there would be an indicator in the address bar; inside an app there is no such indicator.

Turning off certificate validation (`rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `curl -k`, `verify=False`) produces the same outcome by a subtler route: the connection is encrypted, the address starts with `https://`, everything looks right in code review — but the encryption has been established **with the attacker**. Encryption without authentication is whispering without knowing who you are talking to.

The "the internal network is safe" assumption collapses from the same point: a CI runner on the internal network, a compromised developer machine, a misconfigured container network or a neighbouring tenant at your cloud provider can see that "internal" traffic. Network position is not an identity.

## Correct configuration

Client side — addresses start with `https://` and come from the environment:

```ts
const BASE_URL = process.env.API_BASE_URL ?? 'https://api.company.example';

const response = await fetch(`${BASE_URL}/v1/config`, {
  headers: { authorization: `Bearer ${token}` },
});
```

Local development is a separate and explicitly marked branch:

```ts
// A local address is accepted only in the development environment and only for loopback.
const BASE_URL = process.env.NODE_ENV === 'development'
  ? 'http://localhost:3000'
  : requireHttps(process.env.API_BASE_URL);

function requireHttps(url: string | undefined): string {
  if (url === undefined) throw new Error('API_BASE_URL is not defined');
  if (!url.startsWith('https://')) {
    throw new Error(`HTTPS is required in production, found: ${url}`);
  }
  return url;
}
```

Server side — redirect permanently instead of accepting plain HTTP:

```nginx
server {
  listen 80;
  server_name company.example www.company.example;
  return 308 https://$host$request_uri;
}

server {
  listen 443 ssl;
  server_name company.example;
  ssl_protocols TLSv1.3 TLSv1.2;
  ssl_prefer_server_ciphers off;
  add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
}
```

If you are getting a certificate error in development, the right fix is not to turn off validation but to install a local CA:

```bash
mkcert -install
mkcert localhost 127.0.0.1 ::1
# The generated certificate is given to the local server; validation is disabled nowhere.
```

## Common mistakes

- **Leaving an `http://` address because "it's the internal network anyway".** The internal network is not a security boundary; when TLS costs next to nothing, this exception only produces a habit.
- **Turning off certificate validation globally.** `NODE_TLS_REJECT_UNAUTHORIZED=0` affects **all** connections in the process — not just the one problematic service, but your payment provider too. Once the environment variable is in `.env`, it is only a matter of time before it reaches production.
- **Treating pinning as the first fix instead of validating the certificate.** Certificate pinning is an advanced technique, and done wrong it renders the app completely unusable the day the certificate is renewed; validation must work correctly first.
- **Leaving mixed content.** A script or iframe loaded over `http://` from inside an HTTPS page breaks the page's entire guarantee; browsers already block active mixed content and the feature silently fails.
- **Redirecting to HTTPS but not sending `Strict-Transport-Security`.** A redirect means one plain HTTP request every time; HSTS removes that first request.
- **Giving webhook addresses as HTTP.** Even when incoming webhooks are signed, their contents are readable and replayable; besides, signature verification is usually skipped.

## Limits

Not every string starting with `http://` is a network request. XML namespaces (`http://www.w3.org/2000/svg`, `http://schemas.android.com/apk/res/android`, `http://www.w3.org/XML/1998/namespace`) and DTD/schema identifiers are **not fetched**; they are merely unique identifiers, and the fact that they look like URLs is a historical choice. Converting these addresses to HTTPS "for security" breaks namespace matching — that is, it invalidates the document or the build. The same applies to some license identifiers and `xmlns` attributes.

The second exception is the development environment: `http://localhost`, `http://127.0.0.1`, `[::1]` and names under `.local` / `.test` never leave the developer's machine. Browsers make the same distinction and treat `localhost` as a secure context. Expecting these addresses to be HTTPS does not produce a problem to fix — only noise.

The third limit is scope: this section describes **establishing** the connection, not the *configuration quality* of TLS (cipher suites, key length, OCSP stapling, certificate transparency). An endpoint may be `https://` and still be offering TLS 1.0 with weak cipher suites; seeing that requires active scanning over the network, and a tool that reads source code cannot detect it.

## Sources

- **RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3, August 2018** — the normative definition of TLS 1.3; the authentication guarantee of the handshake. <https://www.rfc-editor.org/rfc/rfc8446> (checked: 2026-08-14)
- **OWASP Cheat Sheet Series — Transport Layer Security Cheat Sheet** — server configuration, certificate management and application-layer recommendations (TLS 1.3 by default, TLS 1.2 for compatibility). <https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html> (checked: 2026-08-14)
- **CWE-319: Cleartext Transmission of Sensitive Information** — the canonical definition of the cleartext transmission weakness. <https://cwe.mitre.org/data/definitions/319.html> (checked: 2026-08-14)
