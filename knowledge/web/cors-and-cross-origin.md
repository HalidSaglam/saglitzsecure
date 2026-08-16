---
id: web/cors-and-cross-origin
title: CORS and cross-origin access
updated: 2026-08-14
confidence: stable
sources:
  - title: "MDN — Cross-Origin Resource Sharing (CORS)"
    url: https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS
    checked: 2026-08-14
  - title: "WHATWG Fetch Living Standard — the CORS protocol"
    url: https://fetch.spec.whatwg.org/
    checked: 2026-08-14
  - title: "CWE-942: Permissive Cross-domain Security Policy with Untrusted Domains"
    url: https://cwe.mitre.org/data/definitions/942.html
    checked: 2026-08-14
---

## Short answer

Permitted origins are bound to an explicit, finite list; the incoming `Origin` header is never reflected into the response without being validated. On endpoints that carry credentials (`Access-Control-Allow-Credentials: true`) the wildcard `*` is already rejected by the browser — the real danger is **blindly reflecting the incoming Origin** in its place, because that combination is not rejected and works with full privileges. Every response that reflects an origin must carry `Vary: Origin`.

## Why it matters

The logic of CORS is usually understood backwards: CORS is not a **restriction** mechanism but a mechanism for **relaxing** the browser's default restriction. That is, adding a CORS header always reduces security; the only question is by how much.

A concrete scenario — "we were getting CORS errors during development, so we fixed it":

```ts
// What gets written at an endpoint to silence the error
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', req.headers.origin ?? '*');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  next();
});
```

Those three lines do this:

1. The attacker publishes a page at `https://evil-site.example` and lures the victim there (an ad, a forum link or an email is enough).
2. The page calls `fetch('https://app.company.example/api/me', { credentials: 'include' })` from the victim's browser. The browser attaches the victim's session cookie — because the request comes from the victim's browser and the cookie belongs to that domain.
3. The server sees the `Origin: https://evil-site.example` header, writes it back **as-is** as `Access-Control-Allow-Origin`, and adds `Allow-Credentials: true`.
4. The browser considers this combination valid and **lets the attacker's script read** the response. The victim's email, address, API token — whatever is there goes to the attacker's server.

The critical distinction is here: when `Allow-Origin: *` and `Allow-Credentials: true` are written together, the browser **rejects** the request and the developer notices immediately. With reflection, no error appears at all; the system looks like it is working fine. That is, the solution that looks "cleaner" is the more dangerous one.

The scenario for a missing `Vary: Origin` comes from caching: a CDN or intermediate proxy caches the `Access-Control-Allow-Origin: https://partner.example` response produced for `Origin: https://partner.example` and serves that same response to a request from **a different origin**. The server behaved correctly; the cache matched incorrectly.

## Correct configuration

The allow-list is exact and closed; if there is no match, the CORS header is **not sent at all**:

```ts
const ALLOWED_ORIGINS = new Set([
  'https://app.company.example',
  'https://admin.company.example',
]);

app.use((req, res, next) => {
  const origin = req.headers.origin;

  // Vary is always sent: if the response varies by Origin, the cache must know it.
  // `res.vary()` APPENDS to the existing Vary value; `res.setHeader('Vary', …)`
  // silently deletes a value written by another layer (such as `Accept-Encoding`
  // for compression) and opens a new cache defect.
  res.vary('Origin');

  if (origin !== undefined && ALLOWED_ORIGINS.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PATCH,DELETE');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type,Authorization');
    res.setHeader('Access-Control-Max-Age', '600');
  }

  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});
```

An endpoint that carries no credentials and really is public (a price list, say) stays simple — here `*` is the right answer:

```ts
res.setHeader('Access-Control-Allow-Origin', '*');
// NO Allow-Credentials. NO cookies. NO Authorization.
```

<!-- idiom: framework=next -->
The same structure for a Next.js Route Handler:

```ts
const ALLOWED = new Set(['https://app.company.example']);

export async function GET(request: Request) {
  const origin = request.headers.get('origin');
  const headers = new Headers({ Vary: 'Origin' });

  if (origin !== null && ALLOWED.has(origin)) {
    headers.set('Access-Control-Allow-Origin', origin);
    headers.set('Access-Control-Allow-Credentials', 'true');
  }

  return Response.json(await currentUser(), { headers });
}
```

## Common mistakes

- **Reflecting the incoming `Origin` without validating it.** This is the same as "allow every origin" — and worse, because it works together with `credentials`.
- **Checking the domain with `endsWith` or `includes`.** `https://evilcompany.example` passes an `origin.endsWith('company.example')` check; `https://company.example.evil.example` passes an `origin.includes('company.example')` check. The comparison must be exact string equality, including scheme and port.
- **Opening up subdomains with a regular expression.** A pattern like `^https://.*\.company\.example$` connects every subdomain that is compromised or hosts user content (`customer123.company.example`) to your API with full access.
- **Allowing the `null` origin.** `Origin: null` is not an identity; `data:` URIs, sandboxed iframes and `file://` pages send this value. Adding `'null'` to the allow-list authorizes a context the attacker can trivially produce.
- **Not sending `Vary: Origin`.** Even when the server behaves correctly, the cache serves the right response to the wrong origin; this is cache poisoning.
- **Mistaking the preflight request for an authorization point.** The `OPTIONS` response only informs the browser; what authorizes the actual request is the session check on the server.

## Limits

**CORS is not an authorization mechanism, and nothing in this section replaces server-side authorization.** The party that implements CORS is the browser; no non-browser client implements it. `curl`, Postman, a Python script, a mobile app, a server-to-server call or a simple proxy on another server — all of them ignore CORS headers entirely and reach your endpoint directly. So saying an endpoint has been "closed off with CORS" only means "closed off to scripts on other pages in a browser"; the data itself must still be protected by authentication and authorization.

Second limit: CORS restricts only **reading the response**, not **sending the request**. A simple request (for example `POST` + `application/x-www-form-urlencoded`) triggers no preflight and reaches the server; the browser only hides the response from the script. For an endpoint with side effects that means nothing — CSRF defence (`SameSite` cookies and CSRF tokens) is required as well.

The third limit concerns detection: CORS configuration frequently lives not in application code but in an API gateway, a CDN rule, a `vercel.json` file or a cloud provider's console setting. A `cors()` call visible in the source may not be the only configuration in effect in production.

## Sources

- **MDN — Cross-Origin Resource Sharing (CORS)** — simple and preflighted requests, credentialed requests and the behaviour of the `Access-Control-*` headers; that the wildcard `*` cannot be used with credentialed requests. <https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS> (checked: 2026-08-14)
- **WHATWG Fetch Living Standard — the CORS protocol** — the normative definition of CORS; which requests trigger a preflight, and the credentials-mode rules (Living Standard, last updated 2 July 2026). <https://fetch.spec.whatwg.org/> (checked: 2026-08-14)
- **CWE-942: Permissive Cross-domain Security Policy with Untrusted Domains** — the canonical definition of the overly permissive cross-origin policy weakness. <https://cwe.mitre.org/data/definitions/942.html> (checked: 2026-08-14)
