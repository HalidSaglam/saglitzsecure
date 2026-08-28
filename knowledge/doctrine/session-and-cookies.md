---
id: doctrine/session-and-cookies
title: Session management and cookie flags
updated: 2026-08-28
confidence: evolving
sources:
  - title: "IETF draft-ietf-httpbis-rfc6265bis — Cookies: HTTP State Management Mechanism (the draft that will replace RFC 6265)"
    url: https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/
    checked: 2026-08-28
  - title: "draft-ietf-httpbis-rfc6265bis-22 — the SameSite default and the Lax-allowing-unsafe compatibility mode"
    url: https://www.ietf.org/archive/id/draft-ietf-httpbis-rfc6265bis-22.html
    checked: 2026-08-28
  - title: "MDN — Set-Cookie (which browsers apply Lax as the default, and the more permissive Lax they apply)"
    url: https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie
    checked: 2026-08-28
  - title: "OWASP Cheat Sheet Series — Session Management Cheat Sheet"
    url: https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
    checked: 2026-08-14
  - title: "CWE-1004: Sensitive Cookie Without 'HttpOnly' Flag"
    url: https://cwe.mitre.org/data/definitions/1004.html
    checked: 2026-08-14
  - title: "CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute"
    url: https://cwe.mitre.org/data/definitions/614.html
    checked: 2026-08-14
---

## Short answer

A session cookie carries three flags together: `HttpOnly`, `Secure` and `SameSite=Lax` (or `Strict` if needed). `SameSite=None` is used only when the cookie really is needed in a third-party context, and only together with `Secure`. The session id is **regenerated at login** and **invalidated server-side at logout**; deleting the cookie does not end the session.

## Why it matters

Each flag prevents a different event; collecting all three under a single "best practice" heading hides which one does what.

**Without `HttpOnly` — XSS makes the session permanent.** A script injected through a comment field reads `document.cookie` and sends it away. The attacker can now load that session into their own browser and use it without knowing the user's password — even after the user has closed the site. With `HttpOnly` the cookie is invisible to JavaScript; XSS can still make requests on the user's behalf but it cannot **carry the session away** — the attack is limited to as long as the victim's tab stays open.

**Without `Secure` — a single plain HTTP request is enough.** The user types `site.example` into the address bar on public Wi-Fi. The browser tries `http://` first, and it **sends the cookie** on that request. Even if the site redirects to HTTPS immediately, it is too late: the cookie has already gone out over the network in plain text. The attacker only has to listen. Redirecting to HTTPS does not close this hole; what closes it is the `Secure` flag and HSTS.

**Without `SameSite` — CSRF.** The attacker puts this on their own page:

```html
<form action="https://bank.example/transfer" method="POST" id="f">
  <input type="hidden" name="recipient" value="attacker">
  <input type="hidden" name="amount" value="5000">
</form>
<script>document.getElementById('f').submit()</script>
```

The moment the victim opens that page the browser sends the request and — without `SameSite` — attaches the session cookie too. The server treats the request as valid, because it really does come from a valid session. Setting `SameSite=Lax` **explicitly** closes this scenario: `Lax` does not attach the cookie to a cross-site `POST`.

**Relying on the default instead does not close it.** rfc6265bis does say a cookie with no `SameSite` attribute is enforced "equivalent to `Lax`" — but it then carves out `Lax-allowing-unsafe`, a compatibility mode a user agent MAY apply **only to cookies that did not explicitly specify a `SameSite` attribute**, and SHOULD restrict to cookies "created recently" ("a cookie age of 2 minutes or less to be a reasonable limit"). Inside that window such a cookie *is* sent on a cross-site `POST`. The session cookie of a user who just logged in is exactly a cookie created in the last two minutes, and the form above is exactly a cross-site `POST` — so the default leaves open the case the example is about. Writing the attribute out is not a formality: it is what takes the cookie out of the exception. Separately, not every browser applies the `Lax` default at all (MDN: "Some browsers use `Lax` as the default value if `SameSite` is not specified").

**Without regenerating the session id at login — session fixation.** The attacker plants a known session id on a user who has not yet signed in (through a link or a subdomain, for example). The user logs in with that id; the server makes that same id an authenticated one. Since the attacker already knows the id, they are now inside the user's account.

## Correct configuration

<!-- idiom: cookieApi=res.cookie -->
Express / Node — setting the cookie directly:

```ts
res.cookie('session', sessionId, {
  httpOnly: true,
  secure: true,
  sameSite: 'lax',
  path: '/',
  maxAge: 1000 * 60 * 60 * 8, // 8 hours
});
```

<!-- idiom: cookieApi=next/headers -->
Next.js — the server-side cookie API:

```ts
import { cookies } from 'next/headers';

const store = await cookies();
store.set('session', sessionId, {
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'lax',
  path: '/',
  maxAge: 60 * 60 * 8,
});
```

What the raw `Set-Cookie` header should look like on the wire:

```http
Set-Cookie: session=…; Path=/; Max-Age=28800; HttpOnly; Secure; SameSite=Lax
```

The login flow — the old session id is discarded before authorization happens:

```ts
import { randomBytes } from 'node:crypto';

/** 32 bytes = 256 bits of entropy. OWASP's floor is 64 bits; more costs nothing here.
 *  Note: `crypto.randomUUID()` is a 128-bit value, but 6 of those bits are the
 *  version/variant markers, so it carries 122 bits of randomness — still far above
 *  the floor, but calling it "128 bits" would be wrong. */
function newSessionId(): string {
  return randomBytes(32).toString('base64url');
}

/** `previousSessionId` is read from the cookie sent with the login request; undefined if absent. */
export async function login(user: User, previousSessionId: string | undefined) {
  // Against fixation: an id carried in from before login dies before it is authorized.
  if (previousSessionId !== undefined) {
    await sessionStore.destroy(previousSessionId);
  }
  const sessionId = newSessionId();
  await sessionStore.create(sessionId, { userId: user.id, createdAt: Date.now() });
  setSessionCookie(sessionId);
}

export async function logout(sessionId: string) {
  await sessionStore.destroy(sessionId);          // server-side invalidation
  clearSessionCookie();                           // deleting the cookie is NOT enough on its own
}
```

If a third-party context really is required (an embedded widget, an SSO on a different domain), there is only one correct form — `None` always comes with `Secure`:

```http
Set-Cookie: session=…; Path=/; HttpOnly; Secure; SameSite=None
```

## Common mistakes

- **Removing `secure: true` entirely because it breaks the development environment.** Making it conditional on the environment (`process.env.NODE_ENV === 'production'`) is the right approach; deleting the flag from the code altogether leaves production exposed too.
- **Writing `SameSite=None` and not adding `Secure`.** Modern browsers **reject** such a cookie outright. The result is not a vulnerability but a silent loss of functionality: the session is never established, and the cause is usually hunted for hours.
- **Using `SameSite=Strict` everywhere.** When the user arrives through a link from another site the cookie is not sent, and they appear logged out even though the session is open. For a session cookie, `Lax` is usually the right balance; `Strict` is applied to a second cookie for high-risk operations only.
- **Only deleting the cookie at logout.** Deleting the cookie removes the client's copy; the session id is still valid on the server. An attacker who copied the id earlier (or the next user on a shared computer) goes on using it.
- **Keeping the JWT in `localStorage` and saying "we don't have a cookie problem".** `localStorage` is fully exposed to JavaScript; this is exactly the scenario `HttpOnly` prevents. Escaping CSRF while standing unprotected against XSS is not a trade-off, it is a regression.
- **Not defining a session lifetime.** An unlimited session means an id that is stolen once is valid forever. An absolute timeout and an idle timeout must both be defined.

## Limits

`SameSite=Lax` is **not a complete defence against CSRF**. There are three known gaps:

1. **State-changing `GET` endpoints.** `Lax` deliberately attaches the cookie to top-level navigation `GET` requests — so that a user clicking a link finds their session open. An endpoint like `GET /account/delete?id=5` is therefore still vulnerable. The fix is not a flag but keeping `GET` idempotent.
2. **Subdomains of the same site.** `SameSite` works on "same-site", not "same-origin". A compromised `blog.site.example` counts as same-site against `app.site.example`, and the cookie is sent.
3. **Browser differences, and the `Lax-allowing-unsafe` window.** Whether an absent `SameSite` is treated as `Lax` at all is browser-dependent, and where it is, rfc6265bis permits the two-minute `Lax-allowing-unsafe` exception described under "Why it matters" — which applies to defaulted cookies only, never to one that wrote the attribute out. This is why the advice above is "set it", not "the default covers you". For critical operations a CSRF token (a synchronizer token or a double-submit cookie) is required as well, because none of this is under the server's control.

The second limit is in the source itself, and it is the reason this document's `confidence` is `evolving`: the normative basis here is not a published RFC but a draft waiting in final review in the RFC Editor queue (`draft-ietf-httpbis-rfc6265bis`). When the draft receives an RFC number, both the number and the canonical URL will change; separately, browsers' `SameSite` defaults and third-party cookie policies (an area still in motion as this document is written) will keep changing independently of the draft. The flag advice in this section is solid; not every detail about browser behaviour is equally solid.

The third limit concerns detection: in most projects the cookie flags are not visible at the call site. A central helper such as `setSessionCookie()`, an authentication library (NextAuth/Auth.js, Lucia, `express-session`), a framework default or a reverse proxy may be adding the flags. Not seeing `httpOnly` next to a `res.cookie(...)` call in the source does not mean the flag is absent — only that it is not visible on that line. The definitive answer is to look at the `Set-Cookie` header on a real response.

## Sources

- **IETF draft-ietf-httpbis-rfc6265bis — Cookies: HTTP State Management Mechanism** — the current normative definition of the `SameSite`, `Secure` and `HttpOnly` attributes; approved and sitting in the RFC Editor queue in final review, to replace RFC 6265 (draft -22, 1 December 2025; queue state re-read 2026-08-28). <https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/> (checked: 2026-08-28)
- **draft-ietf-httpbis-rfc6265bis-22 — the `SameSite` default and `Lax-allowing-unsafe`** — the text behind the "Why it matters" correction: an absent `SameSite` is enforced "equivalent to `Lax`", but a user agent MAY apply `Lax-allowing-unsafe` "only to cookies that did not explicitly specify a SameSite attribute" and SHOULD restrict it to recent cookies ("a cookie age of 2 minutes or less to be a reasonable limit"). <https://www.ietf.org/archive/id/draft-ietf-httpbis-rfc6265bis-22.html> (checked: 2026-08-28)
- **MDN — Set-Cookie** — the browser-reality half of the same point: "Some browsers use `Lax` as the default value if `SameSite` is not specified", and where it is applied as a default it is the more permissive form. <https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie> (checked: 2026-08-28)
- **OWASP Cheat Sheet Series — Session Management Cheat Sheet** — session id entropy (at least 64 bits), regeneration, expiry and cookie attributes. <https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html> (checked: 2026-08-14)
- **CWE-1004: Sensitive Cookie Without 'HttpOnly' Flag** — the canonical definition of a missing `HttpOnly`. <https://cwe.mitre.org/data/definitions/1004.html> (checked: 2026-08-14)
- **CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute** — the canonical definition of a missing `Secure`. <https://cwe.mitre.org/data/definitions/614.html> (checked: 2026-08-14)
