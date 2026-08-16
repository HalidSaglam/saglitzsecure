---
id: doctrine/authorization
title: Authorization
updated: 2026-08-15
confidence: stable
sources:
  - title: "OWASP ASVS 5.0.0 — V8 Authorization"
    url: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
    checked: 2026-08-15
  - title: "CWE-285: Improper Authorization"
    url: https://cwe.mitre.org/data/definitions/285.html
    checked: 2026-08-15
  - title: "CWE-639: Authorization Bypass Through User-Controlled Key"
    url: https://cwe.mitre.org/data/definitions/639.html
    checked: 2026-08-15
  - title: "OWASP API Security Top 10 (2023) — API1:2023 Broken Object Level Authorization"
    url: https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/
    checked: 2026-08-15
---

## Short answer

Authorization happens **on every request**, **on the server**, and **on the resource itself**. Authentication answers "who are you"; authorization answers "may you reach this record". Skip the second and the first protects nothing — a user with a verified session is just an authenticated attacker.

None of those three qualifiers is decoration. **On every request**: a decision made once, at login, cannot be treated as valid for later requests; the user's rights may have changed in between. **On the server**: no field the client sends (role, tenant, owner id) can be an authorization input. **On the resource itself**: "this user can view invoices" and "this user can view **this** invoice" are two different questions, and most applications never ask the second one.

## Why it matters

A concrete scenario. The `/api/invoices/1042` endpoint verifies the session: someone who is not logged in gets a 401, the code looks right, the tests are green. But the query is this:

```ts
const invoice = await db.invoice.findUnique({ where: { id: params.id } });
return Response.json(invoice);
```

The user changes `1042` in the address bar to `1041` and reads another customer's invoice. Their name, their address, their tax number, the items they bought — all of it.

The real lesson of this scenario is how ordinary the attack looks:

1. The request is **valid**: correct method, correct path, correct content type.
2. The session is **valid**: a real user's real cookie, from a real browser.
3. The code **works**: nothing throws, nothing is logged as an error, the response is a 200.
4. In the server's access log this line is **indistinguishable** from a legitimate invoice view. The only difference is `1042` versus `1041`, and the log writes both the same way.

What is missing is not a library, a header or a setting — it is **a comparison**. The line `invoice.ownerId === session.userId` was never written. That is why no scanner, no linter and no dependency check can see it: code that is absent leaves no trace inside the code that is present.

The scale follows from the same fact. A SQL injection requires crafting a payload correctly; this requires incrementing a number. When the attacker writes `for (let i = 1; i < 100000; i++)` and the endpoint carries no rate limit, what comes out is not the leak of one record but the leak of **the entire table**. It is no accident that the first item of the OWASP API Security Top 10 (API1:2023 Broken Object Level Authorization) is this one; every endpoint that takes an object id from the request and uses it without authorizing it belongs to the same class.

Two sibling defects grow from the same root and are just as invisible:

- **Function level:** the `/api/admin/users` endpoint is only shown to administrators in the UI, but there is no role check on the server. A link missing from a menu is not an access control; the endpoint is still there, and `curl` does not look at menus.
- **Field level:** a user may update their own profile, but the fields in the `PATCH /api/me` body are not filtered. Send `{"name": "…", "role": "admin"}` and the ORM writes every field. The user does have permission to write to their own record; **which field** of that record they may write to was never asked.

## Correct configuration

Correct authorization rests on three rules: ownership is enforced **in the query itself**, role checks are gathered **in a single central helper**, and the default is **deny**.

**1. Resource ownership is enforced IN THE QUERY ITSELF.** Instead of fetching the record and then checking it, the ownership condition becomes part of the `where` clause. That makes "forgetting to write the check" impossible; when it is forgotten, the query returns no record at all.

```ts
// Prisma — the ownership condition lives inside the query, not in a separate check.
const invoice = await db.invoice.findFirst({
  where: { id: params.id, ownerId: session.userId },
});
// If the record does not exist OR belongs to someone else, the result is the same: null.
// Return 404, not 403 — a 403 confirms that the record exists and lets the
// attacker map the id space.
if (invoice === null) return new Response(null, { status: 404 });
```

```sql
-- The raw SQL equivalent: ownership is part of the WHERE, not an `if` in the application.
SELECT * FROM invoices WHERE id = $1 AND owner_id = $2;
```

The same condition is mandatory on **writes**; protecting reads while leaving writes open is a common asymmetry:

```ts
// `updateMany`/`deleteMany` run conditionally and return the number of affected rows;
// `update({ where: { id } })` writes without checking the owner.
const { count } = await db.invoice.updateMany({
  where: { id: params.id, ownerId: session.userId },
  data: { note: body.note },
});
if (count === 0) return new Response(null, { status: 404 });
```

**2. Role and permission checks are gathered in a single central helper.** A chain of `if`s written by hand at every endpoint will inevitably be missing at one of them. The decision is made in one place; the call site only states its intent.

```ts
// lib/authz.ts — the single address for every authorization decision.
const PERMISSIONS = {
  admin: ['invoice:read', 'invoice:write', 'user:manage'],
  member: ['invoice:read', 'invoice:write'],
  viewer: ['invoice:read'],
} as const;

type Permission = (typeof PERMISSIONS)[keyof typeof PERMISSIONS][number];

export function requirePermission(session: Session, permission: Permission): void {
  // The role is read FROM THE SESSION; not from the request body, the query
  // string or a header. The role in the session is itself refreshed from its
  // source on every request — a user whose rights were revoked must not be able
  // to keep working with the old session in hand (ASVS 8.3.2: changes to values
  // that feed an authorization decision take effect IMMEDIATELY).
  //
  // The type annotation is MANDATORY, not decoration: `PERMISSIONS[session.role]`
  // is the union of three separate `as const` tuples, and `.includes()` narrows
  // its parameter over that union to the INTERSECTION of the tuples — that is,
  // to permissions present in all three roles. Without `readonly string[]` this
  // line does not compile (TS2345) and cannot be handed to a user as "safe code".
  const granted: readonly string[] = PERMISSIONS[session.role] ?? [];
  if (!granted.includes(permission)) {
    throw new ForbiddenError();
  }
}
```

**3. The default is "deny".** A newly added endpoint must not be open just because nobody remembered to write a rule for it. What leaves the door open is not a bad rule but the absence of any rule.

```ts
// middleware.ts — allow-list logic: every path not named here requires
// authentication. A deny-list does the opposite, and every new path someone
// forgets to add to the list stays open.
const PUBLIC_PATHS = ['/', '/login', '/api/health'];

export function middleware(request: Request): Response | undefined {
  const { pathname } = new URL(request.url);
  if (PUBLIC_PATHS.includes(pathname)) return undefined;
  if (getSession(request) === null) return new Response(null, { status: 401 });
  return undefined;
}
```

**Middleware is not an authorization layer on its own and must not be used as one.** Next.js middleware is a coarse first filter: it only looks at whether an identity exists, it never sees paths outside its `matcher` configuration, and it does not know who owns the resource. The authorization decision must be made **again** where the data is actually touched — in the route handler, the server action or the data access layer; that is why rules 1 and 2 above exist **in addition to** middleware, not instead of it.

These three rules are the code form of three claims in section V8 of ASVS 5.0.0: restricting data-level access to explicit permission (8.2.2), enforcing authorization rules **in a trusted service layer** (8.3.1), and applying changes to authorization-relevant values immediately (8.3.2).

Finally: authorization is a behaviour you can write a test for, and you should. For every resource type, a "someone else's record returns 404" test is the only concrete guarantee behind everything in this section.

```ts
it("does not return another user's invoice", async () => {
  const response = await request(app)
    .get(`/api/invoices/${otherUsersInvoiceId}`)
    .set('Cookie', alicesSession);
  expect(response.status).toBe(404);
});
```

## Common mistakes

- **Doing authorization only in the UI.** Hiding a button, removing a menu item or guarding a route on the React side does not restrict access; the endpoint is still there. The entire browser client is under the attacker's control — UI code is advice, not a boundary.
- **Assuming object ids are unguessable.** A UUID is not an authorization. Ids show up in URLs, in `Referer` headers, in shared links, in email notifications, in browser history, in server logs and, very often, in the application's own listing endpoint. Unguessability is a layer of defence in depth; it does not replace the check.
- **Reading the role from a client-supplied field.** `body.role`, `?admin=true`, an `X-User-Role` header, or a claim read from a JWT whose signature was never verified — all of these are text the attacker wrote. The role comes from the server-side session record or from a token whose signature has been verified.
- **Protecting only `GET` endpoints.** Reads being protected while `PATCH`, `PUT` and `DELETE` do not carry the same check is a common asymmetry — and an IDOR on the write side is more expensive than one on the read side: data does not leak, it **changes**.
- **Fetching the record and then checking it, but returning it without checking.** Fetching with `findUnique` and writing `if (invoice.ownerId !== userId)` is correct; but that check can be skipped on some code path (an early `return`, a `catch`, a cache hit). A condition inside the query cannot be skipped.
- **Forgetting bulk endpoints.** The single-record endpoint may be protected while `/api/invoices?ids=1,2,3`, a GraphQL query, an export function or a search endpoint does not carry the same filter. Authorization must be repeated at **every** door that opens onto the resource.
- **Confusing 403 with 404.** Returning 403 for a record that exists but is not accessible confirms that the record exists. An attacker uses that as an existence oracle: they read which ids are real from the 403/404 difference.

## Limits

**This area cannot be checked statically, and no SaglitzSecure rule can find missing authorization.** This is not a gap but a difference in kind: a static rule looks for the **presence** of some text, whereas an authorization defect is the **absence** of a comparison. Absence does not look like a pattern. The taint engine planned for Phase 3 will not find it either; taint analysis tracks tainted data reaching a dangerous sink, and here the data is not tainted — it is a perfectly valid id from the user's own session, and it flows into a perfectly legitimate query. The only difference is **who it belongs to**, and the "belongs to" relation lives in the application's data model, not in its code. A tool cannot reconstruct that relation without knowing which table an `ownerId` field refers to and what it means there.

The second limit is about verifiability: authorization is shown to be correct **only by a test** — with two different users, trying to reach one user's resource with the other's session. Reading the code does not show it, because code that looks right can be wrong (the wrong field is being compared) and code that looks wrong can be right (the check is done one layer up). `deep_review_protocol` offers a **method** based on this section: which questions to ask, which endpoints to enumerate, which comparison to look for. What it gives is not a guarantee and must not be presented as one.

The third limit is scope: this section covers in-application authorization. Infrastructure-level authorization (cloud IAM policies, database user grants, service-to-service mTLS) and delegation protocols (OAuth scopes, OIDC) are separate areas and are not covered here. In multi-tenant applications the tenant boundary is a special case of this section and is handled separately in `doctrine/tenant-isolation`.

## Sources

- **OWASP ASVS 5.0.0 — V8 Authorization** — 8.2.2 (tying data-level access to explicit permission; mitigating IDOR and BOLA), 8.2.3 (field-level access, BOPLA), 8.3.1 (enforcing rules in a trusted service layer, not relying on controls the client can manipulate), 8.3.2 (applying changes to authorization-relevant values immediately), 8.3.3 (basing access on the permissions of the actual subject rather than of the intermediating service). Permalink pinned to the release tag. <https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md> (checked: 2026-08-15)
- **CWE-285: Improper Authorization** — the high-level definition of the area: the product does not perform, or performs incorrectly, an authorization check when an actor attempts to access a resource or perform an action. **Its mapping status is DISCOURAGED**: MITRE treats it as a level-1 Class beneath a Pillar ("CWE-285 is high-level and lower-level CWEs can frequently be used instead") and recommends using lower-level ids instead — **CWE-862 (Missing Authorization)**, **CWE-863 (Incorrect Authorization)**, CWE-732. If a specific finding is to be given an id, use one of those lower-level ids (or CWE-639 for the IDOR scenario in this section) rather than 285. <https://cwe.mitre.org/data/definitions/285.html> (checked: 2026-08-15)
- **CWE-639: Authorization Bypass Through User-Controlled Key** — the canonical definition of IDOR (Base level, parent CWE-863): a user reaching another user's data by altering the key value that identifies the record. It states explicitly that the attacker must be an authenticated user and that what is missing is the authorization check in the data access operation. <https://cwe.mitre.org/data/definitions/639.html> (checked: 2026-08-15)
- **OWASP API Security Top 10 (2023) — API1:2023 Broken Object Level Authorization** — exploitation by manipulating the object id sent in the request; as prevention, authorization checks in **every** function that reaches a record using client input, unpredictable ids, and maintaining tests that exercise the authorization mechanism. <https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/> (checked: 2026-08-15)
