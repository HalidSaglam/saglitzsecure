---
id: doctrine/tenant-isolation
title: Tenant isolation
updated: 2026-08-15
confidence: stable
sources:
  - title: "OWASP ASVS 5.0.0 — V8 Authorization, 8.4.1 (cross-tenant controls)"
    url: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md
    checked: 2026-08-15
  - title: "CWE-566: Authorization Bypass Through User-Controlled SQL Primary Key"
    url: https://cwe.mitre.org/data/definitions/566.html
    checked: 2026-08-15
  - title: "PostgreSQL Documentation — 5.9. Row Security Policies"
    url: https://www.postgresql.org/docs/current/ddl-rowsecurity.html
    checked: 2026-08-15
---

## Short answer

The tenant id comes **from the session, not from the client**, and isolation is enforced **in the data layer** — not in the application layer. In practice that requires one of two things: row-level security in the database (RLS in PostgreSQL), or a `tenantId` condition made mandatory in a way no query can escape.

This rule reaches two further places, and those two are usually the forgotten ones: **shared cache keys must include the tenant id**, and **background jobs carry tenant context too**. A queue task, a scheduled report or a webhook handler runs without an HTTP session; unless tenant context is carried there by hand, that code path sees every tenant.

## Why it matters

In a multi-tenant application a single missing `WHERE` condition exposes not one user's data but **another company's entire data set**. The damage is not one record but one customer; and in most SaaS contracts that is not a fixable bug but a terminable breach.

A concrete scenario — taking the tenant id from the client:

```ts
// Request: GET /api/reports?tenantId=42
const tenantId = request.nextUrl.searchParams.get('tenantId');
const reports = await db.report.findMany({ where: { tenantId } });
```

This code works correctly as long as the user only clicks links belonging to their own tenant. But typing `tenantId=43` requires no attack tooling; the address bar is enough. The same mistake appears in subtler forms too: taking the tenant from an `X-Tenant-Id` header, from a hidden form field, from a field read out of `localStorage` and added to the body, or from a claim in a JWT decoded without verifying its signature. What they all have in common is that the value comes **from somewhere the attacker can write**.

The second scenario is more common and harder to spot in code review — the tenant comes from the session, but a single query forgets the condition:

```ts
// Correct: the list endpoint filters by tenant.
const invoices = await db.invoice.findMany({ where: { tenantId: session.tenantId } });

// Wrong: the single-record endpoint queries by primary key only.
const invoice = await db.invoice.findUnique({ where: { id: params.id } });
```

That second line is exactly the situation CWE-566 describes: a SQL statement is run with a primary key the actor controls, against a table containing records that actor must not reach. In an application with a hundred endpoints, ninety-nine of them being correct means nothing; isolation is at the level of the weakest query.

The third scenario shows why trusting the application layer is not enough. Queries go through a service layer, that layer adds `tenantId`, and so the system is considered safe. Then someone writes: a data migration script, an admin panel query, a support query run through `psql`, an analytics export job, an ORM's raw SQL escape hatch (`db.$queryRaw`). None of these go through that service layer. Isolation in the application layer depends on **every new code path remembering itself**; isolation in the data layer makes forgetting impossible.

The fourth scenario is silent and usually surfaces in production, under load — the shared cache:

```ts
// The key does not include the tenant: the report of whichever tenant asks
// first enters the cache, and every later tenant is served the SAME response.
const cached = await redis.get(`report:monthly:${month}`);
```

Here the application code, the database query and the authorization checks are all correct. The leak happens in the cache and shows up in no query log. The HTTP-edge version of the same mistake is handing a tenant-specific response to a CDN with `Cache-Control: public`.

## Correct configuration

Tenant isolation is built at three layers at once: the **source** of the id, the **enforcement** of the query, and **context propagation** into code paths that run outside a session.

**1. The tenant id is read only from the server-side session.** No client-supplied field can be the source of this value; if there is a visible indicator such as a subdomain or a path parameter, that indicator is **validated** against the session value, never trusted.

```ts
// lib/tenant.ts — the only legitimate source of the tenant id.
export async function currentTenantId(request: Request): Promise<string> {
  const session = await getServerSession(request);
  if (session === null) throw new UnauthorizedError();

  // The tenant in the URL is only an INDICATOR, not an identity.
  // If it disagrees with the session, the request is rejected; silently
  // falling back to the session value tells the attacker which tenants exist.
  const fromUrl = new URL(request.url).searchParams.get('tenant');
  if (fromUrl !== null && fromUrl !== session.tenantId) {
    throw new ForbiddenError();
  }
  return session.tenantId;
}
```

**2a. The preferred path — row-level security in the data layer (PostgreSQL RLS).** Once row security is enabled on a table, every normal access that selects or modifies rows must be **explicitly permitted** by a policy; if there is no policy at all, access is denied by default and no rows are visible. The consequence of forgetting is not "seeing everything" but "seeing nothing" — a loud failure instead of a silent leak.

```sql
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;

-- The table owner normally BYPASSES RLS. If the application connects with the
-- role that owns the table (most setups do), then without this line the policy
-- is never applied and isolation is believed to exist while it does not.
ALTER TABLE invoices FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON invoices
  USING (tenant_id = current_setting('app.tenant_id')::uuid)
  WITH CHECK (tenant_id = current_setting('app.tenant_id')::uuid);
-- USING filters reads and modifications of existing rows;
-- WITH CHECK prevents a row being written or inserted from BELONGING to
-- another tenant. Writing only USING prevents data theft but does not
-- prevent data PLANTING.
```

Tenant context is set at the start of every request and **inside the transaction**. A connection pool shares connections across requests; using `set_config(..., true)` instead of `SET` makes the value drop at the end of the transaction so it cannot leak into the next request:

```sql
SELECT set_config('app.tenant_id', $1, true);  -- third argument: for this transaction only
```

The role the application connects as must not have the `BYPASSRLS` attribute and must not be a superuser; superusers and roles carrying `BYPASSRLS` bypass row security under all circumstances.

**2b. When RLS is not possible — a mandatory condition at the query level.** The condition is not written by hand at each call site; the tenant scope comes from an object produced by **a single helper**, and data access happens only through the object that helper returns.

Here we **deliberately avoid** an ORM's generic "inject a `where` into every query" hook: insert operations (`create`, `createMany`) do not accept a `where` argument, so a hook that blindly adds `where` to every operation fails exactly where the tenant condition matters most — when a row is **written**. The scope is written explicitly, per operation kind:

```ts
// lib/scoped-db.ts — the single address for tenant-scoped data access.
// On operations that DO accept `where`, the condition is added automatically;
// on operations that do NOT — such as `create` — the tenant is written into
// the data itself.
export function scopedDb(tenantId: string) {
  // One helper serves both `where` and `data`, and it ALWAYS writes the tenant
  // id last — so a `tenantId` sent by the caller is overridden on both sides.
  // Leaving `data` unscoped would open a silent escape hatch:
  // `updateMany(..., { tenantId: 'other' })` moves the row OUT of the tenant,
  // and the `where` condition does not prevent that, because the condition
  // looks at the row's state BEFORE the move.
  const withTenant = <T extends object>(value?: T) => ({ ...(value ?? {}), tenantId });

  return {
    // Reads and conditional writes: the scope goes into `where`.
    findMany: (where?: object) => db.invoice.findMany({ where: withTenant(where) }),
    findOne: (where: object) => db.invoice.findFirst({ where: withTenant(where) }),
    count: (where?: object) => db.invoice.count({ where: withTenant(where) }),
    updateMany: (where: object, data: object) =>
      db.invoice.updateMany({ where: withTenant(where), data: withTenant(data) }),
    deleteMany: (where: object) => db.invoice.deleteMany({ where: withTenant(where) }),

    // Inserts: there is NO `where`. The tenant id is written as part of the
    // data, and a `tenantId` sent by the caller is OVERRIDDEN — a tenant
    // value coming from the client is never persisted.
    create: (data: object) => db.invoice.create({ data: withTenant(data) }),
    createMany: (rows: object[]) =>
      db.invoice.createMany({ data: rows.map((r) => withTenant(r)) }),
  };
}
```

This pattern has two known gaps and both must be closed: **raw SQL** (`$queryRaw`, `$executeRaw` or direct driver calls) does not go through this helper and must carry the condition itself; **single-record queries** (`findUnique`, `update`/`delete` by primary key) accept only unique fields in most ORMs and therefore may not take the tenant condition into `where` — which is why `findFirst`/`updateMany`/`deleteMany` are preferred above; those accept an arbitrary condition and return zero rows for a record that does not belong to the tenant. In general: **this layer is a convenience, not a guarantee.** The only layer that gives a guarantee is the RLS in 2a; 2b is merely the second-best option where RLS is not possible.

**3. Cache keys and background jobs carry the tenant.** Every shared key space is partitioned by tenant; every execution context without a session receives the tenant id as an explicit argument.

```ts
// Cache key: the tenant prefix is not an optional detail.
const key = `tenant:${tenantId}:report:monthly:${month}`;

// Queue task: the tenant is written into the job payload and read from there
// in the handler instead of from a session. The tenant validated when the job
// was enqueued is validated again when it runs — the tenant may have been
// suspended in the meantime.
await queue.add('monthly-report', { tenantId, month });
```

No tenant-specific HTTP response may enter a shared cache:

```http
Cache-Control: private, no-store
Vary: Cookie
```

**4. The proof of isolation is a test.** For every resource type, write a test that tries to reach tenant B's record with tenant A's session. That test is the only concrete guarantee behind everything in this section.

```ts
it("tenant A cannot see tenant B's invoice", async () => {
  const response = await request(app)
    .get(`/api/invoices/${tenantBInvoiceId}`)
    .set('Cookie', tenantASession);
  expect(response.status).toBe(404);
});
```

## Common mistakes

- **Reading the tenant id from the request.** The query string, a path parameter, the request body, a custom header or a claim from a token whose signature was not verified — all of these are text the attacker wrote. A subdomain (`customer-a.app.example`) is not an identity on its own either; it must be validated against the session value.
- **Building isolation only in the application layer.** Trusting the service layer leaves every code path that does not go through it (migrations, admin scripts, analytics jobs, raw SQL, support queries) outside isolation.
- **Enabling RLS without writing `FORCE ROW LEVEL SECURITY`.** If the application connects with the role that owns the table, the policies are never applied. The setup looks right, the tests pass, and there is no isolation.
- **Setting tenant context outside the transaction.** In a connection pool, `SET app.tenant_id` persists for the lifetime of the connection; when the connection is handed to the next request, the previous tenant's context is still there. This is the hardest kind of isolation bug to diagnose: it appears only under load, and at random.
- **Forgetting the tenant in a cache key.** Redis, an in-memory `Map`, a CDN or an HTTP cache — every shared key space must be partitioned by tenant. This leak shows up in no query log.
- **Treating background jobs as out of scope.** Scheduled reports, webhook handlers, export jobs and retry queues run without an HTTP session; unless tenant context is carried by hand, those code paths see every tenant.
- **Forgetting aggregate and counter queries.** `count`, `sum` and dashboard totals are often written separately and do not pick up the tenant condition. The result does not leak individual records, but it does leak other tenants' volume, revenue and growth.
- **Treating file storage as separate.** S3 object paths, uploaded file names and signed URLs must also be separated by tenant; database isolation does not cover the object store.

## Limits

**In a single-tenant application this section does not apply.** In architectures where an installation serves one customer and every customer gets a separate database and a separate deployment, none of the controls described here are needed; looking for a `tenantId` column and not finding one is not a finding. The question to ask before applying this section to an application is: does the same database, the same cache or the same object store hold more than one customer's data? If the answer is no, the section is out of scope and that should be said.

**The second and more important limit: the correctness of isolation is shown only by a cross-tenant test — not by reading the code.** A human or a tool can read that the queries look right; what they cannot read is the hundredth code path they did not read. The proof is a test that tries to reach tenant B's resource with tenant A's session and observes the refusal. If that test has not been written, isolation is **unknown** — which is not the same as "probably fine".

The third limit concerns SaglitzSecure itself: this section cannot be checked statically. No rule in the tool can find a missing tenant condition, and it would not be right for it to try — which column represents the tenant (`tenantId`, `org_id`, `workspace`, `account_id`) and which tables belong to a tenant is entirely application-specific. A rule that matches on column-name patterns produces false alarms on shared lookup tables that belong to no tenant, and misses real tenant tables whose names do not look like what it expects. Here `deep_review_protocol` offers a list of questions, not a rule.

The fourth limit is scope: this section describes logical isolation. Physical / per-tenant infrastructure isolation, per-tenant separation of encryption keys, resource quotas and noisy-neighbour problems are not covered here; those are architectural decisions and require a separate assessment.

## Sources

- **OWASP ASVS 5.0.0 — V8 Authorization, 8.4.1 (cross-tenant controls)** — 8.4.1: multi-tenant applications must use cross-tenant controls ensuring that consumer operations can **never** affect tenants they have no permission to interact with. In addition, 8.2.2 (tying data-level access to explicit permission) and 8.3.1 (enforcing rules in a trusted service layer) support this section's data-layer claim. Permalink pinned to the release tag. <https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x17-V8-Authorization.md> (checked: 2026-08-15)
- **CWE-566: Authorization Bypass Through User-Controlled SQL Primary Key** — the data-layer-specific variant of CWE-639: the product uses a table containing records an actor must not reach, but runs the SQL statement with a primary key that actor controls. It is the canonical definition of a single-record query missing its tenant condition. <https://cwe.mitre.org/data/definitions/566.html> (checked: 2026-08-15)
- **PostgreSQL Documentation — 5.9. Row Security Policies** — that after `ALTER TABLE … ENABLE ROW LEVEL SECURITY` every normal access selecting or modifying rows must be permitted by a policy; the default-deny behaviour when no policy exists (no rows are visible or modifiable); that the table owner normally bypasses RLS and can subject itself to policies with `FORCE ROW LEVEL SECURITY`; and that superusers and roles carrying the `BYPASSRLS` attribute always bypass row security. <https://www.postgresql.org/docs/current/ddl-rowsecurity.html> (checked: 2026-08-15)
