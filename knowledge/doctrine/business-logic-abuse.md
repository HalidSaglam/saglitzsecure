---
id: doctrine/business-logic-abuse
title: Business logic abuse
updated: 2026-08-15
confidence: stable
sources:
  - title: "OWASP Web Security Testing Guide (Stable) — 4.10 Business Logic Testing"
    url: https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/README
    checked: 2026-08-15
  - title: "CWE-840: Business Logic Errors (category)"
    url: https://cwe.mitre.org/data/definitions/840.html
    checked: 2026-08-15
  - title: "CWE-841: Improper Enforcement of Behavioral Workflow"
    url: https://cwe.mitre.org/data/definitions/841.html
    checked: 2026-08-15
  - title: "OWASP API Security Top 10 (2023) — API4:2023 Unrestricted Resource Consumption"
    url: https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/
    checked: 2026-08-15
  - title: "OWASP ASVS 5.0.0 — V2 Validation and Business Logic, V2.3 Business Logic Security"
    url: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md
    checked: 2026-08-15
---

## Short answer

Business logic abuse is carried out with **valid requests**. The input is well-formed, the types are right, the schema validates, and the user is authorized to reach that endpoint — what is being exploited is the application's **rules**, not the shape of the input. That is why no input validation, no WAF and no schema validator catches it.

The defence lives in three places: **state transitions are enforced on the server** (an order cannot become `shipped` without becoming `paid`), **idempotency keys** neutralize replays and race conditions, and **money and quantity fields are bounded at the business-rule level** (not at the type level: `-5` is a valid integer and an invalid refund amount).

## Why it matters

Concrete scenarios, every one of them made of entirely valid requests:

**1. Refund with a negative amount.** The refund endpoint validates that `amount` is a number, checks that the user owns the order, and adds it to their balance.

```ts
// amount: -500 is sent. It is a number, it passes the schema, ownership is correct.
await db.balance.update({
  where: { userId },
  data: { cents: { increment: refund.amount } },
});
```

Siblings of the same pattern are lowering a cart total with a negative quantity, or withdrawing money in the opposite direction with a negative amount in a transfer. None of them contain invalid input; there is only an unwritten business rule.

**2. Applying a coupon over and over.** The `20% off` coupon is designed to be applied once, but the endpoint multiplies the total again on every call. Send the same request ten times and the order becomes free. Every request is valid; what is missing is the question "has this coupon already been applied to this cart".

**3. Starting from the middle of a multi-step flow.** The checkout flow has three steps: cart → payment → confirmation. The user calls `POST /api/orders/confirm` directly and skips the payment step. The server creates the order, because nowhere is there a check that "this order's state must be `payment_received`". CWE-841 defines this exactly: failing to ensure that the actor follows the required order; by performing actions in an unexpected order or skipping steps, an attacker can steer the business logic or drive the application into an invalid state.

**4. Spending a single-use entitlement twice via a race.** The code looks correct:

```ts
const coupon = await db.coupon.findUnique({ where: { code } });
if (coupon.used) throw new Error('Coupon already used');
await db.coupon.update({ where: { code }, data: { used: true } });
```

Send the same request twenty times concurrently: all twenty read `used: false`, all twenty pass the check, twenty discounts are applied. The gap between the read and the write never shows up in single-user tests. The same pattern exists in balance debits, stock decrements, invite quotas and voting.

**5. Abuse through resource consumption.** An endpoint accepts `?limit=1000000`, a GraphQL query batches thousands of operations into one request, an export function produces unbounded rows, or every call fires a request to a paid third-party API. The attack costs a script; the defence costs an invoice. The OWASP API Security Top 10 counts this as its own item (API4:2023) and states that exploitation requires "simple API requests" and can be performed concurrently from a single computer or from cloud resources.

What these five scenarios have in common is this: none of them contains malformed input, none of them bypasses an authorization check, none of them throws. The application works exactly as it was written — the **unwritten rule** is what is missing. What a scanner looks for is a pattern; the defect here is knowledge of the application's own rules, and that knowledge lives not in the code but in the business.

## Correct configuration

Business logic defence is not built with a general-purpose library; it is built with three patterns, and all three require making the application's own rules **explicit on the server**.

**1. State transitions are enforced on the server, with an explicit table.** The permitted transitions are listed in one place; every transition not in the list is rejected. That way, adding a new state forces you to think about the paths leading to it.

```ts
// lib/order-state.ts — the single address for permitted transitions.
const TRANSITIONS = {
  draft: ['awaiting_payment', 'cancelled'],
  awaiting_payment: ['paid', 'cancelled'],
  paid: ['shipped', 'refunded'],
  shipped: ['delivered', 'refunded'],
  delivered: ['refunded'],
  cancelled: [],
  refunded: [],
} as const;

type OrderState = keyof typeof TRANSITIONS;

export function assertTransition(from: OrderState, to: OrderState): void {
  // The default is DENY: a transition not in the table does not exist.
  if (!(TRANSITIONS[from] as readonly string[]).includes(to)) {
    throw new InvalidTransitionError(`transition ${from} → ${to} is not defined`);
  }
}
```

The transition is written as a **conditional update**; read-check-write is open to a race, whereas a single conditional `UPDATE` is atomic:

```sql
-- The expected current state is part of the WHERE. If another request got in
-- between, this update affects 0 rows and the application treats that as an error.
UPDATE orders SET state = 'shipped'
 WHERE id = $1 AND state = 'paid';
```

**2. Replays and races are neutralized by idempotency keys and database constraints.** The client generates a key for each logical operation; the server stores that key **unique together with the user** — that is, under a composite `(user_id, idempotency_key)` key. A second attempt does not create a new operation, it returns the result of the first.

```sql
CREATE TABLE refund_attempts (
  user_id         uuid NOT NULL,
  idempotency_key text NOT NULL,
  order_id        uuid NOT NULL,
  response        jsonb NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  -- The key is unique TOGETHER WITH THE USER. Writing only
  -- `idempotency_key text PRIMARY KEY` makes it globally unique; since the
  -- client generates the key, two users' keys can collide and the second user
  -- receives the FIRST user's stored response. An unguessable key does not fix
  -- this: an id being unguessable does not make it an authorization.
  PRIMARY KEY (user_id, idempotency_key)
);

-- A single-use entitlement is protected by a constraint, not by application code:
CREATE UNIQUE INDEX coupon_once_per_user ON coupon_redemptions (coupon_id, user_id);
```

```ts
// What prevents the race is not the `if` but the uniqueness constraint itself:
// out of twenty concurrent requests only one can insert the row.
try {
  await db.couponRedemption.create({ data: { couponId, userId } });
} catch (error) {
  if (isUniqueViolation(error)) throw new AlreadyRedeemedError();
  throw error;
}
```

For a limited resource (stock, seats, a delivery slot) use a lock or a conditional decrement; what prevents selling the same thing twice is the locking mechanism on the server:

```sql
-- The condition makes stock going negative impossible at the database level.
UPDATE inventory SET stock = stock - $2
 WHERE sku = $1 AND stock >= $2;
```

**3. Money and quantity fields are bounded at the business-rule level.** Type validation is not enough: `-500` is a valid integer. The bounds come from the business rule and are written on the server.

```ts
// Refund amount: positive, integer cents, and it CANNOT EXCEED the amount paid.
// The upper bound is not a fixed number; it comes from the order's own data.
const RefundSchema = z.object({
  orderId: z.string().uuid(),
  amountCents: z.number().int().positive(),
  idempotencyKey: z.string().min(16),
});

// The shape of the row returned by the raw query is written out EXPLICITLY;
// the `$queryRaw<OrderRow[]>` below depends on this type.
type OrderRow = { id: string; state: OrderState; paid_cents: number };

export async function refund(input: unknown, session: Session) {
  const data = RefundSchema.parse(input);

  // EVERYTHING inside the transaction. Reading the rule OUTSIDE the transaction
  // and writing inside it is precisely the mistake this document calls
  // "read-check-write": two concurrent refund requests read the same
  // `alreadyRefunded` value, both pass the check, and the order is refunded twice.
  return db.$transaction(async (tx: typeof db) => {
    // 1. Replay check: if this key has been processed before, no new refund is
    //    created; the result of the first call is returned unchanged.
    //
    //    This is a READ-THEN-WRITE and its safety against races does NOT come
    //    from this `if`: two concurrent requests can both read `null`. Safety
    //    comes from the write in step 4 being rejected by the
    //    `(user_id, idempotency_key)` composite primary key — the same rule as
    //    in the coupon example. Remove that constraint and the check here is
    //    not a defence but merely a fast path, and double refunds come back.
    const replay = await tx.refundAttempt.findUnique({
      where: {
        userId_idempotencyKey: {
          userId: session.userId,
          idempotencyKey: data.idempotencyKey,
        },
      },
    });
    if (replay !== null) return replay.response;

    // 2. LOCK the order. The lock serializes every refund against this order;
    //    the read that follows is no longer open to a race. The ownership
    //    condition is here too, inside the query itself.
    //    The type argument is MANDATORY, not decoration: a `$queryRaw` without
    //    a type returns `unknown`, and the `order.state` / `order.paid_cents`
    //    accesses below do not compile.
    const rows = await tx.$queryRaw<OrderRow[]>`
      SELECT id, state, paid_cents FROM orders
       WHERE id = ${data.orderId} AND owner_id = ${session.userId}
       FOR UPDATE`;
    const order = rows[0];
    if (order === undefined) throw new NotFoundError();

    // 3. The rules are evaluated AFTER the lock and inside the same transaction.
    assertTransition(order.state, 'refunded');
    const alreadyRefunded = await refundedTotal(tx, order.id);
    if (data.amountCents > order.paid_cents - alreadyRefunded) {
      throw new BusinessRuleError('Refund amount cannot exceed the amount paid');
    }

    const created = await tx.refund.create({
      data: { orderId: order.id, amountCents: data.amountCents },
    });

    // 4. The key is written TOGETHER WITH THE RESULT — if it is not, step 1
    //    never hits and the idempotency field sits in the schema doing nothing.
    await tx.refundAttempt.create({
      data: {
        userId: session.userId,
        idempotencyKey: data.idempotencyKey,
        orderId: order.id,
        response: created,
      },
    });
    return created;
  });
}
```

Resource consumption is a business rule too, and it is bounded in the same place: an upper bound on records per page, an upper bound on the number of operations that can be batched into one request (such as GraphQL batching), an upper bound on upload size, and a spending limit on every paid third-party integration.

```ts
// The page size comes from the client but is clamped ON THE SERVER — in BOTH
// directions. Writing only `Math.min(..., 100)` sets the upper bound and leaves
// the lower one open: "-5" → -5 (reverse pagination in Prisma), "abc" → NaN
// (the query errors), "" and "0" → 0. This document's "Forgetting zero and the
// empty set" item exists for exactly this line.
const DEFAULT_LIMIT = 25;
const MAX_LIMIT = 100;

const raw = Number(searchParams.get('limit') ?? DEFAULT_LIMIT);
const take = Number.isFinite(raw)
  ? Math.min(Math.max(Math.trunc(raw), 1), MAX_LIMIT)  // lower bound 1, upper bound 100
  : DEFAULT_LIMIT;                                      // NaN → fall back to the default
```

**4. Every business rule is written as a test.** Since nothing in this section can be verified by a scanner, the only proof of the rules is tests: a negative amount is rejected, a coupon is not applied a second time, the payment step cannot be skipped, and twenty concurrent requests produce a single result.

```ts
it('spends the coupon only once across twenty concurrent requests', async () => {
  const results = await Promise.allSettled(
    Array.from({ length: 20 }, () => redeem(couponId, userId)),
  );
  expect(results.filter((s) => s.status === 'fulfilled')).toHaveLength(1);
});
```

## Common mistakes

- **Mistaking input validation for a business rule.** `z.number()` validates a type, not a rule. `-500`, `0`, `999999999` and `0.001` are all valid numbers; which of them are valid **amounts** can only be learned from the business.
- **Enforcing the rule only on the client.** A `min="1"` attribute in the UI, a disabled button or a wizard that shows the steps in order restricts nothing; hitting the API directly does not even require a browser.
- **Assuming read-check-write is atomic.** Code that passed the check does not guarantee the check is still true **at the moment of the write**. What prevents a race condition is a conditional update, a uniqueness constraint or an explicit lock; not an `if` after a read.
- **Drawing transaction boundaries in the wrong place.** Taking the payment and updating the order in a separate transaction leaves, if anything fails in between, a user who has been charged and has no order. ASVS 2.3.3 asks for this explicitly: a business logic transaction must either succeed in full or be rolled back to the previous correct state.
- **Testing only the "happy path".** Tests check the order the user is **expected** to follow; the attacker tries exactly the unexpected order. Skipping a step, repeating a step and going back in the middle of a flow must be tested separately.
- **Rate-limiting only the login page.** Expensive queries, export endpoints, search, report generation and every endpoint that calls a paid API must be limited too; these cost more than a login attempt.
- **Forgetting zero and the empty set.** `amount: 0`, checking out with an empty cart, an order with zero quantity and an empty batch operation pass most checks and drive counters, invoices or notifications into unexpected states.
- **Taking the time from the client.** If a campaign-expiry check looks at the date the client sends, every expired discount is valid indefinitely. Time is read on the server.

## Limits

**This area is application-specific by definition; no general rule list can be written for it.** In an e-commerce application "a refund cannot exceed the amount paid" is a rule; in an accounting application a negative amount is exactly what is expected, and blocking it breaks the function. A coupon being used once is a rule, but "valid on the first order of each month" is a different rule and the two look like the same code. That is why no static rule can find a business logic defect: finding one requires knowing **what the application is supposed to do**, and that is not written in the code. What is written in the code is what the application does; the defect is precisely the difference between the two.

This explains why SaglitzSecure offers a **protocol** here rather than a rule. `deep_review_protocol` does not produce a list of findings; it tells you which questions to ask, which flows to write down, and which transitions to look for on the server. The scenarios in this section are not a checklist but a **way of thinking**: examples for finding their analogues in your own business. It is entirely possible that none of this section's examples applies to a given application, and in that case the right answer is not "clean" but "this application's own rules must be derived separately".

The second limit concerns the sources and requires honesty: **CWE-840 is a category, not a weakness**, and MITRE has since 2019 advised against using categories for mapping — its page explicitly prohibits mapping this id to real-world vulnerabilities (mapping status: PROHIBITED) and asks for root cause analysis and a look at the member weaknesses. This section cites CWE-840 to name the area; if a specific finding is to be given an id, a mappable weakness such as CWE-841 (improper enforcement of behavioral workflow) must be used.

The third limit is scope: this section describes **enforcing** business rules on the server. Determining what the rules are (threat modelling, deriving misuse cases), fraud detection, behavioural anomaly analysis and post-authentication risk scoring are separate areas and are not covered here.

## Sources

- **OWASP Web Security Testing Guide (Stable) — 4.10 Business Logic Testing** — the nine sub-tests of business logic testing: WSTG-BUSL-01 Test Business Logic Data Validation, -02 Test Ability to Forge Requests, -03 Test Integrity Checks, -04 Test for Process Timing, -05 Test Number of Times a Function Can Be Used Limits, -06 Testing for the Circumvention of Work Flows, -07 Test Defenses Against Application Misuse, -08 Test Upload of Unexpected File Types, -09 Test Upload of Malicious Files. <https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/10-Business_Logic_Testing/README> (checked: 2026-08-15)
- **CWE-840: Business Logic Errors (category)** — the canonical name for the area: the category collecting the underlying problems that let an attacker steer an application's business logic. **It is a category, not a weakness**, and MITRE prohibits mapping this id to real-world vulnerabilities; mapping must fall back to the member weaknesses. <https://cwe.mitre.org/data/definitions/840.html> (checked: 2026-08-15)
- **CWE-841: Improper Enforcement of Behavioral Workflow** — a mappable (mapping: ALLOWED), Class-level weakness: in a session where multiple behaviours must be performed, failing to ensure the actor performs them in the required order; steering the business logic through actions in an unexpected order or by skipping steps, or driving the application into an invalid state. Its parent is CWE-691 (Insufficient Control Flow Management). <https://cwe.mitre.org/data/definitions/841.html> (checked: 2026-08-15)
- **OWASP API Security Top 10 (2023) — API4:2023 Unrestricted Resource Consumption** — that exploitation is possible with simple API requests, concurrently, from a single machine or from cloud resources; the limits that leave you exposed when missing or misconfigured (execution timeout, maximum memory, upload size, number of operations per request — GraphQL batching, for example —, records per page, third-party providers' spending limits); as prevention, defining a maximum size for all incoming parameters and payloads, rate limiting tuned to the business need, and spending limits for all service providers. <https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/> (checked: 2026-08-15)
- **OWASP ASVS 5.0.0 — V2 Validation and Business Logic, V2.3 Business Logic Security** — 2.3.1 (flows processed only in the expected sequential step order and without skipping steps), 2.3.2 (enforcing documented business logic limits), 2.3.3 (business logic transactions either succeeding in full or being rolled back to the previous correct state), 2.3.4 (locking mechanisms so that limited resources — seats, delivery slots — cannot be reserved twice by manipulating the logic), plus V2.4 Anti-automation 2.4.1 (anti-automation controls against excessive calls). Permalink pinned to the release tag. <https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x11-V2-Validation-and-Business-Logic.md> (checked: 2026-08-15)
