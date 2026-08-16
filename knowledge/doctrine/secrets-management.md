---
id: doctrine/secrets-management
title: Secret management
updated: 2026-08-15
confidence: stable
sources:
  - title: "OWASP ASVS 5.0.0 — V13 Configuration, V13.3 Secret Management"
    url: https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md
    checked: 2026-08-14
  - title: "CWE-798: Use of Hard-coded Credentials"
    url: https://cwe.mitre.org/data/definitions/798.html
    checked: 2026-08-14
  - title: "NIST SP 800-218 — Secure Software Development Framework (SSDF) v1.1, PW.4 and PW.9"
    url: https://csrc.nist.gov/pubs/sp/800/218/final
    checked: 2026-08-14
---

## Short answer

A secret does not live in source code, in git history, or in the client bundle that ships to the browser. It is read at runtime from an environment variable or a secret manager (key vault), and every secret being **revocable and rotatable** is part of the design — not a measure bolted on later. A secret is not considered created until the answer to "what do I do if this key leaks?" has been written down.

## Why it matters

The cost of a key entering the repository is not "a confidentiality breach"; the real cost is that **the key stays valid indefinitely**. Deleting a file does not remove it from history: the commit object stays in the repository, stays in every fork, stays in every cloned CI workspace, stays in build logs.

The concrete scenario usually unfolds in this order:

1. A developer commits the `.env` file while making a quick fix. The repository is private, nobody notices.
2. Eight months later the project is open-sourced, or made public as a sample. There is no `.env` at `HEAD` — because at some point in between someone deleted it and added it to `.gitignore`. But it is still sitting in the commit history.
3. Scanning bots that watch GitHub's public events API pull the newly opened repository within minutes, scan the whole history and find the key. These bots are not people; they do not make a "small project" distinction, they just match patterns.
4. If the key found belongs to a payment provider, a cloud account or an LLM API, the first use is usually to run up a bill; data access is the second step.

**Private key files are the most expensive version of this story.** When a `.pem`, `.p12`, `.key`, `.jks` or `id_rsa` file enters the repository, what is lost is not access to one account but an **identity** — and an identity cannot be swapped out with two clicks in a dashboard the way an API key can.

Concrete scenario: to simplify deployment, a team puts the CI key that connects to the server (`deploy_key`) in the repository. A year passes, the team changes, nobody remembers the file is there. An intern pushes a copy of the repository to their own GitHub account. From now on:

- Anyone holding that key can log in to the production server as the `deploy` user. In the server logs this is indistinguishable from a legitimate deployment.
- There is no such operation as "revoking" the key; it must be removed from `authorized_keys` on every server one by one, that removal verified on every machine, and a new key distributed. Miss one machine and the door stays open.

As the key type changes, so does the cleanup cost — and none of these is "revoke it in the provider's dashboard":

- **TLS private key** (`.key`, `.pem`): the certificate has to be revoked and reissued. Revocation lists do not propagate instantly; in the meantime the attacker can present valid TLS for your domain.
- **Code / app signing key** (`.p12`, `.jks`, `.keystore`): the attacker can produce software signed in your name — for users this is indistinguishable from an update you published. After rotating the key, every distributed build must be re-signed, and in some cases (an Android upload key, for instance) a key reset must be requested from the store.
- **SSH private key** (`id_rsa`, `id_ed25519`, `deploy_key`): the `authorized_keys` entry must be removed on every server and a new key distributed.
- **JWT / token signing key**: the attacker can mint a valid token for any user. Once the key is rotated, **every session** becomes invalid — that is, the fix is itself an outage.

The client-side version of the same story is even quieter: a variable prefixed with `NEXT_PUBLIC_` or `VITE_` is baked into the JavaScript bundle **at build time**. The service role key you believed was kept on the server actually sits in plain text in `main.js` for every visitor to the site. There is no "leak" event here; publishing is the leak.

## Correct configuration

`.gitignore` — bringing the example file back with a negative `!` pattern lets the team see the template:

```gitignore
# Secrets
.env
.env.*
*.pem
*.p12
*.keystore
# The template file contains no secrets and stays in the repository
!.env.example
```

`.env.example` carries only the **key names**, not the values:

```dotenv
DATABASE_URL=
STRIPE_SECRET_KEY=
NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=
```

The server/client split is decided by where the code that reads the secret runs:

```ts
// app/api/checkout/route.ts — runs on the server only
const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

// components/PayButton.tsx — runs in the browser; only the public key belongs here
const publishable = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY!;
```

To see what the prefix rule actually does, look at the build output:

```bash
npm run build
grep -r "sk_live" .next/static/ && echo "SECRET LEAKED INTO THE BUNDLE"
```

If a secret has entered the repository, the order is — **revoke first, then clean up**:

```bash
# 1. Revoke the key in the provider's dashboard IMMEDIATELY and issue a new one.
# 2. Only after that does cleaning history mean anything:
git filter-repo --path .env --invert-paths
# 3. After the force push, assume every fork and clone still carries the old history.
```

If what leaked is a **private key file**, the first step depends on the type; do not change the order, invalidate the identity first:

```bash
# SSH key — there is no such operation as "revoke": the `authorized_keys` entry is
# removed on every server one by one. Matching cannot be done by FINGERPRINT; the
# fingerprint (`ssh-keygen -lf`) never appears in `authorized_keys`, what sits there
# is the base64 key body. So first derive the public key from the private key:
ssh-keygen -y -f ./deploy_key > ./deploy_key.pub
KEY_BODY=$(awk '{print $2}' ./deploy_key.pub)

# Removal is done on the key body and as a FIXED STRING (`grep -F`): the `/` and `+`
# characters in the base64 body would otherwise have to be escaped separately in a
# regex or in a `sed` address. Since the redirection would truncate the file, a copy
# is taken first; thanks to `&&`, if the copy fails the target file is not touched.
for host in web1 web2 db1; do
  ssh "$host" "cp ~/.ssh/authorized_keys ~/.ssh/authorized_keys.bak && \
    grep -vF '$KEY_BODY' ~/.ssh/authorized_keys.bak > ~/.ssh/authorized_keys"
done

# Generate the new one, distribute it, and verify separately on EVERY machine that the
# entry is gone — a single server skipped means the door is still open.
ssh-keygen -t ed25519 -C "deploy@ci" -f ./deploy_key_new
for host in web1 web2 db1; do
  echo -n "$host: "; ssh "$host" "grep -cF '$KEY_BODY' ~/.ssh/authorized_keys || true"  # expect 0
done

# TLS key — revoke and reissue the certificate (example: certbot)
certbot revoke --cert-path /etc/letsencrypt/live/site.example/cert.pem --reason keyCompromise
certbot certonly --force-renewal -d site.example

# Signing key (Android upload key) — request a key reset from the store, then
# re-sign the distributed builds with the new key.
keytool -genkeypair -v -keystore new-upload.jks -keyalg RSA -keysize 4096 -validity 10000
```

To keep the key out of the repository in the first place, commit a **reference** instead of the material:

```dotenv
# .env.example — the file path or vault path is committed, not the contents
TLS_KEY_PATH=/etc/ssl/private/site.key
SIGNING_KEY_REF=vault://kv/prod/signing-key
```

## Common mistakes

- **Believing that adding to `.gitignore` cleans up history.** `.gitignore` only applies to *untracked* files; a file that has already been committed stays tracked, and its copy in history is never lost under any circumstances.
- **Deleting the key from the file without revoking it.** Cleanup does not invalidate a leaked key. Whoever saw the secret has already copied it; the only real fix is rotation.
- **The "the repo is private, it's fine" assumption.** Repository visibility is a setting that changes over time; the validity of the secret does not. And everyone with access to the private repository (former employees, CI integrations, backups) has access to the secret too.
- **Adding the `NEXT_PUBLIC_` / `VITE_` prefix because "the variable wasn't being read, adding the prefix fixed it".** That prefix is not an access fix, it is a **publication decision**. If the variable is not being read on the server, the problem is where the code runs; adding the prefix does not solve it, it exposes the secret to everyone.
- **Treating test/staging keys as harmless.** A test key is often a sub-identity of the real account, is connected to a staging database that sees real customer data, and tells the attacker about the structure of your environment. The habit carries over too: the team that commits the test key today commits the production key tomorrow.
- **Committing a private key file because it is "password protected".** A `.p12` or an encrypted `.pem` is only as strong as the password on it; once the file is in hand, the password can be attacked offline and without limit. And that password is usually sitting in a CI configuration in the same repository.
- **Putting the secret in CI settings and forgetting the logs.** `echo $API_KEY`, `set -x` or a `console.log(process.env)` added for debugging writes the secret into the build log; logs are usually retained longer and with broader access than the code.

## Limits

Some keys are **public by design**, and treating them as secrets makes correct work look like a defect. The Stripe publishable key (`pk_live_…`), the Supabase anon key, the Web Push VAPID public key, the Firebase web config, the OAuth client id — all of these are produced to be shipped to the client and carry no authority on their own; the security behind them comes from server-side authorization (the secret key in Stripe, RLS policies in Supabase).

The distinguishing question is: **can someone who knows this value bypass the server's authorization?** If the answer is no, that value is not a secret and it is normal for it to sit in the repository. This distinction is especially critical with Supabase: the anon key is public, but if RLS is off, that key effectively becomes full database access — that is, the security of a "public key" comes not from the key itself but from the server-side policy.

The same logic applies to half of every key **file**: the public half of a key pair is produced to be distributed. Certificate files such as `id_rsa.pub`, `id_ed25519.pub`, `authorized_keys`, `known_hosts`, `*.crt`, `*.cer` and `fullchain.pem` may be in the repository, and it is normal for them to be there — a TLS certificate is already sent to every visitor, an SSH public key exists precisely to be placed on a server. Counting these as findings is the same mistake as with `pk_live_` and the Supabase anon key: making correct work look like a defect.

The boundary gets thin here, and this is where what this section can cover ends: the `.pem` extension says nothing on its own — the same extension carries both a public certificate (`-----BEGIN CERTIFICATE-----`) and a private key (`-----BEGIN PRIVATE KEY-----`, `-----BEGIN RSA PRIVATE KEY-----`, `-----BEGIN OPENSSH PRIVATE KEY-----`). The distinction is not in the file name but **in the PEM header inside the content**; a check that looks only at the file name is wrong in both directions. Keys committed as test fixtures and used nowhere are also not a real vulnerability — but a human has to verify that, because "this is a test key" is exactly the sentence that also gets said about production keys.

Third limit: this section covers keeping secrets *out of the repository*; it does not cover *protecting secrets at runtime* (lifetime in memory, log masking, HSM-backed signing, isolation in a multi-tenant environment). At ASVS L3 a hardware-backed solution is expected, and that is a case where the environment-variable approach is not sufficient.

## Sources

- **OWASP ASVS 5.0.0 — V13 Configuration, V13.3 Secret Management** — 13.3.1 (use of a key vault; secrets do not appear in source code or build output), 13.3.2 (least privilege), 13.3.3 (isolated security module / HSM), 13.3.4 (expiry and rotation). Permalink pinned to the release tag. <https://github.com/OWASP/ASVS/blob/v5.0.0/5.0/en/0x22-V13-Configuration.md> (checked: 2026-08-14)
- **CWE-798: Use of Hard-coded Credentials** — the canonical definition of the embedded-credential weakness. <https://cwe.mitre.org/data/definitions/798.html> (checked: 2026-08-14)
- **NIST SP 800-218 — Secure Software Development Framework (SSDF) v1.1, PW.4 and PW.9** — configuring with secure defaults and verifying reused components. <https://csrc.nist.gov/pubs/sp/800/218/final> (checked: 2026-08-14)
