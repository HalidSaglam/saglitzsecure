---
id: doctrine/supply-chain
title: Dependencies and the supply chain
updated: 2026-08-15
confidence: stable
sources:
  - title: "GitHub Advisory Database — GHSA-pjwm-rvh2-c87w: Embedded malware in ua-parser-js"
    url: https://github.com/advisories/GHSA-pjwm-rvh2-c87w
    checked: 2026-08-28
  - title: "ua-parser-js #536 — Security issue: compromised npm packages of ua-parser-js (0.7.29, 0.8.0, 1.0.0)"
    url: https://github.com/faisalman/ua-parser-js/issues/536
    checked: 2026-08-15
  - title: "NIST SP 800-218 — Secure Software Development Framework (SSDF) v1.1, PW.4 (verifying reused software)"
    url: https://csrc.nist.gov/pubs/sp/800/218/final
    checked: 2026-08-14
  - title: "SLSA — Supply-chain Levels for Software Artifacts, specification v1.2"
    url: https://slsa.dev/spec/v1.2/about
    checked: 2026-08-14
  - title: "OpenSSF Scorecard — security health metrics for open source projects"
    url: https://github.com/ossf/scorecard
    checked: 2026-08-14
  - title: "CWE-1104: Use of Unmaintained Third Party Components"
    url: https://cwe.mitre.org/data/definitions/1104.html
    checked: 2026-08-14
---

## Short answer

The lockfile (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`) goes into the repository and stays there; CI installs faithfully from the lockfile (`npm ci`, `pnpm install --frozen-lockfile`). Adding a new dependency is a trust decision: the package's maintenance status, its publisher and the transitive dependencies it pulls in are examined before it is added. Install scripts such as `postinstall` are foreign code running on your machine — an execution surface.

## Why it matters

In a project without a lockfile, `"lodash": "^4.17.20"` in `package.json` is not a version but a **range**. That means the same repository installs different code at different times, and it leads to two separate problems.

A concrete scenario — a team without a lockfile:

1. `npm install` runs on the developer's machine, `lodash@4.17.20` is installed, the tests pass, the work is done.
2. Three weeks later CI runs the same command. In the meantime `4.17.21` has been published, and since it fits the range, that is what gets installed. Nobody asked for this, nobody noticed.
3. Here is the real danger: if the new version that fits the range is malicious, it is installed automatically in CI and in the production build. There are two separate routes to this, and both have happened in the npm ecosystem:
   - **The direct dependency itself is compromised.** In October 2021 the npm account of the `ua-parser-js` maintainer was taken over and malicious `0.7.29`, `0.8.0` and `1.0.0` versions were published **under the package's own name**; those versions carried a crypto miner and a credential stealer. The package was not unmaintained, nor was it obscure: it was a well-known dependency downloaded millions of times a week. Every project that had written `"^0.7.28"` received `0.7.29` without doing anything.
   - **A transitive dependency deep in the tree is compromised.** In the 2018 `event-stream` incident, the malicious code was not in the package you added directly but in `flatmap-stream`, a transitive dependency added alongside it in version `3.3.6` — a package nobody had heard of.

   These two call for different defences, which is why they need to be told apart. In the transitive case there is not even a name to review; the remedy is narrowing the dependency tree and shrinking the surface you can see. In the account-takeover case, it is **the publisher of a package you trust** that has fallen: the "pick a well-known, maintained package" criterion gives you nothing here, because the package really was well-known and maintained — what fell was not the package's quality but its authentication. A lockfile cuts both off at the same point: the new version reaches no machine until you make the decision.
4. The code runs during installation, via a `postinstall` script. That is, without even running `npm test`, merely installing can send your environment variables — your CI secrets, your npm token, your cloud credentials — off the machine.

The lockfile breaks the **third step** of this chain: a newly published version is installed on no machine until you deliberately update the lockfile. Updating stops being an accident and becomes a decision — and a decision can be reviewed, reverted and dated.

The second issue is unmaintained code (CWE-1104): a package that has had no commits for two years, has a single maintainer and leaves open security reports unanswered is, even if it is not malicious today, a package that will not receive a patch tomorrow. When a vulnerability is found, there is nobody to write the fix.

## Correct configuration

The lockfile is never ignored — these lines must **not** appear in `.gitignore`:

```gitignore
# WRONG — these lines disable the lockfile
# package-lock.json
# pnpm-lock.yaml
```

CI installs faithfully from the lockfile. `npm install` **may modify** the lockfile; `npm ci` cannot, and errors out on any mismatch:

```yaml
# .github/workflows/ci.yml
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
          cache: 'npm'
      - run: npm ci            # NOT `npm install`: the lockfile is the single truth
      - run: npm audit --audit-level=high
      - run: npm test
```

The pnpm and yarn equivalents:

```bash
pnpm install --frozen-lockfile
yarn install --immutable
```

Disabling install scripts closes the most common execution path for supply chain attacks:

```
# .npmrc
ignore-scripts=true
```

This setting breaks some packages (those requiring native compilation); for those, run the script deliberately and one at a time:

```bash
npm rebuild better-sqlite3
```

A three-minute check before adding a new dependency:

```bash
npm view <package> maintainers time.modified dist.tarball
npm view <package> dependencies      # the transitive surface it carries
npx @socketsecurity/cli info <package> || true
```

## Common mistakes

- **Adding the lockfile to `.gitignore` because "it causes conflicts".** A conflict is a solvable problem (regenerate it with `npm install`); a build without a lockfile is a build that is not reproducible.
- **Using `npm install` in CI.** That command can silently update the lockfile and brings back exactly the version surprise you were trying to prevent.
- **Misunderstanding how a lockfile behaves in a library repository.** A published library's lockfile does not bind its consumers (`package-lock.json` is not published in npm packages), but it does bind the library's **own CI**, and it is valuable there.
- **Substituting `npm audit` output for a lockfile.** `audit` lists known vulnerabilities; a lockfile prevents unknown change. They do different jobs.
- **Pinning a dependency's version (`"4.17.21"`) and leaving it without a lockfile.** Pinning a direct dependency does not pin its transitive dependencies; the transitive tree, which is the real risk surface, is still free.
- **Ignoring typosquatting risk.** Names like `crossenv`, `lodahs` and `reakt` are one letter away from real packages and were published for exactly that reason. When a package name is typed by hand it should be read once more.

## Limits

**A lockfile provides no protection against a known vulnerability.** The only thing it does is prevent version surprise: it freezes the dependency tree. If the frozen version already contains a vulnerability, the lockfile faithfully preserves it and reinstalls it identically on every machine. These two capabilities — *reproducibility* and *vulnerability detection* — do not substitute for each other; the second requires matching against a vulnerability database (OSV, the GitHub Advisory Database) and **is not present in this release**. SaglitzSecure Phase 0 sees whether a lockfile exists; it does not see the CVE status of the versions inside it. A project passing this rule cleanly does not mean its dependencies are safe.

The second limit is about ecosystems: the lockfile reasoning described here is written for the npm/Node ecosystem. `Package.resolved` in Swift Package Manager, `Gemfile.lock` in Ruby, `poetry.lock` or `uv.lock` in Python play a similar role, but the practices differ — in some ecosystems, for instance, a lockfile is expected in application repositories but not in library repositories, and its absence there is not a finding.

Third limit: a lockfile does not verify the **origin** of a build produced from source. What guarantees that the tarball coming down from the registry really was produced from the code in that repository is provenance/attestation (the subject of SLSA), not the integrity digest in the lockfile — the digest says the downloaded file has not changed, not that it was the right file in the first place.

## Sources

- **NIST SP 800-218 — Secure Software Development Framework (SSDF) v1.1, PW.4** (February 2022) — verifying reused software components and maintaining the security of dependencies. <https://csrc.nist.gov/pubs/sp/800/218/final> (checked: 2026-08-14)
- **SLSA — Supply-chain Levels for Software Artifacts, specification v1.2** — build provenance and supply chain integrity levels. <https://slsa.dev/spec/v1.2/about> (checked: 2026-08-14)
- **OpenSSF Scorecard** — automated checks that measure a dependency's maintenance status and security practices. <https://github.com/ossf/scorecard> (checked: 2026-08-14)
- **CWE-1104: Use of Unmaintained Third Party Components** — the canonical definition of the unmaintained third-party component weakness. <https://cwe.mitre.org/data/definitions/1104.html> (checked: 2026-08-14)
- **GitHub Advisory Database — GHSA-pjwm-rvh2-c87w, "Embedded malware in ua-parser-js"** (CVE-2021-4229) — states that the malicious code was published in `ua-parser-js`'s **own** `0.7.29`, `0.8.0` and `1.0.0` versions, and that the patched versions are `0.7.30`, `0.8.1` and `1.0.1`. <https://github.com/advisories/GHSA-pjwm-rvh2-c87w> (checked: 2026-08-28)
- **ua-parser-js #536 — "Security issue: compromised npm packages of ua-parser-js (0.7.29, 0.8.0, 1.0.0)"** (22 October 2021) — the maintainer's own incident record: a first-hand account that the npm account was taken over and that the malicious versions were published from it; the primary evidence that the mechanism was account takeover. <https://github.com/faisalman/ua-parser-js/issues/536> (checked: 2026-08-15)
