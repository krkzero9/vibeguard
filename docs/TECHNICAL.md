# VibeGuard: technical guide

> Scan · explain · fix: security problems, bugs and code smells in Android apps, websites and source code,
> explained in plain English and fixed with proof.

Scan an Android app (.apk) or a website you own or are authorized to test, and get a plain-English
report of how it works and what's wrong with it — grouped into **Critical / Warning / Smell**.

Decompiling is done by open-source engines: jadx (fast) or the VibeGuard deep engine, which runs
[REA](https://github.com/morluto/rea) (`rea-agents`, MIT) and is shown to users as "VibeGuard deep engine". The
bug engine, rules, severity policy, AI explanations, fixer and report are this project. Licences:
[THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

```
apk ─► REA: manifest + class inventory + the app's own code, method by method (evidence IDs)
         └─ jadx --no-src for XML resources
url ─► safety + ownership checks ─► HTTP checks ─► REA: headless Chrome capture of the page's JavaScript
    ─► bug engine: Semgrep (rules/android.yml | rules/web.yml) + Gitleaks + manifest / HTTP checks
    ─► severity policy (OWASP MASVS v2 | OWASP ASVS 4.0, CWE) ─► triage ─► LLM explains ─► report
```

Pick the decompiler per scan with the **Fast · jadx / Deep · VibeGuard engine** switch on the page (or the `engine`
form field on `POST /scan`: `jadx`, `rea` or `auto`). Without it the server uses `APK_ENGINE`
(default `auto` = REA when installed). Both find the same issues; jadx takes ~1 minute, REA ~13.
If REA fails, or an app is too large for it, the scan falls back to jadx and the report says so.

Every APK's signature is checked with Google's **apksig** library (the code behind `apksigner verify`),
whichever decompiler is used: invalid/missing signature, v1-only signing (Janus, CVE-2017-13156),
debug certificate, weak signing key. Setup: `java` plus `tools/apksig/apksig-9.3.3.jar`
(from `https://dl.google.com/android/maven2/com/android/tools/build/apksig/9.3.3/`, sha256 pinned in
`scanner/signing.py`).

Only small code snippets (~10k tokens) go to the LLM, never the whole app. Secrets are hidden before anything is sent.

**Run it in Docker on any computer (about 2 GB of memory, no server needed): see [DOCKER.md](../DOCKER.md).**

## Share it with teammates

1. Optional: `cp .env team.env` (or edit `team.env`) to give them your settings: Google sign-in, AI key,
   `UNLIMITED_ACCOUNTS`, `WEB_VERIFY_EXEMPT_HOSTS`. `team.env` is git-ignored; never commit it.
2. `./make-share-zip.sh` builds `../vibeguard-share.zip` (under 1 MB). It never contains your `.env`, `data/`,
   `.venv` or the deep engine; `team.env` goes in as the zip's `.env`.
3. Teammates install Docker Desktop, unzip, and double-click `start-mac.command` or `start-windows.bat`
   (stop with `stop-mac.command` / `stop-windows.bat`). [START-HERE.md](../START-HERE.md) walks them through it.

The F-Droid test files are not in the repository or the zip (download https://f-droid.org/F-Droid.apk). The
golden test and the signature test use `samples/fdroid.apk` and are skipped without it.

## Languages (English, German)

The **EN | DE** switch in the header (German is picked automatically for German browsers; the choice is
remembered) translates every page: `static/i18n.js` looks each text up in `static/i18n-de.js`, which is generated
from `scanner/i18n_de.py` (`python -m scanner.i18n_de`): about 670 sentences, 98 patterns for sentences with
numbers or names, and all 59 rule texts. With German selected, the paid report's explanations, the fix summaries
and the structure review are written by the AI in German (the `vg_lang` cookie). Code, file paths, tokens and
the downloads (`fixes.patch`, PR description, text report) stay in English. The example report has a German copy,
`static/sample-report.de.json` (same scan, same fingerprint).

## What we checked: the checks catalogue

`scanner/catalog.py` lists, for each kind of scan, every policy rule that applies and the scanner that runs it
(44 checks for an APK, 40 for a website, and for source code the rules for the languages and dependency files
uploaded, up to 70).
After a scan, `coverage()` marks each check **found**, **passed**, **not_checked** (its scanner failed; the reason
is shown) or **not_applicable** (for example HTTPS checks on a site running on your own computer), and summarises
the result per **OWASP Top 10:2025** category and, for apps, per **OWASP Mobile Top 10:2024** category. The result
is stored as `coverage` in every report (and `checks` in the source preview), is shown free, and is printed in the
text report. A06 Insecure Design and A09 Logging and Alerting are marked as only partly checkable automatically.

Each rule's Top 10 categories live next to it in `scanner/policy.py` (`CATEGORIES`); two pure code-quality rules
have none. Tests check that every rule is run by some scan, every Semgrep rule has a policy entry, and every rule
fires on its annotated examples (`tests/rules/web.js`, `android.java`, `android-kotlin.kt`).

Checks added with policy 1.4.0: websites: CORS that lets any site read responses (with or without cookies), a
Content-Security-Policy that still allows inline scripts, missing Referrer-Policy and Permissions-Policy, files
loaded over http:// on an https page, CDN libraries without an integrity hash, certificates that expire within 21
days, downloadable backups and databases, directory listings and `.DS_Store`, `.env.local` / `.env.production` and
similar, `Math.random()` used for tokens, open redirects, and AI SDKs set to run in the browser
(`dangerouslyAllowBrowser`). Apps: `java.util.Random` / `Math.random()` / Kotlin `Random` used for tokens, mutable
PendingIntents, https links that open the app without App Links verification, and a minimum Android version below 7.

## Server code, browser-side authorization and privacy

`rules/server.yml` runs on uploaded projects only (not on the scripts a website sends to browsers): for Node
(Express, Next.js API routes) SQL built from request values, shell commands built from variables, fetching
addresses from the request (SSRF), CORS that accepts every origin with cookies, JWTs decoded instead of verified or
accepted with `none` or without expiry, and stack traces sent to callers; for Python (`.py`, virtual environments
skipped) SQL built with f-strings, `%` or `+`, `shell=True` / `os.system`, debug mode, `pickle` / `yaml.load`, and
`requests(..., verify=False)`. Annotated examples: `tests/rules/server.js` and `server.py`.

`web-client-side-authorization` (in `rules/web.yml`, so websites are checked too) flags admin or paid features that
are unlocked by a value read from localStorage; it maps to A06 Insecure Design. Websites are also checked for
tracking scripts (Google Analytics, Meta Pixel, Hotjar, Clarity and others) on a page with no cookie consent tool or
Google Consent Mode, a privacy (GDPR) issue without an OWASP category.

## iPhone apps and Flutter

`scanner/ios.py` reads an `.ipa` (upload it on the app tab; the engine switch does not apply): it unpacks
`Payload/<App>.app` safely, converts `Info.plist` (binary or XML) to XML evidence and checks App Transport Security
(`NSAllowsArbitraryLoads` → `ios-ats-disabled`, per-domain `NSExceptionAllowsInsecureHTTPLoads` →
`ios-ats-exception`), reads the entitlements inside `embedded.mobileprovision` (`get-task-allow` → `ios-debuggable`),
lists the permissions the app asks for (`NS...UsageDescription`), and secret-scans the text inside the app: strings of
the main program plus the bundle's plists, JSON and other text files. Servers found there fill "Who it talks to". If
the program is FairPlay-encrypted (an App Store download; detected from the Mach-O `LC_ENCRYPTION_INFO` command) the
report says so and asks for the Xcode export. Swift and Objective-C code is not decompiled; the certificate lists
4 checks and says what is not covered.

Flutter apps compile their Dart code into `lib/<abi>/libapp.so`; the APK scan extracts that file's strings and
secret-scans them, and the report notes that the code rules cover only the Android part of the app.

## Supply chain (OWASP Top 10:2025 A03)

`scanner/supply_chain.py` checks the libraries an app is built from, in all three kinds of scan:

| Scan | Where the exact versions come from |
|---|---|
| Source upload | `package-lock.json` / `npm-shrinkwrap.json` (v1-v3), `yarn.lock` (v1 and Berry), `pnpm-lock.yaml`, exact pins in `package.json`; `requirements*.txt` (`==`), `poetry.lock`, `uv.lock`; `build.gradle(.kts)` and `libs.versions.toml` (literal versions) |
| APK | the `META-INF/<group>_<artifact>.version` files Gradle puts into the APK (AndroidX and others) |
| Website | version banners of common libraries in the captured scripts (jQuery, jQuery UI, Bootstrap, AngularJS, Vue, Moment, Axios, DOMPurify, Handlebars, Underscore, Lodash) |

- **Known vulnerabilities:** every exact version goes to OSV.dev (`/v1/querybatch`, then `/v1/vulns/{id}` for the
  details). Entries for the same flaw (GHSA, PYSEC, CVE) count once. The rule comes from the advisory's published
  rating through a fixed table: critical or high → `vulnerable-dependency-critical`, moderate or unrated →
  `vulnerable-dependency`, low → `vulnerable-dependency-low`. The finding names the advisories, the lowest version
  that fixes all of them and the upgrade command. Ranges without a lockfile are not guessed at; the missing lockfile
  is reported instead.
- **Invented and brand-new packages** (direct npm and PyPI dependencies only): deps.dev, confirmed with the npm or
  PyPI registry before a package is called missing. Workspace packages, `file:`/`git:`/`link:` dependencies, scopes
  with their own registry in `.npmrc`, and requirements files with a private `--index-url` are skipped. A package
  first published less than 30 days ago is flagged.
- **Offline checks:** unpinned versions (`*`, `latest`, `>=` without an upper bound, a requirement with no version)
  and a `package.json` with dependencies but no lockfile.
- **Licences:** a direct dependency whose every licence option is GPL, AGPL or SSPL (LGPL is not flagged). Not a
  security rule, so it has no OWASP category.

The fixer treats library problems as manual actions with the exact command (`npm install lodash@4.17.21`), because
the package manager must update the lockfile and its checksums; only an unpinned version is fixed by an edit, and
the re-check of an edited `package.json` or requirements file uses these same offline checks.

Results depend on the databases on the day of the scan (new advisories appear daily), so a later re-scan of the same
project can find more. If OSV.dev or deps.dev cannot be reached, those checks are shown as "could not run" with the
reason, never as passed. `SUPPLY_CHAIN_CHECKS=off` switches the online checks off (for computers without internet);
the offline checks still run. Measured: a project's check takes about 5 s; F-Droid's 89 AndroidX versions have no
known vulnerabilities.

## Attack paths

`scanner/chains.py` holds 10 chain rules. Each is a list of groups of policy rules; a chain matches when every group
has at least one issue, and the report's `attack_paths` lists it with its severity, risk, fix order and the issue ids
it is based on (`C1`, `C2`, … ). Chains are computed from the issues, so they do not change counts, severities or the
result fingerprint. They are part of the text and JSON reports; the report page shows a one-page summary for people
who don't write code, so it leaves them (and the "What we checked" list) out.

## Repeatable results

Which issues are reported, their severity and their order come only from the scanners and the severity
policy in `scanner/policy.py` (each rule mapped to OWASP MASVS v2 and a CWE id). The AI only writes the
wording and adds a "probably a false alarm" note (shown, never removes or re-rates an issue). It does not add
issues of its own: everything in the report was found by a scanner rule.

So the same APK always gives the same counts and the same `result_fingerprint`, with or without AI.
Every report records the engine, policy, rules and tool versions, since changing those can change results.

## Setup (macOS)

```bash
brew install jadx semgrep gitleaks node@24      # REA needs Node 22, 24 or 26+ (not 25); JDK 17+ too
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env          # then put your OpenRouter key in .env

# REA, pinned (tools/rea/package.json) + its JADX engine jar, checked against REA's pinned SHA-256
cd tools/rea && PATH="$(brew --prefix node@24)/bin:$PATH" npm ci && mkdir -p jar && cd jar
curl -fLO https://github.com/1013503897/jadx-headless-mcp/releases/download/v0.7.1/jadx-headless-mcp-0.7.1-all.jar
echo '6e5eacf500b64292bfb73c49797c1958f6ee44646e43e868039ae7feb573ff75  jadx-headless-mcp-0.7.1-all.jar' | shasum -a 256 -c -
```

Website scans also need Google Chrome (or set `CHROME_BIN`).

## Run

```bash
uvicorn api:app --reload
```

- **http://127.0.0.1:8000** – landing page (`static/landing.html`: what VibeGuard checks, how it works, pricing, FAQ).
  Its live preview is the real F-Droid example report, and prices and the free allowance are read from the server.
- **http://127.0.0.1:8000/app** – the scanner (sign in, then Android app / Website / Fix my code). Old links to
  `/?report=…` are forwarded to `/app?report=…`.
- **http://127.0.0.1:8000/#example** – opens a saved F-Droid report instantly (no scan, no AI - good backup for live demos)
- **http://127.0.0.1:8000/docs** – raw API

```bash

curl -F file=@app.apk -F i_am_authorized=true http://127.0.0.1:8000/scan
```

`POST /scan` (multipart form):

| field | | |
|---|---|---|
| `file` | required | the .apk |
| `i_am_authorized` | required | must be `true`, otherwise 403 |
| `engine` | default `APK_ENGINE` | `jadx` (~1 min), `rea` (~13 min) or `auto` |
| `use_ai` | default `true` | only with `PAYWALL=off`: `false` = same issues, standard rule wording |
| `include_text` | default `true` | also return `report_text` (readable version) |

With the paywall on (default) this returns the free result: `{"report": {"locked": true, ...}, "report_id": "...", "plans": [...]}`.
With `PAYWALL=off` it returns the full `{"report": {...}, "report_text": "..."}`. `GET /health` checks the tools and LLM key.

### Free scan and payment (demo)

The scan runs once and its findings are stored (`data/`, deleted after `REPORT_TTL_HOURS`, default 24, by a
clean-up that runs when the server starts and then every hour; it also removes expired sessions and codes).
The free result shows the counts, the fingerprint and each issue's title. Paying unlocks where each
issue is, the AI explanations and the fixes. The AI runs only after payment, on the
stored findings, so the paid report always has **the same issues and the same fingerprint** as the free one.

| Plan | Price | Status |
|---|---|---|
| Quick-Scan & Report | $29 | available (app and website scans) |
| Secure & Auto-Fix | $99 | available (source-code upload on **Fix my code**) |
| Deep Architecture Audit | $199 (website project) / $249 (Android project) | available (source-code upload on **Fix my code**) |

```
POST /checkout  report_id, plan=report   -> {"checkout_url": "/pay/ord_..."}
GET  /pay/{order_id}                      -> checkout page
POST /orders/{order_id}/complete          -> demo only: marks the order paid (what a payment webhook does)
POST /orders/{order_id}/cancel
GET  /reports/{report_id}                 -> free result, or the full report once paid
```

**Free-tier limits**
- `FREE_SCANS_PER_DAY` (default 5) per visitor, reset at midnight UTC; over the limit `/scan` and
  `/scan-web` return 429 with `Retry-After`. `GET /limits` shows what is left (the page shows it under the
  scan button).
- Visitors are told apart by IP address, stored only as a keyed hash in `data/usage/` (kept for one day).
  Behind a reverse proxy set `TRUST_PROXY_HEADERS=true` so the real address in `X-Forwarded-For` is used.
- A failed scan (bad file, unreachable site) gives the scan back.
- Uploading the same .apk again (same file hash, engine, engine and policy version) returns the stored
  result instantly and costs no scan, including the paid report if it was unlocked. Only the same visitor
  gets it: someone else uploading that app gets their own scan.
- Upload cap `MAX_UPLOAD_MB` (150), checked in the browser before upload and again on the server.
- `REA_MAX_CONCURRENT` (1): only one deep REA scan at a time, as it needs most of an 8 GB machine.

`PAYMENTS_MODE=demo` (the default and only mode so far) is a hackathon stand-in: the checkout page says
so, collects no card details and moves no money. For real payments, replace `create_checkout()` in
`scanner/billing.py` with a Stripe Checkout Session (`metadata.order_id`) and mark the order paid from the
`checkout.session.completed` webhook instead of `/orders/{id}/complete`.

### Websites

```bash
curl "http://127.0.0.1:8000/web/verify?url=https://myapp.com"      # token for the ownership file
curl -F url=https://myapp.com -F i_am_authorized=true http://127.0.0.1:8000/scan-web
```

Before a website scan the owner proves they control the site, in one of two ways (like Google Search Console):
- **Meta tag (easiest):** `<meta name="vibeguard-site-verification" content="vibeguard-verify=…">` in the homepage's
  `<head>`. In Next.js: `export const metadata = { other: { "vibeguard-site-verification": "vibeguard-verify=…" } }`
  in `app/layout.tsx`. Works even when the rest of the site redirects to a login page.
- **File:** the token in `https://<site>/.well-known/vibeguard-verify.txt` (redirects are not followed, so a login
  page can't stand in for it).

The token is derived from the site name, so no database is needed; `GET /web/verify?url=` returns both forms.
Sites on your own computer (`localhost`) skip this; turn that off on a public server with `WEB_ALLOW_LOCAL=false`.
`WEB_VERIFY_EXEMPT_HOSTS` (server setting, e.g. `job-tracker.in,*.mycompany.dev`) lists sites the operator owns,
which skip verification. Addresses in private networks are always refused. Each report records how the site was
verified (`reverse_engineering.ownership_verified_by`: local | trusted | meta | file).

If REA's browser capture fails on a site (it can run out of memory on some bundles, such as Next.js Turbopack
builds), the scan falls back to a **direct capture**: the scripts the page links to (same site only), inline
scripts, and their source maps are fetched and checked with the same rules. The report says so; scripts the page
loads later while it runs are not seen. Limits: `REA_WEB_HEAP_MB` (2048) and `REA_WEB_TIMEOUT` (90 s) for the web
capture, `REA_NODE_HEAP_MB` (4096) for APK work.

Test target with deliberate problems: `python samples/web-demo/serve.py`, then scan `http://127.0.0.1:8100`.

A scan takes about 1 minute (decompile ~20s, scan ~12s, AI ~40s).

Command line, without the server:

```bash
python -m scanner.pipeline app.apk            # readable report
python -m scanner.pipeline app.apk --json     # JSON
```

Each step can also be run on its own: `python -m scanner.ingest|mapper|scan|triage|ai <apk or decompiled folder>`.

## Cancelling and following scans

Every free scan (app, website, source preview) runs in its own child process that leads its own process
group (`scanner/jobs.py`), so **Cancel scan** (`POST /scans/cancel`) stops the scan and every program it
started (jadx, REA's Node and Java workers, Semgrep, Gitleaks, the headless browser) at once, and the free
scan is given back. The server also remembers each account's running scan (`GET /scans/active`): a reloaded
page shows its progress and opens the report when it finishes, and a second scan request follows the first
instead of failing. A paid fixing run cannot be cancelled from the page.

## Secure & Auto-Fix ($99): fixes proven by a re-scan

The customer uploads their Android or web project as a .zip on the **Fix my code** tab (`POST /scan-source`).
The free preview scans the source with the same rules as the app scan and shows what would be fixed.
After payment, for each Critical/Warning issue (grouped per rule and file) the AI proposes exact
find-and-replace edits, and an edit is **kept only if**:

1. every "find" text occurs exactly once in the file,
2. re-scanning the edited file shows the problem gone,
3. no other rule got more findings in that file, and
4. the file still parses (no Semgrep syntax error), and
5. no non-private method or constructor was removed or changed, and no first constructor was added
   (`scanner/structure.breaking_changes`), since other files we can't compile here call them.

Otherwise the AI gets one more try with the scanner's feedback, then the issue is marked "needs a manual
fix" with how-to-fix guidance. Leaked keys are never "fixed" in code (they have already shipped and must be
revoked); smells are left for the Deep Architecture Audit. The page polls `GET /reports/{id}` for progress.

Delivered: `GET /reports/{id}/download/patch` (`git apply fixes.patch`, checked with `git apply --check`
against the upload) and `/download/zip` (the fixed project), plus a before/after scan with fingerprints.
The project is **not compiled** here (no Android SDK); the report says so and asks for a review of every
change. Coverage: Java files (`rules/android.yml`), Kotlin files (`rules/android-kotlin.yml`, the same rule ids
so the same severity policy; `==` on strings is not ported because it is correct in Kotlin) and
AndroidManifest.xml. Gradle `.kts` scripts are listed as not checked. The Kotlin rules are tested against
annotated good/bad examples in `tests/rules/android-kotlin.kt`; the interface check and structure
measurements have Kotlin versions too.

Uploads are unpacked safely (no `..`, absolute paths or symlinks; size and file-count limits; build folders
skipped) into `data/jobs/<report id>/` and deleted with the report after `REPORT_TTL_HOURS`. Signing keys
(`.jks`, `.keystore`, `.p12`, `.pem`, `.key`, …), `local.properties`, `keystore.properties`, `.env` files and
service-account JSON are never unpacked or stored; the preview lists what was left out. Customers can also
upload just the app module (`app/`) instead of the whole repository.

**Web projects** (JavaScript/TypeScript, React, Next.js) work too: `.js .jsx .ts .tsx .mjs .cjs` files are
checked with `rules/web.yml` plus the secret scan (Supabase anon keys are public by design and not flagged;
service_role keys are). Build output and caches (`.next`, `dist`, `out`, `node_modules`, …), minified files,
`.d.ts` files and files over 1 MB are skipped. Fixes must not remove or rename anything a file exports.
Web demo: upload `samples/web-demo-src.zip`. Measured with policy 1.4.0: 9 of 9 fixable issues fixed and proven
in about 115 s (Warnings 9 → 0, no new problems), including the SQL built from the request in `api/tasks.js`; the 4
leaked keys and 3 library problems are manual actions.

Demo project with planted problems: `cd samples && zip -r taskpal-src.zip android-demo-src`, then upload
`taskpal-src.zip`. Measured: 11 of 11 Critical/Warning issues fixed and proven (Critical 6 → 1, the leaked
key; Warnings 8 → 0) in about 2.5 minutes with z-ai/glm-5.2. AI output varies between runs; the checks
above decide what is kept, so a run can also end with an issue marked "needs a manual fix".

## Deep Architecture Audit ($199 / $249)

Everything in Secure & Auto-Fix, plus:
- **Smells fixed** with the same proof (silently ignored errors, `printStackTrace`, `System.exit`, caught
  `NullPointerException`, shared storage, `allowBackup`, …).
- **Structure review**: every Java method is measured (`scanner/structure.py`, Semgrep locates methods) against
  SonarSource's default limits: more than 75 lines (java:S138) or more than 7 parameters (java:S107). The AI
  writes a refactoring plan, a sketch and what to test for each; these are **not applied**, because a
  restructure can only be proven safe by compiling and running the app's tests.
- **Pull-request package**: `pr-description.md` (summary table, every change with its CWE, data-migration notes,
  manual to-dos, structure review, before-merging checklist), `commit-message.txt` (lists only verified fixes)
  and the git commands. Downloads: `/reports/{id}/download/pr` and `/download/commit`.

Measured on the demo project: 20 problems found; 17 of 17 fixed and proven (Critical 6 → 1 the leaked key,
Warnings 8 → 0, Smells 6 → 0), 2 structure plans, about 2.5 minutes. The PR commands apply cleanly on a fresh
git copy, and its re-scan matches the "after" fingerprint.

**Open it on GitHub** (both fixing tiers): the customer enters `owner/repo`, optionally the branch and the folder
the project is in, and a fine-grained token for that one repository (Contents and Pull requests: read and write).
`scanner/github_pr.py` compares each changed file's git blob hash with the repository first and writes nothing if
any differs from the upload (newer work is never overwritten). It then makes one commit on a new branch
`vibeguard/fixes-<report>` (Git Data API: tree on the base tree, commit, ref) and opens a pull request, as a draft
where GitHub allows it, with the PR description. The token is used for that request only: it is not stored, logged
or echoed in errors. The PR link is saved with the report.

## Sign-in (accounts)

Scanning needs a signed-in account (with the paywall on). Free scans are counted per account, keyed by
the normalized email (lower-case, no `+tag`, no Gmail dots), so a new network or VPN doesn't give more.
Reports and orders are visible only to the account that ran the scan.

| `AUTH_MODE` | How people sign in |
|---|---|
| `supabase` (default when `SUPABASE_URL` is set) | **Continue with Google** through Supabase Auth (`SUPABASE_PROVIDERS=google,email` adds Supabase email links); sessions made another way are refused |
| `local` (default otherwise) | 6-digit code by email. Without `SMTP_HOST` the code is shown on the page in a "demo inbox" (works offline) |

In supabase mode the page signs in with supabase-js (pinned 2.45.4 with an integrity hash), then sends
the access token once to `POST /auth/supabase`. The server asks Supabase who it belongs to
(`GET /auth/v1/user`), requires a confirmed email and starts its own 30-day session cookie (HttpOnly,
SameSite=Lax). The local code endpoints are switched off in this mode.

**Supabase setup**
1. Create a project at supabase.com. From Project Settings → API copy the **Project URL** and the
   **anon public** key into `.env` as `SUPABASE_URL` and `SUPABASE_ANON_KEY`. Never use the `service_role` key.
2. Authentication → Providers → **Google**: turn it on and paste a Google OAuth client ID and secret
   (Google Cloud Console → APIs & Services → Credentials → OAuth client ID, type "Web application").
   In Google, add the callback URL Supabase shows you (`https://<project-ref>.supabase.co/auth/v1/callback`)
   as an authorized redirect URI.
3. Authentication → URL Configuration: set **Site URL** to `http://127.0.0.1:8000` and add
   `http://127.0.0.1:8000/**` to **Redirect URLs** (plus your real domain later).
4. Restart the server. If Supabase or the Wi-Fi fails during a demo, start it with `AUTH_MODE=local`.

Abuse limits: `ACCOUNTS_PER_IP_PER_DAY` (3 new accounts per network per day), `FREE_SCANS_PER_IP_PER_DAY`
(15 scans per network across accounts), sign-in codes expire after 10 minutes, work once and allow 5
tries, one code per minute and 5 per hour per email, and common throwaway-inbox domains are refused.
Sessions and codes are stored only as keyed hashes in `data/`.

## LLM settings (`.env`)

| variable | default | |
|---|---|---|
| `LLM_PROVIDER` | `openrouter` | or `glm` (Z.ai direct), `kimi` (Moonshot direct) |
| `LLM_MODEL` | `z-ai/glm-5.2` | any OpenRouter model id, e.g. `moonshotai/kimi-k3` |
| `OPENROUTER_API_KEY` | | |
| `LLM_FALLBACK_MODELS` | | comma-separated, tried if the main model fails twice |
| `LLM_TIMEOUT`, `LLM_MAX_TOKENS` | `300`, provider default | |

Server: `MAX_UPLOAD_MB` (150), `MAX_CONCURRENT_SCANS` (2), `CORS_ORIGINS` (`*`).
REA: `APK_ENGINE` (`auto`), `REA_WORKERS` (3 – each is a JVM with a ~2 GB heap), `REA_MAX_CLASSES` (1500),
`REA_NODE_BIN`, `REA_BIN`, `REA_JADX_MCP_JAR`. Web: `WEB_ALLOW_LOCAL` (`true`), `WEB_VERIFY_SECRET`, `CHROME_BIN`.

## Measured (MacBook, 8 GB RAM)

| | jadx engine | REA engine |
|---|---|---|
| F-Droid APK: issues found (policy 1.3.1) | 1 critical · 4 warnings · 7 smells | **identical** (same 56 raw findings, rules, counts) |
| Decompile step | ~17 s (whole app) | ~13 min (845 app classes, ~6,200 method requests; libraries not decompiled) |
| Coverage of app code | whole classes | 4,777 methods as Java, 1,385 as smali (mostly constructors / static initializers), 49 failed |
| Evidence | – | REA evidence IDs + engine digests in `scan.reverse_engineering` |

REA restarts its JADX session after a method it can't decompile (~5 s each), and each worker is a
~2 GB JVM, so more RAM (and `REA_WORKERS`) is the main lever for speed. Website scans take ~10 s plus
~20 s for the AI.

Tests: `.venv/bin/python -m unittest discover -s tests -v` (add `RUN_GOLDEN=1` for the full F-Droid check).

## Limits

Automated scan of decompiled code: it can miss problems and raise false alarms. Heavily obfuscated apps
scan more slowly and are harder to attribute. Accounts, saved scans, orders and usage counts are JSON files in
`data/` (no database): fine for one server, but `data/` must live on a disk that survives redeploys.
