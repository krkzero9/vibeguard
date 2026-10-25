# VibeGuard

**You built it with AI. Now make sure it's safe.**

VibeGuard scans Android apps, websites and source code built with AI tools (Lovable, Bolt, Cursor, Replit, v0,
Windsurf, ChatGPT, Claude) for the security holes, bugs and messy code they tend to leave behind. It explains each
problem in plain English and can fix it in your code, keeping a fix only when a re-scan proves the problem is gone.

> Hackathon project. Payments are a demo: no card is asked for and no money is taken.
>
> **Live:** app at https://vibeguard.job-tracker.in · landing page and waitlist at https://vibeguard-landing.vercel.app

## What it does

| Scan | You give it | You get |
|---|---|---|
| **Android app** | An `.apk` file | Leaked keys, unsafe settings, insecure network calls, weak crypto, signature problems; for Flutter apps, keys in the compiled Dart code |
| **iPhone app** | An `.ipa` file exported from Xcode | App Transport Security switched off, development builds, permissions, leaked keys and unencrypted servers (the compiled Swift code itself is not decompiled) |
| **Website** | Your site's address (you prove you own it with a tag or file) | Keys in the JavaScript, unsafe code, missing security headers, weak cookies, exposed `.env` / `.git` |
| **Source code** | A `.zip` of your Android (Java, Kotlin), web (JavaScript, TypeScript, React, Next.js) or Python project | The same checks on your own code, server code (API routes, Flask, FastAPI, Django) included, plus fixes |

All three also check the **libraries** you build on: every exact library version (lockfiles, `requirements.txt`, Gradle
files, an app's built-in version files, version banners on a website) is looked up in the OSV.dev vulnerability
database, and uploaded projects are checked for **packages that don't exist or are brand new** (AI tools sometimes
invent package names that attackers then register), unpinned versions, a missing lockfile and copyleft licences.

Every issue is rated **Critical**, **Warning** or **Smell** and mapped to the **OWASP Top 10:2025** (plus the
**Mobile Top 10:2024** for apps), OWASP MASVS or ASVS, and a CWE number.

The text and JSON reports include a **"What we checked" list**: each check that ran (44 for an app, 40 for a
website, up to 70 for source code) marked as passed, found, could not run (with the reason) or did not apply, and a
summary per OWASP Top 10 category. Categories no automated scan can fully judge (A06 Insecure Design, A09 Logging and
Alerting) say so. The screens leave this out: they are written for people who don't write code.

## The results screen

Every result (the free scan, the full report, the "Fix my code" preview and the fix result) fits on one screen:

- **Left:** the verdict ("5 things to fix in your app"), the counts (Fix now · Fix soon · Tidy up), progress, and the
  next step: **📋 Copy one prompt to fix everything** (paste it into Cursor, Lovable, Bolt or Claude Code; it fixes the
  open issues in order and reports back on each one), unlock the report, or download the fixed project.
- **Right:** a board. For a report the columns are Fix now · Fix soon · Tidy up · ✅ Fixed: tick a card or drag it
  to Fixed. The "Fix my code" preview shows who fixes what (we fix it · you do it · in the audit), the fix result
  shows what changed. Each column shows as many cards as fit and a "+N more" card, so 30 or 100 issues still fit.
- **Pop-ups** hold the details: the explanation, how to fix, and (after payment) the file, line and OWASP / CWE codes
  under "For your developer". Nothing technical is shown before payment.
- **Download report** saves one HTML file laid out like a SonarQube project page: quality gate, A–E ratings for
  security, reliability and maintainability, measures, an issue list with severity and type filters, the files with
  most issues and the OWASP categories. It runs no scripts, so it is safe to email.

## Plans

The landing page (`/`) shows the problem, how it works, these three packages, questions, why you can trust it and a
waitlist form, with **Privacy** (`/privacy`) and **Imprint** (`/imprint`) pages.

**Waitlist.** Sign-ups are saved in a Supabase table: run [docs/supabase-waitlist.sql](docs/supabase-waitlist.sql)
once in Supabase's SQL editor. Anyone can add a sign-up with the public anon key, but only the emails in
`waitlist_admins`, signed in with Google, can read or delete them, on **`/admin/waitlist`** (with CSV download). No
service_role key is used. Without Supabase (or with `WAITLIST_STORE=files`) sign-ups go to `data/waitlist/` and the
admin page shows them only to the emails in `ADMIN_EMAILS`. Set `CONTACT_EMAIL` to show an address in the
footer.

**Landing page on Vercel.** `python deploy/make_vercel_site.py` builds `deploy/vibeguard-landing/` (the landing page,
its script, translations and logo, `site-config.js` with only public settings, and a `vercel.json` with a strict
Content-Security-Policy, HSTS, frame, nosniff, referrer and permissions headers). Deploy it with
`cd deploy/vibeguard-landing && npx vercel deploy --prod`. While `APP_URL` is empty the "try it" buttons open the
waitlist; set `APP_URL` to the app's address once it is online and rebuild.

| Plan | Price | What's included |
|---|---|---|
| Free scan | $0 | How many problems there are and what they are called |
| Quick-Scan & Report | $29 | What's risky and what's already fine, what to do first in plain language, where each problem is, one prompt that fixes everything with your AI tool, and the downloadable report |
| Secure & Auto-Fix | $99 | Every critical issue and warning fixed in your source code, each fix proven by a re-scan; download a patch or the fixed project, or open it as a GitHub pull request |
| Deep Architecture Audit | $199 website · $249 Android or both | Secure & Auto-Fix, plus smells cleaned up, a structure review with refactoring plans, a ready-to-open pull request and the "What we checked" certificate to hand over |

5 free scans a day per account. Scanning the same file again is free.

## How issues combine

Single findings often look harmless; together they can be an attack. The text and JSON reports have a **"⛓ How
these issues combine"** section:

- **Attack paths** come from 10 fixed chain rules (`scanner/chains.py`), for example "injected scripts could steal
  your users' logins" (HTML injection + tokens in localStorage) or "installing your project could run an attacker's
  package" (an invented package name + no lockfile). Each names the issues it is based on and what to fix first. They
  are decided by the issues found, so they never change the counts or the fingerprint. They are in the downloaded
  text and JSON reports; the screens keep to the one-page summary.

## Results you can trust

- **The same input always gives the same result.** Issues and their severity come from scanners and a fixed severity
  policy, never from the AI. Every report has a result fingerprint, and the paid report has exactly the same issues as
  the free one.
- **The AI explains and fixes, but never decides what counts.** It writes the plain-English explanations and proposes
  code edits. An edit is kept only if a re-scan shows the problem is gone, no new problem appears, the file still
  parses and no public method or export changed.
- **Leaked keys are never "fixed" in code.** They have already shipped, so VibeGuard tells you how to revoke them.
- **Your data is deleted after 24 hours.** Uploaded apps, projects and reports are removed automatically. Signing keys
  and `.env` files in an uploaded project are never stored.
- **English and German.** The whole interface, and the AI-written text in paid reports, is available in both.

## How it works

```
 APK ──► decompile (jadx, or the VibeGuard deep engine) ─┐
 URL ──► ownership check ─► capture the page's code ─────┼─► Semgrep rules + Gitleaks + VibeGuard checks
 ZIP ──► safe unpack (secrets dropped) ──────────────────┘          │
                                                                    ▼
                                         severity policy (OWASP MASVS / ASVS, CWE) ─► free result
                                                                    │ paid
                                                                    ▼
                                    AI explains ─► report      AI proposes fixes ─► re-scan proves each one
```

| Part | Tools |
|---|---|
| Finding problems | Semgrep with VibeGuard's own rules (`rules/`), Gitleaks, apksig, VibeGuard's checks for app settings, headers, cookies and exposed files |
| Decompiling apps | jadx (about 1 minute) or the deep engine (about 13 minutes, method by method) |
| Explaining and fixing | Any OpenRouter model (default `z-ai/glm-5.2`) |
| App | Python 3.14, FastAPI, plain HTML and JavaScript, Supabase sign-in with Google |

## Quick start

### Try it with Docker (easiest, about 4 GB of memory)

```bash
docker compose up --build
```

Open http://127.0.0.1:8000. Without a `.env` file you sign in with any email (the code is shown on the page), and
scans work without the AI wording. Details: [DOCKER.md](DOCKER.md).

Sharing with teammates who don't use a terminal: `./make-share-zip.sh`, then send them the zip and
[START-HERE.md](START-HERE.md). They double-click `start-mac.command` or `start-windows.bat`.

### Run it for development (macOS)

```bash
brew install python@3.14 jadx semgrep gitleaks   # plus Java 17+
python3.14 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env                        # add your OpenRouter key, optionally Supabase
uvicorn api:app --reload
```

The deep engine needs Node 24 and about 8 GB of memory; see the setup in [docs/TECHNICAL.md](docs/TECHNICAL.md).

### Try these

| Tab | Test file |
|---|---|
| Android app | Download https://f-droid.org/F-Droid.apk |
| iPhone app | `.venv/bin/python samples/ios-demo/make_ipa.py`, then upload `samples/ios-demo.ipa` (5 planted problems); or the open-source UTM Remote app, see [samples/ios-demo/README.md](samples/ios-demo/README.md) |
| Website | Press **Scan the built-in demo site** (`python samples/web-demo/serve.py` runs it on port 8100) |
| Fix my code | `samples/web-demo-src.zip` (web) or `samples/taskpal-src.zip` (Android) |

The demo apps contain deliberate problems and **fake** keys that don't work anywhere.

## Configuration

Copy `.env.example` to `.env`. The most used settings:

| Setting | What it does |
|---|---|
| `OPENROUTER_API_KEY` | AI explanations and the fixing plans. Without it, scans still find the same issues |
| `SUPABASE_URL`, `SUPABASE_ANON_KEY` | Google and email sign-in. Without them, sign-in uses a 6-digit code |
| `FREE_SCANS_PER_DAY` | Free scans per account per day (default 5) |
| `UNLIMITED_ACCOUNTS` | Emails with no daily limit, comma-separated |
| `ADMIN_EMAILS` | Who may open `/admin/waitlist` (nobody when empty) |
| `WEB_VERIFY_EXEMPT_HOSTS` | Websites you own that skip the ownership check |
| `APK_ENGINE` | `jadx`, `rea` (deep engine) or `auto` |
| `CONTACT_EMAIL` | The contact address on the landing page, Privacy and Imprint |
| `DEMO_CHECKOUT` | `own` on a public server: only `UNLIMITED_ACCOUNTS` and `ADMIN_EMAILS` may use the free demo checkout (it spends your AI credit); others see "Payments open soon". Empty: anyone |
| `REPORT_TTL_HOURS` | How long scans and reports are kept (default 24; the landing page promises 24) |

Never commit `.env`. All settings: [docs/TECHNICAL.md](docs/TECHNICAL.md).

## Running it on a server

The live app runs on a DigitalOcean droplet next to another project, behind that droplet's nginx:

- **Container** `vibeguard` from the `Dockerfile` (fast engine only, no deep engine), on the nginx's Docker network,
  limited to 2 GB of memory and 1.5 CPUs, `--restart unless-stopped`. Settings in `/opt/vibeguard/.env` (root only):
  the local `.env` plus `DEMO_CHECKOUT=own`, `DEMO_SITE=0` and `FORWARDED_ALLOW_IPS=*` (so it sees HTTPS behind
  nginx). Data in `/opt/vibeguard/data` (mounted as `/data`).
- **nginx:** one server block for `vibeguard.job-tracker.in` (HTTP → HTTPS, 160 MB uploads, 900 s timeouts, the
  upstream looked up per request so nginx still starts when VibeGuard is down).
- **HTTPS:** a Let's Encrypt certificate from certbot; a renewal hook copies it to nginx and reloads.
- **Google sign-in** needs `https://vibeguard.job-tracker.in/app` in Supabase → Authentication → Redirect URLs.

To update it: copy the code to `/opt/vibeguard/src` (without `.env`, `data/` and big samples), then
`docker build -t vibeguard:prod .`, `docker rm -f vibeguard` and start it again with the same `docker run`.

## Project layout

```
api.py              web server and all endpoints
scanner/            scanning, policy, billing, accounts, fixer, AI, German texts
rules/              Semgrep rules: android.yml, android-kotlin.yml, web.yml, server.yml, structure.yml
static/             landing page, Privacy, Imprint, scanner app, checkout, waitlist admin, translations, examples
tests/              automated tests
samples/            demo apps with deliberate problems (web, Android, iPhone)
deploy/             make_vercel_site.py: the landing page as a static site for Vercel
tools/              apksig signature checker, deep-engine install recipe
docker/, Dockerfile, docker-compose.yml
docs/TECHNICAL.md   full technical guide: API, plans, fixer, sign-in, settings, measurements
docs/supabase-waitlist.sql   the waitlist table and its access rules (run once in Supabase)
```

## Tests

```bash
.venv/bin/python -m unittest discover -s tests
```

124 tests cover the severity policy, the attack paths, every rule (annotated examples in `tests/rules/`), the checks
catalogue, the supply-chain checks (with canned database answers), iPhone apps (including the demo app),
billing and the demo-checkout rule, limits, sign-in, website checks, the fixer, the landing and legal pages, the
Vercel build, cancelling and the German text. Add `RUN_GOLDEN=1` (with
`samples/fdroid.apk`) for the full F-Droid check: 1 critical, 4 warnings, 9 smells, fingerprint `0d450db09181b472`.

## Limits

- Automated scanning can miss problems and raise false alarms. Fixed code is not compiled here: build and test
  before you release.
- iPhone apps and Flutter apps are checked for settings, permissions and keys, but their compiled code is not
  decompiled. App Store downloads of iPhone apps are encrypted; scan the .ipa exported from Xcode.
- Live database access rules (for example Supabase row level security) are not tested against your backend.
- Data is stored as JSON files in `data/`, which suits one server.

## Responsible use

Only scan apps, websites and code you own or are allowed to test. Website scans require proof of ownership.

## Credits

Built on open-source tools: jadx, Semgrep, Gitleaks, apksig and REA (`rea-agents`). Their licences are in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
