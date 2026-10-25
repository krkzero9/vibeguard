# VibeGuard

**You built it with AI. Now make sure it's safe.**

VibeGuard scans Android apps, websites and source code built with AI tools (Lovable, Bolt, Cursor, Replit, v0,
Windsurf, ChatGPT, Claude) for the security holes, bugs and messy code they tend to leave behind. It explains each
problem in plain English and can fix it in your code, keeping a fix only when a re-scan proves the problem is gone.

> Hackathon project. Payments are a demo: no card is asked for and no money is taken.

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

Every report, the free one included, ends with a **"What we checked" certificate**: each check that ran (44 for an
app, 40 for a website, up to 70 for source code) marked as passed, found, could not run (with the reason) or did not
apply, and a summary per OWASP Top 10 category. Categories no automated scan can fully judge (A06 Insecure Design,
A09 Logging and Alerting) say so.

## Plans

The landing page (`/`) shows these three packages, a free-scan button and a waitlist form.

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
| Quick-Scan & Report | $29 | What's risky and what's already fine, what to do first in plain language, where each problem is, the attack paths and a ready-made prompt for your AI tool |
| Secure & Auto-Fix | $99 | Every critical issue and warning fixed in your source code, each fix proven by a re-scan; download a patch or the fixed project, or open it as a GitHub pull request |
| Deep Architecture Audit | $199 website · $249 Android or both | Secure & Auto-Fix, plus smells cleaned up, a structure review with refactoring plans, a ready-to-open pull request and the "What we checked" certificate to hand over |

5 free scans a day per account. Scanning the same file again is free.

## How issues combine

Single findings often look harmless; together they can be an attack. The text and JSON reports have a **"⛓ How
these issues combine"** section:

- **Attack paths** come from 10 fixed chain rules (`scanner/chains.py`), for example "injected scripts could steal
  your users' logins" (HTML injection + tokens in localStorage) or "installing your project could run an attacker's
  package" (an invented package name + no lockfile). Each names the issues it is based on and what to fix first. They
  are decided by the issues found, so they never change the counts or the fingerprint. The free result shows their
  titles. They are in the downloaded text and JSON reports; the report page itself keeps to a one-page summary.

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
| `WEB_VERIFY_EXEMPT_HOSTS` | Websites you own that skip the ownership check |
| `APK_ENGINE` | `jadx`, `rea` (deep engine) or `auto` |

Never commit `.env`. All settings: [docs/TECHNICAL.md](docs/TECHNICAL.md).

## Project layout

```
api.py              web server and all endpoints
scanner/            scanning, policy, billing, accounts, fixer, AI, German texts
rules/              Semgrep rules: android.yml, android-kotlin.yml, web.yml, structure.yml
static/             landing page, scanner app, checkout, translations, example reports
tests/              automated tests
samples/            demo apps with deliberate problems
tools/              apksig signature checker, deep-engine install recipe
docker/, Dockerfile, docker-compose.yml
docs/TECHNICAL.md   full technical guide: API, plans, fixer, sign-in, settings, measurements
```

## Tests

```bash
.venv/bin/python -m unittest discover -s tests
```

111 tests cover the severity policy, the attack paths, every rule (annotated examples in `tests/rules/`), the checks catalogue, the
supply-chain checks (with canned database answers),
billing, limits, sign-in, website checks, the fixer, cancelling and the German text. Add `RUN_GOLDEN=1` (with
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
