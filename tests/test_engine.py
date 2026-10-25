"""Regression tests for the parts that decide what a paid report contains.

Run:  .venv/bin/python -m unittest discover -s tests -v

Fast tests run always. The golden APK test needs samples/fdroid.apk and the scanners installed,
and runs only with RUN_GOLDEN=1 (it takes a few minutes with the REA engine).
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import unittest
import unittest.mock
import zipfile
from pathlib import Path

from scanner import accounts, billing, fixer, limits, policy, signing, source
from scanner.report import result_fingerprint
from scanner.scan import _jwt_claims, _run_semgrep
from scanner.web import WebScanError, check_target, normalize_url, verification_token

# Tests never call OSV.dev or deps.dev; the supply-chain tests below give canned answers instead.
os.environ["SUPPLY_CHAIN_CHECKS"] = "off"

ROOT = Path(__file__).resolve().parent.parent
WEB_DEMO = ROOT / "samples" / "web-demo"

# The F-Droid result every engine change must keep (or explain): see README "Repeatable results".
GOLDEN_FDROID_COUNTS = {"critical": 1, "warning": 4, "smell": 9}
GOLDEN_FDROID_RULES = {
    "zip-path-traversal", "nsc-cleartext", "old-target-sdk", "runtime-exec", "weak-hash", "external-storage",
    "allow-backup", "catch-null-pointer", "handler-without-looper", "empty-catch-block", "print-stack-trace",
    "system-exit", "deep-link-not-verified", "old-min-sdk",
}


def _rule_ids(path: Path) -> list[str]:
    return re.findall(r"(?m)^  - id: ([\w-]+)", path.read_text())


class PolicyTests(unittest.TestCase):
    def test_every_rule_has_a_fixed_severity(self):
        ids = _rule_ids(ROOT / "rules" / "android.yml") + _rule_ids(ROOT / "rules" / "web.yml")
        missing = [i for i in ids if i not in policy.RULES]
        self.assertEqual(missing, [], "add these rules to scanner/policy.py")

    def test_policy_values_are_valid(self):
        for rule_id, rule in policy.RULES.items():
            with self.subTest(rule_id):
                self.assertIn(rule.severity, ("critical", "warning", "smell"))
                self.assertIn(rule.control, policy.CONTROLS)
                # Every security rule cites a CWE; a licence rule has none (no CWE covers licences).
                self.assertRegex(rule.cwe, r"^CWE-\d+$" if rule_id != "dependency-license-copyleft" else r"^$")
                self.assertTrue(rule.title and rule.risk and rule.fix)

    def test_secrets_are_always_critical(self):
        for target in ("android", "web"):
            finding = {"category": "secret", "rule_id": "generic-api-key", "tool_severity": "ERROR",
                       "extra": {"target": target}}
            self.assertEqual(policy.rule_for(finding).severity, "critical")


class FingerprintTests(unittest.TestCase):
    ISSUE = {"rule_id": "weak-hash", "severity": "warning", "occurrences": 1,
             "locations": [{"file": "a.java", "line": 3}], "more_locations": [], "more_locations_count": 0}

    def test_fingerprint_ignores_ai_wording(self):
        a = dict(self.ISSUE, explanation="one wording", ai_review={"verdict": "confirmed"})
        b = dict(self.ISSUE, explanation="another wording", ai_review={"verdict": "likely_false_alarm"})
        self.assertEqual(result_fingerprint([a]), result_fingerprint([b]))

    def test_fingerprint_changes_with_findings(self):
        moved = dict(self.ISSUE, locations=[{"file": "a.java", "line": 4}])
        self.assertNotEqual(result_fingerprint([self.ISSUE]), result_fingerprint([moved]))


class WebSafetyTests(unittest.TestCase):
    def test_private_networks_are_refused(self):
        for url in ("http://10.0.0.1/", "http://192.168.1.1/", "http://169.254.169.254/latest/meta-data"):
            with self.subTest(url), self.assertRaises(WebScanError):
                check_target(normalize_url(url))

    def test_only_http_urls(self):
        for url in ("file:///etc/passwd", "ftp://example.com", "javascript:alert(1)"):
            with self.subTest(url), self.assertRaises(WebScanError):
                normalize_url(url)

    def test_https_certificates_are_checked(self):
        # python.org builds for macOS have no root certificates; scanner/tls.py must supply them,
        # without switching verification off.
        from scanner import tls
        import ssl
        self.assertEqual(tls.CONTEXT.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(tls.CONTEXT.check_hostname)

    def test_token_is_stable_per_site(self):
        self.assertEqual(verification_token("https://myapp.com/a"), verification_token("myapp.com"))
        self.assertNotEqual(verification_token("myapp.com"), verification_token("other.com"))

    def test_meta_tag_verification(self):
        from scanner import web
        token = verification_token("https://myapp.com")
        ok = [f'<meta name="vibeguard-site-verification" content="{token}">',
              f"<meta content='{token}' name='vibeguard-site-verification'/>",
              f'<META NAME="vibeguard-site-verification" CONTENT="{token}" />']
        for html in ok:
            with self.subTest(html):
                self.assertTrue(web._has_meta_token(f"<html><head>{html}</head></html>", token))
        self.assertFalse(web._has_meta_token('<meta name="vibeguard-site-verification" content="vibeguard-verify=wrong">', token))
        self.assertFalse(web._has_meta_token(f'<meta name="description" content="{token}">', token))

    def test_ownership_methods(self):
        from scanner import web
        info = web.verification_instructions("https://myapp.com")
        page = f'<html><head><meta name="vibeguard-site-verification" content="{info["token"]}"></head></html>'.encode()

        def site(home=(200, b"<html></html>"), home_final="https://myapp.com/", file=(404, b"")):
            follow = lambda url: (home_final, home[0], [], home[1], [])  # noqa: E731
            fetch = lambda url: (file[0], [], file[1])  # noqa: E731
            return unittest.mock.patch.multiple(web, _follow=follow, _fetch=fetch)

        with site(home=(200, page)):
            self.assertEqual(web.check_ownership("https://myapp.com"), "meta")
        with site(file=(200, info["token"].encode())):
            self.assertEqual(web.check_ownership("https://myapp.com"), "file")
        with site(home=(200, page), home_final="https://other-site.com/"), self.assertRaises(web.NotVerifiedError):
            web.check_ownership("https://myapp.com")  # the tag must be on the site itself, not where it redirects
        with site(file=(307, b"Redirecting...")), self.assertRaises(web.NotVerifiedError):
            web.check_ownership("https://myapp.com")  # a login redirect doesn't count as the file

    def test_trusted_sites_setting(self):
        from scanner import web
        with unittest.mock.patch.dict(os.environ, {"WEB_VERIFY_EXEMPT_HOSTS": "job-tracker.in, *.mycompany.dev"}):
            self.assertEqual(web.check_ownership("https://job-tracker.in/dashboard"), "trusted")
            self.assertEqual(web.check_ownership("https://staging.mycompany.dev"), "trusted")
            self.assertFalse(web.is_trusted("https://job-tracker.in.evil.com"))
            self.assertFalse(web.is_trusted("https://mycompany.dev.evil.com"))
        without = {k: v for k, v in os.environ.items() if k != "WEB_VERIFY_EXEMPT_HOSTS"}
        with unittest.mock.patch.dict(os.environ, without, clear=True):
            self.assertFalse(web.is_trusted("https://job-tracker.in"), "nothing is trusted unless the server sets it")

    def test_direct_capture_fallback(self):
        from scanner import web
        html = (b'<html><head><script src="/_next/static/chunks/app.js"></script>'
                b'<link rel="modulepreload" href="/_next/static/chunks/page.js">'
                b'<script src="https://cdn.other.com/lib.js"></script></head>'
                b'<body><script>window.__CONFIG = {"stripe": "pk_test_1"};</script></body></html>')
        served = {"https://myapp.com/_next/static/chunks/app.js": b"el.innerHTML = userText;\n//# sourceMappingURL=app.js.map",
                  "https://myapp.com/_next/static/chunks/app.js.map": b'{"version":3,"mappings":"AAAA"}',
                  "https://myapp.com/_next/static/chunks/page.js": b"console.log(1)"}
        fetched = []

        def fetch(url):
            fetched.append(url)
            return (200, [], served[url]) if url in served else (404, [], b"")
        with tempfile.TemporaryDirectory() as tmp, unittest.mock.patch.object(web, "_fetch", fetch), \
                unittest.mock.patch.object(web, "check_target", lambda url: None):
            cap = web.capture_direct("https://myapp.com/", html, Path(tmp))
            files = sorted(p.relative_to(cap["scripts_dir"]).as_posix() for p in cap["scripts_dir"].rglob("*.js"))
        self.assertNotIn("https://cdn.other.com/lib.js", fetched, "other sites' scripts are not fetched")
        self.assertEqual(files, ["myapp.com/_next/static/chunks/app.js", "myapp.com/_next/static/chunks/page.js",
                                 "myapp.com/inline/inline-1.js"])
        self.assertEqual([f.rule_id for f in cap["findings"]], ["web-source-map-exposed"])
        self.assertEqual((cap["scripts_linked"], cap["scripts_fetched"]), (2, 2))

    def test_supabase_key_roles(self):
        key = re.search(r'SUPABASE_SERVICE_KEY = "([^"]+)"', (WEB_DEMO / "app.js").read_text()).group(1)
        self.assertEqual(_jwt_claims(key)["jwt_role"], "service_role")


class WebRuleTests(unittest.TestCase):
    def test_demo_site_findings(self):
        findings = _run_semgrep([WEB_DEMO], WEB_DEMO, ROOT / "rules" / "web.yml")
        got = sorted((f.rule_id, f.line) for f in findings if f.file.endswith("app.js"))
        self.assertEqual(got, [
            ("web-ai-key-in-browser", 55), ("web-client-side-authorization", 61), ("web-eval", 15),
            ("web-innerhtml-assignment", 9),
            ("web-innerhtml-assignment", 37), ("web-insecure-http-request", 20), ("web-insecure-random", 45),
            ("web-open-redirect", 50), ("web-postmessage-no-origin-check", 36),
            ("web-postmessage-wildcard", 41), ("web-sensitive-console-log", 26), ("web-token-in-localstorage", 25),
        ])


class SignatureTests(unittest.TestCase):
    GOOD = {"verified": True, "v1": True, "v2": True, "v3": True, "signers": [
        {"subject": "CN=Real Dev", "key_algorithm": "RSA", "key_bits": 4096}]}

    def rules(self, sig: dict) -> list[str]:
        return sorted(f.rule_id for f in signing.signature_findings(sig))

    def test_signing_rules_have_a_policy(self):
        for rule_id in ("apk-signature-invalid", "apk-signature-v1-only", "apk-debug-certificate", "apk-weak-signing-key"):
            self.assertIn(rule_id, policy.RULES)

    def test_classification(self):
        self.assertEqual(self.rules(self.GOOD), [])
        self.assertEqual(self.rules({"verified": False, "errors": ["no signature"]}), ["apk-signature-invalid"])
        self.assertEqual(self.rules(dict(self.GOOD, v2=False, v3=False)), ["apk-signature-v1-only"])
        debug = dict(self.GOOD, signers=[{"subject": "C=US,O=Android,CN=Android Debug", "key_algorithm": "RSA", "key_bits": 1024}])
        self.assertEqual(self.rules(debug), ["apk-debug-certificate", "apk-weak-signing-key"])

    @unittest.skipUnless(signing.apksig_available() and (ROOT / "samples" / "fdroid.apk").is_file(), "needs Java + apksig")
    def test_real_apks(self):
        sig = signing.read_signature(ROOT / "samples" / "fdroid.apk")
        self.assertTrue(sig["verified"])
        self.assertEqual(sig["signers"][0]["sha256"], "43238d512c1e5eb2d6569f4a3afbf5523418b82e0a3ed1552770abb9a9c9ccab")
        self.assertEqual(self.rules(sig), [])
        with tempfile.TemporaryDirectory() as tmp:
            broken = Path(tmp) / "unsigned.apk"
            with zipfile.ZipFile(broken, "w") as z:
                z.writestr("AndroidManifest.xml", "not signed")
            self.assertEqual(self.rules(signing.read_signature(broken)), ["apk-signature-invalid"])


class TempDataDir(unittest.TestCase):
    """Stored scans, orders and usage counts go to a throwaway folder."""
    REPORT = json.loads((ROOT / "static" / "sample-report.json").read_text())["report"]

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_dir, billing.DATA_DIR = billing.DATA_DIR, Path(self.tmp.name)

    def tearDown(self):
        billing.DATA_DIR = self.old_dir
        self.tmp.cleanup()


class BillingTests(TempDataDir):
    def test_free_report_hides_details(self):
        locked = billing.lock_report(self.REPORT)
        self.assertEqual(locked["counts"], self.REPORT["counts"])
        self.assertEqual(locked["result_fingerprint"], self.REPORT["result_fingerprint"])
        text = json.dumps(locked)
        for hidden in ('"locations"', '"explanation"', '"fix"', '"ai_suggestions"', ".java"):
            self.assertNotIn(hidden, text)

    def test_pay_then_unlock(self):
        report_id = billing.save_scan({"state": 1}, billing.lock_report(self.REPORT))
        with self.assertRaises(billing.BillingError):
            billing.full_report(report_id, lambda state: self.REPORT)  # not paid yet
        with self.assertRaises(billing.BillingError):
            billing.create_checkout(report_id, "fix")  # coming soon
        order = billing.create_checkout(report_id, "report")
        self.assertEqual(billing.get_order(order["order_id"])["price_cents"], 2900)
        billing.complete_demo_order(order["order_id"])
        built = []
        full = billing.full_report(report_id, lambda state: built.append(state) or self.REPORT)
        billing.full_report(report_id, lambda state: built.append(state) or self.REPORT)
        self.assertEqual(full["result_fingerprint"], self.REPORT["result_fingerprint"])
        self.assertEqual(built, [{"state": 1}], "the paid report is built once, from the stored scan")

    def test_cancelled_order_cannot_be_paid(self):
        report_id = billing.save_scan({}, billing.lock_report(self.REPORT))
        order = billing.create_checkout(report_id, "report")["order_id"]
        billing.cancel_order(order)
        with self.assertRaises(billing.BillingError):
            billing.complete_demo_order(order)

    def test_ids_cannot_escape_the_data_folder(self):
        for bad in ("../../etc/passwd", "a/b", "", "x" * 65):
            with self.subTest(bad), self.assertRaises(billing.BillingError):
                billing.load_scan(bad)


class FreeLimitTests(TempDataDir):
    def test_daily_limit_is_per_account(self):
        ip = limits.visitor_key("203.0.113.7")
        with unittest.mock.patch.dict(os.environ, {"FREE_SCANS_PER_DAY": "2"}):
            limits.reserve("acct_a", ip)
            limits.reserve("acct_a", ip)
            with self.assertRaises(limits.LimitError):
                limits.reserve("acct_a", ip)
            limits.refund("acct_a", ip)  # a failed scan gives the scan back
            self.assertEqual(limits.status("acct_a")["left_today"], 1)
            # a new network does not reset the account's count
            with self.assertRaises(limits.LimitError):
                limits.reserve("acct_a", limits.visitor_key("198.51.100.9"))
                limits.reserve("acct_a", limits.visitor_key("198.51.100.9"))

    def test_unlimited_account(self):
        account, _ = None, None
        email = accounts.normalize_email("tester@company.io")
        accounts._write("accounts", accounts._key("email", email), {"id": "acct_unlim", "email": email, "created": 0})
        ip = limits.visitor_key("203.0.113.7")
        with unittest.mock.patch.dict(os.environ, {"UNLIMITED_ACCOUNTS": "Tester@company.io", "FREE_SCANS_PER_DAY": "1",
                                                   "FREE_SCANS_PER_IP_PER_DAY": "1"}):
            for _ in range(5):
                limits.reserve("acct_unlim", ip)  # never refused, not even by the network cap
            self.assertTrue(limits.status("acct_unlim")["unlimited"])
            limits.reserve("acct_other", ip)  # the network cap still counts other accounts' scans normally
            with self.assertRaises(limits.LimitError):
                limits.reserve("acct_other", ip)
        self.assertFalse(limits.is_unlimited("acct_unlim"), "only while the server setting lists it")

    def test_network_cap_across_accounts(self):
        ip = limits.visitor_key("203.0.113.7")
        with unittest.mock.patch.dict(os.environ, {"FREE_SCANS_PER_DAY": "5", "FREE_SCANS_PER_IP_PER_DAY": "3"}):
            for n in range(3):
                limits.reserve(f"acct_{n}", ip)
            with self.assertRaises(limits.LimitError):
                limits.reserve("acct_new", ip)

    def test_visitor_key_hides_the_ip(self):
        key = limits.visitor_key("203.0.113.7")
        self.assertNotIn("203", key)
        self.assertEqual(key, limits.visitor_key("203.0.113.7"))

    def test_saved_scan_is_reused_only_by_its_owner(self):
        alice, bob = limits.visitor_key("198.51.100.1"), limits.visitor_key("198.51.100.2")
        report_id = billing.save_scan({}, billing.lock_report(self.REPORT), alice, "apk:abc:jadx")
        self.assertEqual(billing.find_recent_scan(alice, "apk:abc:jadx"), report_id)
        self.assertIsNone(billing.find_recent_scan(bob, "apk:abc:jadx"))
        self.assertIsNone(billing.find_recent_scan(alice, "apk:abc:rea"))


class AccountTests(TempDataDir):
    IP = "ip-hash"

    def sign_in(self, email: str) -> tuple[dict, str]:
        code = accounts.start_sign_in(email)["demo_code"]
        return accounts.verify_code(email, code, self.IP)

    def setUp(self):
        super().setUp()
        self.env = unittest.mock.patch.dict(os.environ, {"AUTH_MODE": "local", "EMAIL_MODE": "demo"})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        super().tearDown()

    def test_one_account_per_inbox(self):
        self.assertEqual(accounts.normalize_email(" Jane.Doe+apk@GMail.com "), "janedoe@gmail.com")
        self.assertEqual(accounts.normalize_email("jane+x@company.io"), "jane@company.io")
        for bad in ("not-an-email", "a@b", "x@mailinator.com", "+tag@company.io"):
            with self.subTest(bad), self.assertRaises(accounts.AuthError):
                accounts.normalize_email(bad)

    def test_sign_in_and_session(self):
        account, token = self.sign_in("jane@company.io")
        self.assertEqual(accounts.account_for_session(token)["id"], account["id"])
        with unittest.mock.patch("time.time", return_value=__import__("time").time() + 61):
            again, _ = self.sign_in("Jane+other@company.io")
        self.assertEqual(again["id"], account["id"], "same inbox, same account")
        accounts.end_session(token)
        self.assertIsNone(accounts.account_for_session(token))
        self.assertIsNone(accounts.account_for_session("made-up-token"))

    def test_codes_are_single_use_and_guess_limited(self):
        code = accounts.start_sign_in("sam@company.io")["demo_code"]
        wrong = "000000" if code != "000000" else "111111"
        for _ in range(accounts.CODE_MAX_ATTEMPTS):
            with self.assertRaises(accounts.AuthError):
                accounts.verify_code("sam@company.io", wrong, self.IP)
        with self.assertRaises(accounts.AuthError):  # even the right code is refused now
            accounts.verify_code("sam@company.io", code, self.IP)

        with unittest.mock.patch("time.time", return_value=__import__("time").time() + 61):
            code = accounts.start_sign_in("sam@company.io")["demo_code"]
            accounts.verify_code("sam@company.io", code, self.IP)
            with self.assertRaises(accounts.AuthError):
                accounts.verify_code("sam@company.io", code, self.IP)

    def test_resend_is_rate_limited(self):
        accounts.start_sign_in("kim@company.io")
        with self.assertRaises(accounts.AuthError):
            accounts.start_sign_in("kim@company.io")

    def test_new_accounts_per_network(self):
        with unittest.mock.patch.dict(os.environ, {"ACCOUNTS_PER_IP_PER_DAY": "2"}):
            self.sign_in("one@company.io")
            self.sign_in("two@company.io")
            with self.assertRaises(accounts.AuthError):
                self.sign_in("three@company.io")

    def test_nothing_secret_is_stored_in_clear(self):
        _, token = self.sign_in("lee@company.io")
        stored = " ".join(p.read_text() + p.name for p in Path(self.tmp.name).rglob("*.json"))
        self.assertNotIn(token, stored)


class SupabaseSignInTests(TempDataDir):
    ENV = {"AUTH_MODE": "supabase", "SUPABASE_URL": "https://example.supabase.co", "SUPABASE_ANON_KEY": "anon"}

    def setUp(self):
        super().setUp()
        self.env = unittest.mock.patch.dict(os.environ, self.ENV)
        self.env.start()

    def tearDown(self):
        self.env.stop()
        super().tearDown()

    def supabase_says(self, user: dict | None = None, status: int = 200):
        """Stand-in for Supabase's GET /auth/v1/user."""
        import io
        import urllib.error

        def fake_urlopen(request, timeout, context=None):
            self.assertIsNotNone(context, "Supabase calls must use scanner/tls.py")
            self.assertEqual(request.full_url, "https://example.supabase.co/auth/v1/user")
            self.assertEqual(request.get_header("Authorization"), "Bearer token-from-browser")
            if status != 200:
                raise urllib.error.HTTPError(request.full_url, status, "no", {}, io.BytesIO(b"{}"))
            return io.BytesIO(json.dumps(user).encode())
        return unittest.mock.patch("urllib.request.urlopen", fake_urlopen)

    GOOGLE_USER = {"id": "uuid-1", "email": "Jane.Doe@gmail.com", "email_confirmed_at": "2026-10-24T08:00:00Z",
                   "app_metadata": {"provider": "google"}}

    def test_google_sign_in_creates_one_account_per_inbox(self):
        with self.supabase_says(self.GOOGLE_USER):
            account, token = accounts.sign_in_with_supabase("token-from-browser", "ip")
            again, _ = accounts.sign_in_with_supabase("token-from-browser", "ip")
        self.assertEqual(account["email"], "janedoe@gmail.com")
        self.assertEqual(again["id"], account["id"])
        self.assertEqual(accounts.account_for_session(token)["last_method"], "google")

    def test_refused_tokens_and_unconfirmed_emails(self):
        with self.supabase_says(status=401), self.assertRaises(accounts.AuthError) as e:
            accounts.sign_in_with_supabase("token-from-browser", "ip")
        self.assertEqual(e.exception.status, 401)
        with self.supabase_says(dict(self.GOOGLE_USER, email_confirmed_at=None)), self.assertRaises(accounts.AuthError):
            accounts.sign_in_with_supabase("token-from-browser", "ip")

    def test_local_codes_are_off_in_supabase_mode(self):
        with self.assertRaises(accounts.AuthError):
            accounts.start_sign_in("jane@company.io")

    def test_config_exposes_only_public_values(self):
        with unittest.mock.patch.object(accounts, "_enabled_providers", return_value={"google": True, "email": True}):
            cfg = accounts.public_config()
        self.assertEqual(cfg["providers"], ["google"], "Google only by default, even when Supabase has email on")
        self.assertEqual(set(cfg), {"mode", "supabase_url", "supabase_anon_key", "providers"})
        with unittest.mock.patch.dict(os.environ, {"SUPABASE_PROVIDERS": "google,email"}), \
                unittest.mock.patch.object(accounts, "_enabled_providers", return_value={"google": False, "email": True}):
            self.assertEqual(accounts.public_config()["providers"], ["email"], "a provider switched off is not offered")

    def test_email_link_sessions_are_refused_when_google_only(self):
        email_user = dict(self.GOOGLE_USER, app_metadata={"provider": "email", "providers": ["email"]})
        with self.supabase_says(email_user), self.assertRaises(accounts.AuthError) as e:
            accounts.sign_in_with_supabase("token-from-browser", "ip")
        self.assertEqual(e.exception.status, 403)
        both = dict(self.GOOGLE_USER, app_metadata={"provider": "email", "providers": ["email", "google"]})
        with self.supabase_says(both):
            account, _ = accounts.sign_in_with_supabase("token-from-browser", "ip")
        self.assertEqual(account["email"], "janedoe@gmail.com", "an inbox that also signed in with Google is fine")


DEMO_SRC = ROOT / "samples" / "android-demo-src"


class SourceUploadTests(unittest.TestCase):
    def unpack(self, entries: dict, symlink: str | None = None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        z = Path(tmp.name) / "up.zip"
        with zipfile.ZipFile(z, "w") as archive:
            for name, data in entries.items():
                archive.writestr(name, data)
            if symlink:
                info = zipfile.ZipInfo(symlink)
                info.external_attr = (0o120777 << 16)
                archive.writestr(info, "/etc/passwd")
        return source.unpack_source_zip(z, Path(tmp.name) / "out")[0]

    def test_zip_slip_and_absolute_paths_are_refused(self):
        for bad in ("../evil.java", "app/../../evil.java", "/etc/evil.java", "C:/evil.java"):
            with self.subTest(bad), self.assertRaises(source.SourceError):
                self.unpack({bad: "x"})

    def test_symlinks_and_build_folders_are_skipped(self):
        root = self.unpack({"proj/app/src/A.java": "class A {}", "proj/app/build/Gen.java": "class G {}"},
                           symlink="proj/app/src/link.java")
        self.assertEqual(root.name, "proj", "a single top folder becomes the project root")
        self.assertEqual(sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()), ["app/src/A.java"])

    def test_secret_files_are_never_unpacked(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        z = Path(tmp.name) / "up.zip"
        with zipfile.ZipFile(z, "w") as archive:
            for name in ("p/app/src/A.kt", "p/app/release.jks", "p/local.properties", "p/.env", "p/keys/upload.keystore",
                         "p/app/google.pem"):
                archive.writestr(name, "secret" if not name.endswith(".kt") else "class A")
        root, left_out = source.unpack_source_zip(z, Path(tmp.name) / "out")
        self.assertEqual(sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()), ["app/src/A.kt"])
        self.assertEqual(left_out, [".env", "app/google.pem", "app/release.jks", "keys/upload.keystore", "local.properties"])

    def test_demo_project_findings(self):
        scan = source.scan_source(DEMO_SRC.resolve(), gitleaks=False)
        rules = sorted({f["policy_rule"] for f in scan.findings})
        self.assertEqual(rules, sorted(["debuggable", "trust-all-certificates", "zip-path-traversal", "world-readable-file",
                                        "cleartext-traffic", "exported-service", "sensitive-data-logged", "runtime-exec",
                                        "weak-hash", "string-compared-with-equals-sign", "sql-string-concatenation",
                                        "allow-backup", "empty-catch-block", "external-storage", "print-stack-trace",
                                        "catch-null-pointer", "system-exit"]))
        self.assertEqual(scan.kotlin_files, ["app/src/main/java/com/example/taskpal/Reminders.kt",
                                             "app/src/main/java/com/example/taskpal/SyncManager.kt"])
        kotlin = sorted((f["policy_rule"], f["line"]) for f in scan.findings if f["file"].endswith("SyncManager.kt"))
        self.assertEqual(kotlin, [("empty-catch-block", 23), ("sensitive-data-logged", 12), ("sql-string-concatenation", 15),
                                  ("system-exit", 31), ("weak-hash", 18)])
        self.assertFalse([f for f in scan.findings if f["file"].endswith("Reminders.kt")], "clean Kotlin stays clean")


class WebSourceTests(unittest.TestCase):
    def test_web_project_is_scanned(self):
        scan = source.scan_source(WEB_DEMO.resolve(), gitleaks=True)
        self.assertEqual(scan.web_files, ["api/tasks.js", "app.js", "legacy-widget.js"])
        code = sorted({f["policy_rule"] for f in scan.findings if f["file"] == "app.js" and f["category"] != "secret"})
        self.assertEqual(code, ["web-client-side-authorization", "web-eval", "web-innerhtml-assignment", "web-insecure-http-request",
                                "web-insecure-random", "web-open-redirect",
                                "web-postmessage-no-origin-check", "web-postmessage-wildcard",
                                "web-sensitive-console-log", "web-token-in-localstorage"])
        self.assertEqual({f["policy_rule"] for f in scan.findings if f["file"] == "api/tasks.js"}, {"server-sql-injection"})
        # Secrets in a web project are filed under the web rules, so they cite OWASP ASVS, not the app rule.
        secrets = {f["policy_rule"]: f["title"] for f in scan.findings if f["file"] == "app.js" and f["category"] == "secret"}
        self.assertEqual(secrets.get("supabase-service-role-key"), "The Supabase admin key is in the website's code")
        self.assertIn("web-secret", secrets)
        self.assertIn("web-ai-key-in-browser", secrets)
        self.assertNotIn("secret", secrets)

    def test_build_output_and_bundles_are_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in ("src/app.ts", "src/page.tsx", ".next/server/chunk.js", "node_modules/x/index.js",
                        "dist/bundle.js", "public/vendor.min.js", "src/types.d.ts"):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text("export const x = 1;\n")
            self.assertEqual([p.relative_to(root).as_posix() for p in source.web_files(root)], ["src/app.ts", "src/page.tsx"])

    def test_nothing_supported_is_a_clear_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "notes.txt").write_text("hello")
            with self.assertRaises(source.SourceError) as e:
                source.scan_source(Path(tmp), gitleaks=False)
        self.assertIn("web projects (.js, .jsx, .ts, .tsx)", str(e.exception))

    def test_export_check(self):
        from scanner.structure import js_breaking_changes
        src = "export function login() {}\nexport default function Page() { return null }\nfunction helper() {}\n"
        self.assertEqual(js_breaking_changes(src, src.replace("function helper() {}", "function helper() { return 1 }")), [])
        self.assertTrue(js_breaking_changes(src, src.replace("export function login", "function login")))
        self.assertTrue(js_breaking_changes(src, src.replace("export default function Page", "function Page")))


class KotlinRuleTests(unittest.TestCase):
    def test_every_kotlin_rule_against_annotated_examples(self):
        import sys
        sys.path.insert(0, str(ROOT / "tests"))
        from rule_annotations import check
        missed, wrong = check(ROOT / "rules" / "android-kotlin.yml", ROOT / "tests" / "rules" / "android-kotlin.kt")
        self.assertEqual((missed, wrong), ([], []))

    def test_kotlin_rules_use_policy_ids(self):
        ids = _rule_ids(ROOT / "rules" / "android-kotlin.yml")
        self.assertTrue(ids)
        self.assertEqual([i for i in ids if i not in policy.RULES], [])
        self.assertLessEqual(set(ids), set(_rule_ids(ROOT / "rules" / "android.yml")), "same ids as the Java rules")

    def test_kotlin_interface_check(self):
        from scanner.structure import kotlin_breaking_changes
        src = ('class Sync(private val db: Db) {\n    fun signIn(user: String, token: String) { }\n'
               '    private fun helper() {}\n    val t = object : X509TrustManager {\n'
               '        override fun checkServerTrusted(c: Array<X509Certificate>?, a: String?) {}\n    }\n}\n'
               'class Empty {\n    fun go() {}\n}\n')
        self.assertEqual(kotlin_breaking_changes(src, src.replace("user: String", "who: String")), [])
        self.assertEqual(kotlin_breaking_changes(src, src.replace("    private fun helper() {}\n", "")), [])
        self.assertEqual(kotlin_breaking_changes(src, re.sub(r"    val t = object[\s\S]*?\n    }\n", "", src)), [])
        self.assertTrue(kotlin_breaking_changes(src, src.replace("token: String)", "token: CharSequence)")))
        self.assertTrue(kotlin_breaking_changes(src, src.replace("(private val db: Db)", "(private val db: Db, ctx: Ctx)")))
        self.assertTrue(kotlin_breaking_changes(src, src.replace("class Empty {", "class Empty(val x: Int) {")))

    def test_kotlin_functions_are_measured(self):
        from scanner.structure import measure_kotlin
        body = "\n".join(f"        val v{i} = {i}" for i in range(80))
        src = (f"class K {{\n    fun big(a: Int, b: Int, c: Int, d: Int, e: Int, f: Int, g: Int, h: Int): Int {{\n{body}\n"
               "        return a\n    }\n    fun small() = 1\n}\n")
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "K.kt").write_text(src)
            found = [(i["rule_id"], i["method"], i["lines"], i["parameters"]) for i in measure_kotlin(Path(tmp), ["K.kt"])]
        self.assertEqual(found, [("long-method", "big", 83, 8), ("too-many-parameters", "big", 83, 8)])


class FixerTests(unittest.TestCase):
    def test_edits_must_match_exactly_once(self):
        text = "a = 1;\nb = 1;\n"
        self.assertEqual(fixer._apply_edits(text, [{"find": "a = 1;", "replace": "a = 2;"}]), ("a = 2;\nb = 1;\n", None))
        self.assertIn("does not occur", fixer._apply_edits(text, [{"find": "c = 1;", "replace": ""}])[1])
        self.assertIn("occurs 2 times", fixer._apply_edits(text, [{"find": " = 1;", "replace": ""}])[1])

    def test_judge(self):
        from collections import Counter
        before = Counter({"weak-hash": 1, "empty-catch-block": 1})
        self.assertIsNone(fixer._judge("weak-hash", 1, before, Counter({"empty-catch-block": 1}), False, False))
        self.assertIn("still finds", fixer._judge("weak-hash", 1, before, before, False, False))
        self.assertIn("new problem", fixer._judge("weak-hash", 1, before, Counter({"empty-catch-block": 2}), False, False))
        self.assertIn("syntax", fixer._judge("weak-hash", 1, before, Counter(), False, True))
        self.assertEqual(fixer._judge("sql", 2, Counter({"sql": 2}), Counter({"sql": 1}), False, False), "partly")

    def test_secrets_and_smells_are_not_auto_fixed(self):
        groups, manual, later = fixer.plan([
            {"policy_rule": "secret", "severity": "critical", "file": "A.java", "line": 1},
            {"policy_rule": "empty-catch-block", "severity": "smell", "file": "A.java", "line": 2},
            {"policy_rule": "weak-hash", "severity": "warning", "file": "A.java", "line": 3},
            {"policy_rule": "weak-hash", "severity": "warning", "file": "A.java", "line": 9}])
        self.assertEqual([(g["rule_id"], len(g["findings"])) for g in groups], [("weak-hash", 2)])
        self.assertEqual((len(manual), len(later)), (1, 1))

    def test_a_correct_zip_fix_passes_the_rule(self):
        original = (DEMO_SRC / "app/src/main/java/com/example/taskpal/BackupImporter.java").read_text()
        fixed = original.replace("File out = new File(targetDir, entry.getName());\n",
                                 "File out = new File(targetDir, entry.getName());\n"
                                 "                if (!out.getCanonicalPath().startsWith(targetDir.getCanonicalPath() + File.separator)) {\n"
                                 "                    throw new IOException(\"Bad entry\");\n                }\n")
        anchor = "File out = new File(targetDir, entry.getName());\n"
        stored = original.replace(anchor, anchor + "                File c = out.getCanonicalFile();\n"
                                  "                if (!c.toPath().startsWith(targetDir.getCanonicalFile().toPath())) {\n"
                                  "                    throw new IOException(\"Bad entry\");\n                }\n")
        unrelated = original.replace(anchor, anchor + "                if (entry.getName().startsWith(\"x\")) { }\n")
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in (("Original.java", original), ("Fixed.java", fixed), ("FixedStored.java", stored),
                               ("Unrelated.java", unrelated)):
                (Path(tmp) / name).write_text(text)
            found, errors = source.semgrep_files(sorted(Path(tmp).glob("*.java")), Path(tmp))
        self.assertEqual(sorted({f.file for f in found if f.rule_id == "zip-path-traversal"}), ["Original.java", "Unrelated.java"])
        self.assertEqual(errors, [])


class ImproveTierTests(unittest.TestCase):
    def test_improve_also_fixes_smells_but_never_secrets(self):
        findings = [{"policy_rule": "secret", "severity": "critical", "file": "A.java", "line": 1},
                    {"policy_rule": "empty-catch-block", "severity": "smell", "file": "A.java", "line": 2},
                    {"policy_rule": "weak-hash", "severity": "warning", "file": "A.java", "line": 3}]
        groups, manual, later = fixer.plan(findings, fixer.TIERS["improve"]["severities"])
        self.assertEqual([g["rule_id"] for g in groups], ["weak-hash", "empty-catch-block"])
        self.assertEqual((len(manual), len(later)), (1, 0))

    def test_structure_is_measured_deterministically(self):
        from scanner import structure
        root = DEMO_SRC.resolve()
        java = [p.relative_to(root).as_posix() for p in source.project_files(root, ".java")]
        found = [(i["rule_id"], i["method"], i["lines"], i["parameters"]) for i in structure.measure(root, java)]
        self.assertEqual(found, [("too-many-parameters", "export", 14, 8), ("long-method", "toRow", 104, 1)])
        self.assertEqual(found, [(i["rule_id"], i["method"], i["lines"], i["parameters"]) for i in structure.measure(root, java)])

    def test_parameter_counting(self):
        from scanner.structure import _describe
        self.assertEqual(_describe("public <K, V> Map<K, V> zip(List<K> a, Map<String, List<V>> b, @Nullable String c) {"),
                         {"name": "zip", "parameters": 3})
        self.assertEqual(_describe("@Override public void run() {")["parameters"], 0)

    def test_interface_check(self):
        from scanner.structure import breaking_changes
        before = ("public class A {\n  public A() {}\n  public int size(String key, int n) { return 1; }\n"
                  "  private void helper() { Runnable r = new Runnable() { public void run() {} }; }\n}\n")
        self.assertEqual(breaking_changes(before, before.replace("String key", "String k")), [], "parameter names don't matter")
        self.assertEqual(breaking_changes(before, before.replace("  private void helper() { Runnable r = new Runnable() "
                                                                 "{ public void run() {} }; }\n", "")), [],
                         "private methods and anonymous classes may change")
        self.assertTrue(breaking_changes(before, before.replace("int n", "long n")))
        self.assertTrue(breaking_changes(before, before.replace("public int size", "private int size")))
        no_ctor = "public class B {\n  void go() {}\n}\n"
        self.assertTrue(breaking_changes(no_ctor, no_ctor.replace("  void go", "  public B(int x) {}\n  void go")),
                        "a first constructor removes the default one")
        self.assertEqual(breaking_changes(no_ctor, no_ctor.replace("void go() {}", "void go() { if (true) { } }")), [])

    def test_pull_request_package(self):
        result = {"tier_name": "Code improvement", "policy_version": "1.3.0",
                  "summary": {"fixed": 1}, "before": {"counts": {"critical": 1, "warning": 0, "smell": 1}, "fingerprint": "a"},
                  "after": {"counts": {"critical": 0, "warning": 0, "smell": 1}, "fingerprint": "b"},
                  "verification": {"patch_sha256": "f" * 64}, "manual_actions": [],
                  "fixes": [{"status": "fixed", "title": "Weak hash", "file": "A.java", "summary": "Use SHA-256. Note: rehash PINs.",
                             "standard": {"cwe": "CWE-328"}, "reason": ""},
                            {"status": "needs_manual_fix", "title": "Exec", "file": "B.java", "summary": "", "standard": None,
                             "reason": "unsafe"}],
                  "structure": {"issues": []}}
        with tempfile.TemporaryDirectory() as tmp:
            pr = fixer._pull_request(result, Path(tmp))
            body = (Path(tmp) / "pr-description.md").read_text()
            commit = (Path(tmp) / "commit-message.txt").read_text()
        self.assertIn("- [x] **Weak hash** (CWE-328)", body)
        self.assertIn("- [ ] **Exec**", body)
        self.assertIn("## Data migration", body)
        self.assertNotIn("Exec", commit, "unfixed issues are not claimed in the commit message")
        self.assertIn("git apply fixes.patch", pr["commands"])


class PaidSourceReuseTests(TempDataDir):
    def test_reopening_a_paid_fixing_result_does_not_crash(self):
        import api
        report_id = billing.save_scan({}, {"target": "source", "locked": True}, "acct_a", kind="source")
        record = billing.load_scan(report_id)
        record.update(paid=True, full_report={"kind": "fix", "tier": "improve", "fixes": []})
        billing._write("reports", report_id, record)
        response = api._stored(report_id, None, reused=True)
        self.assertTrue(response["paid"])
        self.assertEqual(response["report"]["kind"], "fix")
        self.assertNotIn("report_text", response)


class CleanupTests(TempDataDir):
    def test_expired_scans_uploads_and_sessions_are_deleted(self):
        report_id = billing.new_id()
        (billing.job_dir(report_id) / "source").mkdir(parents=True)
        billing.save_scan({}, {}, "acct_a", kind="source", report_id=report_id)
        fresh = billing.save_scan({}, {}, "acct_a")
        accounts._write("sessions", "old", {"account_key": "k", "expires": 1})
        accounts._write("sessions", "live", {"account_key": "k", "expires": __import__("time").time() + 3600})
        with unittest.mock.patch.object(billing, "REPORT_TTL_SECONDS", 0):
            __import__("time").sleep(0.05)
            self.assertEqual(billing.purge_expired(), 2)
        self.assertFalse(billing.job_dir(report_id).exists(), "the uploaded project is deleted too")
        self.assertEqual(accounts.purge_expired(), 1)
        self.assertEqual(sorted(p.stem for p in (billing.DATA_DIR / "sessions").glob("*.json")), ["live"])
        self.assertFalse((billing.DATA_DIR / "reports" / f"{fresh}.json").exists())

    def test_cleanup_runs_on_a_schedule(self):
        import api
        self.assertTrue(any(getattr(h, "__name__", "") == "start_cleanup" for h in api.app.router.on_startup))


class FixTierBillingTests(TempDataDir):
    def test_plans_match_what_was_scanned(self):
        app = billing.save_scan({}, billing.lock_report(self.REPORT), "acct_a", kind="scan")
        src = billing.save_scan({}, {"counts": {}, "result_fingerprint": "x", "scan": {"apk_name": "p"}}, "acct_a", kind="source")
        with self.assertRaises(billing.BillingError):
            billing.create_checkout(app, "fix")  # fixing needs the source code
        with self.assertRaises(billing.BillingError):
            billing.create_checkout(src, "report")
        self.assertEqual(billing.get_order(billing.create_checkout(src, "fix")["order_id"])["price_cents"], 9900)
        self.assertEqual(billing.get_order(billing.create_checkout(src, "improve")["order_id"])["price_cents"], 19900,
                         "a project with no Android files gets the website price")
        with self.assertRaises(billing.BillingError):
            billing.create_checkout(app, "improve")

    def test_paid_plan_decides_the_tier(self):
        src = billing.save_scan({"source_root": "x"}, {"counts": {}, "result_fingerprint": "x", "scan": {"apk_name": "p"}},
                                "acct_a", kind="source")
        billing.complete_demo_order(billing.create_checkout(src, "improve")["order_id"])
        self.assertEqual(billing.load_scan(src)["state"]["tier"], "improve")

    def test_source_is_deleted_with_the_report(self):
        report_id = billing.new_id()
        job = billing.job_dir(report_id)
        (job / "source").mkdir(parents=True)
        billing.save_scan({}, {}, "acct_a", kind="source", report_id=report_id)
        with unittest.mock.patch.object(billing, "REPORT_TTL_SECONDS", -1):
            with self.assertRaises(billing.BillingError):
                billing.load_scan(report_id)
        self.assertFalse(job.exists())


class DeepEngineGapTests(unittest.TestCase):
    def test_coverage_notes(self):
        from scanner.rea_ingest import _coverage_notes, _coverage_summary
        base = {"methods_total": 6211, "methods_failed": 49, "methods_not_decompiled": 0,
                "classes_completed_with_jadx": ["a.B", "a.C"], "classes_not_fully_decompiled": []}
        self.assertEqual(_coverage_notes(base, None), [], "nothing to warn about when every method was checked")
        self.assertEqual(_coverage_summary(base), "All 6,211 methods checked (49 completed with the fast engine)")
        partly = dict(base, methods_not_decompiled=3, classes_not_fully_decompiled=["org.x.Alpha", "org.x.Beta"])
        self.assertEqual(_coverage_notes(partly, None), ["3 of 6,211 methods (0.0%) could not be decompiled and were not "
                                                         "checked, in 2 classes: Alpha, Beta."])
        self.assertEqual(_coverage_summary(partly), "6,208 of 6,211 methods checked (46 completed with the fast engine)")
        clean = dict(base, methods_failed=0, classes_completed_with_jadx=[])
        self.assertEqual((_coverage_notes(clean, None), _coverage_summary(clean)), ([], "All 6,211 methods checked"))

    def test_fill_only_when_jadx_is_more_complete(self):
        from scanner import rea_ingest
        ok, failed = {"status": "java", "text": "void a() {}"}, {"status": "failed", "text": ""}
        decompiled = {"org.x.Good": {"methods": [ok, failed, failed]}, "org.x.Worse": {"methods": [failed]},
                      "org.x.Act.AnonymousClass1": {"methods": [failed]},          # inner-class alias: lives in Act.java
                      "org.x.ComposableSingletons$HomeKt": {"methods": [failed]},  # Kotlin: its own file with a $
                      "org.x.Fine": {"methods": [ok]}}
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            src = tmp / "sources" / "org" / "x"
            src.mkdir(parents=True)
            for rel in ("Good.java", "Good.smali", "Worse.java", "Act.java", "Act/AnonymousClass1.java",
                        "ComposableSingletons.java", "Fine.java"):
                (src / rel).parent.mkdir(parents=True, exist_ok=True)
                (src / rel).write_text(f"// REA {rel}")

            def fake_jadx(cmd, **kw):
                out = Path(cmd[cmd.index("--output-dir") + 1]) / "sources" / "org" / "x"
                out.mkdir(parents=True)
                (out / "Good.java").write_text("class Good { void a() {} void b() {} }")
                (out / "Worse.java").write_text("/* Method dump skipped */ /* Method dump skipped */ class Worse {}")
                (out / "Act.java").write_text("class Act { static final class AnonymousClass1 {} }")
                (out / "ComposableSingletons$HomeKt.java").write_text("class ComposableSingletons$HomeKt {}")
            with unittest.mock.patch("subprocess.run", fake_jadx):
                gap = rea_ingest._fill_gaps("jadx", tmp / "app.apk", decompiled, tmp / "sources", tmp / "fill")
            self.assertEqual(gap, {"filled": {"org.x.Good": 0, "org.x.Act.AnonymousClass1": 0, "org.x.ComposableSingletons": 0}})
            files = sorted(p.relative_to(src).as_posix() for p in src.rglob("*") if p.is_file())
            self.assertEqual(files, ["Act.java", "ComposableSingletons$HomeKt.java", "Fine.java", "Good.java", "Worse.java"],
                             "REA's incomplete files are removed, so no class is scanned twice")
            self.assertIn("AnonymousClass1", (src / "Act.java").read_text())
            self.assertEqual((src / "Worse.java").read_text(), "// REA Worse.java", "a jadx file with more gaps is not used")
            self.assertEqual((src / "Fine.java").read_text(), "// REA Fine.java", "complete REA classes are left alone")


class CancelScanTests(unittest.TestCase):
    def test_cancel_stops_the_scan_and_its_helper_programs(self):
        import threading
        from scanner import jobs
        with tempfile.TemporaryDirectory() as tmp:
            pidfile = str(Path(tmp) / "helper.pid")
            with unittest.mock.patch.dict(os.environ, {"JOBS_TEST_PIDFILE": pidfile}):
                threading.Timer(2.0, lambda: jobs.cancel("cancel-test")).start()
                started = __import__("time").monotonic()
                with self.assertRaises(jobs.ScanCancelled):
                    jobs.run("cancel-test", jobs.sleep_then, 60, True)
                self.assertLess(__import__("time").monotonic() - started, 10)
                helper = int(Path(pidfile).read_text())
            __import__("time").sleep(0.5)
            with self.assertRaises(ProcessLookupError, msg="the helper program (like jadx) is stopped too"):
                os.kill(helper, 0)
        self.assertFalse(jobs.is_running("cancel-test"))
        self.assertFalse(jobs.cancel("cancel-test"), "nothing left to cancel")

    def test_results_and_errors_come_back(self):
        from scanner import jobs
        self.assertEqual(jobs.run("ok-test", jobs.sleep_then, 0.1), "finished")
        with self.assertRaises(ValueError):
            jobs.run("err-test", int, "not a number")

    def test_cancelled_scan_gives_the_free_scan_back(self):
        import threading
        from fastapi.testclient import TestClient
        import api
        from scanner import jobs
        account = {"id": "acct_cancel", "email": "c@company.io"}
        with tempfile.TemporaryDirectory() as tmp:
            old_dir, billing.DATA_DIR = billing.DATA_DIR, Path(tmp)
            try:
                with unittest.mock.patch.object(api, "_account", lambda request: account), \
                        unittest.mock.patch.object(api.billing, "paywall_enabled", lambda: True), \
                        unittest.mock.patch.object(api, "scan_website", jobs.sleep_then):  # stands in for a long scan
                    client = TestClient(api.app)
                    threading.Timer(2.5, lambda: client.post("/scans/cancel")).start()
                    r = client.post("/scan-web", data={"url": "60", "i_am_authorized": "true"})
                    self.assertEqual(r.status_code, 409)
                    self.assertTrue(r.json()["detail"]["cancelled"])
                    self.assertEqual(limits.status("acct_cancel")["used_today"], 0, "the free scan was given back")
                    active = client.get("/scans/active").json()["active"]
                    self.assertEqual((active["running"], active["error"]), (False, "You cancelled this scan."))
            finally:
                billing.DATA_DIR = old_dir
                api._active.pop("acct_cancel", None)


class ActiveScanTests(unittest.TestCase):
    def test_second_scan_follows_the_running_one(self):
        from fastapi.testclient import TestClient
        import api
        client = TestClient(api.app)
        account = {"id": "acct_follow", "email": "f@company.io"}
        with unittest.mock.patch.object(api, "_account", lambda request: account), \
                unittest.mock.patch.object(api.billing, "paywall_enabled", lambda: True):
            api._scan_started("acct_follow", "apk", "fdroid.apk", "rea")
            try:
                r = client.post("/scan-web", data={"url": "http://127.0.0.1:8100", "i_am_authorized": "true"})
                self.assertEqual(r.status_code, 409)
                self.assertIn("Your deep scan of fdroid.apk is still running", r.json()["detail"]["message"])
                self.assertTrue(client.get("/scans/active").json()["active"]["running"])
                api._scan_finished("acct_follow", report_id="rep123")
                done = client.get("/scans/active").json()["active"]
                self.assertEqual((done["running"], done["report_id"]), (False, "rep123"))
            finally:
                api._active.pop("acct_follow", None)

    def test_signed_out_has_no_active_scan(self):
        from fastapi.testclient import TestClient
        import api
        with unittest.mock.patch.object(api, "_account", lambda request: None):
            self.assertEqual(TestClient(api.app).get("/scans/active").json(), {"active": None})


class GermanTests(unittest.TestCase):
    def test_every_rule_has_german_text(self):
        from scanner import i18n_de
        self.assertEqual([r for r in policy.RULES if r not in i18n_de.RULES], [])
        for rule_id, texts in i18n_de.RULES.items():
            with self.subTest(rule_id):
                self.assertEqual(len(texts), 3)
                self.assertTrue(all(t.strip() for t in texts))

    def test_patterns_compile_and_match_their_examples(self):
        from scanner import i18n_de
        for pattern, _ in i18n_de.PATTERNS:
            re.compile(f"^{pattern}$", re.S)
        def de(text):
            for pattern, to in i18n_de.PATTERNS:
                m = re.fullmatch(pattern, text, re.S)
                if m:
                    return re.sub(r"\$(\d)", lambda g: m.group(int(g.group(1))) or "", to)
        self.assertEqual(de("Free scans left today: 4 of 5. Scanning the same app again is free."),
                         "Heute noch 4 von 5 kostenlosen Scans. Dieselbe App erneut zu scannen ist kostenlos.")
        self.assertEqual(de("We found 12 problems in your app"), "Wir haben 12 Probleme in deiner App gefunden")
        self.assertEqual(de("Fix it for $50"), "Für $50 beheben")

    def test_browser_dictionary_is_up_to_date(self):
        from scanner import i18n_de
        with tempfile.TemporaryDirectory() as tmp:
            fresh = i18n_de.write_js(Path(tmp) / "i18n-de.js").read_text()
        self.assertEqual((ROOT / "static" / "i18n-de.js").read_text(), fresh, "run: python -m scanner.i18n_de")


class PageRouteTests(unittest.TestCase):
    def test_demo_checkout_only_for_own_accounts_on_a_public_server(self):
        import api
        from fastapi import HTTPException
        env = {"PAYMENTS_MODE": "demo", "DEMO_CHECKOUT": "own", "UNLIMITED_ACCOUNTS": "me@x.io", "ADMIN_EMAILS": "boss@x.io"}
        with unittest.mock.patch.dict(os.environ, env):
            for email, allowed in (("me@x.io", True), ("boss@x.io", True), ("stranger@x.io", False), (None, False)):
                with unittest.mock.patch.object(api, "_account", return_value={"email": email, "id": "a"} if email else None):
                    if allowed:
                        api._check_demo_checkout(None)
                    else:
                        with self.assertRaises(HTTPException) as e:
                            api._check_demo_checkout(None)
                        self.assertEqual(e.exception.status_code, 403)
        with unittest.mock.patch.dict(os.environ, {"PAYMENTS_MODE": "demo", "DEMO_CHECKOUT": ""}), \
                unittest.mock.patch.object(api, "_account", return_value={"email": "stranger@x.io", "id": "a"}):
            api._check_demo_checkout(None)  # not set: anyone may use the demo checkout (local demos)

    def test_landing_scanner_and_old_links(self):
        from fastapi.testclient import TestClient
        import api
        client = TestClient(api.app)
        landing = client.get("/").text
        self.assertIn("Building with AI is easy.", landing)
        self.assertIn('id="waitlist"', landing)
        self.assertIn('id="drop"', client.get("/app").text)
        self.assertIn("<h1>Privacy</h1>", client.get("/privacy").text)
        self.assertIn("<h1>Imprint</h1>", client.get("/imprint").text)
        old = client.get("/?report=abc123", follow_redirects=False)
        self.assertEqual((old.status_code, old.headers["location"]), (307, "/app?report=abc123"))


@unittest.skipUnless(os.environ.get("RUN_GOLDEN") and (ROOT / "samples" / "fdroid.apk").is_file(),
                     "set RUN_GOLDEN=1 (needs samples/fdroid.apk)")
class GoldenApkTest(unittest.TestCase):
    def test_fdroid_counts_and_rules(self):
        from scanner.pipeline import run_pipeline

        report = run_pipeline(ROOT / "samples" / "fdroid.apk", use_ai=False)
        self.assertEqual(report["counts"], GOLDEN_FDROID_COUNTS, json.dumps(report["counts"]))
        rules = {i["rule_id"] for group in report["issues"].values() for i in group}
        self.assertEqual(rules, GOLDEN_FDROID_RULES)
        again = run_pipeline(ROOT / "samples" / "fdroid.apk", use_ai=False)
        self.assertEqual(report["result_fingerprint"], again["result_fingerprint"])


class CatalogTests(unittest.TestCase):
    """The "What we checked" certificate: every check is planned, labelled and given a status."""

    def test_every_rule_is_planned_somewhere_and_labelled(self):
        from scanner import catalog
        planned = set()
        for target, ctx in (("android", {}), ("web", {}), ("ios", {}),
                            ("source", {"java": 1, "kotlin": 1, "web": 1, "python": 1, "manifests": 1,
                                        "ecosystems": ["npm", "PyPI"]})):
            planned |= {r for r, _ in catalog.planned_checks(target, ctx)}
        self.assertEqual(sorted(set(policy.RULES) - planned), [], "a policy rule that no scan runs")
        for name in ("android.yml", "android-kotlin.yml", "web.yml", "server.yml"):
            self.assertEqual([r for r in catalog.rule_ids(name) if r not in policy.RULES], [], f"{name} rule without policy")
        unlabelled = sorted(k for k, r in policy.RULES.items() if not r.owasp)
        self.assertEqual(unlabelled, ["dependency-license-copyleft", "handler-without-looper",
                                      "string-compared-with-equals-sign", "web-tracking-before-consent"])
        for key, rule in policy.RULES.items():
            self.assertTrue(not rule.owasp or rule.owasp in policy.OWASP_TOP10, key)
            self.assertTrue(not rule.mobile or rule.mobile in policy.MOBILE_TOP10, key)
            if key.startswith(("web-", "server-", "py-")) or key == "supabase-service-role-key":
                self.assertEqual(rule.mobile, "", f"{key}: website rules have no Mobile Top 10 category")

    def test_statuses_and_owasp_summary(self):
        from scanner import catalog
        cov = catalog.coverage("web", {"web-eval": 2}, ["http cors: timed out"], {"https": True, "local": False, "libraries": 2})
        by_rule = {c["rule_id"]: c for c in cov["checks"]}
        self.assertEqual(by_rule["web-eval"]["status"], "found")
        self.assertEqual(by_rule["web-eval"]["places"], 2)
        self.assertEqual(by_rule["web-cors-reflects-origin"]["status"], "not_checked")
        self.assertEqual(by_rule["web-cors-reflects-origin"]["reason"], "timed out")
        self.assertEqual(by_rule["web-missing-csp"]["status"], "passed")
        owasp = {r["id"]: r for r in cov["owasp_top10"]}
        self.assertEqual(owasp["A05"]["status"], "issues")
        self.assertEqual(owasp["A01"]["status"], "incomplete", "the CORS check could not run")
        self.assertEqual(owasp["A09"]["status"], "partial")
        self.assertIn("servers", owasp["A09"]["note"])
        self.assertEqual(owasp["A03"]["status"], "passed", "library versions were found and checked")
        self.assertEqual(cov["owasp_mobile"], [])
        none = catalog.coverage("web", {}, [], {"https": True, "libraries": 0})
        self.assertEqual({r["id"]: r["status"] for r in none["owasp_top10"]}["A03"], "not_covered")
        reasons = {c["rule_id"]: c.get("reason") for c in none["checks"]}
        self.assertEqual(reasons["vulnerable-dependency"], "no script on the page states its library version")
        self.assertEqual(cov["checks_run"], cov["counts"]["found"] + cov["counts"]["passed"])

    def test_local_and_plain_http_sites_skip_https_checks(self):
        from scanner import catalog
        cov = catalog.coverage("web", {}, [], {"https": False, "local": True})
        skipped = {c["rule_id"]: c["reason"] for c in cov["checks"] if c["status"] == "not_applicable"}
        self.assertEqual(skipped["web-missing-hsts"], "the site runs on your own computer")
        cov = catalog.coverage("web", {"web-no-https": 1}, [], {"https": False, "local": False})
        skipped = {c["rule_id"]: c["reason"] for c in cov["checks"] if c["status"] == "not_applicable"}
        self.assertEqual(skipped["web-missing-hsts"], "the site does not use HTTPS")
        self.assertNotIn("web-no-https", skipped)

    def test_android_certificate_has_mobile_top10_and_signature(self):
        from scanner import catalog
        cov = catalog.coverage("android", {"secret": 1}, ["signature: Java is missing"], {"apk_file": True})
        by_rule = {c["rule_id"]: c for c in cov["checks"]}
        self.assertEqual(by_rule["secret"]["mobile"], "M1")
        self.assertEqual(by_rule["apk-signature-invalid"]["status"], "not_checked")
        self.assertEqual({r["id"]: r["status"] for r in cov["owasp_mobile"]}["M1"], "issues")

    def test_source_certificate_follows_the_languages_uploaded(self):
        from scanner import catalog
        web = {r for r, _ in catalog.planned_checks("source", {"web": 1, "web_only": 1})}
        self.assertIn("web-eval", web)
        self.assertIn("web-secret", web)
        self.assertNotIn("debuggable", web)
        android = {r for r, _ in catalog.planned_checks("source", {"kotlin": 1, "manifests": 1})}
        self.assertIn("insecure-random", android)
        self.assertNotIn("string-compared-with-equals-sign", android, "that Java rule has no Kotlin version")
        self.assertIn("deep-link-not-verified", android)

    def test_free_report_and_source_preview_carry_the_certificate(self):
        from scanner.catalog import coverage
        report = json.loads((ROOT / "static" / "sample-report.json").read_text())["report"]
        report["coverage"] = coverage("android", {}, [], {})
        self.assertEqual(billing.lock_report(report)["coverage"], report["coverage"])
        preview = fixer.preview(WEB_DEMO.resolve())
        self.assertGreater(preview["checks"]["checks_run"], 10)
        self.assertEqual({c["rule_id"]: c["status"] for c in preview["checks"]["checks"]}["web-open-redirect"], "found")
        issue = next(i for i in preview["issues"] if i["rule_id"] == "web-open-redirect")
        self.assertNotIn("standard", issue, "the OWASP / CWE details come with the paid result")
        self.assertFalse(any("standard" in i for group in billing.lock_report(report)["issues"].values() for i in group))


class NewManifestCheckTests(unittest.TestCase):
    MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example">
  <uses-sdk android:minSdkVersion="{min_sdk}" android:targetSdkVersion="34"/>
  <application>
    <activity android:name=".LinkActivity" android:exported="true">
      <intent-filter{verify}>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="https" android:host="example.com"/>
      </intent-filter>
    </activity>
  </application>
</manifest>"""

    def rules(self, **kw):
        with tempfile.TemporaryDirectory() as d:
            m = Path(d) / "AndroidManifest.xml"
            m.write_text(self.MANIFEST.format(**kw))
            return {f.rule_id: f.message for f in source.manifest_findings(m, Path(d))}

    def test_unverified_app_links_and_old_min_sdk(self):
        found = self.rules(min_sdk=21, verify="")
        self.assertIn("example.com", found["deep-link-not-verified"])
        self.assertIn("21", found["old-min-sdk"])

    def test_verified_links_and_current_min_sdk_pass(self):
        found = self.rules(min_sdk=26, verify=' android:autoVerify="true"')
        self.assertNotIn("deep-link-not-verified", found)
        self.assertNotIn("old-min-sdk", found)


class NewRuleFileTests(unittest.TestCase):
    """Annotated examples for the web rules and the newer Android rules."""

    def test_web_rules(self):
        import sys
        sys.path.insert(0, str(ROOT / "tests"))
        from rule_annotations import check
        missed, wrong = check(ROOT / "rules" / "web.yml", ROOT / "tests" / "rules" / "web.js")
        self.assertEqual((missed, wrong), ([], []))

    def test_newer_java_rules(self):
        import sys
        sys.path.insert(0, str(ROOT / "tests"))
        from rule_annotations import check
        missed, wrong = check(ROOT / "rules" / "android.yml", ROOT / "tests" / "rules" / "android.java")
        self.assertEqual((missed, wrong), ([], []))


class _Site:
    """A throwaway local web server answering each path with a fixed (status, headers, body)."""

    def __init__(self, routes: dict, echo_origin: bool = False):
        import http.server
        import threading
        site = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                status, headers, body = routes.get(self.path, routes.get("*", (404, {}, b"")))
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                if echo_origin and self.headers.get("Origin"):
                    self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        site.routes = routes

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class NewWebCheckTests(unittest.TestCase):
    def run_checks(self, routes, echo_origin=False):
        from scanner.web import http_checks
        site = _Site(routes, echo_origin)
        try:
            with tempfile.TemporaryDirectory() as d:
                findings, info = http_checks(site.url, Path(d))
                return {f.rule_id: f.message for f in findings}, info
        finally:
            site.close()

    PAGE = (200, {"Content-Type": "text/html", "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'",
                  "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=()", "X-Content-Type-Options": "nosniff",
                  "X-Frame-Options": "DENY"},
            b'<html><head><script src="https://cdn.jsdelivr.net/npm/lib@1/x.js"></script>'
            b'<script src="https://cdn.jsdelivr.net/npm/lib@1/y.js" integrity="sha384-abc" crossorigin="anonymous"></script>'
            b'</head></html>')

    def test_weak_csp_cdn_without_integrity_cors_backup_and_listing(self):
        found, info = self.run_checks({
            "/": self.PAGE,
            "/backup.sql": (200, {"Content-Type": "application/octet-stream"}, b"-- MySQL dump\nCREATE TABLE users (id int);"),
            "/uploads/": (200, {"Content-Type": "text/html"}, b"<html><title>Index of /uploads</title></html>"),
        }, echo_origin=True)
        self.assertIn("'unsafe-inline'", found["web-csp-unsafe-inline"])
        self.assertIn("x.js", found["web-script-no-integrity"])
        self.assertIn("web-cors-any-origin-credentials", found)
        self.assertIn("/backup.sql", found["web-exposed-backup"])
        self.assertIn("/uploads/", found["web-directory-listing"])
        for rule in ("web-missing-csp", "web-missing-referrer-policy", "web-missing-permissions-policy"):
            self.assertNotIn(rule, found)
        self.assertEqual(info["check_errors"], [])

    def test_single_page_app_answering_every_path_is_not_a_leak(self):
        spa = (200, {"Content-Type": "text/html"}, b"<!doctype html><html><body>app</body></html>")
        found, _ = self.run_checks({"/": self.PAGE, "*": spa})
        for rule in ("web-exposed-backup", "web-exposed-env-file", "web-directory-listing", "web-cors-reflects-origin",
                     "web-cors-any-origin-credentials"):
            self.assertNotIn(rule, found)

    def test_csp_with_nonce_and_meta_csp(self):
        from scanner.web import _meta_tags, _weak_csp
        self.assertEqual(_weak_csp("script-src 'self' 'unsafe-inline' 'nonce-abc'"), "")
        self.assertEqual(_weak_csp("script-src 'self' 'unsafe-eval'"), "'unsafe-eval'")
        self.assertEqual(_weak_csp("img-src *"), "")
        html = '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'"><meta name="referrer" content="no-referrer">'
        self.assertEqual(_meta_tags(html), {"content-security-policy": "default-src 'self'", "referrer": "no-referrer"})

    def test_mixed_content_only_on_https_pages(self):
        from scanner.web import _page_checks
        html = '<script src="http://cdn.example.com/a.js"></script><link rel="stylesheet" href="http://x.example/s.css">'
        self.assertEqual([f.rule_id for f in _page_checks("https://site.example/", html, True)],
                         ["web-mixed-content", "web-mixed-content"])
        self.assertEqual(_page_checks("http://site.example/", html, False), [])


class SupplyChainParserTests(unittest.TestCase):
    """Finding every library version in lockfiles, manifests, Gradle files, APKs and page scripts (offline)."""

    def project(self, files: dict) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text)
        return root

    def test_npm_lockfile_versions_hygiene_and_workspaces(self):
        from scanner import supply_chain as sc
        root = self.project({
            "package.json": json.dumps({"name": "app", "dependencies": {"lodash": "^4.17.0", "axios": "latest",
                                                                        "ui": "1.0.0", "local-lib": "file:../lib"}},
                                       indent=2),
            "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {
                "": {"name": "app"}, "node_modules/lodash": {"version": "4.17.15"},
                "node_modules/@scope/deep": {"version": "2.0.0"}, "node_modules/a/node_modules/minimist": {"version": "0.0.8"}}},
                indent=2),
            "packages/ui/package.json": json.dumps({"name": "ui", "dependencies": {}}),
        })
        deps, findings, info = sc.project_dependencies(root)
        by_name = {d.name: d for d in deps}
        self.assertEqual(by_name["lodash"].version, "4.17.15", "exact version comes from the lockfile")
        self.assertTrue(by_name["lodash"].direct)
        self.assertFalse(by_name["minimist"].direct)
        self.assertEqual(by_name["@scope/deep"].version, "2.0.0")
        self.assertNotIn("ui", by_name, "a workspace package is local, not from the registry")
        self.assertNotIn("local-lib", by_name)
        self.assertEqual([f.rule_id for f in findings], ["dependency-unpinned"], "the lockfile is present")
        self.assertEqual(info["ecosystems"], ["npm"])

    def test_missing_lockfile_and_other_lockfile_formats(self):
        from scanner import supply_chain as sc
        root = self.project({"package.json": json.dumps({"dependencies": {"left-pad": "1.3.0"}})})
        _, findings, _ = sc.project_dependencies(root)
        self.assertEqual([f.rule_id for f in findings], ["missing-lockfile"])
        yarn_v1 = '"lodash@^4.17.0", lodash@~4.17.1:\n  version "4.17.15"\n  resolved "x"\n\nminimist@0.0.8:\n  version "0.0.8"\n'
        self.assertEqual(sc._yarn_lock(yarn_v1)["lodash"][0], "4.17.15")
        berry = '"lodash@npm:^4.17.0":\n  version: 4.17.21\n  resolution: "lodash@npm:4.17.21"\n'
        self.assertEqual(sc._yarn_lock(berry)["lodash"][0], "4.17.21")
        pnpm = "lockfileVersion: '9.0'\npackages:\n  lodash@4.17.15:\n    resolution: {integrity: x}\n  '@scope/x@1.2.3':\n    resolution: {integrity: y}\n"
        self.assertEqual({k: v[0] for k, v in sc._pnpm_lock(pnpm).items()}, {"lodash": "4.17.15", "@scope/x": "1.2.3"})
        v1 = json.dumps({"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}})
        self.assertEqual({k: v[0] for k, v in sc._package_lock(v1).items()}, {"a": "1.0.0", "b": "2.0.0"})

    def test_python_and_gradle(self):
        from scanner import supply_chain as sc
        root = self.project({
            "requirements.txt": "requests==2.19.0\nflask>=2.0  # web\nnumpy\n-e .\n",
            "poetry.lock": '[[package]]\nname = "urllib3"\nversion = "1.24.1"\n',
            "app/build.gradle": "dependencies {\n  implementation 'com.google.code.gson:gson:2.8.5'\n  implementation \"x:y:$v\"\n}\n",
            "gradle/libs.versions.toml": '[versions]\nokhttp = "3.12.0"\n[libraries]\nokhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }\n',
        })
        deps, findings, info = sc.project_dependencies(root)
        versions = {(d.ecosystem, d.name): d.version for d in deps}
        self.assertEqual(versions[("PyPI", "requests")], "2.19.0")
        self.assertIsNone(versions[("PyPI", "flask")])
        self.assertEqual(versions[("PyPI", "urllib3")], "1.24.1")
        self.assertEqual(versions[("Maven", "com.google.code.gson:gson")], "2.8.5")
        self.assertEqual(versions[("Maven", "com.squareup.okhttp3:okhttp")], "3.12.0")
        self.assertNotIn(("Maven", "x:y"), versions, "a version in a variable can't be checked")
        self.assertEqual([(f.rule_id, f.line) for f in findings], [("dependency-unpinned", 3)])
        self.assertEqual(info["ecosystems"], ["Maven", "PyPI"])

    def test_apk_version_files_and_page_banners(self):
        from scanner import supply_chain as sc
        root = self.project({
            "resources/META-INF/androidx.appcompat_appcompat.version": "1.6.1\n",
            "resources/META-INF/androidx.arch.core_core-runtime.version": "task ':core-runtime:writeVersionFile'",
            "scripts/a.js": "/*! jQuery v1.12.4 | (c) jQuery Foundation */\nvar x;",
            "scripts/b.js": "/*!\n * Bootstrap v4.3.1 (https://getbootstrap.com/)\n */",
        })
        apk = sc.apk_dependencies(root / "resources", root)
        self.assertEqual([(d.name, d.version, d.file) for d in apk],
                         [("androidx.appcompat:appcompat", "1.6.1", "resources/META-INF/androidx.appcompat_appcompat.version")])
        page = sc.bundle_libraries(sorted((root / "scripts").glob("*.js")), root)
        self.assertEqual([(d.name, d.version, d.line) for d in page], [("jquery", "1.12.4", 1), ("bootstrap", "4.3.1", 2)])


class SupplyChainOnlineTests(unittest.TestCase):
    """OSV.dev, deps.dev and the registries, answered by canned responses."""

    def setUp(self):
        from scanner import supply_chain as sc
        self.sc = sc
        sc._cache.clear()
        patcher = unittest.mock.patch.dict(os.environ, {"SUPPLY_CHAIN_CHECKS": "on"})
        patcher.start()
        self.addCleanup(patcher.stop)

    def answer(self, routes: dict):
        def fake(url, payload=None):
            for prefix, result in routes.items():
                if url.startswith(prefix):
                    return result(payload) if callable(result) else result
            return 404, None
        return unittest.mock.patch.object(self.sc, "_request", side_effect=fake)

    LODASH = {"id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"], "database_specific": {"severity": "HIGH"},
              "affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                            "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}
    LODASH_DUP = {"id": "PYSEC-0000", "aliases": ["CVE-2021-23337"], "affected": []}
    LODASH_LOW = {"id": "GHSA-low", "aliases": ["CVE-2020-0001"], "database_specific": {"severity": "LOW"},
                  "affected": [{"package": {"name": "lodash", "ecosystem": "npm"},
                                "ranges": [{"type": "SEMVER", "events": [{"introduced": "4.0.0"}, {"fixed": "4.17.19"}]}]}]}

    def test_vulnerabilities_rated_by_the_worst_advisory_with_fix_and_command(self):
        sc = self.sc
        routes = {
            sc.OSV_BATCH: lambda payload: (200, {"results": [
                {"vulns": [{"id": "GHSA-35jh-r3h4-6jhm"}, {"id": "PYSEC-0000"}, {"id": "GHSA-low"}]}, {}]}),
            "https://api.osv.dev/v1/vulns/GHSA-35jh": (200, self.LODASH),
            "https://api.osv.dev/v1/vulns/PYSEC-0000": (200, self.LODASH_DUP),
            "https://api.osv.dev/v1/vulns/GHSA-low": (200, self.LODASH_LOW),
        }
        deps = [sc.Dependency("npm", "lodash", "4.17.15", "4.17.15", "package.json", 4, True),
                sc.Dependency("npm", "left-pad", "1.3.0", "1.3.0", "package.json", 5, True),
                sc.Dependency("npm", "react", None, "^18", "package.json", 6, True)]
        with self.answer(routes):
            findings = sc.vulnerability_findings(deps)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual((f.rule_id, f.file, f.line, f.category), ("vulnerable-dependency-critical", "package.json", 4, "dependency"))
        self.assertIn("2 known vulnerabilities", f.message, "the GHSA and PYSEC entries for one CVE count once")
        self.assertIn("CVE-2021-23337", f.message)
        self.assertEqual(f.extra["fixed_in"], "4.17.21", "the highest fix needed for all advisories")
        self.assertEqual(f.extra["upgrade"], "npm install lodash@4.17.21")
        self.assertEqual(policy.rule_for(f.to_dict()).severity, "critical")

    def test_invented_brand_new_and_copyleft_packages(self):
        sc = self.sc
        recent = (__import__("datetime").datetime.now(__import__("datetime").timezone.utc)
                  - __import__("datetime").timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
        routes = {
            sc.DEPS_DEV.format("npm", "made-up-ai-package"): (404, None),
            sc.NPM_REGISTRY.format("made-up-ai-package"): (404, None),
            sc.DEPS_DEV.format("npm", "fresh-pkg"): (404, None),
            sc.NPM_REGISTRY.format("fresh-pkg"): (200, {"time": {"created": recent}}),
            sc.DEPS_DEV.format("npm", "gpl-lib") + "/versions/": (200, {"licenses": ["GPL-3.0-only"]}),
            sc.DEPS_DEV.format("npm", "gpl-lib"): (200, {"versions": [
                {"versionKey": {"version": "1.0.0"}, "publishedAt": "2015-01-01T00:00:00Z", "isDefault": True}]}),
            sc.DEPS_DEV.format("npm", "dual-lib") + "/versions/": (200, {"licenses": ["MIT OR GPL-2.0"]}),
            sc.DEPS_DEV.format("npm", "dual-lib"): (200, {"versions": [
                {"versionKey": {"version": "2.0.0"}, "publishedAt": "2016-01-01T00:00:00Z", "isDefault": True}]}),
        }
        deps = [sc.Dependency("npm", n, None, "^1", "package.json", i, True)
                for i, n in enumerate(("made-up-ai-package", "fresh-pkg", "gpl-lib", "dual-lib", "@acme/internal"), 1)]
        deps.append(sc.Dependency("npm", "transitive-only", "1.0.0", "1.0.0", "package-lock.json", 9, False))
        root = Path(tempfile.mkdtemp())
        (root / ".npmrc").write_text("@acme:registry=https://npm.acme.example/\n")
        with self.answer(routes):
            found = {f.extra["package"]: f.rule_id for f in sc.registry_findings(deps, root)}
        self.assertEqual(found, {"made-up-ai-package": "dependency-not-found", "fresh-pkg": "dependency-very-new",
                                 "gpl-lib": "dependency-license-copyleft"},
                         "a private scope, a dual licence with MIT and indirect packages are not flagged")

    def test_unreachable_database_is_reported_as_not_checked(self):
        sc = self.sc
        with self.answer({sc.OSV_BATCH: (0, None)}), self.assertRaises(sc.SupplyChainError):
            sc.vulnerability_findings([sc.Dependency("npm", "lodash", "4.17.15", "x", "package.json", 1, True)])
        with unittest.mock.patch.object(sc, "_request", return_value=(0, None)):
            scan = source.scan_source(WEB_DEMO.resolve(), gitleaks=False)
        self.assertTrue(any(e.startswith("osv:") for e in scan.errors))
        cert = fixer.checks_certificate(scan)
        statuses = {c["rule_id"]: c["status"] for c in cert["checks"]}
        self.assertEqual(statuses["vulnerable-dependency"], "not_checked")
        self.assertEqual(statuses["dependency-not-found"], "not_checked")
        self.assertEqual(statuses["missing-lockfile"], "found", "the offline checks still ran")

    def test_switched_off(self):
        sc = self.sc
        with unittest.mock.patch.dict(os.environ, {"SUPPLY_CHAIN_CHECKS": "off"}), self.assertRaises(sc.SupplyChainError):
            sc.vulnerability_findings([sc.Dependency("npm", "lodash", "4.17.15", "x", "package.json", 1, True)])

    def test_library_upgrades_are_manual_actions_with_the_command(self):
        finding = {"policy_rule": "vulnerable-dependency-critical", "category": "dependency", "severity": "critical",
                   "title": "x", "file": "package.json", "line": 4, "message": "lodash 4.17.15 has 1 known vulnerability.",
                   "extra": {"upgrade": "npm install lodash@4.17.21"}}
        groups, manual, _ = fixer.plan([finding])
        self.assertEqual(groups, [])
        self.assertIn("Run: npm install lodash@4.17.21", fixer._manual(manual[0])["action"])


class ServerCodeTests(unittest.TestCase):
    """Node and Python server code in uploads, browser-side authorization, and trackers without consent."""

    def check(self, rules, target):
        import sys
        sys.path.insert(0, str(ROOT / "tests"))
        from rule_annotations import check
        return check(ROOT / "rules" / rules, ROOT / "tests" / "rules" / target)

    def test_node_server_rules(self):
        self.assertEqual(self.check("server.yml", "server.js"), ([], []))

    def test_python_server_rules(self):
        self.assertEqual(self.check("server.yml", "server.py"), ([], []))

    def test_python_project_is_scanned_and_planned(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text('import os\n\ndef run(name):\n    os.system("rm " + name)\n')
            (root / "venv" / "lib").mkdir(parents=True)
            (root / "venv" / "lib" / "x.py").write_text('import os\nos.system("rm " + x)\n')
            scan = source.scan_source(root, gitleaks=False)
            self.assertEqual(scan.python_files, ["app.py"], "virtual environments are skipped")
            self.assertEqual([f["policy_rule"] for f in scan.findings], ["py-command-injection"])
            cert = fixer.checks_certificate(scan)
            planned = {c["rule_id"] for c in cert["checks"]}
            self.assertIn("py-sql-injection", planned)
            self.assertNotIn("server-sql-injection", planned, "the Node rules need JavaScript files")

    def test_trackers_without_consent(self):
        from scanner.web import _page_checks
        ga = '<script async src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>'
        found = [f.rule_id for f in _page_checks("https://site.example/", ga, True)]
        self.assertEqual(found, ["web-tracking-before-consent"])
        with_tool = '<script src="https://consent.cookiebot.com/uc.js"></script>' + ga
        self.assertEqual(_page_checks("https://site.example/", with_tool, True), [])
        consent_mode = "<script>gtag('consent', 'default', {ad_storage: 'denied'});</script>" + ga
        self.assertEqual(_page_checks("https://site.example/", consent_mode, True), [])


def _make_ipa(folder: Path, encrypted: bool = False) -> Path:
    """A small synthetic .ipa: binary Info.plist, a development profile, a program with a fake key in it."""
    import plistlib
    import struct
    info = {"CFBundleIdentifier": "com.example.taskpal", "CFBundleExecutable": "TaskPal",
            "CFBundleShortVersionString": "1.2", "NSCameraUsageDescription": "Scan receipts",
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True, "NSExceptionDomains": {
                "legacy.example.com": {"NSExceptionAllowsInsecureHTTPLoads": True}}}}
    profile = (b"\x30\x82junk" + plistlib.dumps({"Entitlements": {"get-task-allow": True}}, fmt=plistlib.FMT_XML)
               + b"\x00signature")
    # A 64-bit Mach-O header with one LC_ENCRYPTION_INFO_64 command (cryptid 1 when encrypted).
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 24, 0, 0)
    command = struct.pack("<IIIIII", 0x2C, 24, 0, 0, 1 if encrypted else 0, 0)
    program = header + command + b"\x00" * 64 + b"stripe_key=sk_live_51NzQ8kLp4XwT9vB2mRcY7dHs0000\x00" \
        + b"http://api.taskpal-demo.com/v1/tasks\x00"
    ipa = folder / ("enc.ipa" if encrypted else "app.ipa")
    with zipfile.ZipFile(ipa, "w") as z:
        z.writestr("Payload/TaskPal.app/Info.plist", plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
        z.writestr("Payload/TaskPal.app/embedded.mobileprovision", profile)
        z.writestr("Payload/TaskPal.app/TaskPal", program)
        z.writestr("Payload/TaskPal.app/config.json", '{"apiBase": "https://api.taskpal-demo.com"}')
        z.writestr("Payload/../evil.txt", "ignored")
    return ipa


class IosTests(unittest.TestCase):
    def test_ipa_settings_entitlements_secrets_and_report(self):
        from scanner.pipeline import run_pipeline
        with tempfile.TemporaryDirectory() as tmp:
            report = run_pipeline(_make_ipa(Path(tmp)), use_ai=False)
        rules = {i["policy_rule"] for g in report["issues"].values() for i in g}
        self.assertEqual(rules, {"ios-ats-disabled", "ios-ats-exception", "ios-debuggable", "secret"})
        self.assertEqual(report["target"], "ios")
        self.assertEqual(report["app"]["package_name"], "com.example.taskpal")
        self.assertEqual(report["app"]["permissions"], ["Camera: Scan receipts"])
        self.assertEqual(report["app"]["unencrypted_servers"], ["api.taskpal-demo.com"])
        cov = report["coverage"]
        self.assertEqual(cov["checks_run"], 4)
        self.assertTrue(cov["owasp_mobile"], "the Mobile Top 10 applies to iPhone apps")
        self.assertTrue(any("compiled" in w for w in report["warnings"]))
        self.assertIn("iPhone app", report["disclaimer"])

    def test_demo_ipa_finds_every_planted_problem(self):
        """samples/ios-demo/make_ipa.py: two leaked keys, a development build and two App Transport Security gaps."""
        import importlib.util
        from scanner.pipeline import run_pipeline
        spec = importlib.util.spec_from_file_location("make_ipa", ROOT / "samples" / "ios-demo" / "make_ipa.py")
        make_ipa = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(make_ipa)
        with tempfile.TemporaryDirectory() as tmp:
            ipa = make_ipa.build(Path(tmp) / "ios-demo.ipa")
            first, second = run_pipeline(ipa, use_ai=False), run_pipeline(ipa, use_ai=False)
        self.assertEqual(sorted(i["rule_id"] for g in first["issues"].values() for i in g),
                         ["gcp-api-key", "ios-ats-disabled", "ios-ats-exception", "ios-debuggable", "stripe-access-token"])
        self.assertEqual(first["counts"], {"critical": 3, "warning": 1, "smell": 1})
        self.assertEqual(first["result_fingerprint"], second["result_fingerprint"], "same app, same result")

    def test_encrypted_app_store_ipa_is_reported(self):
        from scanner.ios import scan_ipa
        with tempfile.TemporaryDirectory() as tmp:
            unpacked, _, scan_result = scan_ipa(_make_ipa(Path(tmp), encrypted=True))
            try:
                self.assertTrue(unpacked.provenance["encrypted"])
                self.assertTrue(any("encrypted" in w for w in unpacked.warnings))
                self.assertNotIn("secret", {f["category"] for f in scan_result["findings"]},
                                 "the encrypted program's text is not read")
            finally:
                unpacked.cleanup()

    def test_not_an_ipa(self):
        from scanner.ingest import IngestError
        from scanner.ios import scan_ipa
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "x.ipa"
            bad.write_bytes(b"not a zip")
            with self.assertRaises(IngestError):
                scan_ipa(bad)


class FlutterTests(unittest.TestCase):
    def test_keys_in_compiled_dart_code_are_found(self):
        from scanner.ingest import UnpackedApk
        from scanner.scan import run_static_scan
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            apk = d / "app.apk"
            with zipfile.ZipFile(apk, "w") as z:
                z.writestr("lib/arm64-v8a/libapp.so", b"\x7fELF\x00stripe=sk_live_51NzQ8kLp4XwT9vB2mRcY7dHs0000\x00")
            root = d / "jadx"
            (root / "sources").mkdir(parents=True)
            (root / "resources").mkdir()
            (root / "resources" / "AndroidManifest.xml").write_text(
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="x"><application/></manifest>')
            u = UnpackedApk(apk_path=apk, work_dir=d, sources_dir=root / "sources", resources_dir=root / "resources",
                            manifest_path=root / "resources" / "AndroidManifest.xml", package_name="x")
            result = run_static_scan(u, {"app_code": {"source_dirs": [str(root / "sources")]}})
        secrets = [f["file"] for f in result["findings"] if f["category"] == "secret"]
        self.assertEqual(secrets, ["flutter/libapp.so.strings.txt"])
        self.assertTrue(any("Flutter" in w for w in u.warnings))


class AttackPathTests(unittest.TestCase):
    """Fixed chain rules over the issues found, and the AI's attack stories (checked against the report)."""

    def issues(self, *rules):
        return [{"policy_rule": r, "id": f"I{n}", "title": r, "severity": "warning", "locations": []}
                for n, r in enumerate(rules, 1)]

    def test_chain_rules_are_valid_and_translated(self):
        from scanner import i18n_de
        from scanner.chains import CHAINS
        for chain in CHAINS:
            self.assertIn(chain.severity, ("critical", "warning"))
            self.assertGreaterEqual(len(chain.groups), 2, chain.key)
            for group in chain.groups:
                for rule in group:
                    self.assertIn(rule, policy.RULES, f"{chain.key}: {rule}")
            self.assertEqual(len(i18n_de.CHAINS[chain.key]), 3)

    def test_a_chain_needs_every_part(self):
        from scanner.chains import find_attack_paths
        self.assertEqual(find_attack_paths(self.issues("web-innerhtml-assignment")), [])
        paths = find_attack_paths(self.issues("web-innerhtml-assignment", "web-eval", "web-token-in-localstorage",
                                              "web-missing-csp"))
        self.assertEqual([(p["id"], p["chain"], p["based_on"]) for p in paths], [("C1", "session-theft", ["I1", "I2", "I3"])])

    def test_report_free_result_and_preview_carry_paths(self):
        from scanner.chains import find_attack_paths
        report = json.loads((ROOT / "static" / "sample-report.json").read_text())["report"]
        report["attack_paths"] = find_attack_paths(self.issues("dependency-not-found", "missing-lockfile"))
        locked = billing.lock_report(report)
        self.assertEqual(locked["attack_paths"], [{"id": "C1", "title": report["attack_paths"][0]["title"],
                                                   "severity": "critical"}])
        self.assertNotIn("risk", locked["attack_paths"][0], "how they combine is part of the paid report")
        preview = fixer.preview(WEB_DEMO.resolve())
        self.assertIn("Any website can inject content into your page", [p["title"] for p in preview["attack_paths"]])


class GitHubPullRequestTests(unittest.TestCase):
    """Opening the fixes as a pull request, against a simulated GitHub API."""
    TOKEN = "github_pat_TESTTOKEN123"

    def setUp(self):
        from scanner import github_pr
        self.gh = github_pr
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.original, self.fixed = Path(tmp.name) / "orig", Path(tmp.name) / "fixed"
        for root, text in ((self.original, "el.innerHTML = name;\n"), (self.fixed, "el.textContent = name;\n")):
            (root / "src").mkdir(parents=True)
            (root / "src" / "app.js").write_text(text)
            (root / "README.md").write_text("same\n")
        self.calls = []

    def github(self, repo_blob_sha=None, draft_ok=False, branch_taken=True, missing=False):
        sha = repo_blob_sha or self.gh.git_blob_sha((self.original / "src" / "app.js").read_bytes())
        taken = [branch_taken]

        def fake(token, method, path, payload=None):
            self.assertEqual(token, self.TOKEN)
            self.calls.append((method, path, payload))
            if method == "GET" and path == "/repos/jane/app":
                return 200, {"default_branch": "main"}
            if method == "GET" and path.startswith("/repos/jane/app/git/ref/heads/"):
                return 200, {"object": {"sha": "base123"}}
            if method == "GET" and path.startswith("/repos/jane/app/contents/"):
                return (404, {}) if missing else (200, {"sha": sha})
            if method == "GET" and path == "/repos/jane/app/git/commits/base123":
                return 200, {"tree": {"sha": "tree0"}}
            if method == "POST" and path.endswith("/git/trees"):
                return 201, {"sha": "tree1"}
            if method == "POST" and path.endswith("/git/commits"):
                return 201, {"sha": "commit1"}
            if method == "POST" and path.endswith("/git/refs"):
                if taken[0]:
                    taken[0] = False
                    return 422, {"message": "Reference already exists"}
                return 201, {}
            if method == "POST" and path.endswith("/pulls"):
                if payload.get("draft") and not draft_ok:
                    return 422, {"message": "Validation Failed", "errors": [{"message": "Draft pull requests are not supported"}]}
                return 201, {"html_url": "https://github.com/jane/app/pull/7", "number": 7}
            return 500, {}
        return unittest.mock.patch.object(self.gh, "_call", side_effect=fake)

    def open(self, **kw):
        args = dict(token=self.TOKEN, repo="https://github.com/jane/app.git", base="", folder="",
                    original_root=self.original, fixed_root=self.fixed, title="Fix 1 issue", body="Body",
                    commit_message="Fix", branch="vibeguard/fixes-abc")
        return self.gh.open_pull_request(**(args | kw))

    def test_one_commit_new_branch_and_pull_request(self):
        with self.github():
            pr = self.open()
        self.assertEqual(pr, {"url": "https://github.com/jane/app/pull/7", "number": 7,
                              "branch": "vibeguard/fixes-abc-2", "files": 1, "draft": False})
        tree = next(p for m, path, p in self.calls if path.endswith("/git/trees"))
        self.assertEqual(tree, {"base_tree": "tree0", "tree": [{"path": "src/app.js", "mode": "100644", "type": "blob",
                                                               "content": "el.textContent = name;\n"}]})
        commit = next(p for m, path, p in self.calls if path.endswith("/git/commits") and m == "POST")
        self.assertEqual(commit["parents"], ["base123"])
        pulls = [p for m, path, p in self.calls if path.endswith("/pulls")]
        self.assertEqual([p.get("draft") for p in pulls], [True, None], "draft first, then a normal PR")
        self.assertEqual(pulls[-1]["base"], "main")

    def test_repository_that_moved_on_is_not_overwritten(self):
        with self.github(repo_blob_sha="0" * 40), self.assertRaises(self.gh.GitHubError) as e:
            self.open()
        self.assertEqual(e.exception.status, 409)
        self.assertIn("different from your upload", str(e.exception))
        self.assertFalse([c for c in self.calls if c[0] == "POST"], "nothing is written")

    def test_files_not_in_repository_and_folder(self):
        with self.github(missing=True), self.assertRaises(self.gh.GitHubError) as e:
            self.open()
        self.assertIn("Set the folder", str(e.exception))
        with self.github():
            self.open(folder="apps/web")
        paths = [path for m, path, p in self.calls if "/contents/" in path]
        self.assertTrue(paths[-1].startswith("/repos/jane/app/contents/apps/web/src/app.js"))

    def test_bad_input_and_the_token_never_appears_in_messages(self):
        for kw, text in ((dict(repo="not a repo"), "owner/name"), (dict(token="has spaces in it"), "Paste a GitHub token"),
                         (dict(folder="../etc"), "inside the repository")):
            with self.assertRaises(self.gh.GitHubError) as e:
                self.open(**kw)
            self.assertIn(text, str(e.exception))
        with unittest.mock.patch.object(self.gh, "_call", return_value=(401, {"message": "Bad credentials"})), \
                self.assertRaises(self.gh.GitHubError) as e:
            self.open()
        self.assertEqual(e.exception.status, 401)
        self.assertNotIn(self.TOKEN, str(e.exception))

    def test_git_blob_hash_matches_git(self):
        self.assertEqual(self.gh.git_blob_sha(b"hello\n"), "ce013625030ba8dba906f756967f9e9ca394464a")


class GitHubPullRequestEndpointTests(TempDataDir):
    def test_only_the_owner_of_a_finished_paid_fix_can_open_it(self):
        from fastapi.testclient import TestClient
        import api
        from scanner import github_pr
        job = billing.DATA_DIR / "job"
        (job / "fixed").mkdir(parents=True)
        (job / "source").mkdir()
        report_id = billing.save_scan({"source_root": str(job / "source"), "job_dir": str(job)},
                                      {"target": "source", "locked": True}, "acct_owner", kind="source")
        client = TestClient(api.app)
        form = {"repo": "jane/app", "token": "github_pat_X"}
        owner, stranger = {"id": "acct_owner", "email": "o@company.io"}, {"id": "acct_other", "email": "x@company.io"}
        with unittest.mock.patch.object(api, "_account", lambda request: owner):
            self.assertEqual(client.post(f"/reports/{report_id}/github-pr", data=form).status_code, 404, "not paid yet")
        record = billing.load_scan(report_id)
        record.update(paid=True, full_report={"fixes": [{"status": "fixed", "title": "XSS", "file": "app.js"}]})
        billing._write("reports", report_id, record)
        with unittest.mock.patch.object(api, "_account", lambda request: stranger):
            self.assertEqual(client.post(f"/reports/{report_id}/github-pr", data=form).status_code, 404)
        pr = {"url": "https://github.com/jane/app/pull/7", "number": 7, "branch": "vibeguard/fixes-x", "files": 1,
              "draft": True}
        with unittest.mock.patch.object(api, "_account", lambda request: owner), \
                unittest.mock.patch.object(github_pr, "open_pull_request", return_value=pr) as opened:
            r = client.post(f"/reports/{report_id}/github-pr", data=form)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["url"], pr["url"])
        self.assertEqual(opened.call_args[0][0], "github_pat_X")
        saved = billing.load_scan(report_id)["github_pr"]
        self.assertEqual(saved["url"], pr["url"])
        self.assertNotIn("github_pat_X", json.dumps(billing.load_scan(report_id)), "the token is never stored")


class WaitlistAndPriceTests(TempDataDir):
    def test_waitlist_saves_checks_and_limits(self):
        from fastapi.testclient import TestClient
        import api
        client = TestClient(api.app)
        ok = client.post("/waitlist", data={"name": "Jane", "email": "jane@company.io", "package": "fix", "link": "https://x.io"})
        self.assertEqual(ok.json(), {"ok": True})
        saved = [json.loads(p.read_text()) for p in (billing.DATA_DIR / "waitlist").glob("*.json")]
        self.assertEqual([(e["name"], e["email"], e["package"]) for e in saved], [("Jane", "jane@company.io", "fix")])
        self.assertEqual(client.post("/waitlist", data={"name": "J", "email": "not-an-email"}).status_code, 400)
        self.assertEqual(client.post("/waitlist", data={"name": "J", "email": "j@x.io", "package": "gold"}).status_code, 400)
        for _ in range(4):
            client.post("/waitlist", data={"name": "J", "email": "j@x.io"})
        self.assertEqual(client.post("/waitlist", data={"name": "J", "email": "j@x.io"}).status_code, 429, "5 a day per network")

    def test_plan_prices_and_android_audit_price(self):
        plans = {p["id"]: p for p in billing.public_plans()}
        self.assertEqual({k: (p["name"], p["price_cents"]) for k, p in plans.items()},
                         {"report": ("Quick-Scan & Report", 2900), "fix": ("Secure & Auto-Fix", 9900),
                          "improve": ("Deep Architecture Audit", 19900)})
        self.assertEqual(plans["improve"]["price_android_cents"], 24900)
        web = {"free_report": {"coverage": {"java_files": 0, "kotlin_files": 0, "manifests": [], "web_files": 3}}}
        android = {"free_report": {"coverage": {"java_files": 2, "kotlin_files": 0, "manifests": [], "web_files": 0}}}
        self.assertEqual(billing.price_for("improve", web), 19900)
        self.assertEqual(billing.price_for("improve", android), 24900)
        self.assertEqual(billing.price_for("fix", android), 9900)
        report_id = billing.save_scan({}, {"target": "source", "locked": True, "counts": {}, "result_fingerprint": "x",
                                           "scan": {"apk_name": "app"}, "coverage": android["free_report"]["coverage"]},
                                      "acct", kind="source")
        order = billing.create_checkout(report_id, "improve")
        self.assertEqual(json.loads((billing.DATA_DIR / "orders" / f"{order['order_id']}.json").read_text())["price_cents"], 24900)


class LandingSiteTests(TempDataDir):
    def test_site_config_for_the_app_server(self):
        from fastapi.testclient import TestClient
        import api
        client = TestClient(api.app)
        env = {"SUPABASE_URL": "https://p.supabase.co", "SUPABASE_ANON_KEY": "anon-key", "CONTACT_EMAIL": "hi@team.io"}
        with unittest.mock.patch.dict(os.environ, env):
            text = client.get("/site-config.js").text
        config = json.loads(text[text.index("{"):text.rindex("}") + 1])
        self.assertEqual(config, {"appUrl": "", "contactEmail": "hi@team.io", "supabaseUrl": "https://p.supabase.co",
                                  "supabaseAnonKey": "anon-key"})
        with unittest.mock.patch.dict(os.environ, {**env, "WAITLIST_STORE": "files"}):
            text = client.get("/site-config.js").text
        self.assertNotIn("supabaseUrl", text, "the server's own files are used instead")
        self.assertIn('src="/static/landing.js"', client.get("/").text)

    def test_admin_waitlist_is_admins_only(self):
        from fastapi.testclient import TestClient
        import api
        client = TestClient(api.app)
        client.post("/waitlist", data={"name": "Jane", "email": "jane@company.io", "package": "fix"})
        admin, other = {"id": "a1", "email": "boss@company.io"}, {"id": "a2", "email": "x@company.io"}
        with unittest.mock.patch.dict(os.environ, {"ADMIN_EMAILS": "Boss@Company.io"}):
            with unittest.mock.patch.object(api, "_account", lambda request: other):
                self.assertEqual(client.get("/admin/waitlist.json").status_code, 403)
            with unittest.mock.patch.object(api, "_account", lambda request: None):
                self.assertEqual(client.get("/admin/waitlist.json").status_code, 403)
            with unittest.mock.patch.object(api, "_account", lambda request: admin):
                entries = client.get("/admin/waitlist.json").json()["entries"]
                self.assertEqual([(e["name"], e["email"], e["package"]) for e in entries], [("Jane", "jane@company.io", "fix")])
                self.assertEqual(client.post("/admin/waitlist/../../etc/delete").status_code, 404)
                self.assertEqual(client.post(f"/admin/waitlist/{entries[0]['id']}/delete").json(), {"ok": True})
                self.assertEqual(client.get("/admin/waitlist.json").json()["entries"], [])
        self.assertEqual(client.get("/admin/waitlist").status_code, 200)
        with unittest.mock.patch.dict(os.environ, {"UNLIMITED_ACCOUNTS": "boss@company.io", "ADMIN_EMAILS": ""}), \
                unittest.mock.patch.object(api, "_account", lambda request: admin):
            self.assertEqual(client.get("/admin/waitlist.json").status_code, 403, "unlimited scans never make an admin")

    def test_vercel_build_publishes_only_public_settings(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("make_vercel_site", ROOT / "deploy" / "make_vercel_site.py")
        site = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(site)
        with tempfile.TemporaryDirectory() as tmp:
            env = Path(tmp) / ".env"
            env.write_text("OPENROUTER_API_KEY=sk-or-v1-SECRET\nSUPABASE_URL=https://p.supabase.co\n"
                           "SUPABASE_ANON_KEY=anon-key\nUNLIMITED_ACCOUNTS=me@x.io\n")
            out = site.build(env, Path(tmp) / "site")
            files = {p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file()}
            everything = "".join(p.read_text(errors="ignore") for p in out.rglob("*") if p.is_file())
            vercel = json.loads((out / "vercel.json").read_text())
            example = (out / "example.html").read_text()
        self.assertEqual(files, {"index.html", "privacy.html", "imprint.html", "site-config.js", "vercel.json",
                                 "static/landing.js", "static/landing.css", "static/mark.png", "static/i18n.js",
                                 "static/i18n-de.js", "static/logo.svg",
                                 # /example: the example report, without a server behind it
                                 "example.html", "example-config.js", "static/app.js", "static/sample-report.json",
                                 "static/sample-report.de.json"})
        self.assertNotIn("<script>", example, "the CSP allows no inline scripts")
        self.assertIn('<script src="/example-config.js"></script>\n<script src="/static/app.js"></script>', example)
        self.assertNotIn("sk-or-v1-SECRET", everything)
        self.assertNotIn("me@x.io", everything)
        self.assertIn('"appUrl": null', everything, "no app online yet: the buttons open the waitlist")
        headers = {h["key"]: h["value"] for h in vercel["headers"][0]["headers"]}
        self.assertIn("script-src 'self'", headers["Content-Security-Policy"])
        self.assertNotIn("unsafe-inline' https://fonts", headers["Content-Security-Policy"].split("script-src")[1].split(";")[0])
        self.assertIn("connect-src 'self' https://p.supabase.co", headers["Content-Security-Policy"])
        for name in ("Strict-Transport-Security", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy",
                     "Permissions-Policy"):
            self.assertIn(name, headers)


if __name__ == "__main__":
    unittest.main()
