"""Every check VibeGuard runs, and the "What we checked" certificate each report carries.

For each kind of scan this lists which policy rules apply and which scanner runs them. After a scan,
coverage() marks every check as found (an issue was reported), passed (the scanner ran and found nothing),
not_checked (the scanner failed, with the reason) or not_applicable (with the reason), and summarises the
result per OWASP Top 10:2025 category (and Mobile Top 10:2024 for apps). So a report can say exactly what was
covered, which is what VibeGuard guarantees, instead of promising that an app is safe.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

from scanner.policy import MOBILE_TOP10, OWASP_TOP10, RULES

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"

ENGINES = {
    "semgrep": "Code rules (Semgrep)",
    "gitleaks": "Secret scan (Gitleaks)",
    "manifest": "App settings check",
    "signature": "Signature check (apksig)",
    "http": "Server response check",
    "http exposed-files": "Exposed files check",
    "http page": "Page resources check",
    "http cors": "Cross-site access check",
    "http certificate": "Certificate check",
    "capture": "Page capture",
    "osv": "Known-vulnerability check (OSV.dev)",
    "registry": "Package registry check (deps.dev)",
    "dependencies": "Dependency file check",
    "ipa": "iPhone app settings check",
}

MANIFEST_RULES = ("debuggable", "allow-backup", "cleartext-traffic", "old-target-sdk", "old-min-sdk", "nsc-cleartext",
                  "nsc-user-certs", "exported-service", "exported-receiver", "exported-provider", "deep-link-not-verified")
SIGNATURE_RULES = ("apk-signature-invalid", "apk-signature-v1-only", "apk-debug-certificate", "apk-weak-signing-key")
HTTP_RULES = ("web-no-https", "web-no-https-redirect", "web-missing-hsts", "web-missing-csp", "web-csp-unsafe-inline",
              "web-missing-frame-protection", "web-missing-nosniff", "web-missing-referrer-policy",
              "web-missing-permissions-policy", "web-cookie-insecure", "web-server-version-disclosure")
EXPOSED_RULES = ("web-exposed-env-file", "web-exposed-git", "web-exposed-backup", "web-directory-listing")
PAGE_RULES = ("web-mixed-content", "web-script-no-integrity", "web-tracking-before-consent")
CORS_RULES = ("web-cors-any-origin-credentials", "web-cors-reflects-origin")
VULNERABILITY_RULES = ("vulnerable-dependency-critical", "vulnerable-dependency", "vulnerable-dependency-low")
REGISTRY_RULES = ("dependency-not-found", "dependency-very-new", "dependency-license-copyleft")
HTTPS_ONLY = ("web-no-https", "web-no-https-redirect", "web-missing-hsts", "web-cert-expiring", "web-mixed-content")

# What no automated scan of code or responses can fully judge, per OWASP category. Shown on every certificate.
PARTIAL = {
    "A06": "Insecure design (missing business rules, abuse cases, limits) needs a person who knows what the app "
           "should do. VibeGuard flags the signs it can see in code, not the design itself.",
    "A09": "Whether attacks are logged and someone is alerted happens on your servers, which a scan of the app "
           "or website cannot see. VibeGuard checks that secrets are not written to logs.",
}
NO_LIBRARIES = {
    "android": "the app lists no library versions",
    "web": "no script on the page states its library version",
    "source": "no dependency files (package.json, requirements.txt, build.gradle) in the upload",
}
LIMITS = [
    "Server code that was not uploaded, and your database's own access rules, are not part of this scan.",
    "Business logic (for example whether one user can see another user's orders) needs a person to review.",
    "A check that passed means the rule found nothing in the code or responses it could see; it is not a "
    "promise that the problem can never occur.",
]


IOS_LIMIT = ("iPhone apps are compiled: VibeGuard checks the app's settings, permissions, keys and servers, not "
             "its Swift or Objective-C code.")
WEB_LIBRARY_LIMIT = ("On a website, only libraries that state their version in the shipped code can be checked for "
                     "known vulnerabilities; upload your project on the Fix my code tab to check all of them.")


@lru_cache(maxsize=None)
def rule_ids(rules_file: str) -> tuple[str, ...]:
    """The rule ids in one of the Semgrep rule files under rules/."""
    text = (RULES_DIR / rules_file).read_text()
    return tuple(dict.fromkeys(re.findall(r"(?m)^\s*- id:\s*([\w-]+)", text)))


def planned_checks(target: str, context: dict | None = None) -> list[tuple[str, str]]:
    """(policy rule, engine) for every check a scan of this kind runs.

    target is android (an APK), web (a live website) or source (an uploaded project; context says which
    kinds of files it has: java, kotlin, web, manifests).
    """
    context = context or {}
    checks: list[tuple[str, str]] = []
    if target == "android":
        checks += [(r, "semgrep") for r in rule_ids("android.yml")]
        checks += [("secret", "gitleaks")] + [(r, "manifest") for r in MANIFEST_RULES]
        checks += [(r, "signature") for r in SIGNATURE_RULES] + [(r, "osv") for r in VULNERABILITY_RULES]
    elif target == "ios":
        checks += [("secret", "gitleaks"), ("ios-ats-disabled", "ipa"), ("ios-ats-exception", "ipa"),
                   ("ios-debuggable", "ipa")]
    elif target == "web":
        checks += [(r, "semgrep") for r in rule_ids("web.yml")]
        checks += [("web-secret", "gitleaks"), ("supabase-service-role-key", "gitleaks")]
        checks += [(r, "http") for r in HTTP_RULES] + [(r, "http exposed-files") for r in EXPOSED_RULES]
        checks += [(r, "http page") for r in PAGE_RULES] + [(r, "http cors") for r in CORS_RULES]
        checks += [("web-cert-expiring", "http certificate"), ("web-source-map-exposed", "capture")]
        checks += [(r, "osv") for r in VULNERABILITY_RULES]
    elif target == "source":
        code: dict[str, None] = {}
        for kind, rules_file in (("java", "android.yml"), ("kotlin", "android-kotlin.yml"), ("web", "web.yml")):
            if context.get(kind):
                code.update(dict.fromkeys(rule_ids(rules_file)))
        # Server rules: the Node ones apply to JavaScript/TypeScript, the py- ones to Python files.
        code.update(dict.fromkeys(r for r in rule_ids("server.yml")
                                  if (context.get("python") if r.startswith("py-") else context.get("web"))))
        checks += [(r, "semgrep") for r in code if r in RULES]
        checks += [("web-secret" if context.get("web_only") else "secret", "gitleaks")]
        if context.get("web"):
            checks += [("supabase-service-role-key", "gitleaks")]
        if context.get("manifests"):
            checks += [(r, "manifest") for r in MANIFEST_RULES]
        checks += [(r, "osv") for r in VULNERABILITY_RULES]
        ecosystems = context.get("ecosystems") or []
        if "npm" in ecosystems or "PyPI" in ecosystems:
            checks += [(r, "registry") for r in REGISTRY_RULES] + [("dependency-unpinned", "dependencies")]
        if "npm" in ecosystems:
            checks += [("missing-lockfile", "dependencies")]
    seen: set[str] = set()
    return [(r, e) for r, e in checks if r in RULES and not (r in seen or seen.add(r))]


def coverage(target: str, found: dict[str, int], errors: list[str], context: dict | None = None) -> dict:
    """The certificate: every planned check with its status, and a summary per OWASP Top 10 category.

    found maps policy rules to how many places were reported; errors are the scan's tool errors
    ("semgrep: ...", "http cors: ...").
    """
    context = context or {}
    failed = {}
    for e in errors:
        engine, _, reason = e.partition(":")
        failed.setdefault(engine.strip(), reason.strip())
    plain_http = target == "web" and not context.get("https", True)

    checks = []
    for key, engine in planned_checks(target, context):
        rule = RULES[key]
        row = {"rule_id": key, "title": rule.title, "severity": rule.severity, "owasp": rule.owasp,
               "mobile": rule.mobile if target != "web" else "", "engine": ENGINES[engine]}
        if found.get(key):
            row.update(status="found", places=found[key])
        elif engine in failed:
            row.update(status="not_checked", reason=failed[engine] or "the check could not run")
        elif engine == "signature" and not context.get("apk_file", True):
            row.update(status="not_applicable", reason="no .apk file was scanned")
        elif engine == "osv" and not context.get("libraries", 1):
            row.update(status="not_applicable", reason=NO_LIBRARIES[target])
        elif target == "web" and context.get("local") and key in HTTPS_ONLY:
            row.update(status="not_applicable", reason="the site runs on your own computer")
        elif plain_http and key in HTTPS_ONLY and key != "web-no-https":
            row.update(status="not_applicable", reason="the site does not use HTTPS")
        else:
            row["status"] = "passed"
        checks.append(row)
    # Found issues that are not in the plan (for example a rule from SEMGREP_EXTRA_CONFIGS) still count.
    planned = {c["rule_id"] for c in checks}
    for key, n in sorted(found.items()):
        if key not in planned and n:
            rule = RULES.get(key)
            checks.append({"rule_id": key, "title": rule.title if rule else key, "severity": rule.severity if rule else "",
                           "owasp": rule.owasp if rule else "", "mobile": rule.mobile if rule and target != "web" else "",
                           "engine": "", "status": "found", "places": n})

    counts = {s: sum(1 for c in checks if c["status"] == s) for s in ("found", "passed", "not_checked", "not_applicable")}
    return {
        "checks_run": counts["found"] + counts["passed"],
        "counts": counts,
        "checks": checks,
        "owasp_top10": _summary(checks, OWASP_TOP10, "owasp", "2025"),
        "owasp_mobile": _summary(checks, MOBILE_TOP10, "mobile", "2024") if target != "web" else [],
        "limits": LIMITS + ([WEB_LIBRARY_LIMIT] if target == "web" else []) + ([IOS_LIMIT] if target == "ios" else []),
    }


def _summary(checks: list[dict], categories: dict[str, str], field: str, year: str) -> list[dict]:
    rows = []
    for cid, name in categories.items():
        mine = [c for c in checks if c[field] == cid and c["status"] != "not_applicable"]
        found = [c for c in mine if c["status"] == "found"]
        if found:
            status = "issues"
        elif not mine:
            status = "not_covered"
        elif any(c["status"] == "not_checked" for c in mine):
            status = "incomplete"
        elif cid in PARTIAL:
            status = "partial"
        else:
            status = "passed"
        row = {"id": cid, "name": name, "label": f"{cid}:{year} {name}", "status": status, "checks": len(mine),
               "issues": len(found)}
        if cid in PARTIAL and field == "owasp":
            row["note"] = PARTIAL[cid]
        rows.append(row)
    return rows
