"""Attack paths: issues that are more dangerous together than on their own.

Each chain is a fixed rule over the policy rules a scan found: every group must have at least one finding. A chain
does not add issues or change counts, severities or the result fingerprint (it is decided by the issues, which the
fingerprint already covers); it tells the reader which combination makes the real damage possible and what to fix
first.
"""

from __future__ import annotations

from dataclasses import dataclass

XSS = ("web-innerhtml-assignment", "web-document-write", "web-dangerously-set-inner-html", "web-eval")
WEB_SECRETS = ("web-secret", "supabase-service-role-key", "web-ai-key-in-browser")
WEAK_TRANSPORT = ("web-no-https", "web-insecure-http-request", "web-mixed-content", "ios-ats-disabled",
                  "cleartext-traffic", "nsc-cleartext", "trust-all-certificates", "hostname-verifier-allow-all",
                  "webview-ignores-ssl-errors")
SESSIONS = ("web-token-in-localstorage", "web-cookie-insecure")


@dataclass(frozen=True)
class Chain:
    key: str
    severity: str  # critical | warning
    title: str
    risk: str
    fix_order: str
    groups: tuple[tuple[str, ...], ...]  # every group needs at least one finding


CHAINS = (
    Chain("session-theft", "critical", "Injected scripts could steal your users' logins",
          "The page inserts outside text as HTML or runs it as code, and login tokens sit where any script can read "
          "them. One injected script is enough to copy every visitor's session.",
          "First stop inserting outside text as HTML or code, then move login tokens into HttpOnly cookies.",
          (XSS, ("web-token-in-localstorage",))),
    Chain("message-injection", "critical", "Any website can inject content into your page",
          "The page accepts messages from any website and puts their content into the page as HTML, so a site that "
          "opens or embeds yours can run its own script inside it.",
          "First check event.origin in the message handler, then use textContent instead of innerHTML.",
          (("web-postmessage-no-origin-check",), XSS)),
    Chain("admin-takeover", "critical", "Anyone could give themselves admin access",
          "The browser decides who is an admin, and the server side does not protect itself either (a public admin "
          "key or login tokens that are not verified). Together, nothing stops a visitor from acting as an admin.",
          "First rotate the leaked admin key or verify login tokens properly, then move admin checks to the server.",
          (("web-client-side-authorization",), ("supabase-service-role-key", "server-jwt-weak-verify"))),
    Chain("cross-site-reading", "critical", "Other websites can read your logged-in users' data",
          "The server lets any website make requests with the visitor's cookies and read the answers, and the cookies "
          "lack the protections that would block this.",
          "First limit CORS to your own domains, then add SameSite, Secure and HttpOnly to your cookies.",
          (("web-cors-any-origin-credentials", "server-cors-any-origin-credentials"), ("web-cookie-insecure",))),
    Chain("intercepted-logins", "critical", "Logins can be read on public Wi-Fi",
          "Data travels without proper encryption, and login tokens or cookies travel with it, so anyone on the same "
          "network can copy them and log in as your users.",
          "First switch every connection to https://, then add Secure and HttpOnly to session cookies.",
          (WEAK_TRANSPORT, SESSIONS)),
    Chain("code-and-keys", "critical", "Attackers can get your code and the keys to use with it",
          "Your original source code (or its history) can be downloaded, and secret keys are in the code it ships, "
          "so finding more secrets and weak spots takes minutes.",
          "First rotate the leaked keys, then stop publishing source maps and block the .git folder.",
          (("web-source-map-exposed", "web-exposed-git"), WEB_SECRETS)),
    Chain("malicious-install", "critical", "Installing your project could run an attacker's package",
          "A dependency name does not exist in the registry and there is no lockfile, so the first time someone "
          "registers that name, every fresh install of your project downloads their code.",
          "First remove or correct the made-up package, then commit a lockfile.",
          (("dependency-not-found",), ("missing-lockfile",))),
    Chain("tampered-files", "critical", "A swapped file could overwrite the app's own files",
          "Files can be replaced before the app reads them (connections that can be intercepted, or shared phone "
          "storage other apps can write to), and the app unpacks zip files without checking where each file goes, "
          "so a swapped download can write over the app's own code and data.",
          "First check that every zip entry stays inside the target folder, then use https:// and private storage "
          "for downloads.",
          (WEAK_TRANSPORT + ("external-storage",), ("zip-path-traversal",))),
    Chain("guided-injection", "warning", "Database attacks get help from your error pages",
          "Queries are built from user input, and errors or debug pages show details, which helps an attacker shape "
          "a working attack quickly.",
          "First use query parameters, then turn off debug mode and detailed error responses.",
          (("server-sql-injection", "py-sql-injection", "sql-string-concatenation"),
           ("server-error-details-exposed", "py-debug-mode", "debuggable"))),
    Chain("webview-bridge", "warning", "Links from other apps could reach code exposed to web pages",
          "Another app can open part of this app (an exported component or an unverified link), and the app's web "
          "views let pages call into its code or read its files.",
          "First restrict what web pages can call (remove the JavaScript interface or file access), then verify app "
          "links and unexport components that don't need to be public.",
          (("deep-link-not-verified", "exported-service", "exported-receiver", "exported-provider"),
           ("webview-javascript-interface", "webview-file-access"))),
)


def find_attack_paths(issues: list[dict]) -> list[dict]:
    """The chains whose every group is present among the issues (each issue has policy_rule and id)."""
    by_rule: dict[str, list[str]] = {}
    for issue in issues:
        by_rule.setdefault(issue["policy_rule"], []).append(issue["id"])
    paths = []
    for chain in CHAINS:
        if all(any(r in by_rule for r in group) for group in chain.groups):
            based_on = sorted({i for group in chain.groups for r in group for i in by_rule.get(r, [])},
                              key=lambda x: int(x[1:]) if x[1:].isdigit() else 0)
            paths.append({"chain": chain.key, "severity": chain.severity, "title": chain.title, "risk": chain.risk,
                          "fix_order": chain.fix_order, "based_on": based_on})
    paths.sort(key=lambda p: (p["severity"] != "critical", p["chain"]))
    for n, p in enumerate(paths, 1):
        p["id"] = f"C{n}"
    return paths
