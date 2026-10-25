"""Severity policy: the single, reviewed source of truth for how serious each finding is.

Severity is decided here, by rule, never by the AI - so the same app always gets the same counts.
Each rule is mapped to a control in OWASP MASVS v2 (mobile apps) or OWASP ASVS 4.0 (websites), to a
category of the OWASP Top 10:2025 (and, for app rules, the OWASP Mobile Top 10:2024), and to a CWE id
(the industry catalogue of weakness types). It carries a fixed plain-English title, risk and fix that are
used when the AI is off and as the reference the AI must stay consistent with.

Changing anything here changes reports: bump POLICY_VERSION so old and new reports can be told apart.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

POLICY_VERSION = "1.4.0"

FRAMEWORKS = {"MASVS": "OWASP MASVS v2", "ASVS": "OWASP ASVS 4.0", "SCVS": "OWASP SCVS 1.0"}

OWASP_TOP10 = {  # OWASP Top 10:2025
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A03": "Software Supply Chain Failures",
    "A04": "Cryptographic Failures",
    "A05": "Injection",
    "A06": "Insecure Design",
    "A07": "Authentication Failures",
    "A08": "Software or Data Integrity Failures",
    "A09": "Security Logging and Alerting Failures",
    "A10": "Mishandling of Exceptional Conditions",
}
MOBILE_TOP10 = {  # OWASP Mobile Top 10:2024
    "M1": "Improper Credential Usage",
    "M2": "Inadequate Supply Chain Security",
    "M3": "Insecure Authentication/Authorization",
    "M4": "Insufficient Input/Output Validation",
    "M5": "Insecure Communication",
    "M6": "Inadequate Privacy Controls",
    "M7": "Insufficient Binary Protections",
    "M8": "Security Misconfiguration",
    "M9": "Insecure Data Storage",
    "M10": "Insufficient Cryptography",
}

# Control groups, in words a non-expert can follow.
CONTROLS = {
    "MASVS-STORAGE": "Storing data safely on the phone",
    "MASVS-CRYPTO": "Encryption and keys",
    "MASVS-AUTH": "Logins and sessions",
    "MASVS-NETWORK": "Safe network connections",
    "MASVS-PLATFORM": "Safe use of Android features",
    "MASVS-CODE": "Code quality and safe input handling",
    "MASVS-RESILIENCE": "Resistance to tampering",
    "MASVS-PRIVACY": "User privacy",
    "ASVS-V3": "Sessions and cookies",
    "ASVS-V4": "Access control",
    "ASVS-V5": "Handling untrusted input",
    "ASVS-V6": "Secrets and encryption",
    "ASVS-V7": "Errors and logging",
    "ASVS-V8": "Protecting data in the browser",
    "ASVS-V9": "Encrypted connections",
    "ASVS-V14": "Server configuration",
    "SCVS-V4": "Package management",
    "SCVS-V5": "Checking the libraries you use",
}


@dataclass(frozen=True)
class Rule:
    severity: str  # critical | warning | smell
    control: str  # e.g. MASVS-NETWORK or ASVS-V9
    cwe: str
    title: str
    risk: str
    fix: str
    owasp: str = ""  # OWASP Top 10:2025 id, e.g. A04 ("" for pure code quality)
    mobile: str = ""  # OWASP Mobile Top 10:2024 id for app rules, e.g. M5


RULES: dict[str, Rule] = {
    # ---------------------------------------------------------------- network
    "trust-all-certificates": Rule(
        "critical", "MASVS-NETWORK", "CWE-295", "The app accepts fake security certificates",
        "The app trusts any server certificate, so someone on the same Wi-Fi can pretend to be your "
        "server and read or change everything the app sends, including passwords.",
        "Remove the custom `TrustManager` that accepts every certificate and use the system default; "
        "for a self-signed server, use a network security config with that certificate pinned."),
    "hostname-verifier-allow-all": Rule(
        "critical", "MASVS-NETWORK", "CWE-297", "The app doesn't check which server it is talking to",
        "The app accepts a secure connection to any website name, so an attacker with any valid "
        "certificate can intercept its traffic.",
        "Delete the custom `HostnameVerifier` that always returns true and use the default one."),
    "webview-ignores-ssl-errors": Rule(
        "critical", "MASVS-NETWORK", "CWE-295", "Built-in web pages ignore security warnings",
        "When a page shown inside the app has a broken or fake certificate, the app loads it anyway, "
        "so the page and anything typed into it can be intercepted.",
        "In `onReceivedSslError`, call `handler.cancel()` instead of `handler.proceed()`."),
    "weak-tls-version": Rule(
        "warning", "MASVS-NETWORK", "CWE-327", "The app allows outdated encryption for connections",
        "Old connection security versions have known weaknesses that can let attackers read traffic.",
        "Only allow TLS 1.2 and 1.3; remove references to SSLv3, TLS 1.0 and TLS 1.1."),
    "cleartext-traffic": Rule(
        "warning", "MASVS-NETWORK", "CWE-319", "The app is allowed to send data unencrypted",
        "The app may use plain http:// connections, which anyone on the same network can read or change.",
        "Set `android:usesCleartextTraffic=\"false\"` and switch every server address to https://."),
    "nsc-cleartext": Rule(
        "warning", "MASVS-NETWORK", "CWE-319", "Unencrypted connections are allowed for some servers",
        "The app's network settings allow plain http:// traffic, which others on the network can read.",
        "In the network security config, set `cleartextTrafficPermitted=\"false\"` and use https://."),
    "nsc-user-certs": Rule(
        "warning", "MASVS-NETWORK", "CWE-295", "The app trusts certificates the user installs",
        "Anyone who can install a certificate on the phone can read the app's secure traffic.",
        "Remove `<certificates src=\"user\"/>` from the release network security config "
        "(keep it only inside `<debug-overrides>`)."),
    # ---------------------------------------------------------------- web views
    "webview-javascript-enabled": Rule(
        "smell", "MASVS-PLATFORM", "CWE-79", "Built-in web pages can run scripts",
        "This is often needed, but if the app shows pages it does not fully control, a malicious "
        "page could run code inside the app.",
        "Only enable JavaScript for pages you control and load them over https://."),
    "webview-javascript-interface": Rule(
        "warning", "MASVS-PLATFORM", "CWE-749", "Web pages can call into the app's own code",
        "Any page loaded in this web view can call the app's functions, so a malicious page could "
        "reach app data or features.",
        "Only add the JavaScript interface for trusted https:// pages and expose as few methods as possible."),
    "webview-file-access": Rule(
        "warning", "MASVS-PLATFORM", "CWE-200", "Built-in web pages can read files on the phone",
        "A page in the web view may be able to read the app's private files and send them elsewhere.",
        "Call `setAllowFileAccess(false)` and avoid the file-URL access settings."),
    # ---------------------------------------------------------------- crypto
    "weak-hash": Rule(
        "warning", "MASVS-CRYPTO", "CWE-328", "The app uses an outdated fingerprinting method",
        "MD5 and SHA-1 can be faked, so they must not protect passwords or verify downloads.",
        "Use SHA-256 for checks, and a password hashing method such as Argon2 or PBKDF2 for passwords."),
    "weak-cipher": Rule(
        "warning", "MASVS-CRYPTO", "CWE-327", "The app uses weak encryption",
        "Old or badly configured encryption (such as DES or ECB mode) can be broken to reveal the data.",
        "Use AES in GCM mode with a random IV for every message."),
    "hardcoded-crypto-key-or-iv": Rule(
        "critical", "MASVS-CRYPTO", "CWE-321", "An encryption key is written into the app",
        "Anyone who downloads the app can pull out this key and decrypt the data it protects.",
        "Generate keys at runtime and keep them in the Android Keystore; never put keys in code."),
    "secret": Rule(
        "critical", "MASVS-CRYPTO", "CWE-798", "A password or API key is written into the app",
        "Anyone who downloads the app can extract this secret and use it - for example to run up "
        "bills on your account or reach your users' data.",
        "Revoke and replace this key now, then move it to your server; the app should get "
        "short-lived tokens from your backend instead of holding the key."),
    # ---------------------------------------------------------------- storage
    "world-readable-file": Rule(
        "critical", "MASVS-STORAGE", "CWE-276", "Other apps can read the app's files",
        "Files are saved so that any app on the phone can read or overwrite them.",
        "Use `MODE_PRIVATE` when creating files and shared preferences."),
    "external-storage": Rule(
        "smell", "MASVS-STORAGE", "CWE-922", "The app uses shared phone storage",
        "Files in shared storage can be read by other apps, so they must not hold personal data.",
        "Keep personal data in the app's private storage (`getFilesDir()`)."),
    "sensitive-data-logged": Rule(
        "warning", "MASVS-STORAGE", "CWE-532", "Private information may be written to the logs",
        "Logs can be read through debugging tools and crash reports, which could expose passwords or tokens.",
        "Remove these log lines or strip logging from release builds."),
    "allow-backup": Rule(
        "smell", "MASVS-STORAGE", "CWE-530", "App data can be copied off the phone",
        "A backup tool can copy the app's data, including saved logins, to another device.",
        "Set `android:allowBackup=\"false\"`, or exclude private files with backup rules."),
    # ---------------------------------------------------------------- code / input handling
    "sql-string-concatenation": Rule(
        "warning", "MASVS-CODE", "CWE-89", "A database query is built from raw text",
        "If any part of that text comes from a user or a server, it could change the query and read "
        "or delete data it shouldn't.",
        "Use query parameters (`?` placeholders with selection arguments) instead of joining strings."),
    "zip-path-traversal": Rule(
        "critical", "MASVS-CODE", "CWE-22", "Unpacking a zip file can overwrite the app's own files",
        "A specially made zip file can contain names like ../../ that write files outside the target "
        "folder, which can replace app code or data.",
        "Before writing each entry, check that its resolved path stays inside the destination folder."),
    "runtime-exec": Rule(
        "warning", "MASVS-CODE", "CWE-78", "The app runs commands on the phone",
        "If any part of the command comes from outside the app, an attacker could run their own commands.",
        "Avoid running shell commands; if it is necessary, never build the command from outside input."),
    "dynamic-code-loading": Rule(
        "warning", "MASVS-CODE", "CWE-94", "The app loads extra code while it runs",
        "Code loaded at runtime is not checked by the Play Store, and if its source can be changed an "
        "attacker can run their own code inside the app.",
        "Ship all code inside the app, or verify the signature of any code you load."),
    "string-compared-with-equals-sign": Rule(
        "warning", "MASVS-CODE", "CWE-597", "Text is compared the wrong way",
        "Comparing text with == checks whether it is the same object, not the same words, so checks "
        "can fail at random.",
        "Use `.equals()` (or `TextUtils.equals()`) to compare strings."),
    "handler-without-looper": Rule(
        "smell", "MASVS-CODE", "CWE-1188", "Background work is scheduled in an outdated way",
        "This old pattern can run work on the wrong thread and cause rare crashes or freezes.",
        "Pass a looper explicitly, for example `new Handler(Looper.getMainLooper())`."),
    "catch-null-pointer": Rule(
        "smell", "MASVS-CODE", "CWE-395", "A crash is hidden instead of fixed",
        "The code catches a missing-value crash instead of checking for the missing value, which hides "
        "real bugs.",
        "Check for null before using the value and remove the `catch (NullPointerException)`."),
    "empty-catch-block": Rule(
        "smell", "MASVS-CODE", "CWE-390", "Errors are silently ignored",
        "When something goes wrong here, the app carries on as if nothing happened, which makes bugs "
        "hard to find.",
        "Log the error, or handle it so the user sees what went wrong."),
    "print-stack-trace": Rule(
        "smell", "MASVS-CODE", "CWE-209", "Error details are printed to the logs",
        "Raw error details in logs can reveal how the app works and are lost in release builds.",
        "Replace `printStackTrace()` with proper logging or a crash reporter."),
    "system-exit": Rule(
        "smell", "MASVS-CODE", "CWE-382", "The app shuts itself down abruptly",
        "Killing the app process skips normal clean-up and can lose user data.",
        "Close the screen with `finish()` instead of `System.exit()`."),
    # ---------------------------------------------------------------- signing (checked by apksig)
    "apk-signature-invalid": Rule(
        "critical", "MASVS-RESILIENCE", "CWE-347", "The app's signature is missing or broken",
        "Android cannot confirm who built this file or that nobody changed it afterwards, and phones "
        "will refuse to install it.",
        "Rebuild the release with Android Studio's \"Generate Signed App Bundle / APK\" and your release key."),
    "apk-signature-v1-only": Rule(
        "warning", "MASVS-RESILIENCE", "CWE-347", "The app uses only the old signing method",
        "The old v1 signature does not cover the whole file, so on older phones an attacker can slip "
        "code into the app without breaking the signature (the Janus flaw, CVE-2017-13156).",
        "Enable v2 and v3 signing (the default in current Android build tools) and rebuild."),
    "apk-debug-certificate": Rule(
        "warning", "MASVS-RESILIENCE", "CWE-321", "The app is signed with a developer test key",
        "The debug key is created automatically, has the well-known password \"android\", and Google Play "
        "rejects apps signed with it. Updates signed with your real key will not install over this build.",
        "Create a release key and sign the release build with it."),
    "apk-weak-signing-key": Rule(
        "warning", "MASVS-RESILIENCE", "CWE-326", "The app's signing key is too weak",
        "A short or outdated key is easier to forge, which would let someone publish fake updates.",
        "Use an RSA key of at least 2048 bits (or EC 256). Google Play's key rotation can move an existing app to a new key."),
    # ---------------------------------------------------------------- platform / build
    "debuggable": Rule(
        "critical", "MASVS-RESILIENCE", "CWE-489", "The app was released in debug mode",
        "Anyone with a USB cable can inspect the app's memory and private data on the phone.",
        "Remove `android:debuggable=\"true\"` and build the release version of the app."),
    "old-target-sdk": Rule(
        "warning", "MASVS-PLATFORM", "CWE-1104", "The app is built for an old version of Android",
        "Targeting an old Android version opts the app out of newer privacy and security protections.",
        "Raise `targetSdkVersion` to the version the Play Store currently requires."),
    "exported-service": Rule(
        "warning", "MASVS-PLATFORM", "CWE-926", "Other apps can start one of the app's background services",
        "Any app on the phone can trigger this service without permission.",
        "Set `android:exported=\"false\"`, or protect it with a permission."),
    "exported-receiver": Rule(
        "warning", "MASVS-PLATFORM", "CWE-926", "Other apps can send messages to this app",
        "Any app on the phone can send this app events, which it will act on without checking who sent them.",
        "Set `android:exported=\"false\"`, or protect it with a permission."),
    "exported-provider": Rule(
        "warning", "MASVS-PLATFORM", "CWE-926", "Other apps can read the app's shared data",
        "Any app on the phone can query this data store without permission.",
        "Set `android:exported=\"false\"`, or protect it with read and write permissions."),
    "deep-link-not-verified": Rule(
        "smell", "MASVS-PLATFORM", "CWE-939", "Web links that open the app can be claimed by other apps",
        "The app opens https:// links without Android App Links verification, so another app can register "
        "the same links and receive them instead, including password-reset or login links.",
        "Add `android:autoVerify=\"true\"` to the intent filter and publish an `assetlinks.json` file on your domain."),
    "old-min-sdk": Rule(
        "smell", "MASVS-PLATFORM", "CWE-1104", "The app still runs on very old Android versions",
        "On Android 6 and older the app trusts certificates the user installs by default, and these phones no "
        "longer get security updates.",
        "Raise `minSdkVersion` to 24 (Android 7) or later, or add a network security config that trusts only system certificates."),
    "insecure-random": Rule(
        "warning", "MASVS-CRYPTO", "CWE-338", "Security codes are made with a predictable random generator",
        "`java.util.Random`, `Math.random()` and Kotlin's `Random` are predictable, so tokens, reset codes or "
        "passwords made with them can be guessed.",
        "Use `java.security.SecureRandom` for anything secret."),
    "pending-intent-mutable": Rule(
        "smell", "MASVS-PLATFORM", "CWE-927", "Another app could change what a notification or alarm does",
        "A mutable PendingIntent can be filled in by the app that receives it, so it may be redirected to "
        "open private parts of this app.",
        "Use `PendingIntent.FLAG_IMMUTABLE` unless the feature really needs a mutable one (such as inline replies), "
        "and always set an explicit component on the intent."),
}

WEB_RULES: dict[str, Rule] = {
    # ---------------------------------------------------------------- website code (Semgrep, rules/web.yml)
    "web-innerhtml-assignment": Rule(
        "warning", "ASVS-V5", "CWE-79", "Text from outside is inserted into the page as HTML",
        "If any part of that text comes from a visitor or another site, an attacker can make it run "
        "their own script on your page and steal logins (cross-site scripting).",
        "Use `textContent` for plain text, or sanitize the HTML first with a library such as DOMPurify."),
    "web-document-write": Rule(
        "warning", "ASVS-V5", "CWE-79", "The page writes HTML with document.write",
        "Writing HTML built from variables can let an attacker inject their own script.",
        "Replace `document.write` with DOM methods such as `textContent` or `appendChild`."),
    "web-dangerously-set-inner-html": Rule(
        "warning", "ASVS-V5", "CWE-79", "React inserts raw HTML into the page",
        "`dangerouslySetInnerHTML` with data from users or an API can run an attacker's script.",
        "Render the data as normal JSX text, or sanitize it with DOMPurify before inserting it."),
    "web-eval": Rule(
        "warning", "ASVS-V5", "CWE-95", "The website runs text as code",
        "If the text can be influenced by a visitor (for example through the URL), an attacker can run "
        "any code in your users' browsers.",
        "Remove `eval` / `new Function`; parse data with `JSON.parse` or use a safe expression library."),
    "web-token-in-localstorage": Rule(
        "warning", "ASVS-V8", "CWE-922", "Login tokens are stored where any script can read them",
        "Anything in localStorage can be read by any script on the page, so one injected script is "
        "enough to steal every user's session.",
        "Keep session tokens in `HttpOnly`, `Secure` cookies set by your server."),
    "web-postmessage-no-origin-check": Rule(
        "warning", "ASVS-V5", "CWE-346", "The page trusts messages from any website",
        "Any site that opens or embeds your page can send it messages, and the page acts on them "
        "without checking who sent them.",
        "At the start of the message handler, return unless `event.origin` is one of your own domains."),
    "web-postmessage-wildcard": Rule(
        "smell", "ASVS-V8", "CWE-345", "The page broadcasts data to any website",
        "Sending messages to '*' means a malicious page that embeds yours can read them.",
        "Pass your parent site's exact origin instead of '*' as the second argument of `postMessage`."),
    "web-insecure-http-request": Rule(
        "warning", "ASVS-V9", "CWE-319", "The website calls a server without encryption",
        "Requests to http:// addresses can be read and changed by anyone on the same network, "
        "including passwords and tokens.",
        "Switch the address to https:// and make sure the server supports it."),
    "web-sensitive-console-log": Rule(
        "smell", "ASVS-V7", "CWE-532", "A token or password is printed to the browser console",
        "Browser extensions, screen sharing and support screenshots can reveal what is printed there.",
        "Remove the `console.log` line, or log only that the action succeeded."),
    "web-insecure-random": Rule(
        "warning", "ASVS-V6", "CWE-338", "Security codes are made with a predictable random generator",
        "`Math.random()` is not secure, so tokens, reset codes or IDs made with it can be guessed.",
        "Use `crypto.getRandomValues()` or `crypto.randomUUID()` for anything secret."),
    "web-open-redirect": Rule(
        "warning", "ASVS-V5", "CWE-601", "The page forwards visitors to any address in the link",
        "An attacker can send a link to your site that forwards people to a fake login page, and it looks "
        "trustworthy because it starts with your address.",
        "Only redirect to paths on your own site (check the value starts with \"/\" and not \"//\"), or to a "
        "fixed list of allowed addresses."),
    "web-ai-key-in-browser": Rule(
        "critical", "ASVS-V6", "CWE-798", "Your AI provider's secret key is sent to every visitor",
        "The AI library is set to run in the browser (`dangerouslyAllowBrowser`), so anyone can copy the API "
        "key from the page and run up your AI bill.",
        "Rotate the key now and call the AI from a server function (an API route or edge function) that keeps the key secret."),
    # ---------------------------------------------------------------- secrets in website code (Gitleaks)
    "web-secret": Rule(
        "critical", "ASVS-V6", "CWE-798", "A secret key is visible in the website's code",
        "Everything a website sends to the browser can be read by anyone, so this key is public. "
        "Attackers can use it to run up bills or reach your data.",
        "Revoke and replace the key now, then move the call that needs it into a server-side function "
        "(for example an API route or edge function). Only keys meant to be public belong in the browser."),
    "supabase-service-role-key": Rule(
        "critical", "ASVS-V6", "CWE-798", "The Supabase admin key is in the website's code",
        "The service_role key bypasses all row level security, so anyone can read, change or delete "
        "every row in your database.",
        "Rotate the service_role key in the Supabase dashboard now, use the anon key in the browser, "
        "and protect tables with row level security policies."),
    # ---------------------------------------------------------------- server configuration (HTTP checks)
    "web-no-https": Rule(
        "critical", "ASVS-V9", "CWE-319", "The website does not use HTTPS",
        "Everything visitors send, including passwords, travels unencrypted and can be read or changed "
        "on public Wi-Fi.",
        "Turn on HTTPS with a free certificate (most hosts do this automatically) and redirect http:// to https://."),
    "web-no-https-redirect": Rule(
        "warning", "ASVS-V9", "CWE-319", "The http:// address does not redirect to HTTPS",
        "Visitors who type the address without https:// stay on an unencrypted connection.",
        "Redirect every http:// request to the https:// address (status 301 or 308)."),
    "web-missing-hsts": Rule(
        "warning", "ASVS-V9", "CWE-319", "Browsers are not told to always use HTTPS",
        "Without the HSTS header, an attacker on the network can downgrade a visitor to plain http://.",
        "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses."),
    "web-missing-csp": Rule(
        "warning", "ASVS-V14", "CWE-693", "No Content Security Policy",
        "A Content Security Policy limits which scripts can run, so it stops most injected scripts "
        "from working. This site has none.",
        "Add a `Content-Security-Policy` header, starting with `default-src 'self'` and allowing only "
        "the domains you use."),
    "web-missing-frame-protection": Rule(
        "warning", "ASVS-V14", "CWE-1021", "Other sites can embed this page invisibly",
        "An attacker can load your site inside an invisible frame and trick visitors into clicking "
        "buttons (clickjacking).",
        "Send `Content-Security-Policy: frame-ancestors 'self'` (or `X-Frame-Options: DENY`)."),
    "web-missing-nosniff": Rule(
        "smell", "ASVS-V14", "CWE-693", "Browsers may guess file types",
        "Without the nosniff header, a browser can treat an uploaded file as a script.",
        "Send `X-Content-Type-Options: nosniff` on every response."),
    "web-cookie-insecure": Rule(
        "warning", "ASVS-V3", "CWE-614", "A cookie is missing its safety flags",
        "Cookies without Secure, HttpOnly and SameSite can be stolen by scripts, sent unencrypted or "
        "abused by other sites.",
        "Set cookies with `Secure; HttpOnly; SameSite=Lax` (or `Strict`)."),
    "web-server-version-disclosure": Rule(
        "smell", "ASVS-V14", "CWE-200", "The server reveals what software it runs",
        "Version details help attackers look up known weaknesses for exactly that software.",
        "Remove `X-Powered-By` and hide version numbers in the `Server` header."),
    "web-exposed-env-file": Rule(
        "critical", "ASVS-V14", "CWE-538", "The website's .env file can be downloaded",
        "This file usually holds database passwords and API keys, and anyone can download it.",
        "Delete it from the public folder, block dot-files on the server, and rotate every key it contained."),
    "web-exposed-git": Rule(
        "critical", "ASVS-V14", "CWE-527", "The website's .git folder can be downloaded",
        "Anyone can download the full source code history, often including old passwords and keys.",
        "Block access to `/.git/` on the server (or deploy without it) and rotate any secret ever committed."),
    "web-source-map-exposed": Rule(
        "warning", "ASVS-V14", "CWE-540", "The website's original source code is public",
        "Source map files rebuild your original, readable code, making it easy to find weaknesses "
        "and hidden endpoints.",
        "Stop uploading `.map` files to production, or restrict them to your error-tracking service."),
    "web-exposed-backup": Rule(
        "critical", "ASVS-V14", "CWE-530", "A backup or database file can be downloaded",
        "Anyone can download this file, which usually contains your users' data, passwords or source code.",
        "Delete it from the public folder right away, and change any passwords or keys it contained."),
    "web-directory-listing": Rule(
        "warning", "ASVS-V14", "CWE-548", "Folder contents are listed publicly",
        "Anyone can see the names of the files in this folder, which helps them find private or forgotten files.",
        "Turn off directory listing on the server and delete `.DS_Store` files before you deploy."),
    "web-cors-any-origin-credentials": Rule(
        "critical", "ASVS-V14", "CWE-942", "Any website can read your users' data from this site",
        "The server lets every website make logged-in requests and read the answers, so a malicious site a "
        "user visits can quietly read their data.",
        "Only allow your own domains in `Access-Control-Allow-Origin`, and never copy the request's Origin back "
        "when credentials are allowed."),
    "web-cors-reflects-origin": Rule(
        "warning", "ASVS-V14", "CWE-942", "The server lets any website read its responses",
        "The server copies whatever website asks into `Access-Control-Allow-Origin`, so scripts on other "
        "sites can read its responses.",
        "List the domains that may call the server instead of copying the Origin header."),
    "web-csp-unsafe-inline": Rule(
        "warning", "ASVS-V14", "CWE-693", "The Content Security Policy still allows injected scripts",
        "The policy allows `'unsafe-inline'` or `'unsafe-eval'` scripts, which removes most of its protection "
        "against script injection.",
        "Remove `'unsafe-inline'` and `'unsafe-eval'` from `script-src`; use nonces or hashes for the few inline scripts you need."),
    "web-missing-referrer-policy": Rule(
        "smell", "ASVS-V14", "CWE-200", "Full page addresses are shared with other websites",
        "Without a Referrer-Policy, links and loaded files can send the full address of the page, including "
        "any tokens in it, to other sites.",
        "Send `Referrer-Policy: strict-origin-when-cross-origin`."),
    "web-missing-permissions-policy": Rule(
        "smell", "ASVS-V14", "CWE-693", "Browser features like the camera are not restricted",
        "A Permissions-Policy limits what embedded or injected code can use (camera, microphone, location). "
        "This site sets none.",
        "Send a `Permissions-Policy` header that switches off what you don't use, for example "
        "`camera=(), microphone=(), geolocation=()`."),
    "web-mixed-content": Rule(
        "warning", "ASVS-V9", "CWE-319", "The secure page loads files over plain http://",
        "Scripts, styles or frames loaded over http:// can be swapped by anyone on the network, which lets "
        "them take over the whole page.",
        "Load every script, style and frame over https://."),
    "web-script-no-integrity": Rule(
        "smell", "ASVS-V14", "CWE-353", "A library from a public CDN is loaded without an integrity check",
        "If the CDN is hacked or the file changes, the new code runs on your site unnoticed.",
        "Add an `integrity` hash and `crossorigin=\"anonymous\"` to the tag, or host the file yourself."),
    "web-cert-expiring": Rule(
        "warning", "ASVS-V9", "CWE-298", "The website's security certificate expires soon",
        "When it expires, browsers block visitors with a full-page security warning.",
        "Renew the certificate and turn on automatic renewal (most hosts and Let's Encrypt do this)."),
}
RULES.update(WEB_RULES)

# Supply chain (scanner/supply_chain.py): the libraries an app, website or project is built from. Mapped to
# the OWASP Software Component Verification Standard, since they apply to every kind of scan.
SUPPLY_RULES: dict[str, Rule] = {
    "vulnerable-dependency-critical": Rule(
        "critical", "SCVS-V5", "CWE-1395", "A library you use has a serious known security hole",
        "This exact version has a published vulnerability rated high or critical. Attackers search public lists "
        "of these to find apps they can break into.",
        "Upgrade to the fixed version shown (for example `npm install name@version`), then test the app."),
    "vulnerable-dependency": Rule(
        "warning", "SCVS-V5", "CWE-1395", "A library you use has a known security hole",
        "This exact version has a published vulnerability rated moderate.",
        "Upgrade to the fixed version shown, then test the app."),
    "vulnerable-dependency-low": Rule(
        "smell", "SCVS-V5", "CWE-1395", "A library you use has a minor known security issue",
        "This exact version has a published vulnerability rated low.",
        "Upgrade to the fixed version shown when you next update your libraries."),
    "dependency-not-found": Rule(
        "critical", "SCVS-V4", "CWE-829", "A library you depend on does not exist",
        "AI coding tools sometimes invent package names. Attackers register those names and fill them with "
        "malware, which then runs when you install. Right now anyone can claim this name.",
        "Remove it, or replace it with the real package you meant (check the name on npmjs.com or pypi.org). If it "
        "is your own private package, publish it under a scope you control and set up your registry."),
    "dependency-very-new": Rule(
        "warning", "SCVS-V4", "CWE-829", "A library you depend on was first published only days ago",
        "Brand-new packages are a common way to sneak malware into projects, especially ones with names AI tools "
        "suggest.",
        "Check that this is the package you meant: who publishes it, its source code and how many people use it. "
        "Prefer well-established packages."),
    "dependency-unpinned": Rule(
        "smell", "SCVS-V4", "CWE-1357", "A library has no fixed version",
        "With \"*\", \"latest\" or no version at all, every install can pull a different version, including a "
        "compromised one.",
        "Pin a version range such as `^1.4.0` (or `==1.4.0` for Python) and commit your lockfile."),
    "missing-lockfile": Rule(
        "smell", "SCVS-V4", "CWE-1357", "The project has no lockfile",
        "Without package-lock.json (or yarn.lock, pnpm-lock.yaml), each install can resolve to different, untested "
        "versions, and nobody can check which versions you ship.",
        "Run `npm install`, commit the package-lock.json it creates, and use `npm ci` in builds."),
    "dependency-license-copyleft": Rule(
        "smell", "SCVS-V5", "", "A library's licence may require you to share your code",
        "GPL, AGPL and SSPL licences can require you to publish your own source code if you ship or host software "
        "that uses them.",
        "Check the licence terms, or replace the library with one under a permissive licence (MIT, Apache-2.0, BSD)."),
}
RULES.update(SUPPLY_RULES)

# Server code in uploaded projects (rules/server.yml) and two more website checks.
SERVER_RULES: dict[str, Rule] = {
    "server-sql-injection": Rule(
        "critical", "ASVS-V5", "CWE-89", "A database query is built from user input",
        "Input from the request is written straight into the SQL, so an attacker can change the query to read, "
        "change or delete any data.",
        "Use query parameters (`db.query(\"... WHERE id = $1\", [id])`) or your ORM's query builder instead of "
        "putting values into the SQL text."),
    "server-command-injection": Rule(
        "critical", "ASVS-V5", "CWE-78", "The server runs a shell command built from user input",
        "Input ends up in a shell command, so an attacker can add their own commands and take over the server.",
        "Use `execFile`/`spawn` with the arguments as a list (no shell), and check the input against an allow-list."),
    "server-ssrf": Rule(
        "warning", "ASVS-V5", "CWE-918", "The server fetches any address a caller sends it",
        "A caller can make your server request internal addresses (cloud metadata, databases, admin panels) that "
        "are not reachable from the internet.",
        "Only fetch addresses on an allow-list of domains, and block private and link-local addresses."),
    "server-cors-any-origin-credentials": Rule(
        "critical", "ASVS-V14", "CWE-942", "Any website can make logged-in requests to your API",
        "CORS accepts every origin together with cookies, so a malicious site a user visits can read their data "
        "from your API.",
        "Set `origin` to the list of your own domains when `credentials: true` is used."),
    "server-jwt-weak-verify": Rule(
        "critical", "ASVS-V3", "CWE-347", "Login tokens are accepted without a proper check",
        "The server decodes login tokens without verifying the signature, accepts the \"none\" algorithm or "
        "ignores expiry, so anyone can make a token that logs them in as any user.",
        "Use `jwt.verify(token, key, { algorithms: [\"HS256\"] })` (or your provider's verify function) and "
        "never trust `jwt.decode` for access decisions."),
    "server-error-details-exposed": Rule(
        "smell", "ASVS-V7", "CWE-209", "Error details are sent to the caller",
        "Stack traces show file paths, library versions and code, which helps attackers plan their next step.",
        "Log the error on the server and send a short generic message to the caller."),
    "py-sql-injection": Rule(
        "critical", "ASVS-V5", "CWE-89", "A database query is built from user input",
        "Values are written straight into the SQL (f-string, % or +), so an attacker can change the query to read, "
        "change or delete any data.",
        "Pass values as parameters: `cur.execute(\"... WHERE id = %s\", (id,))`, or use your ORM."),
    "py-command-injection": Rule(
        "critical", "ASVS-V5", "CWE-78", "The server runs a shell command built from user input",
        "With `shell=True` or `os.system`, input can add its own commands and take over the server.",
        "Call `subprocess.run([...])` with a list of arguments and without `shell=True`."),
    "py-debug-mode": Rule(
        "warning", "ASVS-V14", "CWE-489", "The web app runs in debug mode",
        "Debug mode shows source code and settings on error pages, and Flask's debugger lets visitors run code "
        "on the server.",
        "Turn debug off in production (`debug=False`, `DEBUG = False`) and read it from an environment variable."),
    "py-unsafe-deserialization": Rule(
        "warning", "ASVS-V5", "CWE-502", "Data is loaded in a way that can run hidden code",
        "`pickle` and `yaml.load` can run code that is hidden inside the data, so loading untrusted data can take "
        "over the server.",
        "Use JSON or `yaml.safe_load` for data from outside, and never unpickle data you did not create."),
    "py-tls-verify-disabled": Rule(
        "warning", "ASVS-V9", "CWE-295", "HTTPS certificate checks are switched off",
        "With `verify=False`, anyone on the network can pretend to be the server and read or change the data.",
        "Remove `verify=False`; for a private certificate pass its file with `verify=\"/path/to/ca.pem\"`."),
    "web-client-side-authorization": Rule(
        "warning", "ASVS-V4", "CWE-602", "Admin or paid features are unlocked by data the user can change",
        "The page decides who is an admin or a paying customer from values in localStorage, which anyone can edit "
        "in their browser to unlock those features.",
        "Decide on the server: check the user's role or plan in your API (or database rules such as Supabase row "
        "level security) and only use the browser value to show or hide buttons."),
    "web-tracking-before-consent": Rule(
        "smell", "ASVS-V8", "CWE-359", "Visitor tracking may start before visitors agree",
        "A tracking script is loaded on the page without a cookie consent tool. In the EU, tracking before consent "
        "can break the GDPR and ePrivacy rules.",
        "Add a consent tool (or Google Consent Mode) and load trackers only after the visitor agrees."),
}
RULES.update(SERVER_RULES)

# iPhone apps (scanner/ios.py).
IOS_RULES: dict[str, Rule] = {
    "ios-ats-disabled": Rule(
        "warning", "MASVS-NETWORK", "CWE-319", "The app is allowed to send data unencrypted",
        "App Transport Security is switched off (NSAllowsArbitraryLoads), so the app may use plain http:// "
        "connections that anyone on the same network can read or change.",
        "Remove `NSAllowsArbitraryLoads` from Info.plist and use https:// everywhere; if one server cannot do "
        "HTTPS yet, add a narrow exception for that domain only."),
    "ios-ats-exception": Rule(
        "smell", "MASVS-NETWORK", "CWE-319", "Unencrypted connections are allowed for some servers",
        "Info.plist allows plain http:// for these domains, so traffic to them can be read on the network.",
        "Switch those servers to https:// and remove the `NSExceptionAllowsInsecureHTTPLoads` entries."),
    "ios-debuggable": Rule(
        "critical", "MASVS-RESILIENCE", "CWE-489", "The app was built for development, not release",
        "The get-task-allow entitlement lets debuggers attach to the app and read its memory, and the build is "
        "signed with a development profile.",
        "Archive the app with a distribution profile (App Store or Ad Hoc) in Xcode; release builds do not "
        "include get-task-allow."),
}
RULES.update(IOS_RULES)

# OWASP Top 10:2025 and Mobile Top 10:2024 category of every rule. Reviewed together with the rules above:
# a rule without a category here is code quality, not a security risk in the Top 10.
CATEGORIES: dict[str, tuple[str, str]] = {
    # app rules: (Top 10:2025, Mobile Top 10:2024)
    "trust-all-certificates": ("A04", "M5"), "hostname-verifier-allow-all": ("A04", "M5"),
    "webview-ignores-ssl-errors": ("A04", "M5"), "weak-tls-version": ("A04", "M5"),
    "cleartext-traffic": ("A04", "M5"), "nsc-cleartext": ("A04", "M5"), "nsc-user-certs": ("A04", "M5"),
    "webview-javascript-enabled": ("A05", "M4"), "webview-javascript-interface": ("A05", "M4"),
    "webview-file-access": ("A01", "M8"),
    "weak-hash": ("A04", "M10"), "weak-cipher": ("A04", "M10"), "hardcoded-crypto-key-or-iv": ("A04", "M10"),
    "insecure-random": ("A04", "M10"), "secret": ("A07", "M1"),
    "world-readable-file": ("A01", "M9"), "external-storage": ("A01", "M9"), "allow-backup": ("A02", "M9"),
    "sensitive-data-logged": ("A09", "M6"),
    "sql-string-concatenation": ("A05", "M4"), "zip-path-traversal": ("A01", "M4"), "runtime-exec": ("A05", "M4"),
    "dynamic-code-loading": ("A08", "M7"),
    "catch-null-pointer": ("A10", ""), "empty-catch-block": ("A10", ""), "print-stack-trace": ("A10", ""),
    "system-exit": ("A10", ""),
    "apk-signature-invalid": ("A08", "M7"), "apk-signature-v1-only": ("A08", "M7"),
    "apk-debug-certificate": ("A08", "M7"), "apk-weak-signing-key": ("A08", "M7"),
    "debuggable": ("A02", "M8"), "old-target-sdk": ("A02", "M8"), "old-min-sdk": ("A02", "M8"),
    "exported-service": ("A01", "M8"), "exported-receiver": ("A01", "M8"), "exported-provider": ("A01", "M8"),
    "deep-link-not-verified": ("A01", "M3"), "pending-intent-mutable": ("A01", "M8"),
    # website rules: (Top 10:2025, "")
    "web-innerhtml-assignment": ("A05", ""), "web-document-write": ("A05", ""),
    "web-dangerously-set-inner-html": ("A05", ""), "web-eval": ("A05", ""), "web-open-redirect": ("A01", ""),
    "web-token-in-localstorage": ("A07", ""), "web-postmessage-no-origin-check": ("A01", ""),
    "web-postmessage-wildcard": ("A01", ""), "web-insecure-http-request": ("A04", ""),
    "web-sensitive-console-log": ("A09", ""), "web-insecure-random": ("A04", ""),
    "web-secret": ("A07", ""), "supabase-service-role-key": ("A07", ""), "web-ai-key-in-browser": ("A07", ""),
    "web-no-https": ("A04", ""), "web-no-https-redirect": ("A04", ""), "web-missing-hsts": ("A02", ""),
    "web-missing-csp": ("A02", ""), "web-csp-unsafe-inline": ("A02", ""), "web-missing-frame-protection": ("A02", ""),
    "web-missing-nosniff": ("A02", ""), "web-missing-referrer-policy": ("A02", ""),
    "web-missing-permissions-policy": ("A02", ""), "web-cookie-insecure": ("A07", ""),
    "web-server-version-disclosure": ("A02", ""), "web-exposed-env-file": ("A02", ""), "web-exposed-git": ("A02", ""),
    "web-exposed-backup": ("A02", ""), "web-directory-listing": ("A02", ""), "web-source-map-exposed": ("A02", ""),
    "web-cors-any-origin-credentials": ("A01", ""), "web-cors-reflects-origin": ("A01", ""),
    "web-mixed-content": ("A04", ""), "web-script-no-integrity": ("A08", ""), "web-cert-expiring": ("A04", ""),
    # supply chain: (Top 10:2025, Mobile Top 10:2024 when the scan is of an app)
    "vulnerable-dependency-critical": ("A03", "M2"), "vulnerable-dependency": ("A03", "M2"),
    "vulnerable-dependency-low": ("A03", "M2"), "dependency-not-found": ("A03", "M2"),
    "dependency-very-new": ("A03", "M2"), "dependency-unpinned": ("A03", "M2"), "missing-lockfile": ("A03", "M2"),
    # server code and more website checks
    "server-sql-injection": ("A05", ""), "server-command-injection": ("A05", ""), "server-ssrf": ("A01", ""),
    "server-cors-any-origin-credentials": ("A01", ""), "server-jwt-weak-verify": ("A07", ""),
    "server-error-details-exposed": ("A10", ""), "py-sql-injection": ("A05", ""), "py-command-injection": ("A05", ""),
    "py-debug-mode": ("A02", ""), "py-unsafe-deserialization": ("A08", ""), "py-tls-verify-disabled": ("A04", ""),
    "web-client-side-authorization": ("A06", ""),
    # iPhone apps
    "ios-ats-disabled": ("A04", "M5"), "ios-ats-exception": ("A04", "M5"), "ios-debuggable": ("A02", "M8"),
}
for _key, (_owasp, _mobile) in CATEGORIES.items():
    RULES[_key] = replace(RULES[_key], owasp=_owasp, mobile=_mobile)
    for _group in (WEB_RULES, SUPPLY_RULES, SERVER_RULES):
        if _key in _group:
            _group[_key] = RULES[_key]

# Used only for rules added later without a policy entry, so nothing is ever left unrated.
_FALLBACK = {"ERROR": "critical", "WARNING": "warning", "INFO": "smell"}


def policy_key(finding: dict) -> str:
    """The policy entry a finding belongs to (secrets from any Gitleaks rule share one entry)."""
    if finding["category"] == "secret" and finding["rule_id"] not in WEB_RULES:
        return "web-secret" if finding.get("extra", {}).get("target") == "web" else "secret"
    return finding["rule_id"]


def rule_for(finding: dict) -> Rule:
    """Policy entry for a scanner finding (secrets from any Gitleaks rule share one entry)."""
    if policy_key(finding) in RULES:
        return RULES[policy_key(finding)]
    severity = "smell" if finding["category"] == "smell" else _FALLBACK.get(finding["tool_severity"], "warning")
    cwe = str(finding.get("extra", {}).get("cwe", "")).split(":")[0]
    control = "ASVS-V14" if finding.get("extra", {}).get("target") == "web" else "MASVS-CODE"
    return Rule(severity, control, cwe, finding["rule_id"].replace("-", " ").capitalize(),
                finding["message"], "")


def standard(rule: Rule) -> dict:
    """How the report cites a rule: framework, control, its plain name, the CWE id and the OWASP Top 10."""
    family = rule.control.split("-", 1)[0]
    cited = {"framework": FRAMEWORKS.get(family, family), "control": rule.control,
             "control_area": CONTROLS.get(rule.control, ""), "cwe": rule.cwe}
    if rule.owasp:
        cited["owasp_top10"] = f"{rule.owasp}:2025 {OWASP_TOP10[rule.owasp]}"
    if rule.mobile:
        cited["owasp_mobile"] = f"{rule.mobile}:2024 {MOBILE_TOP10[rule.mobile]}"
    return cited
