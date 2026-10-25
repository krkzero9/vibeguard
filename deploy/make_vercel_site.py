"""Build the landing page as a static site for Vercel: python deploy/make_vercel_site.py, then deploy deploy/vibeguard-landing.

Only public values leave this machine: the Supabase URL and anon key (public by design; the waitlist table only
lets it add rows, see docs/supabase-waitlist.sql), CONTACT_EMAIL and APP_URL. Nothing else from .env is read into
the site. The security headers are the ones VibeGuard's own website scan checks for.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "deploy" / "vibeguard-landing"
PUBLIC_SETTINGS = ("SUPABASE_URL", "SUPABASE_ANON_KEY", "CONTACT_EMAIL", "APP_URL")


def read_env(path: Path) -> dict[str, str]:
    values = {}
    if path.is_file():
        for line in path.read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, value = line.split("=", 1)
                if key.strip() in PUBLIC_SETTINGS:
                    values[key.strip()] = value.split(" #", 1)[0].strip().strip('"').strip("'")
    return values


def build(env_file: Path = ROOT / ".env", out: Path = OUT) -> Path:
    env = read_env(env_file)
    if out.exists():
        shutil.rmtree(out)
    (out / "static").mkdir(parents=True)
    shutil.copy(ROOT / "static" / "landing.html", out / "index.html")
    for page in ("privacy", "imprint"):  # served as /privacy and /imprint (cleanUrls)
        shutil.copy(ROOT / "static" / f"{page}.html", out / f"{page}.html")
    for name in ("landing.js", "landing.css", "mark.png", "i18n.js", "i18n-de.js", "logo.svg"):
        shutil.copy(ROOT / "static" / name, out / "static" / name)
    supabase = env.get("SUPABASE_URL", "").rstrip("/")
    config = {"appUrl": env.get("APP_URL") or None, "contactEmail": env.get("CONTACT_EMAIL") or None}
    if supabase and env.get("SUPABASE_ANON_KEY"):
        config |= {"supabaseUrl": supabase, "supabaseAnonKey": env["SUPABASE_ANON_KEY"]}
    (out / "site-config.js").write_text(f"window.VG_SITE = {json.dumps(config)};\n")
    write_example(out)

    csp = "; ".join([
        "default-src 'self'", "script-src 'self'", "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src https://fonts.gstatic.com", "img-src 'self' data:", f"connect-src 'self' {supabase}".strip(),
        "frame-ancestors 'none'", "base-uri 'self'", "form-action 'self'", "object-src 'none'"])
    headers = [
        {"key": "Content-Security-Policy", "value": csp},
        {"key": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains"},
        {"key": "X-Frame-Options", "value": "DENY"},
        {"key": "X-Content-Type-Options", "value": "nosniff"},
        {"key": "Referrer-Policy", "value": "strict-origin-when-cross-origin"},
        {"key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()"},
    ]
    (out / "vercel.json").write_text(json.dumps({"cleanUrls": True, "headers": [{"source": "/(.*)", "headers": headers}]},
                                                indent=2) + "\n")
    return out


def write_example(out: Path) -> None:
    """/example: the app page in example-only mode, showing the sample report (there is no server on this site).
    Its script moves to a file because the site's CSP allows no inline scripts."""
    page = (ROOT / "static" / "index.html").read_text()
    start = page.index("<script>\n")
    end = page.index("</script>", start)
    if "<script>" in page[end:]:
        raise SystemExit("index.html has more than one inline script; update write_example")
    (out / "static" / "app.js").write_text(page[start + len("<script>\n"):end])
    (out / "example-config.js").write_text('window.VG_SITE = {"exampleOnly": true};\n')
    page = page[:start] + '<script src="/example-config.js"></script>\n<script src="/static/app.js">' + page[end:]
    (out / "example.html").write_text(page)
    for name in ("sample-report.json", "sample-report.de.json"):
        shutil.copy(ROOT / "static" / name, out / "static" / name)


if __name__ == "__main__":
    out = build()
    print(f"built {out} ({', '.join(sorted(p.name for p in out.rglob('*') if p.is_file()))})")
