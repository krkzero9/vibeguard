"""Supply-chain checks (OWASP Top 10:2025 A03): the libraries an app is built from.

- Known vulnerabilities: every exact library version found (lockfiles, pinned requirements, Gradle files, an APK's
  META-INF/*.version files, version banners in a website's scripts) is looked up in OSV.dev, the open vulnerability
  database run by Google. The finding's severity comes from the advisory's published rating through a fixed table.
- Packages that do not exist in their registry, or were first published only days ago: AI coding tools sometimes
  invent package names, and attackers register them ("slopsquatting"). Checked with deps.dev and the registry.
- Versions that are not pinned, a missing lockfile, and copyleft licences on direct dependencies.

Findings depend on the vulnerability database on the day of the scan, so the report records when it was queried.
Network failures are reported as checks that could not run, never as "no problems".
"""

from __future__ import annotations

import json
import os
import re
import time
import tomllib
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from scanner import tls
from scanner.scan import Finding, ScanError

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"
DEPS_DEV = "https://api.deps.dev/v3/systems/{}/packages/{}"
DEPS_DEV_VERSION = "https://api.deps.dev/v3/systems/{}/packages/{}/versions/{}"
NPM_REGISTRY = "https://registry.npmjs.org/{}"
PYPI_JSON = "https://pypi.org/pypi/{}/json"
USER_AGENT = "VibeGuard supply-chain check"
TIMEOUT = 20
NEW_PACKAGE_DAYS = 30
MAX_DETAILS = 400  # advisory details fetched per scan; any beyond count as "moderate"
MAX_REGISTRY_CHECKS = 150
CACHE_SECONDS = 3600

# The advisory's own rating decides the rule, so the same library version always gets the same severity.
SEVERITY_RULE = {"CRITICAL": "vulnerable-dependency-critical", "HIGH": "vulnerable-dependency-critical",
                 "MODERATE": "vulnerable-dependency", "MEDIUM": "vulnerable-dependency",
                 "LOW": "vulnerable-dependency-low"}
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3}
DEPS_DEV_SYSTEM = {"npm": "npm", "PyPI": "pypi", "Maven": "maven"}
LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock")
# Versions that are not versions at all: any install can pull something different.
UNPINNED = re.compile(r"^\s*(\*|x|X|latest|next|)\s*$|^\s*>=?\s*[\w.\-]+\s*$")
NOT_FROM_REGISTRY = ("file:", "link:", "workspace:", "portal:", "git+", "git:", "github:", "gitlab:", "bitbucket:",
                     "http:", "https:", "patch:")
COPYLEFT = re.compile(r"\b(AGPL|GPL|SSPL)\b", re.I)


class SupplyChainError(ScanError):
    pass


@dataclass(frozen=True)
class Dependency:
    ecosystem: str  # npm | PyPI | Maven
    name: str
    version: str | None  # the exact version, or None when only a range is known
    spec: str  # as written: "^4.17.15", "==2.19.0", "4.17.15"
    file: str  # path shown in the report
    line: int
    direct: bool


# ------------------------------------------------------------------------------ network

_cache: dict[str, tuple[float, object]] = {}


def enabled() -> bool:
    """SUPPLY_CHAIN_CHECKS=off switches the online checks off (for computers without internet)."""
    return os.environ.get("SUPPLY_CHAIN_CHECKS", "on").strip().lower() not in ("off", "0", "false", "no")


def _request(url: str, payload: dict | None = None) -> tuple[int, object]:
    """GET (or POST JSON) and parse the JSON answer. Returns (status, data); status 0 if unreachable."""
    if not enabled():
        raise SupplyChainError("switched off on this server (SUPPLY_CHAIN_CHECKS=off)")
    key = url + (json.dumps(payload, sort_keys=True) if payload else "")
    hit = _cache.get(key)
    if hit and time.monotonic() - hit[0] < CACHE_SECONDS:
        return hit[1]  # type: ignore[return-value]
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, headers={"User-Agent": USER_AGENT, "Accept": "application/json",
                                                          **({"Content-Type": "application/json"} if data else {})})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT, context=tls.CONTEXT) as resp:
            result = (resp.status, json.loads(resp.read() or b"null"))
    except urllib.error.HTTPError as e:
        result = (e.code, None)
    except (urllib.error.URLError, OSError, ValueError):
        return 0, None
    if result[0] in (200, 404):
        _cache[key] = (time.monotonic(), result)
    return result


def _parallel(fn, items, workers: int = 8) -> list:
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(fn, items))


# ------------------------------------------------------------------------------ finding dependencies

def _line_of(text: str, needle: str, default: int = 1) -> int:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else default


def _walk(root: Path, names: tuple[str, ...]) -> list[Path]:
    from scanner.source import SKIP_DIRS
    return sorted(p for p in root.rglob("*") if p.name in names and p.is_file()
                  and not any(part in SKIP_DIRS for part in p.relative_to(root).parts[:-1]))


def _npm_name(name: str, spec: str) -> tuple[str, str] | None:
    """(registry name, version spec) for a package.json entry, or None if it is not a registry package."""
    spec = spec.strip()
    if spec.startswith("npm:"):  # alias: "my-lodash": "npm:lodash@^4"
        real, _, version = spec[4:].rpartition("@") if spec[4:].count("@") > (1 if spec[4:].startswith("@") else 0) \
            else (spec[4:], "", "")
        return (real or spec[4:]), version
    if spec.startswith(NOT_FROM_REGISTRY) or "/" in spec and not spec.startswith("@"):
        return None
    return name, spec


def project_dependencies(root: Path, only: tuple[str, tuple[str, ...]] | None = None
                         ) -> tuple[list[Dependency], list[Finding], dict]:
    """Every dependency declared in an uploaded project, offline findings (unpinned, no lockfile) and a summary.
    only=(relative path, names) limits the findings to that one file (used to re-check an edit)."""
    deps: list[Dependency] = []
    findings: list[Finding] = []
    rel = lambda p: p.relative_to(root).as_posix()  # noqa: E731
    files: list[str] = []

    manifests = _walk(root, ("package.json",))
    local_names = set()
    for m in manifests:
        try:
            local_names.add(json.loads(m.read_text(errors="ignore")).get("name"))
        except ValueError:
            pass
    locked: dict[tuple[str, str], tuple[str, int]] = {}
    for manifest in manifests:
        text = manifest.read_text(errors="ignore")
        try:
            data = json.loads(text)
        except ValueError:
            continue
        files.append(rel(manifest))
        declared = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
        exact_from_lock = _npm_lock_versions(manifest.parent, root)
        for name, spec in declared.items():
            if not isinstance(spec, str) or name in local_names:
                continue
            resolved = _npm_name(name, spec)
            if resolved is None:
                continue
            real, range_spec = resolved
            line = _line_of(text, f'"{name}"')
            if UNPINNED.match(range_spec):
                findings.append(Finding("dependencies", "dependency-unpinned", "dependency", rel(manifest), line,
                                        f'{name} is declared as "{spec}", so any version can be installed.', "INFO"))
            exact = range_spec if re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][\w.\-]+)?", range_spec) else None
            deps.append(Dependency("npm", real, exact or exact_from_lock.get(real, (None,))[0], spec, rel(manifest),
                                   line, True))
        if declared and not _has_lockfile(manifest.parent, root):
            findings.append(Finding("dependencies", "missing-lockfile", "dependency", rel(manifest),
                                    _line_of(text, '"dependencies"'),
                                    f"{rel(manifest)} has {len(declared)} dependencies but no lockfile.", "INFO"))
        locked.update({(name, rel(lock)): (version, line) for name, (version, lock, line) in exact_from_lock.items()})
    # Everything the lockfiles install, including dependencies of dependencies (each lockfile once).
    direct_names = {d.name for d in deps if d.ecosystem == "npm"}
    for (name, lock), (version, line) in sorted(locked.items()):
        if name not in direct_names:
            deps.append(Dependency("npm", name, version, version, lock, line, False))
            direct_names.add(name)

    for req in _walk(root, ("requirements.txt", "requirements-dev.txt", "requirements-prod.txt", "dev-requirements.txt")):
        files.append(rel(req))
        text = req.read_text(errors="ignore")
        private_index = bool(re.search(r"(?m)^\s*--(extra-)?index-url\b", text))
        for n, raw in enumerate(text.splitlines(), 1):
            line = raw.split("#", 1)[0].split(";", 1)[0].strip()
            if not line or line.startswith(("-", ".", "/", "git+", "http")):
                continue
            m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$", line)
            if not m:
                continue
            name, spec = m.group(1), m.group(3).strip()
            if not spec:
                findings.append(Finding("dependencies", "dependency-unpinned", "dependency", rel(req), n,
                                        f"{name} has no version, so any version can be installed.", "INFO"))
            exact = re.fullmatch(r"===?\s*([\w.\-+!]+)", spec)
            deps.append(Dependency("PyPI", name, exact.group(1) if exact else None, spec or "any", rel(req), n,
                                   not private_index))
    for lock in _walk(root, ("poetry.lock", "uv.lock")):
        files.append(rel(lock))
        text = lock.read_text(errors="ignore")
        try:
            packages = tomllib.loads(text).get("package", [])
        except tomllib.TOMLDecodeError:
            continue
        known = {d.name.lower() for d in deps if d.ecosystem == "PyPI"}
        for p in packages:
            if p.get("name") and p.get("version") and p["name"].lower() not in known:
                deps.append(Dependency("PyPI", p["name"], p["version"], p["version"], rel(lock),
                                       _line_of(text, f'name = "{p["name"]}"'), False))

    for gradle in _walk(root, ("build.gradle", "build.gradle.kts", "libs.versions.toml")):
        files.append(rel(gradle))
        deps += _gradle_dependencies(gradle, rel(gradle))

    if only:
        findings = [f for f in findings if f.file == only[0]]
    ecosystems = sorted({d.ecosystem for d in deps})
    return deps, findings, {"files": files, "ecosystems": ecosystems, "count": len({(d.ecosystem, d.name) for d in deps})}


def file_findings(path: Path, root: Path) -> tuple[list[Finding], bool]:
    """The offline checks for one package.json or requirements file, for the fixer's re-scan of an edit.
    Returns (findings, unreadable)."""
    if path.name == "package.json":
        try:
            json.loads(path.read_text(errors="ignore"))
        except ValueError:
            return [], True
    rel = path.relative_to(root).as_posix()
    with_only = {"package.json": ("package.json",)}.get(path.name, (path.name,))
    _, findings, _ = project_dependencies(root, only=(rel, with_only))
    return findings, False


def _has_lockfile(folder: Path, root: Path) -> bool:
    for d in [folder, *folder.parents]:
        if any((d / name).is_file() for name in LOCKFILES):
            return True
        if d == root:
            break
    return False


def _npm_lock_versions(folder: Path, root: Path) -> dict[str, tuple[str, Path, int]]:
    """name -> (version, lockfile, line) from the nearest npm, yarn or pnpm lockfile (first version wins)."""
    for d in [folder, *folder.parents]:
        for name in ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml"):
            lock = d / name
            if lock.is_file():
                text = lock.read_text(errors="ignore")
                parse = {"yarn.lock": _yarn_lock, "pnpm-lock.yaml": _pnpm_lock}.get(name, _package_lock)
                try:
                    return {n: (v, lock, line) for n, (v, line) in parse(text).items()}
                except (ValueError, KeyError, TypeError):
                    return {}
        if d == root:
            break
    return {}


def _package_lock(text: str) -> dict[str, tuple[str, int]]:
    data, out = json.loads(text), {}
    for key, info in (data.get("packages") or {}).items():  # lockfile v2 / v3
        if not key or info.get("link") or not info.get("version"):
            continue
        name = key.rsplit("node_modules/", 1)[-1]
        out.setdefault(name, (info["version"], _line_of(text, f'"{key}"')))

    def walk(deps: dict) -> None:  # lockfile v1
        for name, info in deps.items():
            if info.get("version") and not str(info["version"]).startswith(("file:", "git", "http")):
                out.setdefault(name, (info["version"], _line_of(text, f'"{name}": {{')))
            walk(info.get("dependencies") or {})
    if not data.get("packages"):
        walk(data.get("dependencies") or {})
    return out


def _yarn_lock(text: str) -> dict[str, tuple[str, int]]:
    out = {}
    for m in re.finditer(r'(?m)^"?((?:@[^@/"\s]+/)?[^@/"\s,]+)@[^\n]*:\n(?:[ \t]+[^\n]*\n)*?[ \t]+version:?\s+"?([^"\s]+)"?',
                         text):
        out.setdefault(m.group(1), (m.group(2), text.count("\n", 0, m.start()) + 1))
    return out


def _pnpm_lock(text: str) -> dict[str, tuple[str, int]]:
    import yaml
    data, out = yaml.safe_load(text) or {}, {}
    for key in (data.get("packages") or {}):
        k = str(key).lstrip("/")
        m = re.match(r"((?:@[^/@]+/)?[^/@]+)[@/](\d[^()_\s]*)", k)
        if m:
            out.setdefault(m.group(1), (m.group(2), _line_of(text, str(key))))
    return out


def _gradle_dependencies(path: Path, rel: str) -> list[Dependency]:
    text = path.read_text(errors="ignore")
    deps = []
    if path.name.endswith(".toml"):
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError:
            return []
        versions = data.get("versions", {})
        for alias, lib in (data.get("libraries") or {}).items():
            if isinstance(lib, str):
                module, _, version = lib.rpartition(":")
            else:
                module = lib.get("module") or (f"{lib['group']}:{lib['name']}" if lib.get("group") else "")
                version = lib.get("version")
                if isinstance(version, dict):
                    version = versions.get(version.get("ref", "")) if "ref" in version else version.get("strictly")
            if module and isinstance(version, str) and re.match(r"\d", version):
                deps.append(Dependency("Maven", module, version, version, rel, _line_of(text, alias), True))
        return deps
    for m in re.finditer(r"""["']([\w.\-]+):([\w.\-]+):(\d[\w.\-]*)["']""", text):
        line = text.count("\n", 0, m.start()) + 1
        deps.append(Dependency("Maven", f"{m.group(1)}:{m.group(2)}", m.group(3), m.group(3), rel, line, True))
    return deps


def apk_dependencies(resources_dir: Path, jadx_root: Path) -> list[Dependency]:
    """Gradle writes META-INF/<group>_<artifact>.version into the APK for AndroidX and many other libraries."""
    deps = []
    meta = resources_dir / "META-INF"
    for f in sorted(meta.glob("*.version")) if meta.is_dir() else []:
        version = f.read_text(errors="ignore").strip()
        group, _, artifact = f.stem.partition("_")
        if artifact and re.fullmatch(r"\d[\w.\-+]*", version):
            try:
                shown = f.resolve().relative_to(jadx_root.resolve()).as_posix()
            except ValueError:
                shown = f.name
            deps.append(Dependency("Maven", f"{group}:{artifact}", version, version, shown, 1, True))
    return deps


# Libraries that state their version in a comment or constant of the shipped file (npm package names).
BANNERS = (
    ("jquery", r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)"),
    ("jquery-ui", r"jQuery UI - v(\d+\.\d+\.\d+)"),
    ("bootstrap", r"Bootstrap v(\d+\.\d+\.\d+)"),
    ("angular", r"AngularJS v(\d+\.\d+\.\d+)"),
    ("vue", r"Vue\.js v(\d+\.\d+\.\d+)"),
    ("moment", r"//! version : (\d+\.\d+\.\d+)"),
    ("axios", r"[Aa]xios v(\d+\.\d+\.\d+)"),
    ("dompurify", r"DOMPurify (\d+\.\d+\.\d+)"),
    ("handlebars", r"handlebars v(\d+\.\d+\.\d+)"),
    ("underscore", r"Underscore\.js (\d+\.\d+\.\d+)"),
    ("lodash", r"Lodash <https://lodash\.com/>[\s\S]{0,600}?VERSION = '(\d+\.\d+\.\d+)'"),
)


def bundle_libraries(scripts: list[Path], root: Path) -> list[Dependency]:
    deps, seen = [], set()
    for path in scripts:
        text = path.read_text(errors="ignore")
        for name, pattern in BANNERS:
            m = re.search(pattern, text)
            if m and (name, m.group(1)) not in seen:
                seen.add((name, m.group(1)))
                deps.append(Dependency("npm", name, m.group(1), m.group(1), path.relative_to(root).as_posix(),
                                       text.count("\n", 0, m.start()) + 1, True))
    return deps


# ------------------------------------------------------------------------------ known vulnerabilities

def vulnerability_findings(deps: list[Dependency]) -> list[Finding]:
    """One finding per vulnerable library version, rated by its worst published advisory."""
    exact = list({(d.ecosystem, d.name, d.version): d for d in deps if d.version}.values())
    if not exact:
        return []
    ids_per_dep: list[list[str]] = []
    for start in range(0, len(exact), 500):
        chunk = exact[start:start + 500]
        status, data = _request(OSV_BATCH, {"queries": [
            {"package": {"name": d.name, "ecosystem": d.ecosystem}, "version": d.version} for d in chunk]})
        if status != 200 or not isinstance(data, dict):
            raise SupplyChainError(f"could not reach OSV.dev (status {status or 'no answer'})")
        ids_per_dep += [[v["id"] for v in r.get("vulns", [])] for r in data.get("results", [])]

    wanted = sorted({i for ids in ids_per_dep for i in ids})
    details = dict(zip(wanted[:MAX_DETAILS], _parallel(lambda i: _request(OSV_VULN.format(quote(i)))[1], wanted[:MAX_DETAILS])))

    findings = []
    for dep, ids in zip(exact, ids_per_dep):
        if not ids:
            continue
        groups = _merge_aliases([details.get(i) or {"id": i} for i in ids])
        worst = min((_severity(g) for g in groups), key=lambda s: SEVERITY_ORDER.get(s, 2))
        fixed = _fixed_version(dep, groups)
        names = [_display_id(g) for g in groups]
        upgrade = _upgrade_hint(dep, fixed)
        message = (f"{dep.name} {dep.version} has {len(groups)} known vulnerabilit{'y' if len(groups) == 1 else 'ies'} "
                   f"({', '.join(names[:4])}{', …' if len(names) > 4 else ''}), the worst rated {worst.lower()}. "
                   + (f"Fixed in {fixed}." if fixed else "Upgrade to the latest version."))
        findings.append(Finding("osv", SEVERITY_RULE.get(worst, "vulnerable-dependency"), "dependency", dep.file,
                                dep.line, message, "ERROR" if worst in ("CRITICAL", "HIGH") else "WARNING",
                                extra={"package": dep.name, "version": dep.version, "ecosystem": dep.ecosystem,
                                       "advisories": names, "fixed_in": fixed, "upgrade": upgrade,
                                       "direct": dep.direct}))
    return findings


def _merge_aliases(vulns: list[dict]) -> list[list[dict]]:
    """The same flaw is often listed as a GHSA, a PYSEC and a CVE entry: count it once."""
    groups: list[tuple[set, list[dict]]] = []
    for v in vulns:
        names = {v.get("id", "")} | set(v.get("aliases") or [])
        match = next((g for g in groups if g[0] & names), None)
        if match:
            match[0].update(names)
            match[1].append(v)
        else:
            groups.append((names, [v]))
    return [entries for _, entries in groups]


def _severity(group: list[dict]) -> str:
    rated = [str((v.get("database_specific") or {}).get("severity", "")).upper() for v in group]
    rated = [r for r in rated if r in SEVERITY_ORDER]
    return min(rated, key=SEVERITY_ORDER.get) if rated else "MODERATE"


def _display_id(group: list[dict]) -> str:
    names = sorted({group[0].get("id", "")} | {a for v in group for a in (v.get("aliases") or [])} |
                   {v.get("id", "") for v in group})
    cve = [n for n in names if n.startswith("CVE-")]
    return cve[0] if cve else next((n for n in names if n), "?")


def _vkey(version: str) -> tuple:
    return tuple((1, int(p)) if p.isdigit() else (0, p) for p in re.findall(r"\d+|[A-Za-z]+", version))


def _fixed_version(dep: Dependency, groups: list[list[dict]]) -> str | None:
    """The lowest version that fixes every advisory for this version (None if one has no fix yet)."""
    needed = []
    current = _vkey(dep.version or "")
    for group in groups:
        fixes = []
        for v in group:
            for affected in v.get("affected") or []:
                pkg = affected.get("package") or {}
                if pkg.get("name", "").lower() != dep.name.lower():
                    continue
                for r in affected.get("ranges") or []:
                    introduced = None
                    for event in r.get("events") or []:
                        if "introduced" in event:
                            introduced = event["introduced"]
                        elif "fixed" in event and introduced is not None:
                            if (introduced == "0" or _vkey(introduced) <= current) and current < _vkey(event["fixed"]):
                                fixes.append(event["fixed"])
                            introduced = None
        if not fixes:
            return None
        needed.append(min(fixes, key=_vkey))
    return max(needed, key=_vkey) if needed else None


def _upgrade_hint(dep: Dependency, fixed: str | None) -> str:
    target = fixed or "the latest version"
    if dep.ecosystem == "npm":
        return f"npm install {dep.name}@{fixed}" if fixed else f"npm install {dep.name}@latest"
    if dep.ecosystem == "PyPI":
        return f'pip install "{dep.name}>={fixed}"' if fixed else f"pip install --upgrade {dep.name}"
    return f"Update {dep.name} to {target} in your build.gradle and rebuild the app."


# ------------------------------------------------------------------------------ registry: invented, new, licence

def registry_findings(deps: list[Dependency], root: Path | None = None) -> list[Finding]:
    """For direct npm and PyPI dependencies: does the package exist, is it brand new, is its licence copyleft?"""
    scoped_private = _private_scopes(root) if root else set()
    direct = list({(d.ecosystem, d.name.lower()): d for d in deps
                   if d.direct and d.ecosystem in ("npm", "PyPI")
                   and not (d.name.startswith("@") and d.name.split("/")[0] in scoped_private)}.values())
    direct = direct[:MAX_REGISTRY_CHECKS]
    if not direct:
        return []
    if not enabled():
        raise SupplyChainError("switched off on this server (SUPPLY_CHAIN_CHECKS=off)")
    results = _parallel(_check_package, direct)
    failed = sum(1 for r in results if r is None)
    if failed:
        raise SupplyChainError(f"could not check {failed} of {len(direct)} packages with deps.dev and the registry")
    return [f for r in results for f in r]


def _private_scopes(root: Path) -> set[str]:
    scopes = set()
    for npmrc in root.rglob(".npmrc"):
        scopes |= set(re.findall(r"(?m)^\s*(@[\w.\-]+):registry\s*=", npmrc.read_text(errors="ignore")))
    return scopes


def _check_package(dep: Dependency) -> list[Finding] | None:
    system = DEPS_DEV_SYSTEM[dep.ecosystem]
    status, data = _request(DEPS_DEV.format(system, quote(dep.name, safe="")))
    first_published, default_version = None, None
    if status == 200 and isinstance(data, dict):
        versions = data.get("versions") or []
        dates = [v["publishedAt"] for v in versions if v.get("publishedAt")]
        first_published = min(dates) if dates else None
        default_version = next((v["versionKey"]["version"] for v in versions if v.get("isDefault")), None)
    elif status == 404:
        # deps.dev indexes new packages with a delay: ask the registry itself before calling a package invented.
        exists, first_published = _registry_lookup(dep)
        if exists is None:
            return None
        if not exists:
            return [Finding("registry", "dependency-not-found", "dependency", dep.file, dep.line,
                            f"{dep.name} does not exist on {'npm' if dep.ecosystem == 'npm' else 'PyPI'}.", "ERROR",
                            extra={"package": dep.name, "ecosystem": dep.ecosystem})]
    else:
        return None

    findings = []
    if first_published:
        age = (datetime.now(timezone.utc) - _parse_time(first_published)).days
        if age < NEW_PACKAGE_DAYS:
            findings.append(Finding("registry", "dependency-very-new", "dependency", dep.file, dep.line,
                                    f"{dep.name} was first published {age} day{'s' if age != 1 else ''} ago "
                                    f"({first_published[:10]}).", "WARNING",
                                    extra={"package": dep.name, "first_published": first_published[:10]}))
    version = dep.version or default_version
    if version:
        status, info = _request(DEPS_DEV_VERSION.format(system, quote(dep.name, safe=""), quote(version, safe="")))
        licences = (info or {}).get("licenses") or [] if status == 200 else []
        copyleft = [lic for lic in licences if _copyleft(lic)]
        if copyleft:
            findings.append(Finding("registry", "dependency-license-copyleft", "dependency", dep.file, dep.line,
                                    f"{dep.name} {version} is licensed {', '.join(copyleft)}.", "INFO",
                                    extra={"package": dep.name, "licenses": licences}))
    return findings


def _copyleft(expression: str) -> bool:
    """True when every alternative of an SPDX expression is GPL, AGPL or SSPL (LGPL is fine to use as a library)."""
    options = [o for o in re.split(r"\s+OR\s+", expression.strip("() ")) if o]
    return bool(options) and all(COPYLEFT.search(o) and not re.search(r"\bLGPL", o, re.I) for o in options)


def _registry_lookup(dep: Dependency) -> tuple[bool | None, str | None]:
    """(exists, first published) straight from npm or PyPI; exists is None if the registry did not answer."""
    if dep.ecosystem == "npm":
        status, data = _request(NPM_REGISTRY.format(quote(dep.name, safe="@")))
        if status == 404:
            return False, None
        if status == 200 and isinstance(data, dict):
            return True, (data.get("time") or {}).get("created")
        return None, None
    status, data = _request(PYPI_JSON.format(quote(dep.name, safe="")))
    if status == 404:
        return False, None
    if status == 200 and isinstance(data, dict):
        uploads = [f["upload_time_iso_8601"] for files in (data.get("releases") or {}).values() for f in files
                   if f.get("upload_time_iso_8601")]
        return True, min(uploads) if uploads else None
    return None, None


def _parse_time(value: str) -> datetime:
    value = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        parsed = datetime.fromisoformat(value[:19])
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def queried_at() -> str:
    """When the vulnerability database was asked, recorded in every report."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
