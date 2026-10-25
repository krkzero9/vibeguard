"""iPhone apps (.ipa): the app's settings, permissions and the text inside it.

Swift and Objective-C are compiled to machine code, which free tools cannot turn back into readable source, so
this reads what an .ipa does carry in readable form:

- Info.plist: App Transport Security switched off or relaxed for some servers, the permissions the app asks for
  (NS...UsageDescription), its bundle id and version.
- embedded.mobileprovision: the get-task-allow entitlement of a development build.
- Text inside the app (strings of the main program, plists, JSON and other text files): leaked keys (Gitleaks) and
  the servers it talks to.

App Store downloads are encrypted (FairPlay); the report says so, because the program's text cannot be read then.
"""

from __future__ import annotations

import plistlib
import re
import shutil
import struct
import tempfile
import zipfile
from pathlib import Path, PurePosixPath

from scanner.ingest import IngestError, UnpackedApk
from scanner.scan import Finding, ScanError, _dedupe, run_gitleaks

MAX_UNPACKED_BYTES = 1024 * 1024 * 1024
MAX_TEXT_FILE_BYTES = 2 * 1024 * 1024
TEXT_SUFFIXES = (".plist", ".json", ".js", ".html", ".txt", ".xcconfig", ".strings", ".xml", ".env", ".cfg", ".conf")
URL_RE = re.compile(r"https?://[A-Za-z0-9.\-]+(?::\d+)?(?:/[^\s\"'<>\\]*)?")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0"}
NOISE_HOSTS = {"www.apple.com", "apple.com", "www.w3.org", "itunes.apple.com", "ns.adobe.com", "schemas.apple.com"}


def scan_ipa(ipa_path: Path) -> tuple[UnpackedApk, dict, dict]:
    """Unpack and check one .ipa. Returns (bundle, map, scan_result) for triage, AI and report."""
    work_dir = Path(tempfile.mkdtemp(prefix="vibeguard-ipa-"))
    try:
        app_dir = _unpack(ipa_path, work_dir / "unpacked")
        info = _read_plist(app_dir / "Info.plist")
        if not info:
            raise IngestError("Info.plist is missing or unreadable")
        root = work_dir / "ipa"  # evidence files, shown in the report with line numbers
        root.mkdir()
        findings: list[Finding] = []
        errors: list[str] = []

        info_xml = plistlib.dumps(info, fmt=plistlib.FMT_XML).decode("utf-8", "replace")
        (root / "Info.plist.xml").write_text(info_xml)
        findings += _transport_security(info, info_xml)
        entitlements = _entitlements(app_dir)
        if entitlements is not None:
            ent_xml = plistlib.dumps(entitlements, fmt=plistlib.FMT_XML).decode("utf-8", "replace")
            (root / "entitlements.xml").write_text(ent_xml)
            if entitlements.get("get-task-allow") is True:
                findings.append(Finding("ipa", "ios-debuggable", "security", "entitlements.xml",
                                        _line(ent_xml, "get-task-allow"),
                                        "The app is signed with a development profile (get-task-allow).", "ERROR"))

        executable = app_dir / str(info.get("CFBundleExecutable", ""))
        encrypted = executable.is_file() and _is_encrypted(executable)
        text_dir = root / "text"
        text_dir.mkdir()
        if executable.is_file() and not encrypted:
            strings = "\n".join(m.decode("ascii") for m in re.findall(rb"[\x20-\x7e]{8,}", executable.read_bytes()))
            (text_dir / f"{executable.name}.strings.txt").write_text(strings + "\n")
        _copy_text_files(app_dir, text_dir)
        try:
            findings += run_gitleaks(root, [text_dir], work_dir / "gitleaks.json")
        except ScanError as e:
            errors.append(f"gitleaks: {e}")
        findings = _dedupe(findings)

        bundle_id = str(info.get("CFBundleIdentifier", ipa_path.stem))
        endpoints = _endpoints(text_dir, root)
        app_map = {
            "package_name": bundle_id,
            "permissions": [f"{k.removeprefix('NS').removesuffix('UsageDescription')}: {v}"
                            for k, v in sorted(info.items()) if k.startswith("NS") and k.endswith("UsageDescription")],
            "app_code": {"packages": [bundle_id], "source_dirs": [str(text_dir)], "java_files": 0},
            "libraries": [{"name": f.stem, "category": "library", "prefix": f.stem}
                          for f in sorted((app_dir / "Frameworks").glob("*.framework"))],
            "library_versions": [],
            "unrecognized_code": [],
            "endpoints": endpoints,
            "stats": {"total_java_files": 0, "library_prefixes_found": 0},
        }
        by_category: dict[str, int] = {}
        for f in findings:
            by_category[f.category] = by_category.get(f.category, 0) + 1
        scan_result = {"findings": [f.to_dict() for f in findings], "counts": {"total": len(findings), **by_category},
                       "errors": errors, "signature": None}
        unpacked = UnpackedApk(apk_path=ipa_path, work_dir=work_dir, sources_dir=root / "_", resources_dir=root,
                               manifest_path=root / "Info.plist.xml", package_name=bundle_id,
                               permissions=app_map["permissions"],
                               provenance={"engine": "ipa", "bundle_id": bundle_id,
                                           "version": str(info.get("CFBundleShortVersionString", "")),
                                           "encrypted": encrypted})
        unpacked.warnings.append("iPhone apps are compiled, so VibeGuard checks the app's settings, permissions and the "
                                 "text inside it (keys and servers), not the Swift or Objective-C code itself.")
        if encrypted:
            unpacked.warnings.append("This .ipa is encrypted (downloaded from the App Store), so the text inside the main "
                                     "program could not be read. Export the .ipa from Xcode (Product → Archive → "
                                     "Distribute App) and scan that instead.")
        return unpacked, app_map, scan_result
    except Exception:
        shutil.rmtree(work_dir, ignore_errors=True)
        raise


def _unpack(ipa: Path, dest: Path) -> Path:
    """Safe unpack of Payload/<App>.app: no absolute or .. paths, no links, a size limit."""
    try:
        archive = zipfile.ZipFile(ipa)
    except zipfile.BadZipFile as e:
        raise IngestError(f"not a valid .ipa file ({e})") from e
    total = 0
    with archive:
        apps = sorted({PurePosixPath(n).parts[1] for n in archive.namelist()
                       if n.startswith("Payload/") and len(PurePosixPath(n).parts) > 2
                       and PurePosixPath(n).parts[1].endswith(".app")})
        if not apps:
            raise IngestError("the file has no Payload/<App>.app folder")
        prefix = f"Payload/{apps[0]}/"
        for member in archive.infolist():
            name = member.filename
            if not name.startswith(prefix) or member.is_dir():
                continue
            parts = PurePosixPath(name).parts
            if name.startswith("/") or ".." in parts or (member.external_attr >> 16) & 0o170000 == 0o120000:
                continue
            total += member.file_size
            if total > MAX_UNPACKED_BYTES:
                raise IngestError("the app is too large to unpack")
            target = dest.joinpath(*parts[2:])
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(member) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out)
    return dest


def _read_plist(path: Path) -> dict:
    try:
        data = plistlib.loads(path.read_bytes())
    except (OSError, plistlib.InvalidFileException, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _line(text: str, needle: str) -> int:
    i = text.find(needle)
    return text.count("\n", 0, i) + 1 if i >= 0 else 1


def _transport_security(info: dict, info_xml: str) -> list[Finding]:
    ats = info.get("NSAppTransportSecurity")
    if not isinstance(ats, dict):
        return []
    findings = []
    if ats.get("NSAllowsArbitraryLoads") is True:
        findings.append(Finding("ipa", "ios-ats-disabled", "security", "Info.plist.xml",
                                _line(info_xml, "NSAllowsArbitraryLoads"),
                                "App Transport Security is switched off (NSAllowsArbitraryLoads).", "WARNING"))
    for domain, rules in sorted((ats.get("NSExceptionDomains") or {}).items()):
        if isinstance(rules, dict) and (rules.get("NSExceptionAllowsInsecureHTTPLoads") is True
                                        or rules.get("NSTemporaryExceptionAllowsInsecureHTTPLoads") is True):
            findings.append(Finding("ipa", "ios-ats-exception", "security", "Info.plist.xml",
                                    _line(info_xml, f"<key>{domain}</key>"),
                                    f"Plain http:// is allowed for {domain}.", "INFO"))
    return findings


def _entitlements(app_dir: Path) -> dict | None:
    """The entitlements inside embedded.mobileprovision (a signed file with a plist inside)."""
    profile = app_dir / "embedded.mobileprovision"
    if not profile.is_file():
        return None
    data = profile.read_bytes()
    start, end = data.find(b"<?xml"), data.find(b"</plist>")
    if start < 0 or end < 0:
        return None
    try:
        parsed = plistlib.loads(data[start:end + len(b"</plist>")])
    except (plistlib.InvalidFileException, ValueError):
        return None
    ent = parsed.get("Entitlements") if isinstance(parsed, dict) else None
    return ent if isinstance(ent, dict) else None


LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64 = 0x21, 0x2C


def _is_encrypted(executable: Path) -> bool:
    """True if the (first slice of the) Mach-O program is FairPlay-encrypted (cryptid != 0)."""
    with executable.open("rb") as f:
        head = f.read(4096 * 16)
    offset = 0
    if head[:4] == b"\xca\xfe\xba\xbe":  # universal binary: look at the first architecture
        if len(head) < 28:
            return False
        offset = struct.unpack(">I", head[16:20])[0]
        with executable.open("rb") as f:
            f.seek(offset)
            head = f.read(4096 * 16)
    magic = head[:4]
    if magic not in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        return False
    is64 = magic == b"\xcf\xfa\xed\xfe"
    ncmds = struct.unpack("<I", head[16:20])[0]
    pos = 32 if is64 else 28
    for _ in range(min(ncmds, 512)):
        if pos + 20 > len(head):
            break
        cmd, size = struct.unpack("<II", head[pos:pos + 8])
        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            return struct.unpack("<I", head[pos + 16:pos + 20])[0] != 0
        if size < 8:
            break
        pos += size
    return False


def _copy_text_files(app_dir: Path, text_dir: Path) -> None:
    """Readable files from the app bundle (binary plists converted to XML), for the secret scan."""
    for path in sorted(app_dir.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in TEXT_SUFFIXES or path.stat().st_size > MAX_TEXT_FILE_BYTES:
            continue
        rel = path.relative_to(app_dir)
        target = text_dir / "bundle" / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if path.suffix.lower() == ".plist":
            data = _read_plist(path)
            if data:
                target.write_text(plistlib.dumps(data, fmt=plistlib.FMT_XML).decode("utf-8", "replace"))
                continue
        shutil.copyfile(path, target)


def _endpoints(text_dir: Path, root: Path) -> list[dict]:
    endpoints: dict[str, dict] = {}
    for path in sorted(text_dir.rglob("*")):
        if not path.is_file():
            continue
        text = path.read_text(errors="ignore")
        for m in URL_RE.finditer(text):
            url = m.group(0).rstrip(".,;)")
            host = (re.match(r"https?://([^/:]+)", url) or [None, ""])[1].lower()
            if not host or host in NOISE_HOSTS or "." not in host:
                continue
            e = endpoints.setdefault(url, {"url": url, "host": host, "in_app_code": True, "locations": [],
                                           "insecure": url.startswith("http://") and host not in LOCAL_HOSTS})
            if len(e["locations"]) < 5:
                e["locations"].append({"file": str(path.relative_to(root)), "line": text.count("\n", 0, m.start()) + 1})
    return sorted(endpoints.values(), key=lambda e: (not e["insecure"], e["host"], e["url"]))[:200]
