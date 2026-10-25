"""Build samples/ios-demo.ipa: a small iPhone app ("TaskPal") with problems planted on purpose, for testing.

    .venv/bin/python samples/ios-demo/make_ipa.py

It is not a working app (the program inside is only a Mach-O header followed by its text), but it has everything
VibeGuard reads from an .ipa: Info.plist, a development provisioning profile, the program's text, config files and
frameworks. The keys are fake and are put together here, so this source file itself does not look like a leak.

Planted problems:
- App Transport Security switched off (NSAllowsArbitraryLoads) and plain http allowed for one server
- signed with a development profile (get-task-allow)
- a Stripe secret key in the program and a Google Maps API key in config.json
- plain http:// servers in the program
"""

from __future__ import annotations

import plistlib
import struct
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE.parent / "ios-demo.ipa"
APP = "Payload/TaskPal.app/"

# Fake keys, assembled so the source has no complete key in it.
STRIPE = "sk_" + "live_" + "51Hx" + "Q2eZvKYlo2C0FAKE" + "demoKeyDoNotUse" + "9f3kLmNpQr"
GOOGLE = "AI" + "za" + "SyD3moF4keKey" + "ForVibeGuard" + "Test012345"  # 39 characters, like a real one

INFO = {
    "CFBundleIdentifier": "com.example.taskpal",
    "CFBundleExecutable": "TaskPal",
    "CFBundleName": "TaskPal",
    "CFBundleDisplayName": "TaskPal",
    "CFBundleShortVersionString": "1.4.2",
    "CFBundleVersion": "42",
    "CFBundlePackageType": "APPL",
    "MinimumOSVersion": "15.0",
    "NSCameraUsageDescription": "Scan receipts and attach them to tasks.",
    "NSLocationWhenInUseUsageDescription": "Remind you of tasks when you arrive somewhere.",
    "NSContactsUsageDescription": "Share task lists with your contacts.",
    "NSAppTransportSecurity": {
        "NSAllowsArbitraryLoads": True,
        "NSExceptionDomains": {"legacy.taskpal-demo.com": {"NSExceptionAllowsInsecureHTTPLoads": True}},
    },
}

ENTITLEMENTS = {"application-identifier": "ABCDE12345.com.example.taskpal", "get-task-allow": True,
                "keychain-access-groups": ["ABCDE12345.com.example.taskpal"]}


def mobileprovision() -> bytes:
    """A provisioning profile is a signed (CMS) file with a plist inside; the signature bytes here are filler."""
    profile = plistlib.dumps({"AppIDName": "TaskPal Dev", "Name": "TaskPal Development", "TeamName": "Example Team",
                              "Entitlements": ENTITLEMENTS, "ProvisionsAllDevices": False}, fmt=plistlib.FMT_XML)
    return b"\x30\x82\x1f\x00" + b"\x00" * 60 + profile + b"\x00" * 40


def program() -> bytes:
    """A 64-bit Mach-O header (no encryption load command, so the text is readable) followed by the app's strings."""
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0)
    strings = [
        "TaskPal/APIClient.swift", "https://api.taskpal-demo.com/v1/tasks", "http://legacy.taskpal-demo.com/sync",
        "http://images.taskpal-demo.com/avatars", "Authorization: Bearer %@", "Failed to decode task list",
        f"stripeSecretKey={STRIPE}", "https://checkout.stripe.com/pay", "com.example.taskpal.session",
    ]
    return header + b"\x00" * 64 + b"\x00".join(s.encode() for s in strings) + b"\x00"


def build(out: Path = OUT) -> Path:
    files = {
        "Info.plist": plistlib.dumps(INFO, fmt=plistlib.FMT_BINARY),
        "embedded.mobileprovision": mobileprovision(),
        "TaskPal": program(),
        # Firebase's GoogleService-Info.plist keys are public by design, so the leak is the Maps key in config.json.
        "GoogleService-Info.plist": plistlib.dumps({"BUNDLE_ID": "com.example.taskpal", "PROJECT_ID": "taskpal-demo"},
                                                   fmt=plistlib.FMT_XML),
        "config.json": (f'{{"apiBase": "http://legacy.taskpal-demo.com", "googleMapsKey": "{GOOGLE}", "analytics": true}}\n').encode(),
        "Frameworks/Alamofire.framework/Info.plist": plistlib.dumps({"CFBundleIdentifier": "org.alamofire.Alamofire",
                                                                    "CFBundleShortVersionString": "5.4.0"}),
    }
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(APP + name, data)
    return out


if __name__ == "__main__":
    print(f"built {build()}")
