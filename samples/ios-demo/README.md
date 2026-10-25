# TaskPal for iPhone (demo .ipa with deliberate problems)

Test input for iPhone app scans. Build it, then upload `samples/ios-demo.ipa` on the "Scan my app" tab:

    .venv/bin/python samples/ios-demo/make_ipa.py

Planted on purpose (the keys are fake): App Transport Security switched off, plain http allowed for one server,
a development build (get-task-allow), a Stripe secret key in the program and a Google Maps key in config.json.
VibeGuard finds all five: 3 critical, 1 warning, 1 smell. The .ipa itself is not kept in git.

For a real open-source app, the UTM Remote app (Apache-2.0) is published as an .ipa on GitHub:

    curl -L -o samples/utm-remote.ipa https://github.com/utmapp/UTM/releases/download/v5.0.8/UTM-Remote.ipa
