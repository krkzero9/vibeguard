"""German translations for VibeGuard (informal "du", as usual for developer tools).

EXACT maps an English sentence (whitespace squashed) to German. PATTERNS handles sentences with numbers or
names in them: (regex matching the whole English text, German replacement with $1, $2 ...); a captured
group that is itself an EXACT key (like "app" / "website") is translated too.

`python -m scanner.i18n_de` writes static/i18n-de.js, which static/i18n.js uses in the browser.
"""

from __future__ import annotations

import json
from pathlib import Path

PAGES = {
    # ---------------------------------------------------------------- header, sign-in
    "VibeGuard home": "VibeGuard Startseite",
    "scan · explain · fix": "scannen · erklären · beheben",
    "Sign out": "Abmelden",
    "Built it with AI? Make sure it's safe to ship.": "Mit KI gebaut? Sorg dafür, dass es sicher ist.",
    "Drop in your app, website or code. We find the holes AI left behind, explain them in plain words, and fix them for you. Only scan what's yours.":
        "Lade deine App, Website oder deinen Code hoch. Wir finden die Lücken, die die KI hinterlassen hat, erklären "
        "sie in einfachen Worten und beheben sie für dich. Scanne nur, was dir gehört.",
    "Sign in to scan": "Zum Scannen anmelden",
    "Free scans are counted per person, so we need a verified email. No password needed.":
        "Kostenlose Scans werden pro Person gezählt, deshalb brauchen wir eine bestätigte E-Mail-Adresse. Ein "
        "Passwort ist nicht nötig.",
    "Continue with Google": "Weiter mit Google",
    "or get a sign-in link by email": "oder Anmeldelink per E-Mail",
    "Email": "E-Mail",
    "you@example.com": "du@beispiel.de",
    "Email me a sign-in link": "Anmeldelink per E-Mail senden",
    "Send code": "Code senden",
    "Demo inbox: no email was sent": "Demo-Postfach: Es wurde keine E-Mail gesendet",
    "This server runs in email demo mode, so the code is shown here. With SMTP configured it arrives by email.":
        "Dieser Server läuft im E-Mail-Demomodus, deshalb wird der Code hier angezeigt. Mit eingerichtetem SMTP "
        "kommt er per E-Mail.",
    "6-digit code": "6-stelliger Code",
    "Sign in": "Anmelden",
    "Send a new code": "Neuen Code senden",
    "Use a different email": "Andere E-Mail-Adresse verwenden",
    "Could not load the sign-in library": "Die Anmeldung konnte nicht geladen werden",
    "Unlimited scans on this account.": "Unbegrenzte Scans für dieses Konto.",
    # ---------------------------------------------------------------- tabs and forms
    "Android app": "Android-App",
    "Mobile app": "Mobile App",
    "Choose an app file": "App-Datei auswählen",
    "Drop your .apk or .ipa file here": "Zieh deine .apk- oder .ipa-Datei hierher",
    "Please choose a file ending in .apk (Android) or .ipa (iPhone)": "Bitte wähle eine Datei mit der Endung .apk (Android) oder .ipa (iPhone)",
    "Please upload an app file ending in .apk (Android) or .ipa (iPhone).": "Bitte lade eine App-Datei mit der Endung .apk (Android) oder .ipa (iPhone) hoch.",
    "This file couldn't be opened as an iPhone app. Make sure it's a complete .ipa file exported from Xcode.":
        "Diese Datei konnte nicht als iPhone-App geöffnet werden. Achte darauf, dass es eine vollständige, aus Xcode exportierte .ipa-Datei ist.",
    "iPhone app settings check": "Prüfung der iPhone-App-Einstellungen",
    "iPhone apps are compiled: VibeGuard checks the app's settings, permissions, keys and servers, not its Swift or Objective-C code.":
        "iPhone-Apps sind kompiliert: VibeGuard prüft Einstellungen, Berechtigungen, Schlüssel und Server der App, nicht ihren Swift- oder Objective-C-Code.",
    "iPhone apps are compiled, so VibeGuard checks the app's settings, permissions and the text inside it (keys and servers), not the Swift or Objective-C code itself.":
        "iPhone-Apps sind kompiliert, daher prüft VibeGuard die Einstellungen, Berechtigungen und den Text in der App (Schlüssel und Server), nicht den Swift- oder Objective-C-Code selbst.",
    "This .ipa is encrypted (downloaded from the App Store), so the text inside the main program could not be read. Export the .ipa from Xcode (Product → Archive → Distribute App) and scan that instead.":
        "Diese .ipa ist verschlüsselt (aus dem App Store geladen), daher konnte der Text im Hauptprogramm nicht gelesen werden. Exportiere die .ipa aus Xcode (Product → Archive → Distribute App) und scanne diese.",
    "This is a Flutter app: its Dart code is compiled into libapp.so, so the code rules cover only the Android part of the app. Keys and passwords in the compiled Dart code were still checked.":
        "Dies ist eine Flutter-App: Ihr Dart-Code ist in libapp.so kompiliert, daher decken die Code-Regeln nur den Android-Teil der App ab. Schlüssel und Passwörter im kompilierten Dart-Code wurden trotzdem geprüft.",
    "Website": "Website",
    "Fix my code": "Meinen Code beheben",
    "Choose an APK file": "APK-Datei auswählen",
    "Drop your .apk file here": "Zieh deine .apk-Datei hierher",
    "or click to choose one (up to": "oder klicke, um eine auszuwählen (bis zu",
    "MB)": "MB)",
    "I own this app, or I have permission to test it.":
        "Diese App gehört mir, oder ich habe die Erlaubnis, sie zu testen.",
    "Free: see how many problems your app has and what they are. The $29 Quick-Scan & Report shows where each one is and how to fix it.":
        "Kostenlos: Sieh, wie viele Probleme deine App hat und welche. Der Quick-Scan & Report für 29 $ zeigt, wo jedes steckt "
        "und wie du es behebst.",
    "Decompiler": "Decompiler",
    "Fast · jadx": "Schnell · jadx",
    "Deep · VibeGuard engine": "Gründlich · VibeGuard-Engine",
    "Scan app": "App scannen",
    "or view an example report": "oder einen Beispielbericht ansehen",
    "About 1 minute. Decompiles the whole app in one pass.":
        "Etwa 1 Minute. Dekompiliert die ganze App in einem Durchgang.",
    "About 13 minutes. The VibeGuard deep engine decompiles each method separately and records where every fact "
    "came from. Same issues as jadx.":
        "Etwa 13 Minuten. Die gründliche VibeGuard-Engine dekompiliert jede Methode einzeln und hält fest, woher "
        "jede Angabe stammt. Dieselben Probleme wie mit jadx.",
    "(The deep engine is not installed on this server.)":
        "(Die gründliche Engine ist auf diesem Server nicht installiert.)",
    "Website address": "Website-Adresse",
    "https://myapp.com": "https://meine-app.de",
    "We load the page like a visitor would, check the code it sends to browsers and the server's security settings. "
    "Nothing is changed on your site. You can only scan websites you own.":
        "Wir laden die Seite wie ein Besucher und prüfen den Code, den sie an Browser sendet, sowie die "
        "Sicherheitseinstellungen des Servers. An deiner Website wird nichts verändert. Du kannst nur Websites "
        "scannen, die dir gehören.",
    "Just trying VibeGuard?": "Willst du VibeGuard nur ausprobieren?",
    "Scan the built-in demo site": "Scanne die eingebaute Demo-Website",
    "(it has problems planted on purpose).": "(sie enthält absichtlich eingebaute Probleme).",
    "Prove you own this site": "Beweise, dass dir diese Website gehört",
    "Easiest: add one tag to your homepage": "Am einfachsten: ein Tag auf deiner Startseite einfügen",
    "(works even if the rest of your site needs a login)":
        "(funktioniert auch, wenn der Rest deiner Website eine Anmeldung braucht)",
    "Copy": "Kopieren",
    "Put it inside": "Füge es ein in",
    "of": "von",
    ". In Next.js (app folder), add this to": ". In Next.js (app-Ordner) fügst du das hier hinzu:",
    "Or upload a file instead": "Oder stattdessen eine Datei hochladen",
    "Create": "Erstelle",
    "(or a": "(oder einen",
    "folder next to your index.html) containing only this line, so it opens at":
        "-Ordner neben deiner index.html) mit nur dieser Zeile, sodass sie erreichbar ist unter",
    "If your site sends every page to a login screen, let": "Wenn deine Website jede Seite zur Anmeldung umleitet, lass",
    "through your middleware.": "in deiner Middleware durch.",
    "Then deploy and press": "Dann veröffentlichen und klicke auf",
    "Scan website": "Website scannen",
    "again. You can remove it afterwards.": "erneut. Danach kannst du es wieder entfernen.",
    "I own this website, or I have permission to test it.":
        "Diese Website gehört mir, oder ich habe die Erlaubnis, sie zu testen.",
    "Free: see how many problems your site has and what they are. The $29 Quick-Scan & Report shows where each one is and how to fix it.":
        "Kostenlos: Sieh, wie viele Probleme deine Website hat und welche. Der Quick-Scan & Report für 29 $ zeigt, wo jedes "
        "steckt und wie du es behebst.",
    "How do I prove I own it?": "Wie beweise ich, dass sie mir gehört?",
    "No proof needed": "Kein Nachweis nötig",
    "This site runs on your own computer, so you can scan it straight away.":
        "Diese Website läuft auf deinem eigenen Computer, du kannst sie also sofort scannen.",
    "This site is on this server's trusted list, so you can scan it straight away.":
        "Diese Website steht auf der Vertrauensliste dieses Servers, du kannst sie also sofort scannen.",
    "We couldn't confirm you own this site yet": "Wir konnten noch nicht bestätigen, dass dir diese Website gehört",
    "Before we scan a website we check that its owner added a small tag or file to it. It takes a minute:":
        "Bevor wir eine Website scannen, prüfen wir, ob ihr Eigentümer ein kleines Tag oder eine Datei hinzugefügt "
        "hat. Das dauert eine Minute:",
    "Enter the website address first": "Gib zuerst die Website-Adresse ein",
    "Choose a .zip of your project": "Wähle eine .zip-Datei deines Projekts",
    "Drop your project's .zip here": "Zieh die .zip-Datei deines Projekts hierher",
    "or click to choose one (up to 50 MB, leave out build folders). Signing keys and local secret files are "
    "dropped automatically.":
        "oder klicke, um eine auszuwählen (bis zu 50 MB, ohne Build-Ordner). Signaturschlüssel und lokale "
        "geheime Dateien werden automatisch weggelassen.",
    "We scan your source code with the same rules as the app and website scans. For $99 we fix every critical issue "
    "and warning, and keep a fix only when a re-scan proves the problem is gone. Works for Android apps (Java, "
    "Kotlin, AndroidManifest.xml) and web apps (JavaScript, TypeScript, React, Next.js).":
        "Wir scannen deinen Quellcode mit denselben Regeln wie die App- und Website-Scans. Für 99 $ beheben wir jedes kritische "
        "Problem und jede Warnung und behalten eine Korrektur nur, wenn ein erneuter Scan beweist, dass das Problem "
        "weg ist. Funktioniert für Android-Apps (Java, Kotlin, AndroidManifest.xml) und Web-Apps (JavaScript, "
        "TypeScript, React, Next.js).",
    "I own this code, or I have permission to change it.":
        "Dieser Code gehört mir, oder ich habe die Erlaubnis, ihn zu ändern.",
    "Scan source code": "Quellcode scannen",
    "Please choose a .zip of your project": "Bitte wähle eine .zip-Datei deines Projekts",
    "Please choose a file ending in .apk": "Bitte wähle eine Datei mit der Endung .apk",
    # ---------------------------------------------------------------- progress, errors
    "Scanning…": "Wird gescannt…",
    "Keep this tab open until the report appears.": "Lass diesen Tab offen, bis der Bericht erscheint.",
    "Cancel scan": "Scan abbrechen",
    "Stops the scan straight away. No free scan is used.":
        "Stoppt den Scan sofort. Es wird kein kostenloser Scan verbraucht.",
    "That didn't work": "Das hat nicht geklappt",
    "Try again": "Erneut versuchen",
    "Uploading the app": "App wird hochgeladen",
    "VibeGuard deep engine: reverse-engineering the app method by method (the longest step)":
        "Gründliche VibeGuard-Engine: Die App wird Methode für Methode zurückentwickelt (der längste Schritt)",
    "Unpacking and decompiling the code": "Code wird entpackt und dekompiliert",
    "Mapping permissions, servers and libraries": "Berechtigungen, Server und Bibliotheken werden erfasst",
    "Scanning for security problems and bugs": "Suche nach Sicherheitsproblemen und Fehlern",
    "Writing plain-English explanations": "Verständliche Erklärungen werden geschrieben",
    "Uploading your project": "Dein Projekt wird hochgeladen",
    "Unpacking it safely": "Es wird sicher entpackt",
    "Scanning the code with the same rules as the app scan": "Code wird mit denselben Regeln wie beim App-Scan geprüft",
    "Checking the website's security settings": "Sicherheitseinstellungen der Website werden geprüft",
    "Loading the page and capturing its code": "Seite wird geladen und ihr Code erfasst",
    "Scanning the code for security problems": "Code wird auf Sicherheitsprobleme geprüft",
    "Taking longer than usual. Still working…": "Dauert länger als üblich. Läuft noch…",
    "Couldn't reach the scanner. Is the server still running?": "Der Scanner ist nicht erreichbar. Läuft der Server noch?",
    "The scan took too long and was stopped. Try again, or choose the Fast · jadx decompiler.":
        "Der Scan hat zu lange gedauert und wurde gestoppt. Versuch es erneut oder wähle den Decompiler Schnell · jadx.",
    "The example report couldn't be loaded.": "Der Beispielbericht konnte nicht geladen werden.",
    "Scan cancelled. No free scan was used.": "Scan abgebrochen. Es wurde kein kostenloser Scan verbraucht.",
    "Your deep scan is still running": "Dein gründlicher Scan läuft noch",
    "Your scan is still running": "Dein Scan läuft noch",
    "You can leave this page or switch apps. The report opens here when it's done.":
        "Du kannst diese Seite verlassen oder die App wechseln. Der Bericht öffnet sich hier, sobald er fertig ist.",
    "The scan is no longer running. Please start it again.": "Der Scan läuft nicht mehr. Bitte starte ihn erneut.",
    "Couldn't copy - select the text instead": "Kopieren nicht möglich – markiere den Text stattdessen",
    "Copied": "Kopiert",
    # ---------------------------------------------------------------- report
    "Fix before you release": "Vor der Veröffentlichung beheben",
    "Fix soon": "Bald beheben",
    "Clean up when you can": "Aufräumen, wenn du Zeit hast",
    "Critical": "Kritisch",
    "Warning": "Warnung",
    "Warnings": "Warnungen",
    "Smell": "Smell",
    "Code smells": "Code-Smells",
    "Smells": "Smells",
    "Example report · F-Droid, an open-source app store": "Beispielbericht · F-Droid, ein Open-Source-App-Store",
    "✓ Paid · full report unlocked": "✓ Bezahlt · vollständiger Bericht freigeschaltet",
    "Copy one prompt to fix everything": "Einen Prompt kopieren, der alles behebt",
    "📋 Copy one prompt to fix everything": "📋 Einen Prompt kopieren, der alles behebt",
    "The waitlist isn't reachable right now. Please try again in a few minutes.": "Die Warteliste ist gerade nicht erreichbar. Bitte versuch es in ein paar Minuten noch einmal.",
    "Send it to your developer": "Schick ihn deiner Entwicklerin oder deinem Entwickler",
    "Every issue with its file, line and fix, in one report you can share.": "Jedes Problem mit Datei, Zeile und Korrektur, in einem Bericht zum Weitergeben.",
    "See how to fix each one": "Sieh, wie du jedes behebst",
    "Where each problem is, why it matters and how to fix it, with one prompt for your AI tool.":
        "Wo jedes Problem ist, warum es wichtig ist und wie du es behebst, mit einem Prompt für dein KI-Tool.",
    # sign-in screen
    "Find what's risky in your app": "Finde, was in deiner App riskant ist,",
    "before your users do.": "bevor es deine Nutzer tun.",
    "Leaked keys and passwords": "Geleakte Schlüssel und Passwörter",
    "Data sent without encryption": "Daten ohne Verschlüsselung",
    "Open data anyone can read": "Offene Daten, die jeder lesen kann",
    "Code that can be tricked": "Code, der sich austricksen lässt",
    "Risky libraries": "Riskante Bibliotheken",
    "📱 Android": "📱 Android", "🍏 iPhone": "🍏 iPhone", "🌐 Website": "🌐 Website", "🧩 Source code": "🧩 Quellcode",
    "Sign in to start your free scan": "Melde dich an, um deinen kostenlosen Scan zu starten",
    "A free scan, no card needed": "Ein kostenloser Scan, keine Karte nötig",
    "No password: you sign in with your account": "Kein Passwort: Du meldest dich mit deinem Konto an",
    "Only you can see your results": "Nur du siehst deine Ergebnisse",
    "See an example report first": "Erst einen Beispielbericht ansehen",
    "Back to home": "Zur Startseite",
    # free result, source preview and fix result as one page
    "🔓 Unlock the full report": "🔓 Den ganzen Bericht freischalten",
    "Unlock the full report": "Den ganzen Bericht freischalten",
    "See where each problem is, why it matters and how to fix it, with one prompt that fixes everything.":
        "Sieh, wo jedes Problem ist, warum es wichtig ist und wie du es behebst, mit einem Prompt, der alles behebt.",
    "See the plans": "Die Pakete ansehen",
    "What we found": "Was wir gefunden haben",
    "Unlock to see where each one is and how to fix it": "Schalte frei, um zu sehen, wo jedes ist und wie du es behebst",
    "🔒 Where it is, why it matters and how to fix it are in the full report.":
        "🔒 Wo es ist, warum es wichtig ist und wie du es behebst, steht im ganzen Bericht.",
    "🛠 Fix it for me": "🛠 Für mich beheben",
    "Every fix is checked by a second scan. You get the fixed project, a patch and a pull request.":
        "Jede Korrektur wird von einem zweiten Scan geprüft. Du bekommst das behobene Projekt, einen Patch und einen Pull-Request.",
    "What we checked": "Was wir geprüft haben",
    "Want it all cleaned up?": "Soll alles aufgeräumt werden?",
    "See the audit": "Das Audit ansehen",
    "Who fixes what": "Wer was behebt",
    "Tap a card for details": "Tippe auf eine Karte für Details",
    "We fix it": "Wir beheben es", "You do it": "Du machst es", "In the audit": "Im Audit",
    "Nothing for you to do 🎉": "Für dich gibt es nichts zu tun 🎉",
    "Secure & Auto-Fix fixes this in your code and keeps the fix only when a second scan proves it worked.":
        "Secure & Auto-Fix behebt das in deinem Code und behält die Korrektur nur, wenn ein zweiter Scan zeigt, dass sie funktioniert.",
    "Only you can do this: revoke the key in the provider's dashboard and create a new one. We explain every step.":
        "Das kannst nur du tun: Widerrufe den Schlüssel im Dashboard des Anbieters und erstelle einen neuen. Wir erklären jeden Schritt.",
    "Only you can do this: upgrade the library. We give you the exact command.":
        "Das kannst nur du tun: Aktualisiere die Bibliothek. Wir geben dir den genauen Befehl.",
    "The Deep Architecture Audit takes care of this, with a plan for each change.":
        "Das Deep Architecture Audit kümmert sich darum, mit einem Plan für jede Änderung.",
    "How we checked the fixes": "Wie wir die Korrekturen geprüft haben",
    "⚠ Check the new problems": "⚠ Prüfe die neuen Probleme",
    "✅ Fixes proven by a second scan": "✅ Korrekturen durch einen zweiten Scan bestätigt",
    "⬇ Download the fixed project": "⬇ Das behobene Projekt herunterladen",
    "Or apply only the changes: git apply fixes.patch": "Oder nur die Änderungen anwenden: git apply fixes.patch",
    "Pull request": "Pull-Request", "How we checked": "Wie wir geprüft haben",
    "Open it as a pull request": "Als Pull-Request öffnen",
    "We put every kept fix into one commit on a new branch. Nothing is merged until you review it.":
        "Wir legen jede behaltene Korrektur in einen Commit auf einem neuen Branch. Nichts wird zusammengeführt, bevor du es geprüft hast.",
    "Open on GitHub": "Auf GitHub öffnen",
    "What we changed": "Was wir geändert haben",
    "Tap a card to see the change": "Tippe auf eine Karte, um die Änderung zu sehen",
    "There was nothing to fix.": "Es gab nichts zu beheben.",
    "Do it yourself": "Selbst erledigen", "Left as is": "Unverändert",
    "You do this": "Das machst du", "Not in this plan": "Nicht in diesem Paket",
    "Cleaned up in the Deep Architecture Audit.": "Wird im Deep Architecture Audit aufgeräumt.",
    "The change": "Die Änderung",
    "Tick a card or drag it to Fixed": "Hake eine Karte ab oder zieh sie nach „Behoben“",
    "Fixed": "Behoben",
    "Tick a card when it's fixed": "Hake eine Karte ab, wenn sie behoben ist",
    "Nothing here 🎉": "Nichts hier 🎉",
    "Mark as not fixed": "Als nicht behoben markieren",
    "Rather not fix it yourself?": "Lieber nicht selbst beheben?",
    "Upload your code and we fix it for you. Every fix is checked by a second scan.":
        "Lade deinen Code hoch und wir beheben es für dich. Jede Korrektur wird von einem zweiten Scan geprüft.",
    "Fix my code · $99": "Meinen Code beheben · 99 $",
    # the downloaded report (SonarQube-style)
    "Overview": "Übersicht", "Files": "Dateien", "Security categories": "Sicherheitskategorien",
    "Quality gate": "Qualitätsschwelle", "Passed": "Bestanden", "Failed": "Nicht bestanden",
    "No critical issues or warnings.": "Keine kritischen Probleme oder Warnungen.",
    "Security": "Sicherheit", "Reliability": "Zuverlässigkeit", "Maintainability": "Wartbarkeit",
    "Vulnerabilities, leaked keys and vulnerable libraries": "Schwachstellen, geleakte Schlüssel und anfällige Bibliotheken",
    "Bugs that can crash the app or lose data": "Fehler, durch die die App abstürzen oder Daten verlieren kann",
    "Code that makes future bugs more likely": "Code, der künftige Fehler wahrscheinlicher macht",
    "No issues": "Keine Probleme",
    "Issues": "Probleme", "Places in the code": "Stellen im Code", "Files affected": "Betroffene Dateien",
    "Critical": "Kritisch", "Warnings": "Warnungen", "Smells": "Smells",
    "Severity": "Schweregrad", "Type": "Typ", "All": "Alle", "Warning": "Warnung", "Smell": "Smell",
    "Vulnerability": "Schwachstelle", "Vulnerable library": "Anfällige Bibliothek", "Bug": "Fehler", "Code smell": "Code-Smell",
    "Where": "Wo", "No issues found.": "Keine Probleme gefunden.",
    "Files with the most issues": "Dateien mit den meisten Problemen",
    "File": "Datei", "Total": "Summe", "Category": "Kategorie", "Checks": "Prüfungen",
    "Security categories (OWASP Top 10:2025)": "Sicherheitskategorien (OWASP Top 10:2025)",
    "Ratings: A no issues · B only smells · C warnings · E critical issues. Maintainability is rated by the number of code smell places (A up to 5, B up to 10, C up to 20, D up to 50, E more).":
        "Bewertungen: A keine Probleme · B nur Smells · C Warnungen · E kritische Probleme. Die Wartbarkeit wird nach der "
        "Zahl der Code-Smell-Stellen bewertet (A bis 5, B bis 10, C bis 20, D bis 50, E mehr).",
    # the one-page report
    "🔴 Fix before you release": "🔴 Vor dem Release beheben",
    "🟠 Fix soon": "🟠 Bald beheben",
    "🟡 Looks good": "🟡 Sieht gut aus",
    "✅ Looks good": "✅ Sieht gut aus",
    "Fix now": "Jetzt beheben",
    "Tidy up": "Aufräumen",
    "Paste it into Cursor, Lovable, Bolt or Claude Code. It fixes everything in order and tells you what it changed.":
        "Füge ihn in Cursor, Lovable, Bolt oder Claude Code ein. Er behebt alles der Reihe nach und sagt dir, was er "
        "geändert hat.",
    "About this app": "Über diese App",
    "About this website": "Über diese Website",
    "Download report": "Bericht herunterladen",
    "Scan another website": "Eine andere Website scannen",
    "What to fix": "Was zu beheben ist",
    "Tap one to see how": "Tippe auf einen Punkt, um zu sehen wie",
    "More to fix": "Mehr zu beheben",
    "Tidy up when you can": "Aufräumen, wenn du Zeit hast",
    "Nothing to fix. Your app passed every check we ran.": "Nichts zu beheben. Deine App hat jede unserer Prüfungen bestanden.",
    "Nothing to fix. Your website passed every check we ran.": "Nichts zu beheben. Deine Website hat jede unserer Prüfungen bestanden.",
    "🎉 All fixed! Scan again to confirm.": "🎉 Alles behoben! Scanne noch einmal, um es zu bestätigen.",
    "✓ Fixed": "✓ Behoben",
    "Copy for my AI tool": "Für mein KI-Tool kopieren",
    "For your developer": "Für deine Entwicklerin oder deinen Entwickler",
    "‹ Previous": "‹ Zurück",
    "Next ›": "Weiter ›",
    "Close": "Schließen",
    "Join the waitlist": "Auf die Warteliste",
    "AI explanations were not used for this report, so the descriptions are the rules' standard wording.":
        "Für diesen Bericht wurden keine KI-Erklärungen verwendet, die Beschreibungen sind daher der Standardtext der Regeln.",
    "Download text": "Als Text herunterladen",
    "Download JSON": "Als JSON herunterladen",
    "Scan another app": "Eine andere App scannen",
    "AI explanations were not used for this report.": "Für diesen Bericht wurden keine KI-Erklärungen verwendet.",
    "The issues and their severity are exactly the same as with AI - they come from fixed scanner rules.":
        "Die Probleme und ihr Schweregrad sind genau dieselben wie mit KI – sie stammen aus festen Scanner-Regeln.",
    "The descriptions below are the rules' standard wording instead of explanations written for your code.":
        "Die Beschreibungen unten sind der Standardtext der Regeln statt Erklärungen für deinen Code.",
    "How this website works": "So funktioniert diese Website",
    "How this app works": "So funktioniert diese App",
    "What it does, step by step": "Was sie tut, Schritt für Schritt",
    "Personal data it can access": "Persönliche Daten, auf die sie zugreifen kann",
    "Who it talks to": "Mit wem sie kommuniziert",
    "Nothing found.": "Nichts gefunden.",
    "scanner rule text (no AI)": "Text der Scanner-Regeln (ohne KI)",
    "How to fix": "So behebst du es",
    "Where in the code": "Wo im Code",
    "AI review: probably a false alarm here": "KI-Prüfung: hier wahrscheinlich ein Fehlalarm",
    "AI review: some of these places are probably false alarms": "KI-Prüfung: einige dieser Stellen sind wahrscheinlich Fehlalarme",
    "Still counted until a person checks it.": "Wird weiter gezählt, bis ein Mensch es geprüft hat.",
    "No issues with suggested fixes were found.": "Es wurden keine Probleme mit Korrekturvorschlägen gefunden.",
    "Opening your report…": "Dein Bericht wird geöffnet…",
    "A newly paid report is written by the AI first, which takes about a minute.":
        "Ein frisch bezahlter Bericht wird zuerst von der KI geschrieben, das dauert etwa eine Minute.",
    "Writing plain-English explanations for your issues": "Verständliche Erklärungen für deine Probleme werden geschrieben",
    "This report could not be opened.": "Dieser Bericht konnte nicht geöffnet werden.",
    "🔒 Where it is, why it matters and how to fix it": "🔒 Wo es steckt, warum es wichtig ist und wie du es behebst",
    "Get the full report": "Vollständigen Bericht holen",
    "Demo payments · no real money": "Demo-Zahlungen · kein echtes Geld",
    "Coming soon": "Demnächst",
    "Upload your source code": "Quellcode hochladen",
    "Checkout failed": "Bezahlung fehlgeschlagen",
    "You scanned this exact file before, so this is the saved result. No free scan was used.":
        "Du hast genau diese Datei schon gescannt, das ist also das gespeicherte Ergebnis. Es wurde kein "
        "kostenloser Scan verbraucht.",
    "the fast engine (jadx)": "der schnellen Engine (jadx)",
    "the VibeGuard deep engine": "der gründlichen VibeGuard-Engine",
    "VibeGuard's direct fetch": "dem direkten Abruf von VibeGuard",
    # Plan names stay in English in both languages (they are the product's names).
    "Quick-Scan & Report": "Quick-Scan & Report",
    "Secure & Auto-Fix": "Secure & Auto-Fix",
    "Deep Architecture Audit": "Deep Architecture Audit",
    "What's risky and what's already fine, what to do first in plain language, and where each issue is":
        "Was riskant ist und was schon passt, was du zuerst tun solltest, in einfachen Worten, und wo jedes Problem steckt",
    "The report, then the safe fixes done for you, each one re-scanned to prove it worked":
        "Der Bericht und danach die sicheren Korrekturen für dich, jede durch einen erneuten Scan bewiesen",
    "Everything in Secure & Auto-Fix, plus a structure review, a ready-to-open pull request and the What we checked certificate you can hand over":
        "Alles aus Secure & Auto-Fix, dazu eine Strukturprüfung, ein fertiger Pull Request und das Zertifikat „Was wir geprüft haben“ zum Weitergeben",
    # ---------------------------------------------------------------- source scans and fixing
    "No problems found in your code": "In deinem Code wurden keine Probleme gefunden",
    "There are no critical issues or warnings to fix.": "Es gibt keine kritischen Probleme oder Warnungen zu beheben.",
    "You scanned this exact project before, so this is the saved result. No free scan was used.":
        "Du hast genau dieses Projekt schon gescannt, das ist also das gespeicherte Ergebnis. Es wurde kein "
        "kostenloser Scan verbraucht.",
    "You revoke the key": "Du sperrst den Schlüssel",
    "You upgrade it": "Du aktualisierst sie",
    "Please sign in with Google.": "Bitte melde dich mit Google an.",
    "Both tiers fix this": "Beide Stufen beheben das",
    "Deep Architecture Audit fixes this": "Das Deep Architecture Audit behebt das",
    "Deep Architecture Audit reviews this": "Das Deep Architecture Audit prüft das",
    "📐 Structure": "📐 Struktur",
    "Secure & Auto-Fix:": "Secure & Auto-Fix:",
    "Deep Architecture Audit:": "Deep Architecture Audit:",
    "Fix it": "Beheben",
    "Scan another project": "Ein anderes Projekt scannen",
    "Fixing your code…": "Dein Code wird korrigiert…",
    "Each fix is re-scanned before it is kept. This takes a few minutes; you can leave this tab open.":
        "Jede Korrektur wird erneut gescannt, bevor sie behalten wird. Das dauert ein paar Minuten; du kannst den Tab offen lassen.",
    "The fixing run could not be checked.": "Der Korrekturlauf konnte nicht abgefragt werden.",
    "Re-scanned with the same rules": "Mit denselben Regeln erneut gescannt",
    "Syntax checked": "Syntax geprüft",
    "No constructor or public method changed": "Kein Konstruktor und keine öffentliche Methode geändert",
    "No new problems": "Keine neuen Probleme",
    "Patch applies cleanly to your upload": "Der Patch lässt sich sauber auf deinen Upload anwenden",
    "Patch did not apply cleanly": "Der Patch ließ sich nicht sauber anwenden",
    "Not compiled here: build and test before release": "Hier nicht kompiliert: vor der Veröffentlichung bauen und testen",
    "Download fixes.patch": "fixes.patch herunterladen",
    "Download fixed project (.zip)": "Korrigiertes Projekt herunterladen (.zip)",
    "Download PR description": "PR-Beschreibung herunterladen",
    "Fixed ✓": "Behoben ✓",
    "Partly fixed": "Teilweise behoben",
    "Needs a manual fix": "Muss von Hand behoben werden",
    "🔧 Changes": "🔧 Änderungen",
    "Show the change": "Änderung anzeigen",
    "🔑 Do this yourself": "🔑 Das machst du selbst",
    "📐 Structure review": "📐 Strukturprüfung",
    "Suggestion · not applied": "Vorschlag · nicht angewendet",
    "Show a sketch of the new shape": "Skizze der neuen Form anzeigen",
    "🔀 Pull request": "🔀 Pull Request",
    "ready to open": "bereit zum Öffnen",
    "In your project folder, with fixes.patch and commit-message.txt downloaded:":
        "In deinem Projektordner, mit heruntergeladener fixes.patch und commit-message.txt:",
    "Copy PR description": "PR-Beschreibung kopieren",
    "Download commit-message.txt": "commit-message.txt herunterladen",
    "Preview the PR description": "Vorschau der PR-Beschreibung",
    "(cleaned up in the Deep Architecture Audit)": "(werden im Deep Architecture Audit aufgeräumt)",
    "Measured with SonarSource's default limits. Suggestions are written by the AI and are not applied: a "
    "restructure can only be proven safe by compiling the app and running its tests.":
        "Gemessen mit den Standardgrenzen von SonarSource. Die Vorschläge schreibt die KI, und sie werden nicht "
        "angewendet: Ein Umbau lässt sich nur durch Kompilieren der App und Ausführen ihrer Tests als sicher beweisen.",
    "Each change was re-scanned with the same rules and checked for syntax errors, and the patch was checked to "
    "apply cleanly to the code you uploaded. The project was not compiled or tested here: build it and run your "
    "tests before releasing. Review every change; the AI wrote the edits and the scanner only proves the listed "
    "problems are gone.":
        "Jede Änderung wurde mit denselben Regeln erneut gescannt und auf Syntaxfehler geprüft, und es wurde "
        "geprüft, dass sich der Patch sauber auf deinen hochgeladenen Code anwenden lässt. Das Projekt wurde hier "
        "weder kompiliert noch getestet: Bau es und führe deine Tests aus, bevor du veröffentlichst. Prüfe jede "
        "Änderung; die KI hat die Änderungen geschrieben, und der Scanner beweist nur, dass die genannten Probleme "
        "weg sind.",
    "Revoke this key in the provider's dashboard and create a new one: it is already inside copies of your app, "
    "so editing the code does not make it secret again. Then load the new key from your server at runtime (or, "
    "for keys that are meant to be public, restrict them by app signature) instead of writing it into the code.":
        "Sperre diesen Schlüssel im Dashboard des Anbieters und erstelle einen neuen: Er steckt bereits in Kopien "
        "deiner App, eine Änderung am Code macht ihn also nicht wieder geheim. Lade den neuen Schlüssel dann zur "
        "Laufzeit von deinem Server (oder beschränke Schlüssel, die öffentlich sein sollen, auf deine App-Signatur), "
        "statt ihn in den Code zu schreiben.",
    "Already gone after an earlier fix in the same file.": "Schon durch eine frühere Korrektur in derselben Datei verschwunden.",
    "The file is too large to fix automatically.": "Die Datei ist zu groß, um sie automatisch zu korrigieren.",
    "The scanner still finds the problem after the edit.": "Der Scanner findet das Problem nach der Änderung immer noch.",
    "The edited file no longer parses (syntax error).": "Die geänderte Datei lässt sich nicht mehr einlesen (Syntaxfehler).",
    # ---------------------------------------------------------------- disclaimers
    "This is an automated scan of the app's decompiled code. Issues and their severity come from fixed scanner "
    "rules, so the same app always gets the same result; the AI writes the plain-English wording. It covers the "
    "checks listed under 'What we checked' and does not replace a full manual security audit.":
        "Dies ist ein automatischer Scan des dekompilierten Codes der App. Probleme und ihr Schweregrad stammen aus "
        "festen Scanner-Regeln, dieselbe App bekommt also immer dasselbe Ergebnis; die KI schreibt die verständlichen "
        "Erklärungen. Er umfasst die Prüfungen unter „Was wir geprüft haben“ und ersetzt kein vollständiges manuelles "
        "Sicherheitsaudit.",
    "This is an automated scan of the code this website sends to browsers and of its server responses. Issues "
    "and their severity come from fixed scanner rules, so the same site always gets the same result; the AI "
    "writes the plain-English wording. It covers the checks listed under 'What we checked' and does not replace "
    "a full manual security audit.":
        "Dies ist ein automatischer Scan des Codes, den diese Website an Browser sendet, und der Antworten ihres "
        "Servers. Probleme und ihr Schweregrad stammen aus festen Scanner-Regeln, dieselbe Website bekommt also immer "
        "dasselbe Ergebnis; die KI schreibt die verständlichen Erklärungen. Er umfasst die Prüfungen unter „Was wir "
        "geprüft haben“ und ersetzt kein vollständiges manuelles Sicherheitsaudit.",
    "This is an automated scan of the iPhone app's settings, permissions and the text inside it (its compiled "
    "code is not decompiled). Issues and their severity come from fixed scanner rules, so the same app always "
    "gets the same result; the AI writes the plain-English wording. It covers the checks listed under 'What we "
    "checked' and does not replace a full manual security audit.":
        "Dies ist ein automatischer Scan der Einstellungen, Berechtigungen und des Textes in der iPhone-App (ihr "
        "kompilierter Code wird nicht dekompiliert). Probleme und ihr Schweregrad stammen aus festen Scanner-Regeln, "
        "dieselbe App bekommt also immer dasselbe Ergebnis; die KI schreibt die verständlichen Erklärungen. Er umfasst "
        "die Prüfungen unter „Was wir geprüft haben“ und ersetzt kein vollständiges manuelles Sicherheitsaudit.",
    # ---------------------------------------------------------------- checkout page
    "VibeGuard Checkout": "VibeGuard Bezahlung",
    "checkout": "Bezahlung",
    "Demo checkout: no real payment": "Demo-Bezahlung: keine echte Zahlung",
    "This is a hackathon demo. No card details are collected and no money is taken. Pressing Pay marks the order as paid.":
        "Dies ist eine Hackathon-Demo. Es werden keine Kartendaten erfasst und kein Geld abgebucht. Ein Klick auf "
        "Bezahlen markiert die Bestellung als bezahlt.",
    "Loading order…": "Bestellung wird geladen…",
    "Pay": "Bezahlen",
    "Cancel and go back": "Abbrechen und zurück",
    "Scan": "Scan",
    "Issues found": "Gefundene Probleme",
    "Result fingerprint": "Ergebnis-Fingerabdruck",
    "Order": "Bestellung",
    "Total": "Summe",
    "Payment received. Opening your full report…": "Zahlung erhalten. Dein vollständiger Bericht wird geöffnet…",
    "This order was cancelled.": "Diese Bestellung wurde storniert.",
    "Back to the free result": "Zurück zum kostenlosen Ergebnis",
    "Something went wrong": "Etwas ist schiefgelaufen",
    "Order not found": "Bestellung nicht gefunden",
}

LANDING = {
    "How it works": "So funktioniert es",
    "Why trust it": "Warum du ihm trauen kannst",
    "Pricing": "Preise",
    "Scan free": "Kostenlos scannen",
    "Open VibeGuard": "VibeGuard öffnen",
    "Open VibeGuard →": "VibeGuard öffnen →",
    "Security check for vibe-coded apps": "Sicherheitscheck für vibe-gecodete Apps",
    "Your AI wrote the app.": "Deine KI hat die App geschrieben.",
    "checks it.": "prüft sie.",
    "Upload your Android app, point it at your website, or give it your code. VibeGuard finds the security "
    "holes, bugs and messy code that AI coding tools leave behind, explains each one in plain English, and "
    "fixes them, with a re-scan that proves each fix worked.":
        "Lade deine Android-App hoch, gib die Adresse deiner Website an oder deinen Code. VibeGuard findet die "
        "Sicherheitslücken, Fehler und unordentlichen Code, die KI-Coding-Tools hinterlassen, erklärt alles in "
        "einfachen Worten und behebt es – mit einem erneuten Scan, der beweist, dass jede Korrektur funktioniert.",
    "Scan your app free →": "Deine App kostenlos scannen →",
    "See a real report": "Einen echten Bericht ansehen",
    "Free: 5 scans a day · no card needed · sign in with Google":
        "Kostenlos: 5 Scans pro Tag · keine Karte nötig · Anmeldung mit Google",
    "Android .apk": "Android-.apk",
    "Websites": "Websites",
    "Java, Kotlin, JS & TS code": "Java-, Kotlin-, JS- und TS-Code",
    "A real VibeGuard report": "Ein echter VibeGuard-Bericht",
    "Real scan · F-Droid (open-source app store)": "Echter Scan · F-Droid (Open-Source-App-Store)",
    "In plain English": "In einfachen Worten",
    "A specially crafted zip could write files outside the folder it should go into and overwrite parts of the app.":
        "Eine präparierte ZIP-Datei könnte Dateien außerhalb des vorgesehenen Ordners schreiben und Teile der App "
        "überschreiben.",
    "What it checks": "Was es prüft",
    "Three ways in. One plain-English report.": "Drei Wege hinein. Ein verständlicher Bericht.",
    "Whatever you built with, VibeGuard looks at what really ships to your users.":
        "Egal womit du gebaut hast: VibeGuard schaut sich an, was wirklich bei deinen Nutzern ankommt.",
    "Android apps": "Android-Apps",
    "Drop in your .apk. VibeGuard takes it apart and checks the app's own code, its settings and its signature.":
        "Leg deine .apk ab. VibeGuard nimmt sie auseinander und prüft den eigenen Code der App, ihre Einstellungen "
        "und ihre Signatur.",
    "Leaked keys and passwords": "Geleakte Schlüssel und Passwörter",
    "Broken HTTPS and weak encryption": "Fehlerhaftes HTTPS und schwache Verschlüsselung",
    "Risky permissions and debug builds": "Riskante Berechtigungen und Debug-Builds",
    "Give it your live URL. It opens the site like a visitor and checks the code your browser downloads.":
        "Gib deine Live-URL an. VibeGuard öffnet die Website wie ein Besucher und prüft den Code, den dein Browser lädt.",
    "Admin keys shipped to the browser": "Admin-Schlüssel, die an den Browser gehen",
    "Exposed .env and .git files": "Offen liegende .env- und .git-Dateien",
    "Missing security headers": "Fehlende Sicherheits-Header",
    "Your source code": "Dein Quellcode",
    "Upload a zip of your project and VibeGuard fixes the problems in your code for you: Android (Java, Kotlin) "
    "or web (JavaScript, TypeScript).":
        "Lade eine ZIP-Datei deines Projekts hoch, und VibeGuard behebt die Probleme in deinem Code: Android (Java, "
        "Kotlin) oder Web (JavaScript, TypeScript).",
    "A patch you apply with one command": "Ein Patch, den du mit einem Befehl anwendest",
    "A ready-to-open pull request": "Ein fertiger Pull Request",
    "Signing keys are never stored": "Signaturschlüssel werden nie gespeichert",
    "From upload to fixed in minutes": "Vom Upload zur Korrektur in Minuten",
    "Upload": "Hochladen",
    "Your .apk, your website address, or a zip of your code. Only things you own.":
        "Deine .apk, deine Website-Adresse oder eine ZIP-Datei deines Codes. Nur, was dir gehört.",
    "Proven open tools (Semgrep, Gitleaks, jadx) check it against fixed rules mapped to OWASP and CWE.":
        "Bewährte offene Tools (Semgrep, Gitleaks, jadx) prüfen es mit festen Regeln nach OWASP und CWE.",
    "Understand": "Verstehen",
    "AI explains every issue in plain English: what it is, where it lives, and why it matters.":
        "Die KI erklärt jedes Problem in einfachen Worten: was es ist, wo es steckt und warum es wichtig ist.",
    "Fix": "Beheben",
    "VibeGuard changes your code and keeps a fix only when a re-scan proves the problem is gone.":
        "VibeGuard ändert deinen Code und behält eine Korrektur nur, wenn ein erneuter Scan beweist, dass das Problem weg ist.",
    "The AI explains. The rules decide.": "Die KI erklärt. Die Regeln entscheiden.",
    "AI tools are great at writing code and bad at grading it. So in VibeGuard, the AI never decides what "
    "counts as a problem or how serious it is.":
        "KI-Tools können großartig Code schreiben, ihn aber schlecht bewerten. Deshalb entscheidet bei VibeGuard "
        "nie die KI, was als Problem zählt oder wie schwer es wiegt.",
    "Same app, same result.": "Gleiche App, gleiches Ergebnis.",
    "Every report has a fingerprint. Scan the same file again and you get the same issues.":
        "Jeder Bericht hat einen Fingerabdruck. Scanne dieselbe Datei erneut, und du bekommst dieselben Probleme.",
    "Severity from a fixed policy": "Schweregrad aus einer festen Richtlinie",
    ", mapped to OWASP MASVS (apps), OWASP ASVS (websites) and CWE.":
        ", zugeordnet zu OWASP MASVS (Apps), OWASP ASVS (Websites) und CWE.",
    "Every fix is proven": "Jede Korrektur ist bewiesen",
    ": re-scanned, syntax-checked, and rejected if it changes how other code uses yours.":
        ": erneut gescannt, auf Syntax geprüft und verworfen, wenn sie ändert, wie anderer Code deinen verwendet.",
    "Honest about limits.": "Ehrlich bei den Grenzen.",
    "If something wasn't checked or couldn't be fixed safely, the report says so.":
        "Wenn etwas nicht geprüft oder nicht sicher behoben werden konnte, steht es im Bericht.",
    "An example fix": "Eine Beispielkorrektur",
    "issues found in F-Droid": "Probleme in F-Droid gefunden",
    "real open-source app · about 40 seconds": "echte Open-Source-App · etwa 40 Sekunden",
    "issues fixed and proven": "Probleme behoben und bewiesen",
    "our demo project · Java + Kotlin · about 2 minutes": "unser Demoprojekt · Java + Kotlin · etwa 2 Minuten",
    "new problems introduced": "neue Probleme eingeführt",
    "every fix is re-scanned before it is kept": "jede Korrektur wird vor dem Übernehmen erneut gescannt",
    "Start free. Pay once when you want the details.": "Starte kostenlos. Zahl einmal, wenn du die Details willst.",
    "No subscription. Every scan is free to try, and you only pay for the report or the fixes you need.":
        "Kein Abo. Jeder Scan ist kostenlos zum Ausprobieren, und du zahlst nur für den Bericht oder die "
        "Korrekturen, die du brauchst.",
    "Free scan": "Kostenloser Scan",
    "See how many problems your app has and what they are.": "Sieh, wie viele Probleme deine App hat und welche.",
    "Counts and titles of every issue": "Anzahl und Titel jedes Problems",
    "scans a day": "Scans pro Tag",
    "Rescanning the same app is free": "Dieselbe App erneut zu scannen ist kostenlos",
    "Start free": "Kostenlos starten",
    "one-off": "einmalig",
    "The full plain-English report.": "Der vollständige, verständliche Bericht.",
    "Where every issue is": "Wo jedes Problem steckt",
    "Why it matters and how to fix it": "Warum es wichtig ist und wie du es behebst",
    "Copy-paste prompts for your AI tool": "Prompts zum Kopieren für dein KI-Tool",
    "Scan, then unlock": "Scannen, dann freischalten",
    "We fix the critical issues and warnings in your code.": "Wir beheben die kritischen Probleme und Warnungen in deinem Code.",
    "Each fix proven by a re-scan": "Jede Korrektur durch erneuten Scan bewiesen",
    "A patch and the fixed project": "Ein Patch und das korrigierte Projekt",
    "Android and web projects": "Android- und Webprojekte",
    "Upload your code": "Deinen Code hochladen",
    "Everything in Bug fixing, and more.": "Alles aus der Fehlerbehebung und mehr.",
    "Code smells fixed too": "Auch Code-Smells behoben",
    "Structure review with refactoring plans": "Strukturprüfung mit Refactoring-Plänen",
    "Hackathon demo: payments are simulated, so no real money is taken.":
        "Hackathon-Demo: Zahlungen werden simuliert, es wird kein echtes Geld abgebucht.",
    "Questions": "Fragen",
    "Good to know": "Gut zu wissen",
    "Is this just an AI guessing?": "Rät hier nur eine KI?",
    "No. Problems are found by established scanners (Semgrep, Gitleaks, jadx, and Google's apksig for app "
    "signatures) using fixed rules. The severity comes from a fixed policy, not from the AI. The AI only writes "
    "the plain-English explanations and the code edits, and every edit has to pass a re-scan before it is kept.":
        "Nein. Probleme werden von etablierten Scannern (Semgrep, Gitleaks, jadx und Googles apksig für "
        "App-Signaturen) mit festen Regeln gefunden. Der Schweregrad kommt aus einer festen Richtlinie, nicht von "
        "der KI. Die KI schreibt nur die verständlichen Erklärungen und die Code-Änderungen, und jede Änderung muss "
        "einen erneuten Scan bestehen, bevor sie behalten wird.",
    "Do I have to upload my source code?": "Muss ich meinen Quellcode hochladen?",
    "Only if you want us to fix things. The free scan and the $9 report work from your .apk or your website "
    "address alone. For fixing, the app module is usually enough. Signing keys, local.properties and .env files "
    "are dropped automatically, and uploads are deleted after 24 hours.":
        "Nur, wenn wir etwas beheben sollen. Der kostenlose Scan und der Bericht für 9 $ funktionieren allein mit "
        "deiner .apk oder deiner Website-Adresse. Zum Beheben reicht meist das App-Modul. Signaturschlüssel, "
        "local.properties und .env-Dateien werden automatisch weggelassen, und Uploads werden nach 24 Stunden gelöscht.",
    "Can I scan any app or website?": "Kann ich jede App oder Website scannen?",
    "Only ones you own or have permission to test. You confirm this before every scan, and websites need a small "
    "verification file before we scan them (sites on your own computer are exempt).":
        "Nur solche, die dir gehören oder die du testen darfst. Das bestätigst du vor jedem Scan, und Websites "
        "brauchen vor dem Scan eine kleine Bestätigungsdatei (Websites auf deinem eigenen Computer ausgenommen).",
    "Which languages does it fix?": "Welche Sprachen behebt es?",
    "Android projects (Java, Kotlin, AndroidManifest.xml) and web projects (JavaScript and TypeScript, including "
    "React and Next.js). Live websites are also checked through the code they send to browsers and the server's "
    "security settings.":
        "Android-Projekte (Java, Kotlin, AndroidManifest.xml) und Webprojekte (JavaScript und TypeScript, auch "
        "React und Next.js). Live-Websites werden außerdem über den Code geprüft, den sie an Browser senden, und "
        "über die Sicherheitseinstellungen des Servers.",
    "Will the fixes break my app?": "Machen die Korrekturen meine App kaputt?",
    "Each fix is re-scanned and syntax-checked, and rejected if it changes how other code calls yours. VibeGuard "
    "does not compile or run your app, so please build it and run your tests before releasing; the report reminds "
    "you, and flags any change that needs data migration.":
        "Jede Korrektur wird erneut gescannt und auf Syntax geprüft und verworfen, wenn sie ändert, wie anderer Code "
        "deinen aufruft. VibeGuard kompiliert und startet deine App nicht, bau sie also und führe deine Tests aus, "
        "bevor du veröffentlichst; der Bericht erinnert dich daran und markiert jede Änderung, die eine "
        "Datenmigration braucht.",
    "Ship it with confidence.": "Veröffentliche mit gutem Gefühl.",
    "Find out what your AI left behind before your users do.":
        "Finde heraus, was deine KI hinterlassen hat, bevor es deine Nutzer tun.",
    "Only scan apps you own or are authorized to test.": "Scanne nur Apps, die dir gehören oder die du testen darfst.",
    "✓ re-scanned: problem gone ✓ no new problems": "✓ erneut gescannt: Problem weg ✓ keine neuen Probleme",
    "✓ still parses ✓ no public method changed": "✓ weiterhin lesbar ✓ keine öffentliche Methode geändert",
}

# Scanner rules: rule id -> (title, why it matters, how to fix). Same keys as scanner/policy.RULES.
RULES = {
    "trust-all-certificates": ("Die App akzeptiert gefälschte Sicherheitszertifikate",
        "Die App vertraut jedem Serverzertifikat, sodass sich jemand im selben WLAN als dein Server ausgeben und alles lesen oder ändern kann, was die App sendet – auch Passwörter.",
        "Entferne den eigenen `TrustManager`, der jedes Zertifikat akzeptiert, und nutze den Systemstandard; für einen selbstsignierten Server eine Network Security Config, die genau dieses Zertifikat festlegt."),
    "hostname-verifier-allow-all": ("Die App prüft nicht, mit welchem Server sie spricht",
        "Die App akzeptiert eine sichere Verbindung zu jedem beliebigen Websitenamen, sodass ein Angreifer mit irgendeinem gültigen Zertifikat ihren Datenverkehr abfangen kann.",
        "Lösche den eigenen `HostnameVerifier`, der immer true zurückgibt, und nutze den Standard."),
    "webview-ignores-ssl-errors": ("Eingebettete Webseiten ignorieren Sicherheitswarnungen",
        "Wenn eine Seite in der App ein fehlerhaftes oder gefälschtes Zertifikat hat, lädt die App sie trotzdem, sodass die Seite und alles, was dort eingegeben wird, abgefangen werden kann.",
        "Rufe in `onReceivedSslError` `handler.cancel()` statt `handler.proceed()` auf."),
    "weak-tls-version": ("Die App erlaubt veraltete Verschlüsselung für Verbindungen",
        "Alte Versionen der Verbindungssicherheit haben bekannte Schwächen, mit denen Angreifer den Datenverkehr lesen können.",
        "Erlaube nur TLS 1.2 und 1.3; entferne Verweise auf SSLv3, TLS 1.0 und TLS 1.1."),
    "cleartext-traffic": ("Die App darf Daten unverschlüsselt senden",
        "Die App darf einfache http://-Verbindungen nutzen, die jeder im selben Netzwerk lesen oder ändern kann.",
        "Setze `android:usesCleartextTraffic=\"false\"` und stelle jede Serveradresse auf https:// um."),
    "nsc-cleartext": ("Für manche Server sind unverschlüsselte Verbindungen erlaubt",
        "Die Netzwerkeinstellungen der App erlauben einfachen http://-Verkehr, den andere im Netzwerk lesen können.",
        "Setze in der Network Security Config `cleartextTrafficPermitted=\"false\"` und nutze https://."),
    "nsc-user-certs": ("Die App vertraut Zertifikaten, die der Nutzer installiert",
        "Wer ein Zertifikat auf dem Handy installieren kann, kann den sicheren Datenverkehr der App lesen.",
        "Entferne `<certificates src=\"user\"/>` aus der Release-Network-Security-Config (nur in `<debug-overrides>` behalten)."),
    "webview-javascript-enabled": ("Eingebettete Webseiten dürfen Skripte ausführen",
        "Das wird oft gebraucht, aber wenn die App Seiten zeigt, die sie nicht vollständig kontrolliert, könnte eine bösartige Seite Code in der App ausführen.",
        "Aktiviere JavaScript nur für Seiten, die du kontrollierst, und lade sie über https://."),
    "webview-javascript-interface": ("Webseiten können den eigenen Code der App aufrufen",
        "Jede in dieser WebView geladene Seite kann Funktionen der App aufrufen, sodass eine bösartige Seite an App-Daten oder -Funktionen käme.",
        "Füge die JavaScript-Schnittstelle nur für vertrauenswürdige https://-Seiten hinzu und gib so wenige Methoden wie möglich frei."),
    "webview-file-access": ("Eingebettete Webseiten können Dateien auf dem Handy lesen",
        "Eine Seite in der WebView kann möglicherweise die privaten Dateien der App lesen und anderswohin senden.",
        "Rufe `setAllowFileAccess(false)` auf und vermeide die Einstellungen für den Zugriff über Datei-URLs."),
    "weak-hash": ("Die App nutzt ein veraltetes Prüfsummenverfahren",
        "MD5 und SHA-1 lassen sich fälschen, sie dürfen also weder Passwörter schützen noch Downloads prüfen.",
        "Nutze SHA-256 für Prüfungen und ein Passwort-Hashverfahren wie Argon2 oder PBKDF2 für Passwörter."),
    "weak-cipher": ("Die App nutzt schwache Verschlüsselung",
        "Alte oder falsch eingestellte Verschlüsselung (wie DES oder der ECB-Modus) lässt sich knacken und gibt die Daten preis.",
        "Nutze AES im GCM-Modus mit einem zufälligen IV für jede Nachricht."),
    "hardcoded-crypto-key-or-iv": ("Ein Verschlüsselungsschlüssel steht fest in der App",
        "Jeder, der die App herunterlädt, kann diesen Schlüssel auslesen und die damit geschützten Daten entschlüsseln.",
        "Erzeuge Schlüssel zur Laufzeit und bewahre sie im Android Keystore auf; schreibe nie Schlüssel in den Code."),
    "secret": ("Ein Passwort oder API-Schlüssel steht fest in der App",
        "Jeder, der die App herunterlädt, kann dieses Geheimnis auslesen und nutzen – etwa um auf deine Kosten Rechnungen zu verursachen oder an die Daten deiner Nutzer zu kommen.",
        "Sperre und ersetze diesen Schlüssel jetzt und verlege ihn auf deinen Server; die App sollte kurzlebige Token von deinem Backend holen, statt den Schlüssel selbst zu enthalten."),
    "world-readable-file": ("Andere Apps können die Dateien der App lesen",
        "Dateien werden so gespeichert, dass jede App auf dem Handy sie lesen oder überschreiben kann.",
        "Nutze `MODE_PRIVATE` beim Anlegen von Dateien und Shared Preferences."),
    "external-storage": ("Die App nutzt den gemeinsamen Speicher des Handys",
        "Dateien im gemeinsamen Speicher können von anderen Apps gelesen werden, sie dürfen also keine persönlichen Daten enthalten.",
        "Bewahre persönliche Daten im privaten Speicher der App auf (`getFilesDir()`)."),
    "sensitive-data-logged": ("Private Informationen landen möglicherweise in den Logs",
        "Logs lassen sich über Debugging-Tools und Absturzberichte lesen, wodurch Passwörter oder Token offengelegt werden könnten.",
        "Entferne diese Log-Zeilen oder lass das Logging in Release-Builds weg."),
    "allow-backup": ("App-Daten können vom Handy kopiert werden",
        "Ein Backup-Tool kann die Daten der App, auch gespeicherte Anmeldungen, auf ein anderes Gerät kopieren.",
        "Setze `android:allowBackup=\"false\"` oder schließe private Dateien mit Backup-Regeln aus."),
    "sql-string-concatenation": ("Eine Datenbankabfrage wird aus rohem Text gebaut",
        "Wenn ein Teil dieses Texts von einem Nutzer oder Server kommt, könnte er die Abfrage verändern und Daten lesen oder löschen, die tabu sind.",
        "Nutze Abfrageparameter (`?`-Platzhalter mit Selection-Argumenten), statt Strings zusammenzufügen."),
    "zip-path-traversal": ("Das Entpacken einer ZIP-Datei kann die eigenen Dateien der App überschreiben",
        "Eine präparierte ZIP-Datei kann Namen wie ../../ enthalten, die Dateien außerhalb des Zielordners schreiben und so App-Code oder Daten ersetzen.",
        "Prüfe vor dem Schreiben jedes Eintrags, dass sein aufgelöster Pfad im Zielordner bleibt."),
    "runtime-exec": ("Die App führt Befehle auf dem Handy aus",
        "Wenn ein Teil des Befehls von außerhalb der App kommt, könnte ein Angreifer eigene Befehle ausführen.",
        "Vermeide Shell-Befehle; wenn es nötig ist, baue den Befehl nie aus Eingaben von außen."),
    "dynamic-code-loading": ("Die App lädt während der Laufzeit zusätzlichen Code",
        "Zur Laufzeit geladener Code wird vom Play Store nicht geprüft, und wenn seine Quelle verändert werden kann, kann ein Angreifer eigenen Code in der App ausführen.",
        "Liefere allen Code mit der App aus oder prüfe die Signatur jedes geladenen Codes."),
    "string-compared-with-equals-sign": ("Text wird falsch verglichen",
        "Ein Vergleich von Text mit == prüft, ob es dasselbe Objekt ist, nicht dieselben Wörter, sodass Prüfungen zufällig fehlschlagen können.",
        "Nutze `.equals()` (oder `TextUtils.equals()`), um Strings zu vergleichen."),
    "handler-without-looper": ("Hintergrundarbeit wird auf veraltete Weise geplant",
        "Dieses alte Muster kann Arbeit im falschen Thread ausführen und seltene Abstürze oder Hänger verursachen.",
        "Gib einen Looper ausdrücklich an, zum Beispiel `new Handler(Looper.getMainLooper())`."),
    "catch-null-pointer": ("Ein Absturz wird versteckt statt behoben",
        "Der Code fängt einen Absturz wegen eines fehlenden Werts ab, statt den fehlenden Wert zu prüfen, und versteckt so echte Fehler.",
        "Prüfe vor der Verwendung auf null und entferne das `catch (NullPointerException)`."),
    "empty-catch-block": ("Fehler werden stillschweigend ignoriert",
        "Wenn hier etwas schiefgeht, macht die App weiter, als wäre nichts passiert, was Fehler schwer auffindbar macht.",
        "Protokolliere den Fehler oder behandle ihn so, dass der Nutzer sieht, was schiefgelaufen ist."),
    "print-stack-trace": ("Fehlerdetails werden in die Logs geschrieben",
        "Rohe Fehlerdetails in Logs können verraten, wie die App funktioniert, und gehen in Release-Builds verloren.",
        "Ersetze `printStackTrace()` durch richtiges Logging oder einen Crash-Reporter."),
    "system-exit": ("Die App beendet sich abrupt selbst",
        "Das Beenden des App-Prozesses überspringt das normale Aufräumen und kann Nutzerdaten verlieren.",
        "Schließe den Bildschirm mit `finish()` statt mit `System.exit()`."),
    "apk-signature-invalid": ("Die Signatur der App fehlt oder ist defekt",
        "Android kann nicht bestätigen, wer diese Datei gebaut hat oder dass sie danach niemand verändert hat, und Handys verweigern die Installation.",
        "Baue das Release mit „Generate Signed App Bundle / APK“ in Android Studio und deinem Release-Schlüssel neu."),
    "apk-signature-v1-only": ("Die App nutzt nur das alte Signaturverfahren",
        "Die alte v1-Signatur deckt nicht die ganze Datei ab, sodass ein Angreifer auf älteren Handys Code einschleusen kann, ohne die Signatur zu brechen (die Janus-Lücke, CVE-2017-13156).",
        "Aktiviere die v2- und v3-Signatur (Standard in aktuellen Android-Build-Tools) und baue neu."),
    "apk-debug-certificate": ("Die App ist mit einem Entwickler-Testschlüssel signiert",
        "Der Debug-Schlüssel wird automatisch erzeugt, hat das bekannte Passwort „android“, und Google Play lehnt damit signierte Apps ab. Updates mit deinem echten Schlüssel lassen sich nicht über diesen Build installieren.",
        "Erstelle einen Release-Schlüssel und signiere den Release-Build damit."),
    "apk-weak-signing-key": ("Der Signaturschlüssel der App ist zu schwach",
        "Ein kurzer oder veralteter Schlüssel lässt sich leichter fälschen, sodass jemand gefälschte Updates veröffentlichen könnte.",
        "Nutze einen RSA-Schlüssel mit mindestens 2048 Bit (oder EC 256). Mit der Schlüsselrotation von Google Play lässt sich eine bestehende App auf einen neuen Schlüssel umstellen."),
    "debuggable": ("Die App wurde im Debug-Modus veröffentlicht",
        "Jeder mit einem USB-Kabel kann den Speicher und die privaten Daten der App auf dem Handy untersuchen.",
        "Entferne `android:debuggable=\"true\"` und baue die Release-Version der App."),
    "old-target-sdk": ("Die App ist für eine alte Android-Version gebaut",
        "Wer eine alte Android-Version anvisiert, verzichtet auf neuere Datenschutz- und Sicherheitsfunktionen.",
        "Erhöhe `targetSdkVersion` auf die Version, die der Play Store derzeit verlangt."),
    "exported-service": ("Andere Apps können einen Hintergrunddienst der App starten",
        "Jede App auf dem Handy kann diesen Dienst ohne Berechtigung auslösen.",
        "Setze `android:exported=\"false\"` oder schütze ihn mit einer Berechtigung."),
    "exported-receiver": ("Andere Apps können dieser App Nachrichten senden",
        "Jede App auf dem Handy kann dieser App Ereignisse senden, auf die sie reagiert, ohne zu prüfen, wer sie geschickt hat.",
        "Setze `android:exported=\"false\"` oder schütze ihn mit einer Berechtigung."),
    "exported-provider": ("Andere Apps können die geteilten Daten der App lesen",
        "Jede App auf dem Handy kann diesen Datenspeicher ohne Berechtigung abfragen.",
        "Setze `android:exported=\"false\"` oder schütze ihn mit Lese- und Schreibberechtigungen."),
    "web-innerhtml-assignment": ("Text von außen wird als HTML in die Seite eingefügt",
        "Wenn ein Teil dieses Texts von einem Besucher oder einer anderen Website stammt, kann ein Angreifer damit sein eigenes Skript auf deiner Seite ausführen und Anmeldungen stehlen (Cross-Site-Scripting).",
        "Nutze `textContent` für reinen Text oder bereinige das HTML vorher mit einer Bibliothek wie DOMPurify."),
    "web-document-write": ("Die Seite schreibt HTML mit document.write",
        "HTML, das aus Variablen gebaut wird, kann einem Angreifer erlauben, sein eigenes Skript einzuschleusen.",
        "Ersetze `document.write` durch DOM-Methoden wie `textContent` oder `appendChild`."),
    "web-dangerously-set-inner-html": ("React fügt rohes HTML in die Seite ein",
        "`dangerouslySetInnerHTML` mit Daten von Nutzern oder einer API kann das Skript eines Angreifers ausführen.",
        "Gib die Daten als normalen JSX-Text aus oder bereinige sie vor dem Einfügen mit DOMPurify."),
    "web-eval": ("Die Website führt Text als Code aus",
        "Wenn ein Besucher den Text beeinflussen kann (zum Beispiel über die URL), kann ein Angreifer beliebigen Code in den Browsern deiner Nutzer ausführen.",
        "Entferne `eval` / `new Function`; lies Daten mit `JSON.parse` ein oder nutze eine sichere Bibliothek für Ausdrücke."),
    "web-token-in-localstorage": ("Anmelde-Token liegen dort, wo jedes Skript sie lesen kann",
        "Alles im localStorage kann von jedem Skript auf der Seite gelesen werden, ein einziges eingeschleustes Skript reicht also, um die Sitzung jedes Nutzers zu stehlen.",
        "Bewahre Sitzungs-Token in `HttpOnly`- und `Secure`-Cookies auf, die dein Server setzt."),
    "web-postmessage-no-origin-check": ("Die Seite vertraut Nachrichten von jeder Website",
        "Jede Website, die deine Seite öffnet oder einbettet, kann ihr Nachrichten senden, und die Seite reagiert darauf, ohne zu prüfen, wer sie geschickt hat.",
        "Brich am Anfang des Message-Handlers ab, wenn `event.origin` nicht eine deiner eigenen Domains ist."),
    "web-postmessage-wildcard": ("Die Seite sendet Daten an jede Website",
        "Nachrichten an '*' zu senden bedeutet, dass eine bösartige Seite, die deine einbettet, sie lesen kann.",
        "Gib als zweites Argument von `postMessage` den genauen Origin deiner übergeordneten Website statt '*' an."),
    "web-insecure-http-request": ("Die Website ruft einen Server ohne Verschlüsselung auf",
        "Anfragen an http://-Adressen kann jeder im selben Netzwerk lesen und ändern, auch Passwörter und Token.",
        "Stelle die Adresse auf https:// um und sorg dafür, dass der Server es unterstützt."),
    "web-sensitive-console-log": ("Ein Token oder Passwort wird in die Browserkonsole geschrieben",
        "Browser-Erweiterungen, Bildschirmfreigaben und Support-Screenshots können zeigen, was dort steht.",
        "Entferne die `console.log`-Zeile oder protokolliere nur, dass die Aktion geklappt hat."),
    "web-secret": ("Ein geheimer Schlüssel ist im Code der Website sichtbar",
        "Alles, was eine Website an den Browser sendet, kann jeder lesen, dieser Schlüssel ist also öffentlich. Angreifer können damit Rechnungen verursachen oder an deine Daten kommen.",
        "Sperre und ersetze den Schlüssel jetzt und verlege den Aufruf, der ihn braucht, in eine serverseitige Funktion (zum Beispiel eine API-Route oder Edge-Funktion). Nur Schlüssel, die öffentlich sein sollen, gehören in den Browser."),
    "supabase-service-role-key": ("Der Supabase-Admin-Schlüssel steht im Code der Website",
        "Der service_role-Schlüssel umgeht jede Row Level Security, sodass jeder jede Zeile deiner Datenbank lesen, ändern oder löschen kann.",
        "Erneuere den service_role-Schlüssel jetzt im Supabase-Dashboard, nutze im Browser den anon-Schlüssel und schütze Tabellen mit Row-Level-Security-Richtlinien."),
    "web-no-https": ("Die Website nutzt kein HTTPS",
        "Alles, was Besucher senden, auch Passwörter, wird unverschlüsselt übertragen und kann in öffentlichen WLANs gelesen oder verändert werden.",
        "Schalte HTTPS mit einem kostenlosen Zertifikat ein (die meisten Hoster machen das automatisch) und leite http:// auf https:// um."),
    "web-no-https-redirect": ("Die http://-Adresse leitet nicht auf HTTPS um",
        "Besucher, die die Adresse ohne https:// eintippen, bleiben auf einer unverschlüsselten Verbindung.",
        "Leite jede http://-Anfrage auf die https://-Adresse um (Status 301 oder 308)."),
    "web-missing-hsts": ("Browsern wird nicht gesagt, immer HTTPS zu nutzen",
        "Ohne den HSTS-Header kann ein Angreifer im Netzwerk einen Besucher auf einfaches http:// herunterstufen.",
        "Sende `Strict-Transport-Security: max-age=31536000; includeSubDomains` bei HTTPS-Antworten."),
    "web-missing-csp": ("Keine Content Security Policy",
        "Eine Content Security Policy begrenzt, welche Skripte laufen dürfen, und stoppt so die meisten eingeschleusten Skripte. Diese Website hat keine.",
        "Füge einen `Content-Security-Policy`-Header hinzu, beginnend mit `default-src 'self'`, und erlaube nur die Domains, die du nutzt."),
    "web-missing-frame-protection": ("Andere Websites können diese Seite unsichtbar einbetten",
        "Ein Angreifer kann deine Website in einem unsichtbaren Frame laden und Besucher dazu bringen, Schaltflächen anzuklicken (Clickjacking).",
        "Sende `Content-Security-Policy: frame-ancestors 'self'` (oder `X-Frame-Options: DENY`)."),
    "web-missing-nosniff": ("Browser dürfen Dateitypen raten",
        "Ohne den nosniff-Header kann ein Browser eine hochgeladene Datei als Skript behandeln.",
        "Sende bei jeder Antwort `X-Content-Type-Options: nosniff`."),
    "web-cookie-insecure": ("Einem Cookie fehlen die Sicherheitsmerkmale",
        "Cookies ohne Secure, HttpOnly und SameSite können von Skripten gestohlen, unverschlüsselt gesendet oder von anderen Websites missbraucht werden.",
        "Setze Cookies mit `Secure; HttpOnly; SameSite=Lax` (oder `Strict`)."),
    "web-server-version-disclosure": ("Der Server verrät, welche Software er nutzt",
        "Versionsangaben helfen Angreifern, bekannte Schwächen genau dieser Software nachzuschlagen.",
        "Entferne `X-Powered-By` und verstecke Versionsnummern im `Server`-Header."),
    "web-exposed-env-file": ("Die .env-Datei der Website kann heruntergeladen werden",
        "Diese Datei enthält meist Datenbankpasswörter und API-Schlüssel, und jeder kann sie herunterladen.",
        "Lösche sie aus dem öffentlichen Ordner, sperre Punktdateien auf dem Server und erneuere jeden Schlüssel, den sie enthielt."),
    "web-exposed-git": ("Der .git-Ordner der Website kann heruntergeladen werden",
        "Jeder kann die komplette Quellcode-Historie herunterladen, oft samt alter Passwörter und Schlüssel.",
        "Sperre den Zugriff auf `/.git/` auf dem Server (oder veröffentliche ohne ihn) und erneuere jedes Geheimnis, das je committet wurde."),
    "web-source-map-exposed": ("Der ursprüngliche Quellcode der Website ist öffentlich",
        "Source-Map-Dateien stellen deinen ursprünglichen, lesbaren Code wieder her und machen es leicht, Schwächen und versteckte Endpunkte zu finden.",
        "Lade keine `.map`-Dateien mehr in die Produktion hoch oder beschränke sie auf deinen Fehler-Tracking-Dienst."),
    # ---- added with policy 1.4.0
    "deep-link-not-verified": ("Web-Links, die die App öffnen, können von anderen Apps übernommen werden",
        "Die App öffnet https://-Links ohne Android-App-Links-Prüfung, daher kann eine andere App dieselben Links registrieren und sie stattdessen empfangen, auch Links zum Zurücksetzen des Passworts oder zur Anmeldung.",
        "Füge dem Intent-Filter `android:autoVerify=\"true\"` hinzu und veröffentliche eine `assetlinks.json`-Datei auf deiner Domain."),
    "old-min-sdk": ("Die App läuft noch auf sehr alten Android-Versionen",
        "Unter Android 6 und älter vertraut die App standardmäßig Zertifikaten, die der Nutzer installiert, und diese Telefone bekommen keine Sicherheitsupdates mehr.",
        "Erhöhe `minSdkVersion` auf 24 (Android 7) oder höher, oder füge eine Network-Security-Config hinzu, die nur Systemzertifikaten vertraut."),
    "insecure-random": ("Sicherheitscodes werden mit einem vorhersagbaren Zufallsgenerator erzeugt",
        "`java.util.Random`, `Math.random()` und Kotlins `Random` sind vorhersagbar, daher lassen sich damit erzeugte Tokens, Codes zum Zurücksetzen oder Passwörter erraten.",
        "Verwende `java.security.SecureRandom` für alles Geheime."),
    "pending-intent-mutable": ("Eine andere App könnte ändern, was eine Benachrichtigung oder ein Alarm tut",
        "Ein veränderbarer PendingIntent kann von der App, die ihn erhält, ausgefüllt werden, sodass er auf private Teile dieser App umgeleitet werden kann.",
        "Verwende `PendingIntent.FLAG_IMMUTABLE`, es sei denn, die Funktion braucht wirklich einen veränderbaren (etwa Antworten direkt aus der Benachrichtigung), und setze immer eine explizite Komponente im Intent."),
    "web-insecure-random": ("Sicherheitscodes werden mit einem vorhersagbaren Zufallsgenerator erzeugt",
        "`Math.random()` ist nicht sicher, daher lassen sich damit erzeugte Tokens, Codes zum Zurücksetzen oder IDs erraten.",
        "Verwende `crypto.getRandomValues()` oder `crypto.randomUUID()` für alles Geheime."),
    "web-open-redirect": ("Die Seite leitet Besucher an jede Adresse im Link weiter",
        "Ein Angreifer kann einen Link zu deiner Website verschicken, der Menschen auf eine gefälschte Anmeldeseite weiterleitet, und er wirkt vertrauenswürdig, weil er mit deiner Adresse beginnt.",
        "Leite nur auf Pfade deiner eigenen Website weiter (prüfe, dass der Wert mit \"/\" und nicht mit \"//\" beginnt), oder auf eine feste Liste erlaubter Adressen."),
    "web-ai-key-in-browser": ("Der geheime Schlüssel deines KI-Anbieters wird an jeden Besucher gesendet",
        "Die KI-Bibliothek ist so eingestellt, dass sie im Browser läuft (`dangerouslyAllowBrowser`), daher kann jeder den API-Schlüssel von der Seite kopieren und deine KI-Rechnung in die Höhe treiben.",
        "Ersetze den Schlüssel sofort und rufe die KI aus einer Server-Funktion (einer API-Route oder Edge-Funktion) auf, die den Schlüssel geheim hält."),
    "web-exposed-backup": ("Eine Backup- oder Datenbankdatei kann heruntergeladen werden",
        "Jeder kann diese Datei herunterladen, die meist die Daten deiner Nutzer, Passwörter oder Quellcode enthält.",
        "Lösche sie sofort aus dem öffentlichen Ordner und ändere alle Passwörter oder Schlüssel, die sie enthielt."),
    "web-directory-listing": ("Ordnerinhalte werden öffentlich aufgelistet",
        "Jeder kann die Namen der Dateien in diesem Ordner sehen, was hilft, private oder vergessene Dateien zu finden.",
        "Schalte die Verzeichnisauflistung auf dem Server ab und lösche `.DS_Store`-Dateien vor dem Veröffentlichen."),
    "web-cors-any-origin-credentials": ("Jede Website kann die Daten deiner Nutzer von dieser Website lesen",
        "Der Server erlaubt jeder Website, angemeldete Anfragen zu stellen und die Antworten zu lesen, daher kann eine bösartige Seite, die ein Nutzer besucht, unbemerkt seine Daten lesen.",
        "Erlaube in `Access-Control-Allow-Origin` nur deine eigenen Domains und kopiere niemals den Origin der Anfrage zurück, wenn Anmeldedaten erlaubt sind."),
    "web-cors-reflects-origin": ("Der Server lässt jede Website seine Antworten lesen",
        "Der Server kopiert jede anfragende Website in `Access-Control-Allow-Origin`, daher können Skripte auf anderen Websites seine Antworten lesen.",
        "Liste die Domains auf, die den Server aufrufen dürfen, statt den Origin-Header zu kopieren."),
    "web-csp-unsafe-inline": ("Die Content Security Policy erlaubt weiterhin eingeschleuste Skripte",
        "Die Richtlinie erlaubt `'unsafe-inline'`- oder `'unsafe-eval'`-Skripte, wodurch der Großteil ihres Schutzes gegen eingeschleuste Skripte wegfällt.",
        "Entferne `'unsafe-inline'` und `'unsafe-eval'` aus `script-src`; verwende Nonces oder Hashes für die wenigen Inline-Skripte, die du brauchst."),
    "web-missing-referrer-policy": ("Vollständige Seitenadressen werden mit anderen Websites geteilt",
        "Ohne Referrer-Policy können Links und geladene Dateien die vollständige Adresse der Seite, einschließlich darin enthaltener Tokens, an andere Websites senden.",
        "Sende `Referrer-Policy: strict-origin-when-cross-origin`."),
    "web-missing-permissions-policy": ("Browserfunktionen wie die Kamera sind nicht eingeschränkt",
        "Eine Permissions-Policy begrenzt, was eingebetteter oder eingeschleuster Code nutzen darf (Kamera, Mikrofon, Standort). Diese Website setzt keine.",
        "Sende einen `Permissions-Policy`-Header, der abschaltet, was du nicht nutzt, zum Beispiel `camera=(), microphone=(), geolocation=()`."),
    "web-mixed-content": ("Die sichere Seite lädt Dateien über unverschlüsseltes http://",
        "Skripte, Styles oder Frames, die über http:// geladen werden, können von jedem im Netzwerk ausgetauscht werden, wodurch die ganze Seite übernommen werden kann.",
        "Lade jedes Skript, jedes Stylesheet und jeden Frame über https://."),
    "web-script-no-integrity": ("Eine Bibliothek von einem öffentlichen CDN wird ohne Integritätsprüfung geladen",
        "Wenn das CDN gehackt wird oder sich die Datei ändert, läuft der neue Code unbemerkt auf deiner Website.",
        "Füge dem Tag einen `integrity`-Hash und `crossorigin=\"anonymous\"` hinzu oder hoste die Datei selbst."),
    "web-cert-expiring": ("Das Sicherheitszertifikat der Website läuft bald ab",
        "Wenn es abläuft, blockieren Browser Besucher mit einer ganzseitigen Sicherheitswarnung.",
        "Erneuere das Zertifikat und schalte die automatische Erneuerung ein (die meisten Hoster und Let's Encrypt machen das)."),
    "ios-ats-disabled": ("Die App darf Daten unverschlüsselt senden",
        "App Transport Security ist abgeschaltet (NSAllowsArbitraryLoads), daher kann die App unverschlüsselte http://-Verbindungen nutzen, die jeder im selben Netzwerk lesen oder ändern kann.",
        "Entferne `NSAllowsArbitraryLoads` aus der Info.plist und nutze überall https://; wenn ein Server noch kein HTTPS kann, füge nur für diese Domain eine enge Ausnahme hinzu."),
    "ios-ats-exception": ("Für einige Server sind unverschlüsselte Verbindungen erlaubt",
        "Die Info.plist erlaubt unverschlüsseltes http:// für diese Domains, daher kann der Verkehr zu ihnen im Netzwerk mitgelesen werden.",
        "Stelle diese Server auf https:// um und entferne die Einträge `NSExceptionAllowsInsecureHTTPLoads`."),
    "ios-debuggable": ("Die App wurde für die Entwicklung gebaut, nicht für die Veröffentlichung",
        "Die Berechtigung get-task-allow lässt Debugger sich an die App hängen und ihren Speicher lesen, und der Build ist mit einem Entwicklungsprofil signiert.",
        "Archiviere die App in Xcode mit einem Verteilungsprofil (App Store oder Ad Hoc); Release-Builds enthalten kein get-task-allow."),
    # ---- server code and more website checks (policy 1.4.0)
    "server-sql-injection": ("Eine Datenbankabfrage wird aus Nutzereingaben gebaut",
        "Eingaben aus der Anfrage landen direkt im SQL, daher kann ein Angreifer die Abfrage so ändern, dass er beliebige Daten liest, ändert oder löscht.",
        "Verwende Abfrageparameter (`db.query(\"... WHERE id = $1\", [id])`) oder den Query-Builder deines ORM, statt Werte in den SQL-Text zu schreiben."),
    "server-command-injection": ("Der Server führt einen Shell-Befehl aus, der aus Nutzereingaben gebaut wird",
        "Eingaben landen in einem Shell-Befehl, daher kann ein Angreifer eigene Befehle anhängen und den Server übernehmen.",
        "Verwende `execFile`/`spawn` mit den Argumenten als Liste (ohne Shell) und prüfe die Eingabe gegen eine Erlaubnisliste."),
    "server-ssrf": ("Der Server ruft jede Adresse ab, die ihm ein Aufrufer schickt",
        "Ein Aufrufer kann deinen Server interne Adressen abfragen lassen (Cloud-Metadaten, Datenbanken, Admin-Bereiche), die aus dem Internet nicht erreichbar sind.",
        "Rufe nur Adressen von einer Erlaubnisliste von Domains ab und sperre private und Link-Local-Adressen."),
    "server-cors-any-origin-credentials": ("Jede Website kann angemeldete Anfragen an deine API stellen",
        "CORS akzeptiert jede Herkunft zusammen mit Cookies, daher kann eine bösartige Seite, die ein Nutzer besucht, seine Daten aus deiner API lesen.",
        "Setze `origin` auf die Liste deiner eigenen Domains, wenn `credentials: true` verwendet wird."),
    "server-jwt-weak-verify": ("Login-Tokens werden ohne richtige Prüfung akzeptiert",
        "Der Server dekodiert Login-Tokens, ohne die Signatur zu prüfen, akzeptiert den Algorithmus \"none\" oder ignoriert das Ablaufdatum, daher kann sich jeder ein Token bauen, das ihn als beliebigen Nutzer anmeldet.",
        "Verwende `jwt.verify(token, key, { algorithms: [\"HS256\"] })` (oder die Prüffunktion deines Anbieters) und verlasse dich bei Zugriffsentscheidungen nie auf `jwt.decode`."),
    "server-error-details-exposed": ("Fehlerdetails werden an den Aufrufer gesendet",
        "Stacktraces zeigen Dateipfade, Bibliotheksversionen und Code, was Angreifern hilft, ihren nächsten Schritt zu planen.",
        "Protokolliere den Fehler auf dem Server und sende dem Aufrufer eine kurze allgemeine Meldung."),
    "py-sql-injection": ("Eine Datenbankabfrage wird aus Nutzereingaben gebaut",
        "Werte werden direkt ins SQL geschrieben (f-String, % oder +), daher kann ein Angreifer die Abfrage so ändern, dass er beliebige Daten liest, ändert oder löscht.",
        "Übergib Werte als Parameter: `cur.execute(\"... WHERE id = %s\", (id,))`, oder nutze dein ORM."),
    "py-command-injection": ("Der Server führt einen Shell-Befehl aus, der aus Nutzereingaben gebaut wird",
        "Mit `shell=True` oder `os.system` können Eingaben eigene Befehle anhängen und den Server übernehmen.",
        "Rufe `subprocess.run([...])` mit einer Liste von Argumenten und ohne `shell=True` auf."),
    "py-debug-mode": ("Die Web-App läuft im Debug-Modus",
        "Der Debug-Modus zeigt Quellcode und Einstellungen auf Fehlerseiten, und mit Flasks Debugger können Besucher Code auf dem Server ausführen.",
        "Schalte Debug in der Produktion ab (`debug=False`, `DEBUG = False`) und lies die Einstellung aus einer Umgebungsvariable."),
    "py-unsafe-deserialization": ("Daten werden so geladen, dass versteckter Code laufen kann",
        "`pickle` und `yaml.load` können Code ausführen, der in den Daten versteckt ist, daher kann das Laden fremder Daten den Server übernehmen.",
        "Verwende JSON oder `yaml.safe_load` für Daten von außen und entpickle niemals Daten, die du nicht selbst erzeugt hast."),
    "py-tls-verify-disabled": ("HTTPS-Zertifikatsprüfungen sind abgeschaltet",
        "Mit `verify=False` kann sich jeder im Netzwerk als der Server ausgeben und die Daten lesen oder ändern.",
        "Entferne `verify=False`; für ein privates Zertifikat übergib seine Datei mit `verify=\"/pfad/zu/ca.pem\"`."),
    "web-client-side-authorization": ("Admin- oder Bezahlfunktionen werden durch Daten freigeschaltet, die der Nutzer ändern kann",
        "Die Seite entscheidet anhand von Werten im localStorage, wer Admin oder zahlender Kunde ist, und diese kann jeder in seinem Browser ändern, um die Funktionen freizuschalten.",
        "Entscheide auf dem Server: Prüfe Rolle oder Tarif des Nutzers in deiner API (oder mit Datenbankregeln wie Supabase Row Level Security) und nutze den Wert im Browser nur, um Buttons ein- oder auszublenden."),
    "web-tracking-before-consent": ("Das Tracking von Besuchern startet möglicherweise vor ihrer Zustimmung",
        "Auf der Seite wird ein Tracking-Skript ohne Cookie-Einwilligungstool geladen. In der EU kann Tracking vor der Einwilligung gegen DSGVO und ePrivacy-Regeln verstoßen.",
        "Füge ein Einwilligungstool (oder Google Consent Mode) hinzu und lade Tracker erst, nachdem der Besucher zugestimmt hat."),
    # ---- supply chain (policy 1.4.0)
    "vulnerable-dependency-critical": ("Eine Bibliothek, die du nutzt, hat eine schwere bekannte Sicherheitslücke",
        "Genau diese Version hat eine veröffentlichte Schwachstelle mit der Einstufung hoch oder kritisch. Angreifer durchsuchen öffentliche Listen solcher Lücken, um Apps zu finden, in die sie eindringen können.",
        "Aktualisiere auf die angegebene behobene Version (zum Beispiel `npm install name@version`) und teste die App danach."),
    "vulnerable-dependency": ("Eine Bibliothek, die du nutzt, hat eine bekannte Sicherheitslücke",
        "Genau diese Version hat eine veröffentlichte Schwachstelle mit der Einstufung mittel.",
        "Aktualisiere auf die angegebene behobene Version und teste die App danach."),
    "vulnerable-dependency-low": ("Eine Bibliothek, die du nutzt, hat ein kleines bekanntes Sicherheitsproblem",
        "Genau diese Version hat eine veröffentlichte Schwachstelle mit der Einstufung niedrig.",
        "Aktualisiere auf die angegebene behobene Version, wenn du deine Bibliotheken das nächste Mal aktualisierst."),
    "dependency-not-found": ("Eine Bibliothek, von der du abhängst, existiert nicht",
        "KI-Coding-Tools erfinden manchmal Paketnamen. Angreifer registrieren diese Namen und füllen sie mit Schadsoftware, die dann bei der Installation läuft. Im Moment kann jeder diesen Namen beanspruchen.",
        "Entferne sie oder ersetze sie durch das echte Paket, das du gemeint hast (prüfe den Namen auf npmjs.com oder pypi.org). Ist es dein eigenes privates Paket, veröffentliche es unter einem Scope, den du kontrollierst, und richte deine Registry ein."),
    "dependency-very-new": ("Eine Bibliothek, von der du abhängst, wurde erst vor wenigen Tagen veröffentlicht",
        "Brandneue Pakete sind ein häufiger Weg, Schadsoftware in Projekte zu schmuggeln, besonders solche mit Namen, die KI-Tools vorschlagen.",
        "Prüfe, ob es das Paket ist, das du gemeint hast: wer es veröffentlicht, sein Quellcode und wie viele es nutzen. Bevorzuge etablierte Pakete."),
    "dependency-unpinned": ("Eine Bibliothek hat keine feste Version",
        "Mit \"*\", \"latest\" oder ganz ohne Version kann jede Installation eine andere Version ziehen, auch eine kompromittierte.",
        "Lege einen Versionsbereich wie `^1.4.0` fest (oder `==1.4.0` für Python) und committe deine Lockdatei."),
    "missing-lockfile": ("Das Projekt hat keine Lockdatei",
        "Ohne package-lock.json (oder yarn.lock, pnpm-lock.yaml) kann jede Installation andere, ungetestete Versionen auflösen, und niemand kann prüfen, welche Versionen du auslieferst.",
        "Führe `npm install` aus, committe die dabei erzeugte package-lock.json und verwende `npm ci` in Builds."),
    "dependency-license-copyleft": ("Die Lizenz einer Bibliothek verlangt eventuell, dass du deinen Code teilst",
        "GPL-, AGPL- und SSPL-Lizenzen können verlangen, dass du deinen eigenen Quellcode veröffentlichst, wenn du Software auslieferst oder betreibst, die sie nutzt.",
        "Prüfe die Lizenzbedingungen oder ersetze die Bibliothek durch eine mit freizügiger Lizenz (MIT, Apache-2.0, BSD)."),
}

# "What we're checking" on the scan screen, opening the fixes as a GitHub pull request, and the landing page.
CHECKING = {
    "VibeGuard — Knowing it's safe to ship is the hard part": "VibeGuard — Zu wissen, dass man sicher veröffentlichen kann, ist der schwierige Teil",
    "Skip to content": "Zum Inhalt springen",
    "Apply for waitlist": "Auf die Warteliste",
    "Try it free": "Kostenlos testen",
    "Building with AI is easy.": "Mit KI zu bauen ist einfach.",
    "Knowing it's safe to ship is the hard part.": "Zu wissen, dass man sicher veröffentlichen kann, ist der schwierige Teil.",
    "VibeGuard checks the website or Android app you already shipped. Get a report, have us fix it, or get an audit you can show someone else.":
        "VibeGuard prüft die Website oder Android-App, die du schon veröffentlicht hast. Hol dir einen Bericht, lass sie von uns reparieren oder bekomme ein Audit, das du anderen zeigen kannst.",
    "Check my app free →": "Meine App kostenlos prüfen →",
    "Free scan · about a minute · no card needed ·": "Kostenloser Scan · etwa eine Minute · keine Karte nötig ·",
    "see an example report": "Beispielbericht ansehen",
    "Three different jobs.": "Drei verschiedene Aufgaben.",
    "A report, the fixes, or a full audit. One app. No subscription.": "Ein Bericht, die Korrekturen oder ein komplettes Audit. Eine App. Kein Abo.",
    "See it clearly": "Klar sehen",
    "We fix it": "Wir reparieren es",
    "Proof you can hand over": "Ein Nachweis zum Weitergeben",
    "A short report on the app you already shipped.": "Ein kurzer Bericht über die App, die du schon veröffentlicht hast.",
    "What's risky, and what's already fine": "Was riskant ist und was schon passt",
    "What to do first, in plain language": "Was du zuerst tun solltest, in einfachen Worten",
    "The report, then the safe fixes done for you.": "Der Bericht, dann die sicheren Korrekturen für dich.",
    "Security holes in your code fixed, and leaked keys explained step by step": "Sicherheitslücken in deinem Code behoben und geleakte Schlüssel Schritt für Schritt erklärt",
    "A second check, so you can see what changed": "Eine zweite Prüfung, damit du siehst, was sich geändert hat",
    "A deeper look at how the app is actually built.": "Ein genauerer Blick darauf, wie die App wirklich gebaut ist.",
    "Evidence next to every finding": "Belege neben jedem Befund",
    "A \"What we checked\" certificate you can show a client, a customer or an investor":
        "Ein Zertifikat „Was wir geprüft haben“, das du einem Auftraggeber, Kunden oder Investor zeigen kannst",
    "$199 website · $249 Android or both": "199 $ Website · 249 $ Android oder beides",
    "Apply for waitlist.": "Auf die Warteliste.",
    "Leave your name. We'll write back.": "Hinterlasse deinen Namen. Wir melden uns.",
    "Name": "Name",
    "Package": "Paket",
    "Choose a package": "Paket wählen",
    "Link or app name": "Link oder App-Name",
    "Optional": "Optional",
    "https:// or the name of the app": "https:// oder der Name der App",
    "VibeGuard · Team 4": "VibeGuard · Team 4",
    "Thanks! We'll write back soon.": "Danke! Wir melden uns bald.",
    "Get early access": "Früher Zugang",
    "Get early access →": "Früher Zugang →",
    "The free scan opens soon. Join the waitlist to be the first to try it.":
        "Der kostenlose Scan startet bald. Trag dich in die Warteliste ein, um ihn als Erste:r zu testen.",
    "We only use your details to write back about VibeGuard. Ask us any time and we'll delete them.":
        "Wir nutzen deine Angaben nur, um dir zu VibeGuard zu antworten. Sag uns jederzeit Bescheid, dann löschen wir sie.",
    "We couldn't save that. Please check your email address and try again.":
        "Das konnten wir nicht speichern. Bitte prüfe deine E-Mail-Adresse und versuch es erneut.",
    "We couldn't save that. Please try again.": "Das konnten wir nicht speichern. Bitte versuch es erneut.",
    "Please enter your name and email.": "Bitte gib deinen Namen und deine E-Mail-Adresse ein.",
    "Please enter your name.": "Bitte gib deinen Namen ein.",
    "Please choose a package.": "Bitte wähle ein Paket.",
    "The link or app name is too long.": "Der Link oder App-Name ist zu lang.",
    "Thanks, we already have your request. We'll write back.": "Danke, wir haben deine Anfrage schon. Wir melden uns.",
    "Open it on GitHub": "Auf GitHub öffnen",
    "We put every kept fix into one commit on a new branch and open a pull request. Nothing is merged: you review it first.":
        "Wir packen jede behaltene Korrektur in einen Commit auf einem neuen Branch und öffnen einen Pull Request. Nichts wird zusammengeführt: Du prüfst ihn zuerst.",
    "Repository": "Repository",
    "Branch to merge into (optional)": "Ziel-Branch (optional)",
    "Folder of this project in the repository (optional)": "Ordner dieses Projekts im Repository (optional)",
    "GitHub token": "GitHub-Token",
    "the repository's default branch": "der Standard-Branch des Repositorys",
    "leave empty if it is at the top": "leer lassen, wenn es ganz oben liegt",
    "How do I get a token?": "Wie bekomme ich ein Token?",
    "Open": "Öffne",
    "Repository access: Only select repositories, and pick this repository.":
        "Repository-Zugriff: Only select repositories, und wähle dieses Repository.",
    "Permissions: Contents and Pull requests, both Read and write.":
        "Berechtigungen: Contents und Pull requests, beide Read and write.",
    "Expiration: 1 day is enough. Copy the token and paste it here.":
        "Ablauf: 1 Tag reicht. Kopiere das Token und füge es hier ein.",
    "The token is used once to open this pull request and is never stored. If a file in the repository changed since your upload, nothing is written.":
        "Das Token wird einmal zum Öffnen dieses Pull Requests verwendet und nie gespeichert. Wenn sich eine Datei im Repository seit deinem Upload geändert hat, wird nichts geschrieben.",
    "Open pull request on GitHub": "Pull Request auf GitHub öffnen",
    "Opening the pull request…": "Pull Request wird geöffnet…",
    "Enter the repository and a token": "Gib das Repository und ein Token ein",
    "✓ Pull request opened:": "✓ Pull Request geöffnet:",
    "Paste a GitHub token (it starts with github_pat_ or ghp_).": "Füge ein GitHub-Token ein (es beginnt mit github_pat_ oder ghp_).",
    "Enter the repository as owner/name, for example jane/my-app.": "Gib das Repository als Besitzer/Name ein, zum Beispiel jane/my-app.",
    "The folder must be a path inside the repository, such as apps/web.": "Der Ordner muss ein Pfad im Repository sein, etwa apps/web.",
    "This fixing run did not change any files, so there is nothing to open a pull request for.":
        "Dieser Korrekturlauf hat keine Dateien geändert, daher gibt es nichts für einen Pull Request.",
    "GitHub did not accept the token. Check that you copied all of it and that it has not expired.":
        "GitHub hat das Token nicht akzeptiert. Prüfe, ob du es vollständig kopiert hast und ob es abgelaufen ist.",
    "That branch name is not valid.": "Dieser Branch-Name ist ungültig.",
    "What we're checking": "Was wir prüfen",
    "Every check and its result is listed at the end of your report.": "Jede Prüfung und ihr Ergebnis stehen am Ende deines Berichts.",
    "🔑 Leaked keys and passwords": "🔑 Geleakte Schlüssel und Passwörter",
    "🔒 Encrypted connections": "🔒 Verschlüsselte Verbindungen",
    "⚙️ Unsafe app settings": "⚙️ Unsichere App-Einstellungen",
    "💉 Code that can be tricked (injection)": "💉 Code, der sich austricksen lässt (Injection)",
    "👤 Logins and access": "👤 Logins und Zugriff",
    "📦 Libraries with known security holes": "📦 Bibliotheken mit bekannten Sicherheitslücken",
    "✍️ The app's signature": "✍️ Die Signatur der App",
    "🧹 Code quality": "🧹 Code-Qualität",
    "🔑 Leaked keys in the page's code": "🔑 Geleakte Schlüssel im Code der Seite",
    "🔒 HTTPS and security headers": "🔒 HTTPS und Sicherheits-Header",
    "📂 Files that shouldn't be public": "📂 Dateien, die nicht öffentlich sein sollten",
    "👤 Logins, cookies and access": "👤 Logins, Cookies und Zugriff",
    "🌐 Which websites can read your data": "🌐 Welche Websites deine Daten lesen können",
    "🕵️ Tracking and privacy": "🕵️ Tracking und Datenschutz",
    "🖥️ Server code (API routes, Python)": "🖥️ Server-Code (API-Routen, Python)",
    "📦 Libraries: known holes, made-up and brand-new packages": "📦 Bibliotheken: bekannte Lücken, erfundene und brandneue Pakete",
    "⚙️ App settings (Android manifest)": "⚙️ App-Einstellungen (Android-Manifest)",
    "VibeGuard report": "VibeGuard-Bericht",
    "Report saved": "Bericht gespeichert am",
    # Landing page: why you can trust it, questions.
    "You shipped a website or an Android app with AI. We show you what's risky, fix the safe parts, or write something you can show a customer.":
        "Du hast eine Website oder Android-App mit KI gebaut. Wir zeigen dir, was riskant ist, beheben die sicheren "
        "Teile oder schreiben etwas, das du einem Kunden zeigen kannst.",
    "Try the free scan →": "Kostenlosen Scan ausprobieren →",
    "The problem": "Das Problem",
    "Code you didn't write": "Code, den du nicht geschrieben hast",
    "No time": "Keine Zeit",
    "A review costs too much": "Ein Review kostet zu viel",
    "VibeGuard works inside the AI tool you already use. You don't learn a new product.":
        "VibeGuard arbeitet in dem KI-Tool, das du schon nutzt. Du musst kein neues Produkt lernen.",
    "We look.": "Wir schauen hin.",
    "At the app, how it's built, and the tests you already have.": "Auf die App, wie sie gebaut ist, und die Tests, die du schon hast.",
    "We find it.": "Wir finden es.",
    "Bugs, risky spots, and what could fail for a real person.": "Fehler, riskante Stellen und was für echte Nutzer schiefgehen könnte.",
    "We fix and test.": "Wir beheben und testen.",
    "Small changes, one at a time, checked so nothing else breaks.": "Kleine Änderungen, eine nach der anderen, geprüft, damit nichts anderes kaputtgeht.",
    "We tell you.": "Wir sagen es dir.",
    "What was wrong, what changed, and what you should still look at.": "Was falsch war, was sich geändert hat und was du dir noch ansehen solltest.",
    "Pick one job for one app. No subscription.": "Wähle einen Auftrag für eine App. Kein Abo.",
    "Open data, leaked keys, and obvious gaps closed": "Offene Daten, geleakte Schlüssel und offensichtliche Lücken geschlossen",
    "Written for a client, a customer, or an investor": "Geschrieben für einen Auftraggeber, einen Kunden oder einen Investor",
    "Do you store my code?": "Speichert ihr meinen Code?",
    "Yes. Send your Android app (.apk), your iPhone app (.ipa), or your website address. Fixes need the source code.":
        "Ja. Schick deine Android-App (.apk), deine iPhone-App (.ipa) oder die Adresse deiner Website. Für Korrekturen "
        "brauchen wir den Quellcode.",
    "Android and iPhone apps, websites, and projects in JavaScript, TypeScript, React, Next.js, Python, Kotlin, or Java, including apps built with Lovable, Bolt, Cursor, Replit, or v0.":
        "Android- und iPhone-Apps, Websites und Projekte in JavaScript, TypeScript, React, Next.js, Python, Kotlin oder "
        "Java, auch Apps, die mit Lovable, Bolt, Cursor, Replit oder v0 gebaut wurden.",
    "Does an AI decide what's wrong?": "Entscheidet eine KI, was falsch ist?",
    "No. Fixed security rules find and assess the problems. The AI explains them in plain words and writes fixes that a second scan has to confirm.":
        "Nein. Feste Sicherheitsregeln finden und bewerten die Probleme. Die KI erklärt sie in einfachen Worten und "
        "schreibt Korrekturen, die ein zweiter Scan bestätigen muss.",
    "Fixed security rules find and assess every problem, so a repeat check gives the same result.":
        "Feste Sicherheitsregeln finden und bewerten jedes Problem, deshalb liefert eine erneute Prüfung dasselbe Ergebnis.",
    "Uploads are deleted after 24 hours, secret files are never stored, and you can only check what you own.":
        "Uploads werden nach 24 Stunden gelöscht, geheime Dateien werden nie gespeichert, und du kannst nur prüfen, was dir gehört.",
    "Waitlist": "Warteliste", "Contact": "Kontakt", "Legal": "Rechtliches", "Privacy": "Datenschutz", "Imprint": "Impressum",
    "Contact:": "Kontakt:",
    "The waitlist asks for your name, your email, a package, and an optional link or app name.":
        "Die Warteliste fragt nach deinem Namen, deiner E-Mail, einem Paket und optional einem Link oder App-Namen.",
    "We keep that so we can write back. We don't sell it, and we don't use it for anything else.":
        "Wir speichern das, damit wir dir antworten können. Wir verkaufen es nicht und nutzen es für nichts anderes.",
    "The list is stored in our database and only we can read it.": "Die Liste liegt in unserer Datenbank und nur wir können sie lesen.",
    "Write to us if you want your entry taken off the list:": "Schreib uns, wenn dein Eintrag von der Liste gelöscht werden soll:",
    "VibeGuard is a project by Team 4 for the BCBT hackathon.": "VibeGuard ist ein Projekt von Team 4 für den BCBT-Hackathon.",
    "This is not a registered company, and there is no office address.": "Das ist kein eingetragenes Unternehmen, und es gibt keine Büroadresse.",
    "Privacy · VibeGuard": "Datenschutz · VibeGuard", "Imprint · VibeGuard": "Impressum · VibeGuard",
    "Why you can trust it.": "Warum du dem vertrauen kannst.",
    "Rules find the problems. The AI explains them.": "Regeln finden die Probleme. Die KI erklärt sie.",
    "Same app, same result": "Gleiche App, gleiches Ergebnis",
    "Fixed security rules find and rate every problem, so checking again gives the same answer.":
        "Feste Sicherheitsregeln finden und bewerten jedes Problem, deshalb liefert eine erneute Prüfung dasselbe Ergebnis.",
    "Every fix proven": "Jede Korrektur bewiesen",
    "We keep a fix only when a second scan shows the problem is gone and nothing new broke.":
        "Wir behalten eine Korrektur nur, wenn ein zweiter Scan zeigt, dass das Problem weg ist und nichts Neues kaputtging.",
    "Your code stays yours": "Dein Code bleibt deiner",
    "Uploads are deleted after 24 hours, secret files are never kept, and you can only check what you own.":
        "Uploads werden nach 24 Stunden gelöscht, geheime Dateien werden nie gespeichert, und du kannst nur prüfen, "
        "was dir gehört.",
    "Questions.": "Fragen.",
    "Do you keep my code?": "Speichert ihr meinen Code?",
    "No. Uploads and reports are deleted after 24 hours, and signing keys or .env files are never stored.":
        "Nein. Uploads und Berichte werden nach 24 Stunden gelöscht, und Signaturschlüssel oder .env-Dateien werden "
        "nie gespeichert.",
    "I don't have the source code. Can I still use it?": "Ich habe den Quellcode nicht. Kann ich es trotzdem nutzen?",
    "Yes. Send your Android app (.apk), your iPhone app (.ipa) or your website's address. Fixing needs the source code.":
        "Ja. Schick deine Android-App (.apk), deine iPhone-App (.ipa) oder die Adresse deiner Website. Für Korrekturen "
        "brauchen wir den Quellcode.",
    "Which apps work?": "Welche Apps funktionieren?",
    "Android and iPhone apps, websites, and projects in JavaScript, TypeScript, React, Next.js, Python, Kotlin or Java, including apps built with Lovable, Bolt, Cursor, Replit or v0.":
        "Android- und iPhone-Apps, Websites und Projekte in JavaScript, TypeScript, React, Next.js, Python, Kotlin oder "
        "Java, auch Apps, die mit Lovable, Bolt, Cursor, Replit oder v0 gebaut wurden.",
    "Is an AI deciding what's wrong?": "Entscheidet eine KI, was falsch ist?",
    "No. Fixed security rules find and rate the problems; the AI explains them in plain words and writes fixes, which a second scan must prove.":
        "Nein. Feste Sicherheitsregeln finden und bewerten die Probleme; die KI erklärt sie in einfachen Worten und "
        "schreibt Korrekturen, die ein zweiter Scan bestätigen muss.",
}

# Attack paths (scanner/chains.py): title, risk and what to fix first, in the order of CHAINS.
CHAINS = {
    "session-theft": ("Eingeschleuste Skripte könnten die Logins deiner Nutzer stehlen",
        "Die Seite fügt fremden Text als HTML ein oder führt ihn als Code aus, und Login-Tokens liegen dort, wo jedes Skript sie lesen kann. Ein einziges eingeschleustes Skript reicht, um die Sitzung jedes Besuchers zu kopieren.",
        "Hör zuerst auf, fremden Text als HTML oder Code einzufügen, und verschiebe dann Login-Tokens in HttpOnly-Cookies."),
    "message-injection": ("Jede Website kann Inhalte in deine Seite einschleusen",
        "Die Seite nimmt Nachrichten von jeder Website an und fügt ihren Inhalt als HTML in die Seite ein, daher kann eine Seite, die deine öffnet oder einbettet, ihr eigenes Skript darin ausführen.",
        "Prüfe zuerst event.origin im Nachrichten-Handler und verwende dann textContent statt innerHTML."),
    "admin-takeover": ("Jeder könnte sich selbst Admin-Rechte geben",
        "Der Browser entscheidet, wer Admin ist, und auch die Serverseite schützt sich nicht (ein öffentlicher Admin-Schlüssel oder Login-Tokens, die nicht geprüft werden). Zusammen hält nichts einen Besucher davon ab, als Admin zu handeln.",
        "Ersetze zuerst den geleakten Admin-Schlüssel oder prüfe Login-Tokens richtig und verlege dann Admin-Prüfungen auf den Server."),
    "cross-site-reading": ("Andere Websites können die Daten deiner angemeldeten Nutzer lesen",
        "Der Server lässt jede Website Anfragen mit den Cookies des Besuchers stellen und die Antworten lesen, und den Cookies fehlen die Schutzmechanismen, die das verhindern würden.",
        "Beschränke zuerst CORS auf deine eigenen Domains und füge dann SameSite, Secure und HttpOnly zu deinen Cookies hinzu."),
    "intercepted-logins": ("Logins können in öffentlichen WLANs mitgelesen werden",
        "Daten werden ohne richtige Verschlüsselung übertragen, und Login-Tokens oder Cookies reisen mit, daher kann jeder im selben Netzwerk sie kopieren und sich als deine Nutzer anmelden.",
        "Stelle zuerst jede Verbindung auf https:// um und füge dann Secure und HttpOnly zu Sitzungs-Cookies hinzu."),
    "code-and-keys": ("Angreifer können deinen Code und die passenden Schlüssel bekommen",
        "Dein ursprünglicher Quellcode (oder seine Historie) kann heruntergeladen werden, und geheime Schlüssel stecken im ausgelieferten Code, daher dauert das Finden weiterer Geheimnisse und Schwachstellen nur Minuten.",
        "Ersetze zuerst die geleakten Schlüssel, veröffentliche dann keine Source Maps mehr und sperre den .git-Ordner."),
    "malicious-install": ("Die Installation deines Projekts könnte das Paket eines Angreifers ausführen",
        "Ein Abhängigkeitsname existiert nicht in der Registry und es gibt keine Lockdatei, daher lädt jede frische Installation deines Projekts den Code desjenigen herunter, der diesen Namen als Erster registriert.",
        "Entferne oder korrigiere zuerst das erfundene Paket und committe dann eine Lockdatei."),
    "tampered-files": ("Eine ausgetauschte Datei könnte die eigenen Dateien der App überschreiben",
        "Dateien können ersetzt werden, bevor die App sie liest (abfangbare Verbindungen oder gemeinsamer Telefonspeicher, in den andere Apps schreiben können), und die App entpackt ZIP-Dateien, ohne zu prüfen, wohin jede Datei geht, daher kann ein ausgetauschter Download den Code und die Daten der App überschreiben.",
        "Prüfe zuerst, dass jeder ZIP-Eintrag im Zielordner bleibt, und nutze dann https:// und privaten Speicher für Downloads."),
    "guided-injection": ("Deine Fehlerseiten helfen bei Angriffen auf die Datenbank",
        "Abfragen werden aus Nutzereingaben gebaut, und Fehler- oder Debug-Seiten zeigen Details, was einem Angreifer hilft, schnell einen funktionierenden Angriff zu formen.",
        "Verwende zuerst Abfrageparameter und schalte dann den Debug-Modus und ausführliche Fehlerantworten ab."),
    "webview-bridge": ("Links aus anderen Apps könnten Code erreichen, der Webseiten offensteht",
        "Eine andere App kann einen Teil dieser App öffnen (eine exportierte Komponente oder einen ungeprüften Link), und die Web-Ansichten der App erlauben Seiten, ihren Code aufzurufen oder ihre Dateien zu lesen.",
        "Schränke zuerst ein, was Webseiten aufrufen dürfen (JavaScript-Schnittstelle oder Dateizugriff entfernen), prüfe dann App-Links und hebe den Export von Komponenten auf, die nicht öffentlich sein müssen."),
}

# The "What we checked" certificate (scanner/catalog.py) and the OWASP Top 10 category names.
CHECKS = {
    "⛓ How these issues combine": "⛓ Wie diese Probleme zusammenwirken",
    "Problems that are more dangerous together than alone. These come from fixed rules over the issues above; they don't add to the counts.":
        "Probleme, die zusammen gefährlicher sind als allein. Sie stammen aus festen Regeln über die Probleme oben und erhöhen die Zahlen nicht.",
    "🔒 How they combine and what to fix first": "🔒 Wie sie zusammenwirken und was du zuerst behebst",
    "Fix first:": "Zuerst beheben:",
    "✅ What we checked": "✅ Was wir geprüft haben",
    "Issues found": "Probleme gefunden",
    "No issues found": "Keine Probleme gefunden",
    "No issues in what can be checked automatically": "Keine Probleme in dem, was automatisch prüfbar ist",
    "Some checks could not run": "Einige Prüfungen konnten nicht laufen",
    "Not covered by this scan": "Von diesem Scan nicht abgedeckt",
    "Code rules (Semgrep)": "Code-Regeln (Semgrep)",
    "Secret scan (Gitleaks)": "Suche nach Geheimnissen (Gitleaks)",
    "App settings check": "Prüfung der App-Einstellungen",
    "Signature check (apksig)": "Signaturprüfung (apksig)",
    "Server response check": "Prüfung der Server-Antwort",
    "Exposed files check": "Prüfung offener Dateien",
    "Page resources check": "Prüfung der Seitenressourcen",
    "Cross-site access check": "Prüfung des websiteübergreifenden Zugriffs",
    "Certificate check": "Zertifikatsprüfung",
    "Page capture": "Seitenerfassung",
    "Known-vulnerability check (OSV.dev)": "Prüfung auf bekannte Schwachstellen (OSV.dev)",
    "Package registry check (deps.dev)": "Prüfung in der Paket-Registry (deps.dev)",
    "Dependency file check": "Prüfung der Abhängigkeitsdateien",
    "the app lists no library versions": "die App nennt keine Bibliotheksversionen",
    "no script on the page states its library version": "kein Skript auf der Seite nennt seine Bibliotheksversion",
    "no dependency files (package.json, requirements.txt, build.gradle) in the upload":
        "keine Abhängigkeitsdateien (package.json, requirements.txt, build.gradle) im Upload",
    "On a website, only libraries that state their version in the shipped code can be checked for known "
    "vulnerabilities; upload your project on the Fix my code tab to check all of them.":
        "Auf einer Website lassen sich nur Bibliotheken auf bekannte Schwachstellen prüfen, die ihre Version im "
        "ausgelieferten Code nennen; lade dein Projekt im Tab „Meinen Code beheben“ hoch, um alle zu prüfen.",
    "no .apk file was scanned": "es wurde keine .apk-Datei gescannt",
    "the site does not use HTTPS": "die Website nutzt kein HTTPS",
    "the site runs on your own computer": "die Website läuft auf deinem eigenen Computer",
    "Broken Access Control": "Fehlerhafte Zugriffskontrolle",
    "Security Misconfiguration": "Sicherheitsrelevante Fehlkonfiguration",
    "Software Supply Chain Failures": "Fehler in der Software-Lieferkette",
    "Cryptographic Failures": "Kryptografische Fehler",
    "Injection": "Injection",
    "Insecure Design": "Unsicheres Design",
    "Authentication Failures": "Fehler bei der Authentifizierung",
    "Software or Data Integrity Failures": "Fehler bei Software- oder Datenintegrität",
    "Security Logging and Alerting Failures": "Fehler bei Sicherheitsprotokollierung und Alarmierung",
    "Mishandling of Exceptional Conditions": "Fehlerhafte Behandlung von Ausnahmesituationen",
    "Improper Credential Usage": "Unsachgemäße Verwendung von Zugangsdaten",
    "Inadequate Supply Chain Security": "Unzureichende Sicherheit der Lieferkette",
    "Insecure Authentication/Authorization": "Unsichere Authentifizierung/Autorisierung",
    "Insufficient Input/Output Validation": "Unzureichende Prüfung von Ein- und Ausgaben",
    "Insecure Communication": "Unsichere Kommunikation",
    "Inadequate Privacy Controls": "Unzureichender Datenschutz",
    "Insufficient Binary Protections": "Unzureichender Schutz der App-Datei",
    "Insecure Data Storage": "Unsichere Datenspeicherung",
    "Insufficient Cryptography": "Unzureichende Kryptografie",
    "Insecure design (missing business rules, abuse cases, limits) needs a person who knows what the app should do. "
    "VibeGuard flags the signs it can see in code, not the design itself.":
        "Unsicheres Design (fehlende Geschäftsregeln, Missbrauchsfälle, Limits) braucht einen Menschen, der weiß, was die App "
        "tun soll. VibeGuard markiert die Anzeichen, die im Code sichtbar sind, nicht das Design selbst.",
    "Whether attacks are logged and someone is alerted happens on your servers, which a scan of the app or website "
    "cannot see. VibeGuard checks that secrets are not written to logs.":
        "Ob Angriffe protokolliert werden und jemand alarmiert wird, passiert auf deinen Servern, die ein Scan der App oder "
        "Website nicht sehen kann. VibeGuard prüft, dass keine Geheimnisse in Logs geschrieben werden.",
    "Server code that was not uploaded, and your database's own access rules, are not part of this scan.":
        "Server-Code, der nicht hochgeladen wurde, und die eigenen Zugriffsregeln deiner Datenbank sind nicht Teil dieses Scans.",
    "Business logic (for example whether one user can see another user's orders) needs a person to review.":
        "Geschäftslogik (zum Beispiel ob ein Nutzer die Bestellungen eines anderen sehen kann) muss ein Mensch prüfen.",
    "A check that passed means the rule found nothing in the code or responses it could see; it is not a promise "
    "that the problem can never occur.":
        "Eine bestandene Prüfung bedeutet, dass die Regel im sichtbaren Code oder in den Antworten nichts gefunden hat; sie ist "
        "kein Versprechen, dass das Problem nie auftreten kann.",
}

STRUCTURE = {
    "A method is too long to follow easily": "Eine Methode ist zu lang, um ihr leicht zu folgen",
    "Long methods are hard to read and test, so bugs hide in them and changes break things.":
        "Lange Methoden sind schwer zu lesen und zu testen, sodass sich Fehler darin verstecken und Änderungen etwas kaputt machen.",
    "more than 75 lines": "mehr als 75 Zeilen",
    "A method takes too many parameters": "Eine Methode hat zu viele Parameter",
    "Calls are easy to get wrong (arguments in the wrong order) and the method is doing too much.":
        "Aufrufe geraten leicht falsch (Argumente in falscher Reihenfolge), und die Methode macht zu viel.",
    "more than 7 parameters": "mehr als 7 Parameter",
}

# Messages from the server that appear on the page as they are (errors, notes).
SERVER = {
    "Please sign in with your email to scan. It's free and takes a minute.":
        "Bitte melde dich mit deiner E-Mail-Adresse an, um zu scannen. Es ist kostenlos und dauert eine Minute.",
    "Scan refused: you must confirm you own this app or have permission to test it (i_am_authorized=true).":
        "Scan abgelehnt: Du musst bestätigen, dass dir diese App gehört oder du sie testen darfst.",
    "The deep engine is not installed on this server; choose Fast · jadx.":
        "Die gründliche Engine ist auf diesem Server nicht installiert; wähle Schnell · jadx.",
    "Please upload an Android app file ending in .apk.": "Bitte lade eine Android-App-Datei mit der Endung .apk hoch.",
    "A deep scan is already running and it needs most of the server's memory. Try again later, or choose Fast · jadx (same issues, about 1 minute).":
        "Ein gründlicher Scan läuft bereits und braucht den Großteil des Server-Speichers. Versuch es später erneut oder wähle Schnell · jadx (dieselben Probleme, etwa 1 Minute).",
    "The scanner is busy with other apps right now. Try again in a minute.":
        "Der Scanner ist gerade mit anderen Apps beschäftigt. Versuch es in einer Minute erneut.",
    "This file couldn't be opened as an Android app. Make sure it's a complete, unencrypted .apk file.":
        "Diese Datei ließ sich nicht als Android-App öffnen. Stelle sicher, dass es eine vollständige, unverschlüsselte .apk-Datei ist.",
    "Something went wrong while scanning this app. Please try again.":
        "Beim Scannen dieser App ist etwas schiefgelaufen. Bitte versuch es erneut.",
    "The scan stopped before it finished. Please try again.": "Der Scan wurde vor dem Ende gestoppt. Bitte versuch es erneut.",
    "Please sign in.": "Bitte melde dich an.",
    "You cancelled this scan.": "Du hast diesen Scan abgebrochen.",
    "Scan refused: you must confirm you own this website or have permission to test it (i_am_authorized=true).":
        "Scan abgelehnt: Du musst bestätigen, dass dir diese Website gehört oder du sie testen darfst.",
    "The scanner is busy right now. Try again in a minute.": "Der Scanner ist gerade beschäftigt. Versuch es in einer Minute erneut.",
    "Something went wrong while scanning this website. Please try again.":
        "Beim Scannen dieser Website ist etwas schiefgelaufen. Bitte versuch es erneut.",
    "The website scan stopped before it finished.": "Der Website-Scan wurde vor dem Ende gestoppt.",
    "Scan refused: you must confirm you own this code or have permission to change it.":
        "Scan abgelehnt: Du musst bestätigen, dass dir dieser Code gehört oder du ihn ändern darfst.",
    "Please upload your project as a .zip file.": "Bitte lade dein Projekt als .zip-Datei hoch.",
    "Something went wrong while scanning this project. Please try again.":
        "Beim Scannen dieses Projekts ist etwas schiefgelaufen. Bitte versuch es erneut.",
    "The source scan stopped before it finished.": "Der Quellcode-Scan wurde vor dem Ende gestoppt.",
    "The fixes are not ready yet.": "Die Korrekturen sind noch nicht fertig.",
    "Please sign in to open this report.": "Bitte melde dich an, um diesen Bericht zu öffnen.",
    "No such report.": "Diesen Bericht gibt es nicht.",
    "This file isn't a valid .apk, .ipa or .zip (all three are ZIP archives).": "Diese Datei ist keine gültige .apk, .ipa oder .zip (alle drei sind ZIP-Archive).",
    "This report has expired. Please scan again.": "Dieser Bericht ist abgelaufen. Bitte scanne erneut.",
    "This report has not been paid for.": "Dieser Bericht wurde nicht bezahlt.",
    "Secure & Auto-Fix works on your source code: upload it on the \"Fix my code\" tab.":
        "Die Fehlerbehebung arbeitet mit deinem Quellcode: Lade ihn im Tab „Meinen Code beheben“ hoch.",
    "This plan is for app and website scans.": "Dieser Tarif ist für App- und Website-Scans.",
    "Demo payments are switched off on this server.": "Demo-Zahlungen sind auf diesem Server ausgeschaltet.",
    "This order was cancelled. Start a new checkout from the report.":
        "Diese Bestellung wurde storniert. Starte eine neue Bezahlung über den Bericht.",
    "Please enter a valid email address.": "Bitte gib eine gültige E-Mail-Adresse ein.",
    "Please use your own email address, not a temporary inbox.":
        "Bitte nutze deine eigene E-Mail-Adresse, kein Wegwerf-Postfach.",
    "Too many codes were requested for this email. Try again in an hour.":
        "Für diese E-Mail-Adresse wurden zu viele Codes angefordert. Versuch es in einer Stunde erneut.",
    "This code has expired. Ask for a new one.": "Dieser Code ist abgelaufen. Fordere einen neuen an.",
    "Too many wrong codes. Ask for a new one.": "Zu viele falsche Codes. Fordere einen neuen an.",
    "Your email address isn't confirmed yet. Use the link in the email Supabase sent you.":
        "Deine E-Mail-Adresse ist noch nicht bestätigt. Nutze den Link in der E-Mail, die Supabase dir geschickt hat.",
    "Sign-in failed. Please try again.": "Anmeldung fehlgeschlagen. Bitte versuch es erneut.",
    "Your sign-in has expired. Please sign in again.": "Deine Anmeldung ist abgelaufen. Bitte melde dich erneut an.",
    "Supabase sign-in is not reachable right now. Please try again.":
        "Die Supabase-Anmeldung ist gerade nicht erreichbar. Bitte versuch es erneut.",
    "Too many new accounts were created from this network today. Sign in with an existing account, or try again tomorrow.":
        "Aus diesem Netzwerk wurden heute zu viele neue Konten angelegt. Melde dich mit einem bestehenden Konto an oder versuch es morgen erneut.",
    "We couldn't send the email right now. Please try again in a minute.":
        "Wir konnten die E-Mail gerade nicht senden. Bitte versuch es in einer Minute erneut.",
    "Please enter the website address.": "Bitte gib die Website-Adresse ein.",
    "Only http:// and https:// website addresses can be scanned.": "Nur Website-Adressen mit http:// und https:// können gescannt werden.",
    "Please remove the username and password from the address.": "Bitte entferne Benutzername und Passwort aus der Adresse.",
    "Scanning localhost is switched off on this server.": "Das Scannen von localhost ist auf diesem Server ausgeschaltet.",
    "This address points into a private network, which can't be scanned.":
        "Diese Adresse zeigt in ein privates Netzwerk, das nicht gescannt werden kann.",
    "The website redirects too many times.": "Die Website leitet zu oft um.",
    "The website did not respond. Check that it is online.": "Die Website hat nicht geantwortet. Prüfe, ob sie online ist.",
    "This site's JavaScript was too large to analyse together with its source maps, so the check for public source maps was skipped. Everything else was checked.":
        "Das JavaScript dieser Website war zu groß, um es zusammen mit seinen Source Maps zu analysieren, deshalb wurde die Prüfung auf öffentliche Source Maps übersprungen. Alles andere wurde geprüft.",
    "No JavaScript was captured from this page, so only the server settings were checked.":
        "Von dieser Seite wurde kein JavaScript erfasst, daher wurden nur die Server-Einstellungen geprüft.",
    "This file is not a valid .zip archive.": "Diese Datei ist kein gültiges .zip-Archiv.",
    "The zip is too large once unpacked. Leave out build folders and try again.":
        "Die ZIP-Datei ist entpackt zu groß. Lass Build-Ordner weg und versuch es erneut.",
    "No supported source code found. VibeGuard checks Android projects (.java, .kt, AndroidManifest.xml), web projects (.js, .jsx, .ts, .tsx) and Python code (.py).":
        "Kein unterstützter Quellcode gefunden. VibeGuard prüft Android-Projekte (.java, .kt, AndroidManifest.xml), Webprojekte (.js, .jsx, .ts, .tsx) und Python-Code (.py).",
    "This is a Flutter app: most of its logic is compiled Dart code, which this scan cannot read, so only the Android parts were checked.":
        "Dies ist eine Flutter-App: Der Großteil ihrer Logik ist kompilierter Dart-Code, den dieser Scan nicht lesen kann, daher wurden nur die Android-Teile geprüft.",
}

# Words used inside composed sentences; also the values captured by PATTERNS.
WORDS = {
    "app": "App", "website": "Website", "code": "Code",
    "VibeGuard deep engine": "Gründliche VibeGuard-Engine", "Scanning": "Scan läuft",
    "Leaked secret": "Geleaktes Geheimnis", "Supply chain": "Lieferkette", "Security": "Sicherheit", "Logic bug": "Logikfehler",
    "Likely bug": "Wahrscheinlicher Fehler", "Code quality": "Code-Qualität",
    "the deep engine is not installed here": "die gründliche Engine hier nicht installiert ist",
    "the deep engine ran out of memory analysing this site's JavaScript":
        "der gründlichen Engine beim Analysieren des JavaScripts dieser Website der Speicher ausging",
    "the deep engine took too long to analyse this site's JavaScript":
        "die gründliche Engine zu lange für das JavaScript dieser Website brauchte",
    "high": "hoch", "medium": "mittel", "low": "niedrig",
    "critical": "kritisch", "warning": "Warnung", "smell": "Smell",
    "AI review: probably a false alarm here:": "KI-Prüfung: hier wahrscheinlich ein Fehlalarm:",
    "AI review: some of these places are probably false alarms:": "KI-Prüfung: einige dieser Stellen sind wahrscheinlich Fehlalarme:",
}
TERMS = [  # applied, in order, to a captured value that is not a known sentence
    ("JavaScript/TypeScript files", "JavaScript/TypeScript-Dateien"), ("JavaScript/TypeScript file", "JavaScript/TypeScript-Datei"),
    ("Java files", "Java-Dateien"), ("Java file", "Java-Datei"), ("Kotlin files", "Kotlin-Dateien"),
    ("Kotlin file", "Kotlin-Datei"), ("Python files", "Python-Dateien"), ("Python file", "Python-Datei"),
    ("no code files", "keine Code-Dateien"), (" and ", " und "),
    (" libraries", " Bibliotheken"), (" library", " Bibliothek"),
    ("the fast engine (jadx)", "der schnellen Engine (jadx)"),
    ("the VibeGuard deep engine", "der gründlichen VibeGuard-Engine"),
    ("VibeGuard's direct fetch", "dem direkten Abruf von VibeGuard"),
    (" methods checked", " Methoden geprüft"), ("completed with the fast engine", "mit der schnellen Engine vervollständigt"),
    ("All ", "Alle "), (" of ", " von "), (" · took ", " · Dauer "), ("explained by ", "erklärt von "),
    ("more than 75 lines", "mehr als 75 Zeilen"), ("more than 7 parameters", "mehr als 7 Parameter"),
]

N = r"(\d[\d,]*)"
PATTERNS = [
    # ---- GitHub pull requests
    (rf"✓ Draft pull request #{N} opened:", "✓ Entwurfs-Pull-Request #$1 geöffnet:"),
    (rf"✓ Pull request #{N} opened:", "✓ Pull Request #$1 geöffnet:"),
    (r"The branch '(.+)' was not found in (.+)\.", "Der Branch „$1“ wurde in $2 nicht gefunden."),
    (r"GitHub refused (.+)\. Make sure the token has access to this repository with Contents and Pull requests set to Read and write\.",
     "GitHub hat den Zugriff verweigert ($1). Stelle sicher, dass das Token Zugriff auf dieses Repository hat, mit Contents und Pull requests auf Read and write."),
    (rf"{N} file\(s\) in (.+) are different from your upload \(for example (.+)\), so the fixes would overwrite newer work\. Upload your latest code and run the fix again, or apply fixes\.patch yourself\.",
     "$1 Datei(en) in $2 unterscheiden sich von deinem Upload (zum Beispiel $3), daher würden die Korrekturen neuere Arbeit überschreiben. Lade deinen aktuellen Code hoch und starte die Korrektur erneut, oder wende fixes.patch selbst an."),
    # ---- attack paths and stories
    (rf"Attack paths · {N}", "Angriffswege · $1"),
    # ---- "What we checked" certificate
    (rf"{N} checks ran: {N} passed, {N} found issues, {N} could not run, {N} did not apply\.",
     "$1 Prüfungen durchgeführt: $2 bestanden, $3 mit Problemen, $4 konnten nicht laufen, $5 trafen nicht zu."),
    (rf"{N} checks ran: {N} passed, {N} found issues, {N} could not run\.",
     "$1 Prüfungen durchgeführt: $2 bestanden, $3 mit Problemen, $4 konnten nicht laufen."),
    (rf"{N} checks ran: {N} passed, {N} found issues, {N} did not apply\.",
     "$1 Prüfungen durchgeführt: $2 bestanden, $3 mit Problemen, $4 trafen nicht zu."),
    (rf"{N} checks ran: {N} passed, {N} found issues\.", "$1 Prüfungen durchgeführt: $2 bestanden, $3 mit Problemen."),
    (rf"See all {N} checks", "Alle $1 Prüfungen ansehen"),
    (r"· 1 check", "· 1 Prüfung"),
    (rf"· {N} checks", "· $1 Prüfungen"),
    (r"(A\d\d):2025 (.+)", "$1:2025 $2"),
    (r"\((no \.apk file was scanned|the site does not use HTTPS|the site runs on your own computer|the app lists no "
     r"library versions|no script on the page states its library version|no dependency files \(package\.json, "
     r"requirements\.txt, build\.gradle\) in the upload)\)", "($1)"),
    (r"1 supply-chain step to do yourself, such as upgrading a library; we give you the exact command\.",
     "1 Schritt in der Lieferkette erledigst du selbst, etwa eine Bibliothek aktualisieren; wir geben dir den genauen Befehl."),
    (rf"{N} supply-chain steps to do yourself, such as upgrading a library; we give you the exact command\.",
     "$1 Schritte in der Lieferkette erledigst du selbst, etwa eine Bibliothek aktualisieren; wir geben dir den genauen Befehl."),
    # ---- account, limits, sign-in
    (rf"Free scans left today: {N} of {N}\. Scanning the same app again is free\.",
     "Heute noch $1 von $2 kostenlosen Scans. Dieselbe App erneut zu scannen ist kostenlos."),
    (rf"You have used today's {N} free scans\. They reset in about {N} hours?; apps you already scanned can still be opened\.",
     "Du hast die $1 kostenlosen Scans von heute verbraucht. Sie werden in etwa $2 Stunden zurückgesetzt; bereits gescannte Apps kannst du weiterhin öffnen."),
    (rf"You have used your {N} free scans for today\. They reset in about {N} hours?\. Results you already scanned stay available\.",
     "Du hast deine $1 kostenlosen Scans für heute verbraucht. Sie werden in etwa $2 Stunden zurückgesetzt. Bereits gescannte Ergebnisse bleiben verfügbar."),
    (rf"This network has used its {N} free scans for today\. They reset in about {N} hours?\. Results you already scanned stay available\.",
     "Dieses Netzwerk hat seine $1 kostenlosen Scans für heute verbraucht. Sie werden in etwa $2 Stunden zurückgesetzt. Bereits gescannte Ergebnisse bleiben verfügbar."),
    (r"Signed in as (.+)", "Angemeldet als $1"),
    (r"Code created for (.+)\. It expires in 10 minutes\.", "Code für $1 erstellt. Er läuft in 10 Minuten ab."),
    (r"We sent a code to (.+)\. It expires in 10 minutes; check your spam folder if it doesn't arrive\.",
     "Wir haben einen Code an $1 gesendet. Er läuft in 10 Minuten ab; schau in deinen Spam-Ordner, falls er nicht ankommt."),
    (r"We sent a sign-in link to (.+)\. Open it in this browser to continue\.",
     "Wir haben einen Anmeldelink an $1 gesendet. Öffne ihn in diesem Browser, um fortzufahren."),
    (rf"A code was just sent\. You can ask for a new one in {N} seconds\.",
     "Gerade wurde ein Code gesendet. Einen neuen kannst du in $1 Sekunden anfordern."),
    (rf"That code is not right\. {N} tr(?:ies|y) left\.", "Dieser Code stimmt nicht. Noch $1 Versuch(e)."),
    (r"You're signed in · unlimited scans", "Du bist angemeldet · unbegrenzte Scans"),
    (rf"You're signed in · {N} of {N} free scans left today", "Du bist angemeldet · heute noch $1 von $2 kostenlosen Scans"),
    (r"You're signed in", "Du bist angemeldet"),
    (rf"Free: {N} scans a day · no card needed · sign in with Google",
     "Kostenlos: $1 Scans pro Tag · keine Karte nötig · Anmeldung mit Google"),
    # ---- uploads and progress
    (rf"This zip is {N} MB\. The limit is 50 MB; leave out build folders\.",
     "Diese ZIP-Datei hat $1 MB. Die Grenze liegt bei 50 MB; lass Build-Ordner weg."),
    (r"([\d.]+) MB · click to choose a different file", "$1 MB · klicke, um eine andere Datei zu wählen"),
    (rf"This file is {N} MB\. The limit is {N} MB\.", "Diese Datei hat $1 MB. Die Grenze liegt bei $2 MB."),
    (rf"The file is too big\. The limit is {N} MB\.", "Die Datei ist zu groß. Die Grenze liegt bei $1 MB."),
    (rf"{N} seconds so far", "bisher $1 Sekunden"),
    (rf"{N} min {N} s so far · a deep scan takes about 13 minutes", "bisher $1 Min. $2 s · ein gründlicher Scan dauert etwa 13 Minuten"),
    (rf"{N} s so far · a deep scan takes about 13 minutes", "bisher $1 s · ein gründlicher Scan dauert etwa 13 Minuten"),
    (rf"{N} min {N} s so far", "bisher $1 Min. $2 s"),
    (rf"{N} s so far", "bisher $1 s"),
    (r"(VibeGuard deep engine|Scanning): (.+)", "$1: $2"),
    (rf"The server returned an error \({N}\)\.", "Der Server hat einen Fehler gemeldet ($1)."),
    (rf"Your deep scan of (.+) is still running \(started {N} minutes? ago\)\. It will show here when it's done\.",
     "Dein gründlicher Scan von $1 läuft noch (gestartet vor $2 Min.). Er erscheint hier, sobald er fertig ist."),
    (rf"Your scan of (.+) is still running \(started {N} minutes? ago\)\. It will show here when it's done\.",
     "Dein Scan von $1 läuft noch (gestartet vor $2 Min.). Er erscheint hier, sobald er fertig ist."),
    # ---- website verification and capture
    (r"We didn't find the verification tag on (\S+) or the file at (\S+)\. Nothing was scanned and no free scan was used\.",
     "Wir haben weder das Bestätigungs-Tag auf $1 noch die Datei unter $2 gefunden. Es wurde nichts gescannt und kein kostenloser Scan verbraucht."),
    (r"Couldn't verify that you control this site\. Add (.+) to your homepage, or put the token (\S+) in a file at (\S+), and try again\.",
     "Wir konnten nicht bestätigen, dass du diese Website kontrollierst. Füge $1 auf deiner Startseite ein oder lege den Token $2 in einer Datei unter $3 ab und versuch es erneut."),
    (r"The website (.+) could not be found\. Check the address\.", "Die Website $1 wurde nicht gefunden. Prüfe die Adresse."),
    (rf"Captured with VibeGuard's direct fetch because (.+)\. The {N} scripts this page links to were checked; scripts it loads later while running were not\.",
     "Mit dem direkten Abruf von VibeGuard erfasst, weil $1. Die $2 Skripte, auf die diese Seite verweist, wurden geprüft; Skripte, die sie später beim Ausführen lädt, nicht."),
    # ---- reports
    (r"Example report · F-Droid, an open-source app store", "Beispielbericht · F-Droid, ein Open-Source-App-Store"),
    (r"Free source scan · (.+)", "Kostenloser Quellcode-Scan · $1"),
    (r"Free scan · (.+)", "Kostenloser Scan · $1"),
    (r"Website scan · (.+)", "Website-Scan · $1"),
    (r"We found 1 problem in your code", "Wir haben 1 Problem in deinem Code gefunden"),
    (rf"We found {N} problems in your code", "Wir haben $1 Probleme in deinem Code gefunden"),
    (r"We found 1 problem in your app", "Wir haben 1 Problem in deiner App gefunden"),
    (rf"We found {N} problems in your app", "Wir haben $1 Probleme in deiner App gefunden"),
    (r"We found 1 problem in your website", "Wir haben 1 Problem auf deiner Website gefunden"),
    (rf"We found {N} problems in your website", "Wir haben $1 Probleme auf deiner Website gefunden"),
    (r"No problems found in your app", "In deiner App wurden keine Probleme gefunden"),
    (r"No problems found in your website", "Auf deiner Website wurden keine Probleme gefunden"),
    (r"Scan another (app|website)", "Eine andere $1 scannen"),
    (r"Result fingerprint (\w+) · the paid report has exactly these issues and this fingerprint",
     "Ergebnis-Fingerabdruck $1 · der bezahlte Bericht hat genau diese Probleme und diesen Fingerabdruck"),
    (r"Result fingerprint (\w+) · the same app always gives the same issues and fingerprint",
     "Ergebnis-Fingerabdruck $1 · dieselbe App ergibt immer dieselben Probleme und denselben Fingerabdruck"),
    (r"Result fingerprint (\w+) · same app, same result, every time",
     "Ergebnis-Fingerabdruck $1 · gleiche App, gleiches Ergebnis, jedes Mal"),
    (rf"Result fingerprint (\w+) · Checked (.+)\. Not checked: {N} build scripts? \(\.kts\)\.",
     "Ergebnis-Fingerabdruck $1 · Geprüft: $2. Nicht geprüft: $3 Build-Skript(e) (.kts)."),
    (r"Result fingerprint (\w+) · Checked (.+)\.", "Ergebnis-Fingerabdruck $1 · Geprüft: $2."),
    (rf"1 place · (\S+) · (CWE-\d+)", "1 Stelle · $1 · $2"),
    (rf"{N} places · (\S+) · (CWE-\d+)", "$1 Stellen · $2 · $3"),
    (rf"{N} places? in {N} files? · (\S+) · (CWE-\d+)", "$1 Stelle(n) in $2 Datei(en) · $3 · $4"),
    (rf"{N} places? in {N} files?", "$1 Stelle(n) in $2 Datei(en)"),
    (r"(.+?) · (MASVS-\w+|ASVS-\w+) · (CWE-\d+) · found by (.+?) · (\d+) places",
     "$1 · $2 · $3 · gefunden von $4 · $5 Stellen"),
    (r"(.+?) · (MASVS-\w+|ASVS-\w+) · (CWE-\d+) · found by (.+)", "$1 · $2 · $3 · gefunden von $4"),
    (r"(Fix before you release|Fix soon|Clean up when you can) · (\d+)", "$1 · $2"),
    (rf"and {N} more places?", "und $1 weitere Stelle(n)"),
    (rf"{N} places", "$1 Stellen"),
    (r"iPhone app · (.+)", "iPhone-App · $1"),
    (r"iPhone app (\S+)", "iPhone-App $1"),
    (r"Android app (\S+)", "Android-App $1"),
    (rf"{N} free scans a day, no card needed", "$1 kostenlose Scans pro Tag, keine Karte nötig"),
    (rf"{N} place", "$1 Stelle"),
    (rf"We found {N} problems? in your code", "Wir haben $1 Problem(e) in deinem Code gefunden"),
    (rf"We found {N} problems? in your app", "Wir haben $1 Problem(e) in deiner App gefunden"),
    (rf"We found {N} problems? in your website", "Wir haben $1 Problem(e) auf deiner Website gefunden"),
    (rf"Secure & Auto-Fix would fix {N} issues? for you and keep only fixes a second scan proves\.",
     "Secure & Auto-Fix würde $1 Problem(e) für dich beheben und nur Korrekturen behalten, die ein zweiter Scan bestätigt."),
    (rf"The Deep Architecture Audit also fixes {N} smells? and reviews {N} structure problems?\.",
     "Das Deep Architecture Audit behebt außerdem $1 Smell(s) und prüft $2 Strukturproblem(e)."),
    (rf"{N} of {N} issues fixed", "$1 von $2 Problemen behoben"),
    (r"Free scan · (.+)", "Kostenloser Scan · $1"),
    (r"Free source scan · (.+)", "Kostenloser Quellcode-Scan · $1"),
    (r"✓ Paid · (.+)", "✓ Bezahlt · $1"),
    (rf"\+{N} more", "+$1 weitere"),
    (rf"Issues \({N}\)", "Probleme ($1)"),
    (rf"{N} critical · {N} warnings? must be fixed before you release\.", "$1 kritisch · $2 Warnung(en) müssen vor dem Release behoben werden."),
    (rf"{N} critical", "$1 kritisch"),
    (rf"{N} warnings?", "$1 Warnung(en)"),
    (rf"{N} smells?", "$1 Smell(s)"),
    (rf"{N} code smell places?", "$1 Code-Smell-Stelle(n)"),
    (r"Result fingerprint (\w+) · severity policy ([\d.]+) · the same (app|site) always gives the same issues and fingerprint",
     "Ergebnis-Fingerabdruck $1 · Schweregrad-Richtlinie $2 · dieselbe App oder Website ergibt immer dieselben Probleme und denselben Fingerabdruck"),
    (rf"{N} things? to fix in your app", "$1 Dinge in deiner App zu beheben"),
    (rf"{N} things? to fix in your website", "$1 Dinge auf deiner Website zu beheben"),
    (rf"Nothing serious\. {N} small things? to tidy up\.", "Nichts Ernstes. $1 Kleinigkeit(en) zum Aufräumen."),
    (rf"{N} more to fix", "$1 weitere zu beheben"),
    (rf"{N} small things? to tidy up later", "$1 Kleinigkeit(en) für später"),
    (rf"{N} of {N} fixed", "$1 von $2 behoben"),
    (rf"{N} of {N}", "$1 von $2"),
    (rf"and {N} more", "und $1 weitere"),
    (rf"Scanned (.+?) · {N} raw findings · (.+?) · took {N}s", "Gescannt: $1 · $2 Rohbefunde · $3 · Dauer $4 s"),
    (rf"Scanned (.+?) · {N} raw findings · (.+)", "Gescannt: $1 · $2 Rohbefunde · $3"),
    (r"Decompiled with (.+?) · engine ([\d.]+) · severity policy ([\d.]+) \((.+?), CWE\)(.*)",
     "Dekompiliert mit $1 · Engine $2 · Schweregrad-Richtlinie $3 ($4, CWE)$5"),
    (r"Signature: valid · schemes (.+?) · (\w+) (\d+)-bit key · certificate sha256 (\S+) \(checked with (.+)\)",
     "Signatur: gültig · Verfahren $1 · $2-Schlüssel mit $3 Bit · Zertifikat-SHA-256 $4 (geprüft mit $5)"),
    (r"Signature: not valid \(checked with (.+)\)", "Signatur: ungültig (geprüft mit $1)"),
    (rf"{N} of ([\d,]+) methods \(([\d.]+%)\) could not be decompiled and were not checked, in {N} class(?:es)?: (.+)\.",
     "$1 von $2 Methoden ($3) konnten nicht dekompiliert werden und wurden nicht geprüft, in $4 Klasse(n): $5."),
    (r"Reverse-engineered with the fast engine \(jadx\) instead of the deep engine \((.+)\)\. Results are complete, but line numbers differ from deep-engine scans of the same app\.",
     "Mit der schnellen Engine (jadx) statt der gründlichen Engine zurückentwickelt ($1). Die Ergebnisse sind vollständig, aber die Zeilennummern weichen von gründlichen Scans derselben App ab."),
    # ---- plans and checkout
    (r"Fix it for (\$[\d.,]+)", "Für $1 beheben"),
    (r"Get the audit for (\$[\d.,–]+)", "Audit für $1 holen"),
    (r"Unlock for (\$[\d.,]+)", "Für $1 freischalten"),
    (r"(.+) is coming soon\.", "$1 kommt bald."),
    (rf"{N} critical · {N} warnings · {N} smells", "$1 kritisch · $2 Warnungen · $3 Smells"),
    (r"Pay (\$[\d.,]+) \(demo\)", "$1 bezahlen (Demo)"),
    # ---- source preview and fixing
    (rf"Secure & Auto-Fix would work on {N} issues? \({N} places?\) and keep only fixes a re-scan proves\.",
     "Die Fehlerbehebung würde $1 Problem(e) an $2 Stelle(n) angehen und nur Korrekturen behalten, die ein erneuter Scan beweist."),
    (r"1 leaked key must be revoked by you; we explain how\.", "1 geleakter Schlüssel muss von dir gesperrt werden; wir erklären, wie."),
    (rf"{N} leaked keys must be revoked by you; we explain how\.", "$1 geleakte Schlüssel müssen von dir gesperrt werden; wir erklären, wie."),
    (rf"For your safety we did not keep {N} secret files? from the zip \(signing keys, local settings\): (.+)",
     "Zu deiner Sicherheit haben wir $1 geheime Datei(en) aus der ZIP-Datei nicht übernommen (Signaturschlüssel, lokale Einstellungen): $2"),
    (rf"fixes the {N} critical issues? and warnings? above\.", "behebt die $1 kritischen Probleme und Warnungen oben."),
    (rf"also fixes {N} smells?, reviews {N} structure problems? with a refactoring plan for each, and gives you a ready-to-open pull request\.",
     "behebt zusätzlich $1 Smell(s), prüft $2 Strukturproblem(e) mit je einem Refactoring-Plan und liefert dir einen fertigen Pull Request."),
    (rf"(\w+)\(\) in (\S+) · {N} lines, {N} parameters · SonarSource (java:S\d+)", "$1() in $2 · $3 Zeilen, $4 Parameter · SonarSource $5"),
    (rf"{N} of {N} issues done", "$1 von $2 Problemen erledigt"),
    (r"✓ Paid · (.+)", "✓ Bezahlt · $1"),
    (rf"{N} of {N} issues fixed and proven by a re-scan", "$1 von $2 Problemen behoben und durch erneuten Scan bewiesen"),
    (r"New problems: (.+)", "Neue Probleme: $1"),
    (r"Apply with: git apply fixes\.patch · patch sha256 (\S+) · before (\w+) → after (\w+)",
     "Anwenden mit: git apply fixes.patch · Patch-SHA-256 $1 · vorher $2 → nachher $3"),
    (rf"{N} issues? · review every change", "$1 Problem(e) · prüfe jede Änderung"),
    (r"Why not: (.+)", "Warum nicht: $1"),
    (r"How to fix it yourself: (.+)", "So behebst du es selbst: $1"),
    (rf"{N} · suggestions, not applied", "$1 · Vorschläge, nicht angewendet"),
    (rf"No method is over {N} lines or {N} parameters\.", "Keine Methode hat mehr als $1 Zeilen oder $2 Parameter."),
    (r"Test this: (.+)", "Teste das: $1"),
    (rf"{N} smells? left as they were:", "$1 Smell(s) unverändert gelassen:"),
    (r"Checked (.+)\. Fixes written by (.+) · severity policy ([\d.]+) · took (\d+)s",
     "Geprüft: $1. Korrekturen geschrieben von $2 · Schweregrad-Richtlinie $3 · Dauer $4 s"),
    (rf"More than {N} issues; this one was not attempted\.", "Mehr als $1 Probleme; dieses wurde nicht versucht."),
    (r"The edit introduced a new problem the scanner flags: (.+)\.", "Die Änderung hat ein neues Problem eingeführt, das der Scanner meldet: $1."),
    (r"The AI service failed: (.+)", "Der KI-Dienst ist ausgefallen: $1"),
    (rf"The zip is larger than {N} MB\.", "Die ZIP-Datei ist größer als $1 MB."),
    (rf"The zip has more than {N} files\. Leave out build folders and try again\.", "Die ZIP-Datei hat mehr als $1 Dateien. Lass Build-Ordner weg und versuch es erneut."),
    (r"The zip contains an unsafe path: (.+)", "Die ZIP-Datei enthält einen unsicheren Pfad: $1"),
]


def exact() -> dict[str, str]:
    """Every English sentence the pages can show, with its German text."""
    from scanner.policy import RULES as POLICY

    out = {**PAGES, **LANDING, **LANDING_FRIENDLY, **SERVER, **STRUCTURE, **WORDS, **CHECKS, **CHECKING}
    for rule_id, (title, risk, fix) in RULES.items():
        if rule_id in POLICY:
            p = POLICY[rule_id]
            out[p.title], out[p.risk], out[p.fix] = title, risk, fix
    from scanner.chains import CHAINS as CHAIN_RULES
    for chain in CHAIN_RULES:
        title, risk, fix = CHAINS[chain.key]
        out[chain.title], out[chain.risk], out[chain.fix_order] = title, risk, fix
    return {" ".join(k.split()): v for k, v in out.items()}


def write_js(path: Path = Path(__file__).resolve().parent.parent / "static" / "i18n-de.js") -> Path:
    data = {"exact": exact(), "patterns": [[p, r] for p, r in PATTERNS], "terms": [[a, b] for a, b in TERMS]}
    path.write_text("/* Generated by `python -m scanner.i18n_de` from scanner/i18n_de.py - edit that file, not this one. */\n"
                    f"window.VG_DE = {json.dumps(data, ensure_ascii=False, indent=0)};\n")
    return path


# The landing page for people who build with AI (plain words, no jargon).
LANDING_FRIENDLY = {
    "Check my app free": "Meine App kostenlos prüfen",
    "Check my app free →": "Meine App kostenlos prüfen →",
    "✨ Made for people who build with AI": "✨ Für alle, die mit KI bauen",
    "You built it with AI.": "Du hast es mit KI gebaut.",
    "Now make sure it's safe.": "Jetzt sorg dafür, dass es sicher ist.",
    "Drop in your app or paste your website link. VibeGuard checks it for leaked keys, open data and hidden bugs, "
    "and tells you in plain words what to fix. No coding knowledge needed.":
        "Lade deine App hoch oder füge den Link zu deiner Website ein. VibeGuard prüft sie auf geleakte Schlüssel, "
        "offene Daten und versteckte Fehler und sagt dir in einfachen Worten, was zu tun ist. Ganz ohne "
        "Programmierkenntnisse.",
    "See an example": "Ein Beispiel ansehen",
    "Free · about a minute · no card needed": "Kostenlos · etwa eine Minute · keine Karte nötig",
    "An example check-up": "Ein Beispiel-Check",
    "Your check-up": "Dein Check",
    "example": "Beispiel",
    "Fix right away": "Sofort beheben",
    "Tidy up later": "Später aufräumen",
    "What this means": "Was das bedeutet",
    "📋 Copy the fix for my AI tool": "📋 Korrektur für mein KI-Tool kopieren",
    "A real check of our demo website, which has problems planted on purpose.":
        "Ein echter Check unserer Demo-Website, in die absichtlich Probleme eingebaut sind.",
    "Built it with any of these? VibeGuard checks what they made.":
        "Mit einem dieser Tools gebaut? VibeGuard prüft, was sie erstellt haben.",
    "What can go wrong (and nobody tells you)": "Was schiefgehen kann (und dir keiner sagt)",
    "AI tools build fast, but they don't warn you about these. VibeGuard does.":
        "KI-Tools bauen schnell, aber sie warnen dich nicht davor. VibeGuard schon.",
    "Your secret keys are public": "Deine geheimen Schlüssel sind öffentlich",
    "AI often puts API keys straight into your app. Anyone can copy them and run up your bill.":
        "KI schreibt API-Schlüssel oft direkt in deine App. Jeder kann sie kopieren und dir hohe Rechnungen bescheren.",
    "Strangers can see your data": "Fremde können deine Daten sehen",
    "A leaked admin key or settings file can let anyone read, change or delete your users' data.":
        "Ein geleakter Admin-Schlüssel oder eine Einstellungsdatei kann jedem erlauben, die Daten deiner Nutzer zu "
        "lesen, zu ändern oder zu löschen.",
    "Logins that can be stolen": "Anmeldungen, die gestohlen werden können",
    "Login details kept in the wrong place can be grabbed by a single bad script.":
        "Anmeldedaten am falschen Ort kann ein einziges bösartiges Skript abgreifen.",
    "Bugs that crash or leak": "Fehler, die abstürzen oder Daten verlieren",
    "Small mistakes that make your app crash, freeze, or quietly lose data.":
        "Kleine Fehler, durch die deine App abstürzt, hängt oder still und leise Daten verliert.",
    "Three steps. About a minute.": "Drei Schritte. Etwa eine Minute.",
    "No setup, nothing to install, no technical words.": "Keine Einrichtung, nichts zu installieren, keine Fachbegriffe.",
    "Drop it in": "Hochladen",
    "Your app file (Android or iPhone), your website's address, or a zip of your project.":
        "Deine App-Datei (Android oder iPhone), die Adresse deiner Website oder eine ZIP-Datei deines Projekts.",
    "We check it": "Wir prüfen es",
    "Security checks a professional would run: leaked keys, unsafe settings, open data and common bugs.":
        "Sicherheitsprüfungen wie von einem Profi: geleakte Schlüssel, unsichere Einstellungen, offene Daten und "
        "typische Fehler.",
    "Get a simple to-do list": "Eine einfache To-do-Liste bekommen",
    "Free: see what's wrong. For $9, every problem in plain words with a fix you can paste into your AI tool. Or we fix it for you.":
        "Kostenlos: sieh, was nicht stimmt. Für 9 $ jedes Problem in einfachen Worten, mit einer Korrektur, die du in "
        "dein KI-Tool einfügen kannst. Oder wir beheben es für dich.",
    "A to-do list you'll actually understand": "Eine To-do-Liste, die du wirklich verstehst",
    "Every problem says what it is, why it matters and exactly what to do. Not sure how? Copy the ready-made "
    "instructions and paste them into the AI tool you built with.":
        "Bei jedem Problem steht, was es ist, warum es wichtig ist und was genau zu tun ist. Nicht sicher, wie? "
        "Kopiere die fertige Anleitung und füge sie in das KI-Tool ein, mit dem du gebaut hast.",
    "Sorted by what to fix first": "Sortiert danach, was zuerst behoben werden sollte",
    "Explained in everyday words": "Erklärt in Alltagssprache",
    "One click to copy the fix for your AI tool": "Ein Klick, um die Korrektur für dein KI-Tool zu kopieren",
    "Why it matters": "Warum es wichtig ist",
    "What to do": "Was zu tun ist",
    "Why you can trust the results": "Warum du den Ergebnissen trauen kannst",
    "No guessing": "Kein Raten",
    "Problems are found by proven security checks, not by an AI's opinion. Every report lists all the checks we ran, mapped to the OWASP Top 10.":
        "Probleme werden von bewährten Sicherheitsprüfungen gefunden, nicht von der Meinung einer KI. Jeder Bericht listet alle durchgeführten Prüfungen auf, zugeordnet zu den OWASP Top 10.",
    "Same app, same answer": "Gleiche App, gleiche Antwort",
    "Check the same app again and you get exactly the same result, every time.":
        "Prüfe dieselbe App noch einmal, und du bekommst genau dasselbe Ergebnis – jedes Mal.",
    "Your code stays yours": "Dein Code bleibt deiner",
    "Uploads are deleted after 24 hours, and secret files are never kept. You can only check what you own.":
        "Uploads werden nach 24 Stunden gelöscht, und geheime Dateien werden nie gespeichert. Du kannst nur prüfen, "
        "was dir gehört.",
    "Start free. Pay only if you need more.": "Starte kostenlos. Zahl nur, wenn du mehr brauchst.",
    "No subscription. Every check is free to try.": "Kein Abo. Jeder Check ist kostenlos zum Ausprobieren.",
    "Free check": "Kostenloser Check",
    "See what's wrong": "Sieh, was nicht stimmt",
    "How many problems, and what they are": "Wie viele Probleme es gibt und welche",
    "free checks a day": "kostenlose Checks pro Tag",
    "Checking the same app again is free": "Dieselbe App erneut zu prüfen ist kostenlos",
    "Know exactly what to fix": "Wisse genau, was zu beheben ist",
    "once": "einmalig",
    "Where each problem is": "Wo jedes Problem steckt",
    "Why it matters, in plain words": "Warum es wichtig ist, in einfachen Worten",
    "A ready-made fix for your AI tool": "Eine fertige Korrektur für dein KI-Tool",
    "Check, then unlock": "Prüfen, dann freischalten",
    "Recommended": "Empfohlen",
    "We fix it for you": "Wir beheben es für dich",
    "The serious problems fixed in your code": "Die ernsten Probleme in deinem Code behoben",
    "Every fix double-checked": "Jede Korrektur doppelt geprüft",
    "Download your fixed project": "Lade dein korrigiertes Projekt herunter",
    "Fix my app": "Meine App beheben",
    "Fix it and tidy it up": "Beheben und aufräumen",
    "Everything in Bug fixing": "Alles aus der Fehlerbehebung",
    "Messy code cleaned up too": "Auch unordentlicher Code aufgeräumt",
    "A pull request ready to open": "Ein fertiger Pull Request",
    "Fix and tidy up": "Beheben und aufräumen",
    "I'm not a developer. Will I understand the results?": "Ich bin kein Entwickler. Verstehe ich die Ergebnisse?",
    "Yes. Every problem is explained in everyday words: what it is, what could happen, and what to do. You can "
    "also copy the fix and paste it straight into the AI tool you built with.":
        "Ja. Jedes Problem wird in Alltagssprache erklärt: was es ist, was passieren könnte und was zu tun ist. Du "
        "kannst die Korrektur auch kopieren und direkt in das KI-Tool einfügen, mit dem du gebaut hast.",
    "Does it work with Lovable, Bolt, Cursor or Replit?": "Funktioniert es mit Lovable, Bolt, Cursor oder Replit?",
    "Yes. VibeGuard checks what you ship: your Android app file, your live website, or your project's code. It "
    "doesn't matter which tool wrote it.":
        "Ja. VibeGuard prüft, was du veröffentlichst: deine Android-App-Datei, deine Live-Website oder den Code deines "
        "Projekts. Egal, welches Tool ihn geschrieben hat.",
    "No. The free check and the $9 report only need your app file or your website's address. You only upload your "
    "code if you want us to fix things for you.":
        "Nein. Der kostenlose Check und der Bericht für 9 $ brauchen nur deine App-Datei oder die Adresse deiner "
        "Website. Deinen Code lädst du nur hoch, wenn wir etwas für dich beheben sollen.",
    "Is it safe to upload my app or code?": "Ist es sicher, meine App oder meinen Code hochzuladen?",
    "Uploads are deleted after 24 hours, and secret files such as signing keys and .env files are never kept. You "
    "can only check apps and websites you own or have permission to test.":
        "Uploads werden nach 24 Stunden gelöscht, und geheime Dateien wie Signaturschlüssel und .env-Dateien werden "
        "nie gespeichert. Du kannst nur Apps und Websites prüfen, die dir gehören oder die du testen darfst.",
    "What if it finds something serious?": "Was, wenn es etwas Ernstes findet?",
    "Start with the items marked \"Fix right away\". The report tells you exactly what to do, or choose Bug fixing "
    "and we fix it in your code for you. Every fix is checked again before you get it.":
        "Fang mit den Punkten an, die mit „Sofort beheben“ markiert sind. Der Bericht sagt dir genau, was zu tun ist, "
        "oder du wählst die Fehlerbehebung, und wir beheben es für dich in deinem Code. Jede Korrektur wird noch "
        "einmal geprüft, bevor du sie bekommst.",
    "Every fix is checked again before you get it, and fixes that could break other parts of your app are "
    "rejected. We can't run your app, so try it once before you publish; the report reminds you.":
        "Jede Korrektur wird noch einmal geprüft, bevor du sie bekommst, und Korrekturen, die andere Teile deiner App "
        "kaputt machen könnten, werden verworfen. Wir können deine App nicht starten, probier sie also einmal aus, "
        "bevor du veröffentlichst; der Bericht erinnert dich daran.",
    "Check your app before your users find the problems.": "Prüfe deine App, bevor deine Nutzer die Probleme finden.",
    "Free, about a minute, no card needed.": "Kostenlos, etwa eine Minute, keine Karte nötig.",
    "© VibeGuard · Only check apps and websites you own or may test.":
        "© VibeGuard · Prüfe nur Apps und Websites, die dir gehören oder die du testen darfst.",
    "For the technical folks: findings follow OWASP MASVS / ASVS and CWE; built on jadx, Semgrep, Gitleaks and apksig plus VibeGuard's own deep engine.":
        "Für Technikinteressierte: Die Befunde folgen OWASP MASVS / ASVS und CWE; basiert auf jadx, Semgrep, Gitleaks und apksig sowie der eigenen gründlichen Engine von VibeGuard.",
    "The website's .env file can be downloaded": "Die .env-Datei der Website kann heruntergeladen werden",
}


if __name__ == "__main__":
    print(f"wrote {write_js()} ({len(exact())} sentences, {len(PATTERNS)} patterns)")
