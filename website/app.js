"use strict";

(() => {
  // =========================================================================
  // SELLER CONFIGURATION
  // Paste your Lemon Squeezy / Gumroad / Paddle checkout URLs per tier below:
  // =========================================================================
  const CHECKOUT_URLS = {
    pro: "",
    family: "",
    team: "",
  };

  const DICT = {
    de: {
      "meta.title": "Aegis Vault — Offline Zero-Knowledge Passwort-Manager & USB-Hardware-Tresor",
      "nav.features": "Top-Secret Features",
      "nav.demo": "Live-Demo",
      "nav.compare": "Vergleich",
      "nav.pricing": "Preise",
      "nav.faq": "FAQ",
      "nav.download": "Download",
      "hero.eyebrow": "v1.2.1 für Windows 11 & macOS · 100 % Offline · Rust Zero-Knowledge",
      "hero.title": "Deine Passwörter gehören auf deine Hardware. Nicht in fremde Clouds.",
      "hero.lead": "Aegis Vault ist ein nativer Offline-Passwort-Manager in Rust mit Argon2id, 128-Bit Secret Key, Offline Auto-Type, 2FA QR-Scanner und XChaCha20-Poly1305. Mit Pro & Family wird jeder USB-Stick zum physischen Hardware-Key — inklusive Dead-Man's Switch, Anti-Screenshot Privacy Shield, Dokumenten-Safe und 2-von-3 Familien-Notfall-Erbe.",
      "hero.ctaWin": "Windows 11 Setup (.exe)",
      "hero.ctaMac": "macOS Universal (.dmg)",
      "hero.ctaPro": "Ab 29 € einmalig",
      "hero.meta": "Saubere Deinstallation & SHA-256 In-App-Updater · Keine Telemetrie ·",
      "hero.checksums": "MSI, Linux, Portable & SHA-256 Prüfsummen",
      "mock.title": "Aegis Vault v1.2.1 — Top-Secret-Modus",
      "mock.all": "Alle Einträge",
      "mock.fav": "Favoriten",
      "mock.audit": "Sicherheits-Audit",
      "mock.lock": "Sperren · 01:58",
      "mock.pw": "PASSWORT",
      "mock.strong": "Sehr stark · 4/4",
      "mock.chipShield": "✓ Anti-Screenshot AN",
      "mock.chipDms": "✓ Dead-Man's Switch < 1s",
      "mock.chipShamir": "✓ 2-von-3 Notfall-Erbe",
      "trust.kdfTitle": "Argon2id + 128-Bit Secret Key",
      "trust.kdf": "Hardware-kalibriert + HKDF-SHA256",
      "trust.aead": "192-Bit Zufallsnonce + Shamir GF(256)",
      "trust.rust": "Memory-safe Core + Zeroize + VirtualLock",
      "trust.licenseTitle": "100 % Offline Ed25519-Lizenz",
      "trust.license": "Kein Lizenzserver · Kein Tracking · Kein Abo",
      "feat.tag": "SICHERHEIT OHNE KOMPROMISSE",
      "feat.title": "Gebaut für den Alltag. Gehärtet für Top-Secret-Ansprüche.",
      "feat.sub": "Der komplette Standard-Tresor (inkl. Auto-Type, 2FA QR-Scanner & Offline Sync-Merge) ist dauerhaft kostenlos. Für Hardware-Sicherheit, Dokumenten-Safe und Familien-Erbe genügt ein einziger Offline-Schlüssel.",
      "feat.usb.t": "USB-Hardware-Schlüssel & Dead-Man's Switch",
      "feat.usb.d": "Lagere deinen 128-Bit Secret Key auf einem USB-Stick (inkl. 1-Klick Backup-Klon). Ziehst du den Stick ab, sperrt der 500-ms-Watchdog die App sofort, löscht alle Schlüssel im RAM (zeroize) und leert die Zwischenablage.",
      "feat.shield.t": "Privacy Shield & Panic-Erase",
      "feat.shield.d": "Native Windows-11-API SetWindowDisplayAffinity macht Aegis Vault für OBS, Teams & Screen-Grabber komplett schwarz. Optional schreddert Panic-Erase die lokale vault.key automatisch nach X Fehlversuchen.",
      "feat.duress.t": "Tarn-Tresor (Plausible Deniability)",
      "feat.duress.d": "Ein zweites Notfall-Passwort öffnet einen realistischen Köder-Tresor. Beide Slots im VaultFormat v2 sind mit 8-KiB-Padding kryptografisch ununterscheidbar — ohne verräterisches Flag.",
      "feat.shamir.t": "2-von-3 Notfall-Erbe (Shamir GF(256))",
      "feat.shamir.d": "Teile deinen 128-Bit Secret Key mathematisch in 3 druckbare A4-Zertifikate (z. B. Partner, Tresor, Notar). Ein einzelnes Blatt verrät 0 Bit — erst 2 beliebige Blätter zusammen öffnen den Tresor.",
      "feat.docs.t": "Verschlüsselter Dokumenten-Safe",
      "feat.docs.d": "Hänge Reisepass-PDFs, Krypto-Recovery-Sheets, Verträge oder Testamente (bis 15 MiB) direkt an Einträge an — mit eigenen HKDF-SHA256-Schlüsseln und XChaCha20-Poly1305 ohne Klartext-Dateinamen auf der Platte.",
      "feat.everyday.t": "Offline Auto-Type, 2FA-QR & Sync-Merge",
      "feat.everyday.d": "Tippt Zugangsdaten nativ per SendInput (ohne Zwischenablage!), scannt 2FA-QR-PNGs komplett offline, führt PC- & USB/NAS-Vaults verlustfrei zusammen und importiert Chrome, Edge, Firefox, Bitwarden & KeePass.",
      "demo.tag": "INTERAKTIVE TOP-SECRET-VORSCHAU",
      "demo.title": "Erlebe den Unterschied — direkt im Browser getestet",
      "demo.sub": "Klicke dich durch die drei Schutzmechanismen, die kein klassischer Cloud-Passwort-Manager bietet.",
      "demo.tabShield": "1. Anti-Screenshot Privacy Shield",
      "demo.tabDms": "2. USB Dead-Man's Switch (< 1s)",
      "demo.tabShamir": "3. 2-von-3 Notfall-Erbe (Shamir)",
      "demo.shield.h": "Unsichtbar für Screenshots & Screen-Sharing",
      "demo.shield.p": "Für deine Augen bleibt dein Tresor kristallklar. Für Snipping Tool, OBS, Teams/Discord und Trojaner-Screengrabber liefert Windows nur eine komplett schwarze Fläche.",
      "demo.shield.btn": "Screenshot / OBS-Ansicht simulieren",
      "demo.shield.btnReset": "Zurück zur normalen Monitor-Ansicht",
      "demo.shield.eye": "👁️ Deine Sicht am Monitor: Klartext sichtbar",
      "demo.shield.badge": "[ WDA_EXCLUDEFROMCAPTURE AKTIV ]",
      "demo.shield.blocked": "OBS / Snipping Tool / Spyware sehen nur #000000 (Schwarz)",
      "demo.dms.h": "USB-Stick abziehen = Sofort-Sperre & RAM-Wipe",
      "demo.dms.p": "Du stehst vom Arbeitsplatz auf und ziehst deinen USB-Stick ab: Innerhalb von 500 ms löscht Aegis Vault alle Schlüssel per zeroize aus dem Arbeitsspeicher.",
      "demo.dms.btnUnplug": "USB-Stick abziehen (simulieren)",
      "demo.dms.btnPlug": "USB-Stick wieder einstecken",
      "demo.dms.plugged": "● USB-KEY E:\\ verbunden · Tresor entsperrt · RAM VirtualLock aktiv",
      "demo.dms.unplugged": "🔒 DEAD-MAN'S SWITCH AUSGELÖST (410 ms) · RAM 0x00 gezeroized · Tresor gesperrt!",
      "demo.shamir.h": "Notfall-Erbe ohne Vertrauensrisiko",
      "demo.shamir.p": "Wähle rechts 2 beliebige Anteile aus (z. B. Partner + Notar). Erst ab exakt 2 Anteilen lässt sich der 128-Bit Secret Key mathematisch über GF(256) wiederherstellen.",
      "demo.shamir.s1": "📄 Anteil #1 — Partner",
      "demo.shamir.s2": "🏦 Anteil #2 — Haustresor",
      "demo.shamir.s3": "⚖️ Anteil #3 — Notar",
      "demo.shamir.need": "1/2 Anteilen gewählt — verrät mathematisch 0 Bit! Wähle einen 2. Anteil.",
      "demo.shamir.none": "0/2 Anteilen gewählt — wähle mindestens 2 beliebige Anteile.",
      "demo.shamir.ok": "✓ {n}/3 Anteile kombiniert → 128-Bit Key rekonstruiert: AEGIS-FKOZ-LM4L-SNF5-...",
      "cmp.tag": "EHRLICHER VERGLEICH",
      "cmp.title": "Warum jeden Monat für fremde Server zahlen?",
      "cmp.colFeature": "Feature",
      "cmp.price": "Preismodell",
      "cmp.cloud": "100 % Offline / Kein Cloud-Zwang",
      "cmp.usb": "USB-Stick als 2FA-Key + Dead-Man's Switch",
      "cmp.shield": "Windows Anti-Screenshot Privacy Shield + Panic-Erase",
      "cmp.shamir": "2-von-3 Notfall-Erbe (Shamir) & Tarn-Tresor",
      "cmp.autotype": "Offline Auto-Type & Dokumenten-Safe",
      "cmp.v.aegisPrice": "0 € Free · ab 29 € einmalig",
      "cmp.v.1pPrice": "~36 € / Jahr (Abo)",
      "cmp.v.dlPrice": "~60 € / Jahr (Abo)",
      "cmp.v.free": "Kostenlos",
      "cmp.v.yes": "✓ Ja",
      "cmp.v.no": "✗ Nein",
      "cmp.v.cloudReq": "✗ Cloud-Pflicht",
      "cmp.v.cloudOnly": "~ Nur Cloud",
      "cmp.v.usbYes": "✓ Integriert (< 1s)",
      "cmp.v.manualKey": "~ Manuelle Keyfile",
      "cmp.v.wdaYes": "✓ Ja (WDA)",
      "cmp.v.shamirYes": "✓ Ja (GF(256) + v2)",
      "price.tag": "FAIRES OPEN-CORE-MODELL",
      "price.title": "Einmal kaufen. Für immer besitzen. Zero-Lockout-Garantie.",
      "price.sub": "Kein Abo, kein Online-Aktivierungszwang, keine Kundenkonten. Dein Schlüssel wird 100 % offline per Ed25519-Signatur geprüft.",
      "price.forever": "für immer",
      "price.once": "einmalig · kein Abo",
      "price.freeDesc": "Vollwertiger, kompromissloser Offline-Passwort-Manager für Windows 11, macOS & Linux.",
      "price.proDesc": "Physische Hardware-Sicherheit für Krypto-Seeds, Entwickler, Journalisten & Security-Profis.",
      "price.famBadge": "FAMILY & ESTATE · BEST VALUE",
      "price.famDesc": "Für Familien, Paare & digitale Nachlassvorsorge — bis zu 5 Personen + 2-von-3 Notfall-Erbe.",
      "price.f1": "✓ Unbegrenzte Passwörter, Notizen & Vorlagen",
      "price.f2": "✓ Argon2id + 128-Bit Secret Key + XChaCha20-Poly1305",
      "price.f3": "✓ Offline Auto-Type & 2FA TOTP + QR-Code-Scanner",
      "price.f4": "✓ Chrome, Edge, Firefox, Bitwarden & KeePass Import",
      "price.f5": "✓ Offline Vault Sync-Merge & druckbares A4-Notfall-Kit",
      "price.f6": "✓ Sicherheitsaudit & opt-in HIBP-Breach-Check",
      "price.p1": "✓ Alle Standard-Features dauerhaft inklusive",
      "price.p2": "✓ USB-Hardware-Key (2FA) + 1-Klick Backup-Stick klonen",
      "price.p3": "✓ Dead-Man's Switch (< 1s RAM-Sperre bei USB-Abzug)",
      "price.p4": "✓ Portable Zero-Footprint USB („Vault to Go“)",
      "price.p5": "✓ Privacy Shield (Anti-Screenshot) + Panic-Erase",
      "price.p6": "✓ Tarn-Tresor / Duress Vault & Dokumenten-Safe",
      "price.p7": "✓ 100 % Offline Ed25519-Lizenz (1 Person, alle Geräte)",
      "price.e1": "✓ Alles aus Pro Top-Secret für bis zu 5 Familienmitglieder",
      "price.e2": "✓ 2-von-3 Notfall-Erbe (Shamir's Secret Sharing GF(256))",
      "price.e3": "✓ 3 druckbare A4-Nachlass-Zertifikate (Partner / Tresor / Notar)",
      "price.e4": "✓ Verschlüsselter Dokumenten-Safe (Pässe, Seeds, Verträge)",
      "price.e5": "✓ Verlustfreier Offline-Merge zwischen Familien-PCs & NAS",
      "price.e6": "✓ Offline Ed25519-Lizenz (AEGIS-FAM-...) + alle v1.x Updates",
      "price.ctaFree": "Kostenlos herunterladen",
      "price.ctaPro": "Pro Lifetime kaufen — 29 €",
      "price.ctaFam": "Family & Estate kaufen — 49 €",
      "price.guarantee": "Zero-Lockout-Garantie: Deine Tresore öffnen selbst ohne Lizenz.",
      "price.famNote": "Nur 9,80 € pro Person — einmalig für immer.",
      "team.title": "Kanzleien, Agenturen & Security-Teams (bis 10 Plätze) — 149 € einmalig",
      "team.desc": "100 % DSGVO-konform ohne US-Cloud. Inkl. Offline-Team-Lizenzschlüssel (AEGIS-TEAM-...), ordentlicher Rechnung mit ausgewiesener USt. über Merchant of Record und Priority-Support.",
      "team.cta": "Team-Lizenz anfragen / kaufen — 149 €",
      "aff.badge": "30 % PARTNER-PROVISION",
      "aff.title": "YouTuber, Privacy-Blogger oder Krypto-Creator?",
      "aff.desc": "Empfiehl Aegis Vault deiner Community und verdiene 30 % Provision pro Pro-, Family- oder Team-Verkauf (automatische Abrechnung über Lemon Squeezy Affiliates).",
      "aff.cta": "Partner werden (30 %)",
      "faq.title": "Häufige Fragen",
      "faq.q1": "Funktioniert die Pro- & Family-Lizenz wirklich ohne Internetverbindung?",
      "faq.a1": "Ja, zu 100 %. Du erhältst nach dem Kauf einen kryptografisch mit Ed25519 signierten Lizenzschlüssel (AEGIS-PRO-... oder AEGIS-FAM-...). Aegis Vault prüft die Signatur rein mathematisch gegen den eingebetteten öffentlichen Schlüssel — es gibt keinen Lizenzserver und kein „Phone Home“.",
      "faq.q2": "Wie funktioniert das 2-von-3 Notfall-Erbe (Shamir's Secret Sharing)?",
      "faq.a2": "Dein 128-Bit Secret Key wird lokal über GF(256)-Polynome in 3 A4-Zertifikate aufgeteilt (z. B. Partner, Haustresor, Notar). Wer nur 1 Blatt besitzt, erhält mathematisch 0 Bit Information. Erst 2 beliebige Blätter zusammen rekonstruieren direkt am Sperrbildschirm den exakten Schlüssel.",
      "faq.q3": "Was passiert, wenn ich meinen USB-Stick verliere?",
      "faq.a3": "Du kannst jederzeit einen zweiten USB-Stick als Ersatz-Key klonen. Zusätzlich kannst du das druckbare A4-Notfall-Kit oder die 2-von-3 Shamir-Zertifikate sichern — damit lässt sich dein Tresor auf jedem Gerät wieder öffnen.",
      "faq.q4": "Kann ich Aegis Vault auch ganz normal ohne USB-Stick benutzen?",
      "faq.a4": "Ja! Der Standard-Modus funktioniert komplett ohne USB-Stick auf Windows 11, macOS und Linux. USB-Hardware-Key, Portable USB, Panic-Erase und Tarn-Tresor sind jederzeit optional zuschaltbar und wieder rückgängig machbar.",
      "footer.tag": "Offline Zero-Knowledge Passwort-Manager",
      "footer.sub": "Entwickelt in Rust · Argon2id · XChaCha20-Poly1305 · Shamir GF(256) · Ed25519 Offline-Lizenzen",
      "footer.legal": "Impressum & Datenschutz",
      "legal.title": "Impressum & Datenschutz",
      "legal.imprintHead": "Angaben gemäß § 5 DDG (Vor Veröffentlichung ausfüllen)",
      "legal.imprintName": "[Dein vollständiger Name / Firmenname]",
      "legal.imprintStreet": "[Straße und Hausnummer]",
      "legal.imprintCity": "[PLZ Ort, Deutschland]",
      "legal.imprintEmail": "E-Mail: [kontakt@deine-domain.de]",
      "legal.imprintVat": "USt-IdNr. (falls vorhanden): [DE...]",
      "legal.privacyHead": "Datenschutzerklärung (DSGVO)",
      "legal.p1": "Diese Website verzichtet vollständig auf Cookies, Analyse-Skripte, externe Webfonts und Tracking-Pixel. Beim Besuch werden ausschließlich technisch notwendige Server-Logdaten durch den Hosting-Anbieter verarbeitet.",
      "legal.p2": "Die Desktop-Software Aegis Vault arbeitet vollständig lokal und offline (Zero-Knowledge). Es werden keinerlei Passwörter, Telemetrie- oder Lizenzdaten an unsere Server übermittelt. Der Kauf von Pro-, Family- und Team-Lizenzen erfolgt über unseren externen Zahlungsdienstleister (Merchant of Record, z. B. Lemon Squeezy / Paddle), der die Rechnungsstellung und Umsatzsteuerabwicklung übernimmt.",
      "chk.title": "Aegis Vault Pro — Lifetime-Lizenz (29 €)",
      "chk.titleFamily": "Aegis Vault Family & Estate — Lifetime (49 €)",
      "chk.titleTeam": "Aegis Vault Team & Business — 10 Plätze (149 €)",
      "chk.desc": "Nach dem Kauf erhältst du sofort deinen offline verifizierten Ed25519-Lizenzschlüssel (AEGIS-PRO-... / AEGIS-FAM-...) per E-Mail. Kopiere ihn in Aegis Vault unter USB & Top-Secret — fertig, kein Konto und kein Internet nötig.",
      "chk.hint": "Hinweis für den Betreiber: Trage deine Lemon-Squeezy-Checkout-Links in website/app.js (CHECKOUT_URLS.pro / family / team) ein, damit diese Buttons direkt zur Kasse weiterleiten.",
      "chk.dl": "Zuerst Aegis Vault kostenlos laden",
    },
    en: {
      "meta.title": "Aegis Vault — Offline Zero-Knowledge Password Manager & USB Hardware Vault",
      "nav.features": "Top-Secret Features",
      "nav.demo": "Live Demo",
      "nav.compare": "Compare",
      "nav.pricing": "Pricing",
      "nav.faq": "FAQ",
      "nav.download": "Download",
      "hero.eyebrow": "v1.2.1 for Windows 11 & macOS · 100% Offline · Rust Zero-Knowledge",
      "hero.title": "Your passwords belong on your hardware. Not in someone else's cloud.",
      "hero.lead": "Aegis Vault is a native offline-first password manager written in Rust using Argon2id, a 128-bit Secret Key, Offline Auto-Type, 2FA QR scanning, and XChaCha20-Poly1305. With Pro & Family, any regular USB drive becomes a physical hardware key — complete with Dead-Man's Switch, Anti-Screenshot Privacy Shield, Encrypted Document Safe, and 2-of-3 Family Estate Recovery.",
      "hero.ctaWin": "Windows 11 Setup (.exe)",
      "hero.ctaMac": "macOS Universal (.dmg)",
      "hero.ctaPro": "From €29 one-time",
      "hero.meta": "Clean uninstall & SHA-256 In-App Updater · Zero Telemetry ·",
      "hero.checksums": "MSI, Linux, Portable & SHA-256 Checksums",
      "mock.title": "Aegis Vault v1.2.1 — Top-Secret Mode",
      "mock.all": "All Items",
      "mock.fav": "Favorites",
      "mock.audit": "Security Audit",
      "mock.lock": "Lock · 01:58",
      "mock.pw": "PASSWORD",
      "mock.strong": "Very strong · 4/4",
      "mock.chipShield": "✓ Anti-Screenshot ON",
      "mock.chipDms": "✓ Dead-Man's Switch < 1s",
      "mock.chipShamir": "✓ 2-of-3 Estate Shares",
      "trust.kdfTitle": "Argon2id + 128-Bit Secret Key",
      "trust.kdf": "Hardware-calibrated + HKDF-SHA256",
      "trust.aead": "192-bit random nonce + Shamir GF(256)",
      "trust.rust": "Memory-safe Core + Zeroize + VirtualLock",
      "trust.licenseTitle": "100% Offline Ed25519 License",
      "trust.license": "No license server · No tracking · No subscription",
      "feat.tag": "UNCOMPROMISING SECURITY",
      "feat.title": "Built for everyday speed. Hardened for Top-Secret security.",
      "feat.sub": "The full Standard vault (including Offline Auto-Type, 2FA QR scanner & Offline Sync-Merge) is free forever. Upgrade with a single offline key for physical hardware security, Document Safe, and Family Estate protection.",
      "feat.usb.t": "USB Hardware Key & Dead-Man's Switch",
      "feat.usb.d": "Store your 128-bit Secret Key on any USB drive (with 1-click backup cloning). Unplug the stick and the 500 ms watchdog instantly locks the app, wipes all keys from RAM (zeroize), and clears the clipboard.",
      "feat.shield.t": "Privacy Shield & Panic-Erase",
      "feat.shield.d": "Native Windows 11 SetWindowDisplayAffinity turns Aegis Vault solid black in OBS, Teams, and spyware screen-grabbers. Optional Panic-Erase automatically shreds local vault.key after X failed attempts.",
      "feat.duress.t": "Duress Vault (Plausible Deniability)",
      "feat.duress.d": "A secondary duress password opens a realistic decoy vault. Both slots in VaultFormat v2 are 8 KiB padded and cryptographically indistinguishable — no telltale header flag.",
      "feat.shamir.t": "2-of-3 Family Estate (Shamir GF(256))",
      "feat.shamir.d": "Mathematically split your 128-bit Secret Key into 3 printable A4 certificates (e.g., Partner, Home Safe, Attorney). Any single sheet reveals 0 bits — any 2 combined unlock the vault.",
      "feat.docs.t": "Encrypted Document Safe",
      "feat.docs.d": "Attach passport PDFs, crypto recovery sheets, contracts, or wills (up to 15 MiB) directly to entries — each encrypted with a unique HKDF-SHA256 key and XChaCha20-Poly1305 with zero plaintext filenames on disk.",
      "feat.everyday.t": "Offline Auto-Type, 2FA QR & Sync-Merge",
      "feat.everyday.d": "Types credentials natively via SendInput (zero clipboard trace!), scans 2FA QR PNGs offline, losslessly merges PC & USB/NAS vaults, and imports from Chrome, Edge, Firefox, Bitwarden, and KeePass.",
      "demo.tag": "INTERACTIVE TOP-SECRET PREVIEW",
      "demo.title": "Feel the difference — try it right in your browser",
      "demo.sub": "Explore three physical-grade security layers no cloud password manager gives you.",
      "demo.tabShield": "1. Anti-Screenshot Privacy Shield",
      "demo.tabDms": "2. USB Dead-Man's Switch (< 1s)",
      "demo.tabShamir": "3. 2-of-3 Family Estate (Shamir)",
      "demo.shield.h": "Invisible to Screenshots & Screen Recording",
      "demo.shield.p": "Crystal clear to your eyes on your display. For Snipping Tool, OBS, Teams/Discord screen-sharing, and spyware grabbers, Windows renders only solid black.",
      "demo.shield.btn": "Simulate Screenshot / OBS Capture",
      "demo.shield.btnReset": "Back to Normal Monitor View",
      "demo.shield.eye": "👁️ Your monitor view: Plaintext readable",
      "demo.shield.badge": "[ WDA_EXCLUDEFROMCAPTURE ACTIVE ]",
      "demo.shield.blocked": "OBS / Snipping Tool / Spyware only capture #000000 (Black)",
      "demo.dms.h": "Unplug USB = Instant Lock & RAM Wipe",
      "demo.dms.p": "Step away from your desk and pull your USB stick: Within 500 ms Aegis Vault scrubs every secret key from RAM via zeroize and locks the UI.",
      "demo.dms.btnUnplug": "Unplug USB Drive (Simulate)",
      "demo.dms.btnPlug": "Plug USB Drive Back In",
      "demo.dms.plugged": "● USB-KEY E:\\ connected · Vault unlocked · RAM VirtualLock active",
      "demo.dms.unplugged": "🔒 DEAD-MAN'S SWITCH TRIGGERED (410 ms) · RAM 0x00 zeroized · Vault locked!",
      "demo.shamir.h": "Family Emergency Recovery with Zero Single-Point Trust",
      "demo.shamir.p": "Select any 2 shares on the right (e.g., Partner + Attorney). Only with 2 shares combined can the 128-bit Secret Key be mathematically reconstructed over GF(256).",
      "demo.shamir.s1": "📄 Share #1 — Partner",
      "demo.shamir.s2": "🏦 Share #2 — Home Safe",
      "demo.shamir.s3": "⚖️ Share #3 — Attorney",
      "demo.shamir.need": "1/2 shares selected — mathematically reveals 0 bits! Select a 2nd share.",
      "demo.shamir.none": "0/2 shares selected — pick any 2 shares to reconstruct.",
      "demo.shamir.ok": "✓ {n}/3 shares combined → 128-bit Key reconstructed: AEGIS-FKOZ-LM4L-SNF5-...",
      "cmp.tag": "HONEST COMPARISON",
      "cmp.title": "Why pay rent every month for someone else's servers?",
      "cmp.colFeature": "Feature",
      "cmp.price": "Pricing",
      "cmp.cloud": "100% Offline / No Cloud Lock-In",
      "cmp.usb": "USB Hardware Key 2FA + Dead-Man's Switch",
      "cmp.shield": "Windows Anti-Screenshot Privacy Shield + Panic-Erase",
      "cmp.shamir": "2-of-3 Family Estate (Shamir) & Duress Vault",
      "cmp.autotype": "Offline Auto-Type & Encrypted Document Safe",
      "cmp.v.aegisPrice": "€0 Free · from €29 one-time",
      "cmp.v.1pPrice": "~€36 / year (Subscription)",
      "cmp.v.dlPrice": "~€60 / year (Subscription)",
      "cmp.v.free": "Free",
      "cmp.v.yes": "✓ Yes",
      "cmp.v.no": "✗ No",
      "cmp.v.cloudReq": "✗ Cloud required",
      "cmp.v.cloudOnly": "~ Cloud only",
      "cmp.v.usbYes": "✓ Built-in (< 1s)",
      "cmp.v.manualKey": "~ Manual keyfile",
      "cmp.v.wdaYes": "✓ Yes (WDA)",
      "cmp.v.shamirYes": "✓ Yes (GF(256) + v2)",
      "price.tag": "FAIR OPEN-CORE MODEL",
      "price.title": "Pay once. Own it forever. Zero-Lockout Guarantee.",
      "price.sub": "No subscription, no online activation servers, no user accounts. Your key is verified 100% offline with Ed25519 cryptography.",
      "price.forever": "forever",
      "price.once": "one-time · no subscription",
      "price.freeDesc": "A complete, uncompromising offline password manager for Windows 11, macOS & Linux.",
      "price.proDesc": "Physical hardware security for crypto seeds, developers, journalists, and security pros.",
      "price.famBadge": "FAMILY & ESTATE · BEST VALUE",
      "price.famDesc": "For families, couples & digital estate planning — up to 5 people + 2-of-3 Emergency Shares.",
      "price.f1": "✓ Unlimited passwords, notes & quick templates",
      "price.f2": "✓ Argon2id + 128-bit Secret Key + XChaCha20-Poly1305",
      "price.f3": "✓ Offline Auto-Type & 2FA TOTP + QR code scanner",
      "price.f4": "✓ Chrome, Edge, Firefox, Bitwarden & KeePass import",
      "price.f5": "✓ Offline Vault Sync-Merge & printable A4 Emergency Kit",
      "price.f6": "✓ Offline Security Audit & opt-in HIBP breach check",
      "price.p1": "✓ Every Standard feature included forever",
      "price.p2": "✓ USB Hardware Key (2FA) + 1-click Backup USB cloning",
      "price.p3": "✓ Dead-Man's Switch (< 1s RAM wipe on USB unplug)",
      "price.p4": "✓ Portable Zero-Footprint USB ('Vault to Go')",
      "price.p5": "✓ Privacy Shield (anti-screenshot) + Panic-Erase",
      "price.p6": "✓ Duress Vault & Encrypted Document Safe",
      "price.p7": "✓ 100% Offline Ed25519 license (1 user, all devices)",
      "price.e1": "✓ Everything in Pro Top-Secret for up to 5 family members",
      "price.e2": "✓ 2-of-3 Estate Recovery (Shamir's Secret Sharing GF(256))",
      "price.e3": "✓ 3 printable A4 Estate Certificates (Partner / Safe / Attorney)",
      "price.e4": "✓ Encrypted Document Safe (Passports, Seeds, Contracts)",
      "price.e5": "✓ Lossless offline merge across family PCs & NAS",
      "price.e6": "✓ Offline Ed25519 license (AEGIS-FAM-...) + all v1.x updates",
      "price.ctaFree": "Download Free",
      "price.ctaPro": "Buy Pro Lifetime — €29",
      "price.ctaFam": "Buy Family & Estate — €49",
      "price.guarantee": "Zero-Lockout Guarantee: Your vaults always unlock without a license.",
      "price.famNote": "Just €9.80 per person — one-time forever.",
      "team.title": "Law Firms, Agencies & Security Teams (up to 10 seats) — €149 one-time",
      "team.desc": "100% GDPR-friendly with zero US cloud dependency. Includes offline team license key (AEGIS-TEAM-...), proper VAT invoice via Merchant of Record, and priority support.",
      "team.cta": "Buy / Request Team License — €149",
      "aff.badge": "30% PARTNER COMMISSION",
      "aff.title": "YouTuber, Privacy Blogger, or Crypto Creator?",
      "aff.desc": "Recommend Aegis Vault to your audience and earn 30% commission on every Pro, Family, or Team sale (automated payouts via Lemon Squeezy Affiliates).",
      "aff.cta": "Become a Partner (30%)",
      "faq.title": "Frequently Asked Questions",
      "faq.q1": "Do Pro & Family licenses really work 100% offline?",
      "faq.a1": "Yes, 100%. After checkout you receive an Ed25519 cryptographically signed key (AEGIS-PRO-... or AEGIS-FAM-...). Aegis Vault verifies the signature mathematically against the embedded public key — no license servers and no phone-home.",
      "faq.q2": "How does 2-of-3 Family Estate Recovery (Shamir's Secret Sharing) work?",
      "faq.a2": "Your 128-bit Secret Key is split locally over GF(256) polynomials into 3 printable A4 certificates (e.g., Partner, Home Safe, Attorney). Any single sheet reveals mathematically 0 bits of information. Any 2 sheets combined reconstruct the exact key right at the lock screen.",
      "faq.q3": "What happens if I lose my USB drive?",
      "faq.a3": "You can clone a second backup USB drive in one click. You can also keep your printable A4 Emergency Kit or 2-of-3 Shamir certificates to regain full access on any device.",
      "faq.q4": "Can I use Aegis Vault normally without a USB stick?",
      "faq.a4": "Yes! Standard Mode works completely without a USB drive on Windows 11, macOS, and Linux. USB Hardware Key, Portable USB, Panic-Erase, and Duress Vault are completely optional and reversible.",
      "footer.tag": "Offline Zero-Knowledge Password Manager",
      "footer.sub": "Built in Rust · Argon2id · XChaCha20-Poly1305 · Shamir GF(256) · Ed25519 Offline Licensing",
      "footer.legal": "Legal Notice & Privacy",
      "legal.title": "Legal Notice & Privacy Policy",
      "legal.imprintHead": "Legal Imprint (§ 5 DDG — fill in before publishing)",
      "legal.imprintName": "[Your Full Name / Company Name]",
      "legal.imprintStreet": "[Street and House Number]",
      "legal.imprintCity": "[Postal Code, City, Country]",
      "legal.imprintEmail": "Email: [contact@your-domain.com]",
      "legal.imprintVat": "VAT ID (if applicable): [DE...]",
      "legal.privacyHead": "Privacy Policy (GDPR)",
      "legal.p1": "This website uses zero cookies, zero analytics scripts, zero external web fonts, and zero tracking pixels. Only technically required server logs are processed by the hosting provider.",
      "legal.p2": "The Aegis Vault desktop application operates 100% locally and offline (Zero-Knowledge). No passwords, telemetry, or license data are ever transmitted to our servers. Pro, Family, and Team license purchases are handled by our external payment provider (Merchant of Record, e.g., Lemon Squeezy / Paddle), which processes invoicing and VAT.",
      "chk.title": "Aegis Vault Pro — Lifetime License (€29)",
      "chk.titleFamily": "Aegis Vault Family & Estate — Lifetime (€49)",
      "chk.titleTeam": "Aegis Vault Team & Business — 10 Seats (€149)",
      "chk.desc": "After purchase you immediately receive your offline-verified Ed25519 license key (AEGIS-PRO-... / AEGIS-FAM-...) by email. Paste it under USB & Top-Secret in Aegis Vault — no account and no internet required.",
      "chk.hint": "Store owner note: Set your Lemon Squeezy checkout links in website/app.js (CHECKOUT_URLS.pro / family / team) so these buttons redirect directly to checkout.",
      "chk.dl": "Download Aegis Vault Free First",
    },
  };

  let currentLang = "de";
  let demoCaptured = false;
  let demoUnplugged = false;
  const demoSelectedShares = new Set(["1"]);

  function t(key, vars = null) {
    let s = DICT[currentLang]?.[key] ?? DICT.de[key] ?? key;
    if (vars) {
      for (const [k, v] of Object.entries(vars)) {
        s = s.replaceAll(`{${k}}`, String(v));
      }
    }
    return s;
  }

  function detectInitialLang() {
    try {
      const params = new URLSearchParams(window.location.search);
      const q = (params.get("lang") || "").toLowerCase();
      if (q === "de" || q === "en") return q;
      const saved = window.localStorage.getItem("aegis_lang");
      if (saved === "de" || saved === "en") return saved;
    } catch {
      // Ignore storage errors in restricted contexts
    }
    return (navigator.language || "de").toLowerCase().startsWith("de") ? "de" : "en";
  }

  function renderDemoDynamicState() {
    const capBtn = document.getElementById("btn-demo-capture");
    const shieldStage = document.getElementById("demo-shield-stage");
    const blackout = document.getElementById("demo-blackout");
    if (capBtn && shieldStage && blackout) {
      shieldStage.classList.toggle("blacked-out", demoCaptured);
      blackout.classList.toggle("hidden", !demoCaptured);
      capBtn.textContent = demoCaptured ? t("demo.shield.btnReset") : t("demo.shield.btn");
    }

    const usbBtn = document.getElementById("btn-demo-usb");
    const dmsStatus = document.getElementById("demo-dms-status");
    const dmsRam = document.getElementById("demo-dms-ram");
    if (usbBtn && dmsStatus && dmsRam) {
      usbBtn.textContent = demoUnplugged ? t("demo.dms.btnPlug") : t("demo.dms.btnUnplug");
      dmsStatus.className = demoUnplugged ? "demo-status-bar locked" : "demo-status-bar ok";
      dmsStatus.textContent = demoUnplugged ? t("demo.dms.unplugged") : t("demo.dms.plugged");
      dmsRam.textContent = demoUnplugged
        ? "0000 0000 0000 0000 0000 0000 (ZEROIZED)"
        : "9f4a 8c1e d30b 7a91 e055 1c4b ...";
    }

    const shamirStatus = document.getElementById("demo-shamir-status");
    if (shamirStatus) {
      const n = demoSelectedShares.size;
      if (n >= 2) {
        shamirStatus.className = "demo-status-bar ok";
        shamirStatus.textContent = t("demo.shamir.ok", { n });
      } else if (n === 1) {
        shamirStatus.className = "demo-status-bar";
        shamirStatus.textContent = t("demo.shamir.need");
      } else {
        shamirStatus.className = "demo-status-bar";
        shamirStatus.textContent = t("demo.shamir.none");
      }
    }
  }

  function applyLang(lang, persist = false) {
    currentLang = lang === "en" ? "en" : "de";
    document.documentElement.lang = currentLang;
    if (DICT[currentLang]?.["meta.title"]) {
      document.title = DICT[currentLang]["meta.title"];
    }
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.dataset.i18n;
      if (DICT[currentLang]?.[k]) {
        el.textContent = DICT[currentLang][k];
      }
    });
    document.querySelectorAll("[data-lang]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.lang === currentLang);
    });
    renderDemoDynamicState();
    if (persist) {
      try {
        window.localStorage.setItem("aegis_lang", currentLang);
      } catch {
        // Ignore storage errors
      }
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    applyLang(detectInitialLang(), false);

    document.querySelectorAll("[data-lang]").forEach((btn) => {
      btn.addEventListener("click", () => applyLang(btn.dataset.lang, true));
    });

    // Interactive Top-Secret Showcase tabs & simulators
    document.querySelectorAll("[data-demo-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.demoTab;
        document.querySelectorAll("[data-demo-tab]").forEach((b) =>
          b.classList.toggle("active", b === btn)
        );
        for (const tab of ["shield", "dms", "shamir"]) {
          document.getElementById(`demo-panel-${tab}`)?.classList.toggle("hidden", tab !== target);
        }
      });
    });

    document.getElementById("btn-demo-capture")?.addEventListener("click", () => {
      demoCaptured = !demoCaptured;
      renderDemoDynamicState();
    });

    document.getElementById("btn-demo-usb")?.addEventListener("click", () => {
      demoUnplugged = !demoUnplugged;
      renderDemoDynamicState();
    });

    document.querySelectorAll("[data-demo-share]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const id = btn.dataset.demoShare;
        if (demoSelectedShares.has(id)) {
          demoSelectedShares.delete(id);
        } else {
          demoSelectedShares.add(id);
        }
        btn.classList.toggle("selected", demoSelectedShares.has(id));
        renderDemoDynamicState();
      });
    });

    const legalModal = document.getElementById("modal-legal");
    const checkoutModal = document.getElementById("modal-checkout");
    const checkoutTitle = document.getElementById("checkout-modal-title");

    document.getElementById("btn-open-legal")?.addEventListener("click", () => {
      legalModal.classList.remove("hidden");
    });
    document.getElementById("btn-close-legal")?.addEventListener("click", () => {
      legalModal.classList.add("hidden");
    });
    document.getElementById("btn-close-checkout")?.addEventListener("click", () => {
      checkoutModal.classList.add("hidden");
    });

    document.querySelectorAll("[data-checkout-tier]").forEach((btn) => {
      const tier = btn.dataset.checkoutTier;
      const url = CHECKOUT_URLS[tier];
      if (url) {
        btn.href = url;
        btn.target = "_blank";
        btn.rel = "noopener noreferrer";
      } else {
        btn.addEventListener("click", (e) => {
          e.preventDefault();
          if (checkoutTitle) {
            const titleKey =
              tier === "family" ? "chk.titleFamily" : tier === "team" ? "chk.titleTeam" : "chk.title";
            checkoutTitle.textContent = t(titleKey);
          }
          checkoutModal.classList.remove("hidden");
        });
      }
    });

    for (const modal of [legalModal, checkoutModal]) {
      modal?.addEventListener("click", (e) => {
        if (e.target === modal) modal.classList.add("hidden");
      });
    }
    window.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        legalModal?.classList.add("hidden");
        checkoutModal?.classList.add("hidden");
      }
    });
  });
})();
