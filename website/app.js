"use strict";

(() => {
  // =========================================================================
  // SELLER CONFIGURATION
  // Replace empty string with your Lemon Squeezy / Gumroad / Paddle checkout URL
  // Example: "https://aegisvault.lemonsqueezy.com/buy/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
  // =========================================================================
  const CHECKOUT_URL = "";

  const DICT = {
    de: {
      "meta.title": "Aegis Vault — Offline Zero-Knowledge Passwort-Manager & USB-Hardware-Tresor",
      "nav.features": "Top-Secret Features",
      "nav.compare": "Vergleich",
      "nav.pricing": "Preise",
      "nav.faq": "FAQ",
      "nav.download": "Download",
      "hero.eyebrow": "v1.1.0 für Windows 11 · 100 % Offline · Rust Zero-Knowledge",
      "hero.title": "Deine Passwörter gehören auf deine Hardware. Nicht in fremde Clouds.",
      "hero.lead": "Aegis Vault ist ein nativer Offline-Passwort-Manager in Rust mit Argon2id, 128-Bit Secret Key und XChaCha20-Poly1305. Mit der Pro Top-Secret Suite wird jeder normale USB-Stick zum physischen Hardware-Schlüssel — inklusive Dead-Man's Switch, Anti-Screenshot Privacy Shield und Tarn-Tresor.",
      "hero.ctaFree": "Kostenlos laden (Windows Setup)",
      "hero.ctaPro": "Pro Lifetime — 29 €",
      "hero.meta": "Windows-Installer mit sauberer Deinstallation & In-App-Updater · Keine Telemetrie ·",
      "hero.checksums": "MSI, Portable & SHA-256 Prüfsummen",
      "mock.title": "Aegis Vault v1.1.0 — Top-Secret-Modus",
      "mock.all": "Alle Einträge",
      "mock.fav": "Favoriten",
      "mock.audit": "Sicherheits-Audit",
      "mock.lock": "Sperren · 01:58",
      "mock.pw": "PASSWORT",
      "mock.strong": "Sehr stark · 4/4",
      "mock.chipShield": "✓ Anti-Screenshot AN",
      "mock.chipDms": "✓ Dead-Man's Switch < 1s",
      "mock.chipDuress": "✓ Tarn-Tresor bereit",
      "trust.kdfTitle": "Argon2id + 128-Bit Secret Key",
      "trust.kdf": "Hardware-kalibriert + HKDF-SHA256",
      "trust.aead": "192-Bit Zufallsnonce pro Schreibvorgang",
      "trust.rust": "Memory-safe Core + Zeroize + VirtualLock",
      "trust.licenseTitle": "100 % Offline Ed25519-Lizenz",
      "trust.license": "Kein Lizenzserver · Kein Tracking · Kein Abo",
      "feat.tag": "SICHERHEIT OHNE KOMPROMISSE",
      "feat.title": "Gebaut für den Alltag. Gehärtet für Top-Secret-Ansprüche.",
      "feat.sub": "Der komplette Standard-Tresor ist dauerhaft kostenlos. Wenn du physische Hardware-Sicherheit brauchst, schaltest du die Pro Top-Secret Suite mit einem einzigen Offline-Schlüssel frei.",
      "feat.usb.t": "USB-Hardware-Schlüssel (2FA)",
      "feat.usb.d": "Lagere deinen 128-Bit Secret Key auf einem beliebigen USB-Stick (inkl. 1-Klick Backup-Stick-Klon). Selbst ein gestohlener Laptop + geklautes Passwort bleiben ohne deinen Stick mathematisch nutzlos.",
      "feat.dms.t": "Dead-Man's Switch (< 1 Sek.)",
      "feat.dms.d": "Ziehst du den USB-Stick ab, erkennt der 500-ms-Watchdog das sofort, sperrt die Oberfläche, überschreibt alle Schlüssel im Arbeitsspeicher (zeroize) und leert die Zwischenablage.",
      "feat.shield.t": "Windows Privacy Shield",
      "feat.shield.d": "Nutzt die native Windows-11-API SetWindowDisplayAffinity (WDA_EXCLUDEFROMCAPTURE). Für deine Augen glasklar — für Snipping Tool, OBS, Discord/Teams und Screen-Grabber komplett schwarz.",
      "feat.duress.t": "Tarn-Tresor (Plausible Deniability)",
      "feat.duress.d": "Ein zweites Notfall-Passwort öffnet einen realistischen Köder-Tresor. Beide Slots im VaultFormat v2 sind mit 8-KiB-Padding kryptografisch ununterscheidbar — ohne verräterisches Flag.",
      "feat.portable.t": "Portable Zero-Footprint USB",
      "feat.portable.d": "Nimm AegisVault.exe + verschlüsselten Tresor komplett auf dem USB-Stick mit. Keine Spuren in %APPDATA%, isolierter temporärer WebView2-Cache, der beim Schließen gelöscht wird.",
      "feat.everyday.t": "1-Klick-Umzug & Notfall-PDF",
      "feat.everyday.d": "Automatischer CSV-Import aus Chrome, Edge, Brave, Firefox, Bitwarden und KeePass. Plus druckbares A4-Notfall-Kit, integrierter 2FA-TOTP-Authenticator, System-Tray und opt-in HIBP-Breach-Check.",
      "cmp.tag": "EHRLICHER VERGLEICH",
      "cmp.title": "Warum jeden Monat für fremde Server zahlen?",
      "cmp.colFeature": "Feature",
      "cmp.price": "Preismodell",
      "cmp.cloud": "100 % Offline / Kein Cloud-Zwang",
      "cmp.usb": "USB-Stick als 2FA-Key + Dead-Man's Switch",
      "cmp.shield": "Windows Anti-Screenshot Privacy Shield",
      "cmp.duress": "Tarn-Tresor (Dual-Slot Duress Vault)",
      "cmp.ui": "Moderne Desktop-UI & 1-Klick-Setup",
      "cmp.v.aegisPrice": "29 € einmalig (Lifetime)",
      "cmp.v.1pPrice": "~36 € / Jahr (Abo)",
      "cmp.v.dlPrice": "~60 € / Jahr (Abo)",
      "cmp.v.free": "Kostenlos",
      "cmp.v.yes": "✓ Ja",
      "cmp.v.no": "✗ Nein",
      "cmp.v.cloudReq": "✗ Cloud-Pflicht",
      "cmp.v.usbYes": "✓ Integriert (< 1s)",
      "cmp.v.manualKey": "~ Manuelle Keyfile",
      "cmp.v.wdaYes": "✓ Ja (WDA)",
      "cmp.v.duressYes": "✓ Ja (Vault v2)",
      "cmp.v.qtUi": "~ Klassische Qt-UI",
      "price.tag": "FAIRES OPEN-CORE-MODELL",
      "price.title": "Einmal kaufen. Für immer besitzen. Zero-Lockout-Garantie.",
      "price.sub": "Kein Abo, kein Online-Aktivierungszwang, keine Kundenkonten. Dein Pro-Schlüssel wird lokal per Ed25519-Signatur verifiziert.",
      "price.forever": "für immer",
      "price.once": "einmalig · kein Abo",
      "price.freeDesc": "Vollwertiger, kompromissloser Offline-Passwort-Manager für den Alltag.",
      "price.proDesc": "Physische Hardware-Sicherheit für Krypto-Seeds, Unternehmer, Journalisten & Security-Profis.",
      "price.f1": "✓ Unbegrenzte Passwörter, Notizen & Vorlagen",
      "price.f2": "✓ Argon2id + 128-Bit Secret Key + XChaCha20-Poly1305",
      "price.f3": "✓ Integrierter 2FA / TOTP Authenticator (RFC 6238)",
      "price.f4": "✓ Chrome, Edge, Brave, Firefox, Bitwarden & KeePass Import",
      "price.f5": "✓ Druckbares A4-Notfall-Kit & Recovery-Code-Wiederherstellung",
      "price.f6": "✓ Offline-Sicherheitsaudit & optionaler HIBP-Breach-Check",
      "price.p1": "✓ Alle Standard-Features dauerhaft inklusive",
      "price.p2": "✓ USB-Hardware-Key (2FA) + 1-Klick Backup-Stick klonen",
      "price.p3": "✓ Dead-Man's Switch (sofortige RAM-Sperre bei USB-Abzug)",
      "price.p4": "✓ Portable Zero-Footprint USB („Vault to Go“)",
      "price.p5": "✓ Windows Privacy Shield (Anti-Screenshot & Anti-Recording)",
      "price.p6": "✓ Tarn-Tresor / Duress Vault (kryptografisch unsichtbar)",
      "price.p7": "✓ 100 % Offline Ed25519-Lizenz + alle v1.x Updates inklusive",
      "price.ctaFree": "Kostenlos herunterladen",
      "price.ctaPro": "Pro Lifetime-Lizenz kaufen — 29 €",
      "price.guarantee": "Zero-Lockout-Garantie: Deine Daten bleiben selbst ohne Lizenz jederzeit entsperrbar.",
      "faq.title": "Häufige Fragen",
      "faq.q1": "Funktioniert die Pro-Lizenz wirklich ohne Internetverbindung?",
      "faq.a1": "Ja, zu 100 %. Du erhältst nach dem Kauf einen kryptografisch mit Ed25519 signierten Lizenzschlüssel (AEGIS-PRO-...). Aegis Vault prüft die Signatur rein mathematisch gegen den eingebetteten öffentlichen Schlüssel — es gibt keinen Lizenzserver und kein „Phone Home“.",
      "faq.q2": "Was passiert, wenn ich meinen USB-Stick verliere?",
      "faq.a2": "Du kannst jederzeit einen zweiten USB-Stick als Ersatz-Key klonen. Zusätzlich kannst du beim Erstellen das druckbare A4-Notfall-Kit sichern — mit deinem 128-Bit Secret Key lässt sich dein Tresor auf jedem Gerät manuell entsperren.",
      "faq.q3": "Warum meldet Windows SmartScreen bei einer neuen App eventuell eine Warnung?",
      "faq.a3": "Neue Indie-Software ohne teures EV-Code-Signing-Zertifikat zeigt unter Windows gelegentlich „Windows hat Ihren PC geschützt“. Der komplette Quellcode liegt offen auf GitHub, und jede Release-Datei ist über SHA256SUMS.txt reproduzierbar überprüfbar.",
      "faq.q4": "Kann ich Aegis Vault auch ganz normal ohne USB-Stick benutzen?",
      "faq.a4": "Ja! Der Standard-Modus funktioniert komplett ohne USB-Stick genau wie jeder moderne Desktop-Passwort-Manager. USB-Hardware-Key, Portable USB und Tarn-Tresor sind jederzeit optional zuschaltbar und wieder rückgängig machbar.",
      "footer.tag": "Offline Zero-Knowledge Passwort-Manager",
      "footer.sub": "Entwickelt in Rust · Argon2id · XChaCha20-Poly1305 · Ed25519 Offline-Lizenzen",
      "footer.legal": "Impressum & Datenschutz",
      "legal.title": "Impressum & Datenschutz",
      "legal.imprintHead": "Angaben gemäß § 5 DDG (Vor Veröffentlichung ausfüllen)",
      "legal.privacyHead": "Datenschutzerklärung (DSGVO)",
      "legal.p1": "Diese Website verzichtet vollständig auf Cookies, Analyse-Skripte, externe Webfonts und Tracking-Pixel. Beim Besuch werden ausschließlich technisch notwendige Server-Logdaten durch den Hosting-Anbieter verarbeitet.",
      "legal.p2": "Die Desktop-Software Aegis Vault arbeitet vollständig lokal und offline (Zero-Knowledge). Es werden keinerlei Passwörter, Telemetrie- oder Lizenzdaten an unsere Server übermittelt. Der Kauf von Pro-Lizenzen erfolgt über unseren externen Zahlungsdienstleister (Merchant of Record, z. B. Lemon Squeezy / Paddle), der die Rechnungsstellung und Umsatzsteuerabwicklung übernimmt.",
      "chk.title": "Aegis Vault Pro — Lifetime-Lizenz (29 €)",
      "chk.desc": "Nach dem Kauf erhältst du sofort deinen offline verifizierten Ed25519-Lizenzschlüssel (AEGIS-PRO-...) per E-Mail. Kopiere ihn in Aegis Vault unter USB & Top-Secret — fertig, kein Konto und kein Internet nötig.",
      "chk.hint": "Hinweis für den Betreiber: Trage deinen Lemon-Squeezy- oder Gumroad-Checkout-Link in website/app.js (Konstante CHECKOUT_URL) ein, damit dieser Button direkt zur Kasse weiterleitet.",
      "chk.dl": "Zuerst Aegis Vault kostenlos laden",
    },
    en: {
      "meta.title": "Aegis Vault — Offline Zero-Knowledge Password Manager & USB Hardware Vault",
      "nav.features": "Top-Secret Features",
      "nav.compare": "Compare",
      "nav.pricing": "Pricing",
      "nav.faq": "FAQ",
      "nav.download": "Download",
      "hero.eyebrow": "v1.1.0 for Windows 11 · 100% Offline · Rust Zero-Knowledge",
      "hero.title": "Your passwords belong on your hardware. Not in someone else's cloud.",
      "hero.lead": "Aegis Vault is a native offline-first password manager written in Rust using Argon2id, a 128-bit Secret Key, and XChaCha20-Poly1305. With the Pro Top-Secret Suite, any regular USB flash drive becomes a physical hardware key — complete with Dead-Man's Switch, Anti-Screenshot Privacy Shield, and Duress Vault.",
      "hero.ctaFree": "Download Free (Windows Setup)",
      "hero.ctaPro": "Get Pro Lifetime — €29",
      "hero.meta": "Windows Installer with clean uninstall & SHA-256 In-App Updater · Zero Telemetry ·",
      "hero.checksums": "MSI, Portable & SHA-256 Checksums",
      "mock.title": "Aegis Vault v1.1.0 — Top-Secret Mode",
      "mock.all": "All Items",
      "mock.fav": "Favorites",
      "mock.audit": "Security Audit",
      "mock.lock": "Lock · 01:58",
      "mock.pw": "PASSWORD",
      "mock.strong": "Very strong · 4/4",
      "mock.chipShield": "✓ Anti-Screenshot ON",
      "mock.chipDms": "✓ Dead-Man's Switch < 1s",
      "mock.chipDuress": "✓ Duress Vault ready",
      "trust.kdfTitle": "Argon2id + 128-Bit Secret Key",
      "trust.kdf": "Hardware-calibrated + HKDF-SHA256",
      "trust.aead": "192-bit random nonce per write",
      "trust.rust": "Memory-safe Core + Zeroize + VirtualLock",
      "trust.licenseTitle": "100% Offline Ed25519 License",
      "trust.license": "No license server · No tracking · No subscription",
      "feat.tag": "UNCOMPROMISING SECURITY",
      "feat.title": "Built for everyday speed. Hardened for Top-Secret security.",
      "feat.sub": "The full Standard vault is free forever. When you want physical hardware-grade protection, unlock the Pro Top-Secret Suite with a single offline cryptographic key.",
      "feat.usb.t": "USB Hardware Key (2FA)",
      "feat.usb.d": "Store your 128-bit Secret Key on any USB drive (including 1-click backup USB cloning). Even a stolen laptop plus stolen password remain mathematically useless without your physical stick.",
      "feat.dms.t": "Dead-Man's Switch (< 1 sec)",
      "feat.dms.d": "Unplug your USB drive and the 500 ms watchdog immediately locks the UI, scrubs all keys from RAM (zeroize), and clears the clipboard.",
      "feat.shield.t": "Windows Privacy Shield",
      "feat.shield.d": "Enables the native Windows 11 API SetWindowDisplayAffinity (WDA_EXCLUDEFROMCAPTURE). Crystal clear to your eyes — solid black to Snipping Tool, OBS, Discord/Teams, and screen-grabber malware.",
      "feat.duress.t": "Duress Vault (Plausible Deniability)",
      "feat.duress.d": "A secondary duress password opens a realistic decoy vault. Both slots in VaultFormat v2 are 8 KiB padded and cryptographically indistinguishable — no telltale header flag.",
      "feat.portable.t": "Portable Zero-Footprint USB",
      "feat.portable.d": "Carry AegisVault.exe + your encrypted vault on a USB drive. Zero traces in %APPDATA% and an isolated ephemeral WebView2 cache wiped on exit.",
      "feat.everyday.t": "1-Click Migration & Emergency PDF",
      "feat.everyday.d": "Auto-detect CSV import from Chrome, Edge, Brave, Firefox, Bitwarden, and KeePass. Plus printable A4 Emergency Kit, built-in 2FA TOTP authenticator, System Tray, and opt-in HIBP breach check.",
      "cmp.tag": "HONEST COMPARISON",
      "cmp.title": "Why pay rent every month for someone else's servers?",
      "cmp.colFeature": "Feature",
      "cmp.price": "Pricing",
      "cmp.cloud": "100% Offline / No Cloud Lock-In",
      "cmp.usb": "USB Hardware Key 2FA + Dead-Man's Switch",
      "cmp.shield": "Windows Anti-Screenshot Privacy Shield",
      "cmp.duress": "Duress Vault (Dual-Slot Plausible Deniability)",
      "cmp.ui": "Modern Desktop UI & 1-Click Installer",
      "cmp.v.aegisPrice": "€29 one-time (Lifetime)",
      "cmp.v.1pPrice": "~€36 / year (Subscription)",
      "cmp.v.dlPrice": "~€60 / year (Subscription)",
      "cmp.v.free": "Free",
      "cmp.v.yes": "✓ Yes",
      "cmp.v.no": "✗ No",
      "cmp.v.cloudReq": "✗ Cloud required",
      "cmp.v.usbYes": "✓ Built-in (< 1s)",
      "cmp.v.manualKey": "~ Manual keyfile",
      "cmp.v.wdaYes": "✓ Yes (WDA)",
      "cmp.v.duressYes": "✓ Yes (Vault v2)",
      "cmp.v.qtUi": "~ Classic Qt UI",
      "price.tag": "FAIR OPEN-CORE MODEL",
      "price.title": "Pay once. Own it forever. Zero-Lockout Guarantee.",
      "price.sub": "No subscription, no online activation servers, no user accounts. Your Pro key is verified locally with Ed25519 cryptography.",
      "price.forever": "forever",
      "price.once": "one-time · no subscription",
      "price.freeDesc": "A complete, uncompromising offline password manager for everyday use.",
      "price.proDesc": "Physical hardware security for crypto seeds, founders, journalists, and security pros.",
      "price.f1": "✓ Unlimited passwords, notes & quick templates",
      "price.f2": "✓ Argon2id + 128-bit Secret Key + XChaCha20-Poly1305",
      "price.f3": "✓ Built-in 2FA / TOTP Authenticator (RFC 6238)",
      "price.f4": "✓ Chrome, Edge, Brave, Firefox, Bitwarden & KeePass import",
      "price.f5": "✓ Printable A4 Emergency Kit & Recovery Code restore",
      "price.f6": "✓ Offline Security Audit & opt-in HIBP breach check",
      "price.p1": "✓ Every Standard feature included forever",
      "price.p2": "✓ USB Hardware Key (2FA) + 1-click Backup USB cloning",
      "price.p3": "✓ Dead-Man's Switch (instant RAM wipe on USB unplug)",
      "price.p4": "✓ Portable Zero-Footprint USB ('Vault to Go')",
      "price.p5": "✓ Windows Privacy Shield (anti-screenshot & anti-recording)",
      "price.p6": "✓ Duress Vault (cryptographically indistinguishable decoy)",
      "price.p7": "✓ 100% Offline Ed25519 license + all v1.x updates included",
      "price.ctaFree": "Download Free",
      "price.ctaPro": "Buy Pro Lifetime License — €29",
      "price.guarantee": "Zero-Lockout Guarantee: Your existing vaults always unlock even without a license.",
      "faq.title": "Frequently Asked Questions",
      "faq.q1": "Does the Pro license really work 100% offline?",
      "faq.a1": "Yes, 100%. After checkout you receive an Ed25519 cryptographically signed key (AEGIS-PRO-...). Aegis Vault verifies the signature mathematically against the embedded public key — no license servers and no phone-home.",
      "faq.q2": "What happens if I lose my USB drive?",
      "faq.a2": "You can clone a second backup USB drive in one click. You can also print your A4 Emergency Recovery Kit containing your 128-bit Secret Key to unlock manually on any device.",
      "faq.q3": "Why might Windows SmartScreen show a warning on a new app?",
      "faq.a3": "New indie binaries without an expensive EV code-signing certificate can trigger Windows SmartScreen initially. The full source code is open on GitHub and every release binary is verifiable via SHA256SUMS.txt.",
      "faq.q4": "Can I use Aegis Vault normally without a USB stick?",
      "faq.a4": "Yes! Standard Mode works completely without a USB drive like any modern desktop password manager. USB Hardware Key, Portable USB, and Duress Vault are completely optional and reversible.",
      "footer.tag": "Offline Zero-Knowledge Password Manager",
      "footer.sub": "Built in Rust · Argon2id · XChaCha20-Poly1305 · Ed25519 Offline Licensing",
      "footer.legal": "Legal Notice & Privacy",
      "legal.title": "Legal Notice & Privacy Policy",
      "legal.imprintHead": "Legal Imprint (§ 5 DDG — fill in before publishing)",
      "legal.privacyHead": "Privacy Policy (GDPR)",
      "legal.p1": "This website uses zero cookies, zero analytics scripts, zero external web fonts, and zero tracking pixels. Only technically required server logs are processed by the hosting provider.",
      "legal.p2": "The Aegis Vault desktop application operates 100% locally and offline (Zero-Knowledge). No passwords, telemetry, or license data are ever transmitted to our servers. Pro license purchases are handled by our external payment provider (Merchant of Record, e.g., Lemon Squeezy / Paddle), which processes invoicing and VAT.",
      "chk.title": "Aegis Vault Pro — Lifetime License (€29)",
      "chk.desc": "After purchase you immediately receive your offline-verified Ed25519 license key (AEGIS-PRO-...) by email. Paste it under USB & Top-Secret in Aegis Vault — no account and no internet required.",
      "chk.hint": "Store owner note: Set your Lemon Squeezy or Gumroad checkout link in website/app.js (CHECKOUT_URL) so this button redirects directly to checkout.",
      "chk.dl": "Download Aegis Vault Free First",
    },
  };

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

  function applyLang(lang, persist = false) {
    const l = lang === "en" ? "en" : "de";
    document.documentElement.lang = l;
    if (DICT[l]?.["meta.title"]) {
      document.title = DICT[l]["meta.title"];
    }
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.dataset.i18n;
      if (DICT[l]?.[k]) {
        el.textContent = DICT[l][k];
      }
    });
    document.querySelectorAll("[data-lang]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.lang === l);
    });
    if (persist) {
      try {
        window.localStorage.setItem("aegis_lang", l);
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

    const legalModal = document.getElementById("modal-legal");
    const checkoutModal = document.getElementById("modal-checkout");

    document.getElementById("btn-open-legal")?.addEventListener("click", () => {
      legalModal.classList.remove("hidden");
    });
    document.getElementById("btn-close-legal")?.addEventListener("click", () => {
      legalModal.classList.add("hidden");
    });
    document.getElementById("btn-close-checkout")?.addEventListener("click", () => {
      checkoutModal.classList.add("hidden");
    });

    const buyBtn = document.getElementById("btn-buy-pro");
    if (buyBtn) {
      if (CHECKOUT_URL) {
        buyBtn.href = CHECKOUT_URL;
        buyBtn.target = "_blank";
        buyBtn.rel = "noopener noreferrer";
      } else {
        buyBtn.addEventListener("click", (e) => {
          e.preventDefault();
          checkoutModal.classList.remove("hidden");
        });
      }
    }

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
