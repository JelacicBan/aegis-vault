"use strict";

(() => {
  const DICT = {
    de: {
      "welcome.title": "Willkommen bei Aegis Vault",
      "welcome.sub": "Offline Zero-Knowledge-Tresor · Argon2id & XChaCha20-Poly1305",
      "create.mp": "Master-Passwort",
      "create.suggest": "Passphrase vorschlagen",
      "create.confirm": "Master-Passwort bestätigen",
      "create.submit": "Verschlüsselten Vault erstellen",
      "locked.sub": "Tresor gesperrt · Offline Zero-Knowledge",
      "locked.unlock": "Tresor entsperren",
      "locked.forgot": "Passwort vergessen? Recovery-Code einlösen",
      "locked.manualSk": "Notfall: 128-Bit Secret Key manuell eingeben",
      "nav.vault": "TRESOR",
      "nav.all": "Alle Einträge",
      "nav.favorites": "Favoriten",
      "nav.totp": "2FA / TOTP",
      "nav.tools": "WERKZEUGE",
      "nav.generator": "Generator",
      "nav.audit": "Sicherheits-Audit",
      "nav.topsecret": "USB & Top-Secret",
      "nav.settings": "Schlüssel & Backup",
      "nav.lock": "Sperren",
      "btn.new": "Neu",
      "btn.edit": "Bearbeiten",
      "btn.delete": "Löschen",
      "btn.copy": "Kopieren",
      "btn.open": "Öffnen",
      "btn.show": "Zeigen",
      "btn.hide": "Verbergen",
      "btn.close": "Schließen",
      "btn.cancel": "Abbrechen",
      "btn.save": "Eintrag speichern",
      "btn.printKit": "Notfall-Kit drucken / PDF",
      "empty.title": "Bereit für deine Zugangsdaten",
      "empty.desc": "Wähle links einen Eintrag aus oder erstelle deinen ersten Eintrag — lokal verschlüsselt mit XChaCha20-Poly1305.",
      "empty.add": "+ Ersten Eintrag anlegen",
      "detail.user": "BENUTZERNAME",
      "detail.pw": "PASSWORT",
      "detail.totp": "2FA / EINMALCODE (RFC 6238)",
      "detail.url": "WEBSITE",
      "detail.tags": "TAGS",
      "detail.notes": "NOTIZEN",
      "tpl.login": "Login",
      "tpl.crypto": "Krypto-Seed",
      "tpl.card": "Bank / Karte",
      "tpl.note": "Sichere Notiz",
      "audit.title": "Sicherheitsaudit",
      "audit.hibpBtn": "Optionalen Online-Breach-Check starten (HIBP k-Anonymity)",
      "audit.hibpHint": "Standardmäßig AUS. Nur die ersten 5 Zeichen des SHA-1-Hashes verlassen das Gerät per TLS.",
      "pro.freeBadge": "STANDARD (FREE)",
      "pro.activeBadge": "PRO AKTIV",
      "pro.title": "Aegis Vault Pro — Top-Secret Suite",
      "pro.desc": "Standard-Modus bleibt dauerhaft kostenlos. Aktiviere deinen 100 % offline verifizierten Ed25519-Lizenzschlüssel für USB-Hardware-Key, Dead-Man's Switch, Portable USB, Privacy Shield & Tarn-Tresor.",
      "pro.activate": "Offline aktivieren",
      "pro.deactivate": "Lizenz entfernen",
      "recover.title": "Passwort mit Recovery-Code wiederherstellen",
      "recover.sub": "Löst deinen einmaligen druckbaren Recovery-Code ein und setzt ein neues Master-Passwort. Der Recovery-Code wird dabei dauerhaft verbraucht.",
      "recover.submit": "Tresor wiederherstellen & entsperren",
      "upd.title": "Software-Update (Opt-In & SHA-256 geprüft)",
      "upd.desc": "Standardmäßig 100 % offline. Prüft erst nach Klick gegen GitHub Releases und verifiziert den Windows-Installer per SHA-256 vor dem Start.",
      "upd.checkBtn": "Nach Updates suchen",
      "upd.installBtn": "Update herunterladen & installieren (SHA-256)",
      "upd.notesBtn": "Release-Seite öffnen",
    },
    en: {
      "welcome.title": "Welcome to Aegis Vault",
      "welcome.sub": "Offline Zero-Knowledge Vault · Argon2id & XChaCha20-Poly1305",
      "create.mp": "Master Password",
      "create.suggest": "Suggest Passphrase",
      "create.confirm": "Confirm Master Password",
      "create.submit": "Create Encrypted Vault",
      "locked.sub": "Vault Locked · Offline Zero-Knowledge",
      "locked.unlock": "Unlock Vault",
      "locked.forgot": "Forgot password? Use Recovery Code",
      "locked.manualSk": "Emergency: Enter 128-bit Secret Key manually",
      "nav.vault": "VAULT",
      "nav.all": "All Items",
      "nav.favorites": "Favorites",
      "nav.totp": "2FA / TOTP",
      "nav.tools": "TOOLS",
      "nav.generator": "Generator",
      "nav.audit": "Security Audit",
      "nav.topsecret": "USB & Top-Secret",
      "nav.settings": "Keys & Backup",
      "nav.lock": "Lock",
      "btn.new": "New",
      "btn.edit": "Edit",
      "btn.delete": "Delete",
      "btn.copy": "Copy",
      "btn.open": "Open",
      "btn.show": "Show",
      "btn.hide": "Hide",
      "btn.close": "Close",
      "btn.cancel": "Cancel",
      "btn.save": "Save Entry",
      "btn.printKit": "Print / Save PDF Kit",
      "empty.title": "Ready for your credentials",
      "empty.desc": "Select an item on the left or create your first entry — locally encrypted with XChaCha20-Poly1305.",
      "empty.add": "+ Create First Entry",
      "detail.user": "USERNAME",
      "detail.pw": "PASSWORD",
      "detail.totp": "2FA / ONE-TIME CODE (RFC 6238)",
      "detail.url": "WEBSITE",
      "detail.tags": "TAGS",
      "detail.notes": "NOTES",
      "tpl.login": "Login",
      "tpl.crypto": "Crypto Seed",
      "tpl.card": "Bank / Card",
      "tpl.note": "Secure Note",
      "audit.title": "Security Audit",
      "audit.hibpBtn": "Run Optional Online Breach Check (HIBP k-Anonymity)",
      "audit.hibpHint": "OFF by default. Only the first 5 SHA-1 hex characters leave your device over TLS.",
      "pro.freeBadge": "STANDARD (FREE)",
      "pro.activeBadge": "PRO ACTIVE",
      "pro.title": "Aegis Vault Pro — Top-Secret Suite",
      "pro.desc": "Standard Mode is free forever. Activate your 100% offline Ed25519 license key to unlock USB Hardware Key, Dead-Man's Switch, Portable USB, Privacy Shield & Duress Vault.",
      "pro.activate": "Activate Offline",
      "pro.deactivate": "Remove License",
      "recover.title": "Recover Vault with Recovery Code",
      "recover.sub": "Redeems your one-time printable recovery code and sets a new Master Password. The recovery code is permanently consumed.",
      "recover.submit": "Recover & Unlock Vault",
      "upd.title": "Software Update (Opt-In & SHA-256 Verified)",
      "upd.desc": "100% offline by default. Checks GitHub Releases only on click and verifies the Windows installer via SHA-256 before launching.",
      "upd.checkBtn": "Check for Updates",
      "upd.installBtn": "Download & Install Update (SHA-256)",
      "upd.notesBtn": "Open Release Page",
    },
  };

  let currentLang = (navigator.language || "de").toLowerCase().startsWith("de") ? "de" : "en";

  function t(key) {
    return DICT[currentLang]?.[key] ?? DICT.de[key] ?? key;
  }

  function applyLang(lang) {
    currentLang = lang === "en" ? "en" : "de";
    document.documentElement.lang = currentLang;
    document.querySelectorAll("[data-i18n]").forEach((el) => {
      const k = el.dataset.i18n;
      if (DICT[currentLang]?.[k]) {
        el.textContent = DICT[currentLang][k];
      }
    });
    document.querySelectorAll("[data-lang-btn]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.langBtn === currentLang);
    });
  }

  window.AegisI18n = {
    t,
    applyLang,
    getLang: () => currentLang,
  };
})();
