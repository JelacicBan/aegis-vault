# Aegis Vault v1.0.0 — Local Offline-First Zero-Knowledge Password Manager

**Aegis Vault** ist ein lokaler, offline-first Zero-Knowledge-Passwort-Manager in Rust für **Windows 11**, **Linux** und **macOS** — mit **nativer Obsidian Desktop-GUI**, Terminal-UI (TUI) und CLI.

- **Kommerzielle Obsidian Desktop-GUI (`aegis-vault-gui`):** Gebaut mit **Tauri v2** (natives Windows-11-WebView2, null `node_modules`, strikte Offline-CSP `connect-src 'none'`, System-Tray, DE/EN-Umschalter). 3-Spalten-Workspace mit farbcodierter Passwort-Anzeige, animiertem 2FA/TOTP-Countdown-Ring, 1-Klick-Kopieren (15-s-Auto-Clear), Schnellvorlagen (Login, Krypto-Seed, Bank/Karte, Notiz), Chrome/Edge/Brave/Firefox/Bitwarden/KeePass-Import, GUI-Recovery-Code-Wiederherstellung, druckbarem A4-Notfall-Kit (PDF), Security-Score-Dashboard inkl. opt-in HIBP-Breach-Check sowie verschlüsseltem `.aegis`-Backup & Restore.
- **Open-Core Modell (100 % Offline Ed25519-Lizenzen + Zero-Lockout-Garantie):**
  - **Standard-Modus (dauerhaft kostenlos):** Unbegrenzte Passwörter, TOTP 2FA, Generator, Audit, Browser-Import, Notfall-PDF, Backups, Recovery und System-Tray.
  - **Pro Top-Secret Suite (Offline-Lizenz `AEGIS-PRO-...`):**
    - **USB-Hardware-Key (2FA) & Backup-Stick:** Beliebiger USB-Stick als physischer Entsperr-Schlüssel (`AEGIS-KEY/aegis.key`) inkl. 1-Klick-Backup-Stick-Klonen.
    - **Dead-Man's Switch (< 1 s):** USB-Stick abziehen = sofortiges Sperren, RAM-`zeroize` & Clipboard-Löschung.
    - **Portable Top-Secret-USB („Vault to Go“):** 1-Klick Zero-Footprint-USB-Stick (`AegisVault.exe` + Vault auf dem Stick, keine Spuren in `%APPDATA%`).
    - **Windows Privacy Shield:** Native `WDA_EXCLUDEFROMCAPTURE`-API blockiert Screenshots, Snipping Tool, OBS & Screen-Share.
    - **Tarn-Tresor (Duress-Passwort):** Zweites Notfall-Passwort öffnet einen glaubwürdigen Köder-Tresor; `VaultFormat v2` nutzt zwei kryptografisch ununterscheidbare Slots + 8-KiB-Padding.
- **Kryptografie auf Höchststandard:** Argon2id (auf dem Gerät kalibriert, mind. 64 MiB / 3 Iterationen / 4 Lanes) + getrennt gespeicherter **128-Bit Secret Key** (HKDF-SHA256) + zweistufiges **XChaCha20-Poly1305** (192-Bit-Zufallsnonces, Header als AAD).
- **Laufzeithärtung:** `VirtualLock`/`mlock`, Core-/Crash-Dump-Sperre, Auto-Lock (Standard 2 Min.), Windows-11-Clipboard-Schutz (kein Verlauf/Cloud-Sync, 15 s Auto-Clear), persistente Brute-Force-Bremse.

Dokumentation: [THREAT_MODEL.md](THREAT_MODEL.md) · [SECURITY.md](SECURITY.md) · [DEPENDENCIES.md](DEPENDENCIES.md) · Landingpage: [`website/`](website/)

---

## 30-Sekunden-Schnellstart (Easy Install)

### Option A: Windows 11 — Offizieller Setup-Installer (Empfohlen)
1. Lade **`AegisVault-x64-setup.exe`** (Deutsch & Englisch, Startmenü-Eintrag, saubere Deinstallation) oder **`AegisVault-x64.msi`** aus den [GitHub Releases](https://github.com/JelacicBan/aegis-vault/releases/latest) herunter.
2. Doppelklick auf den Installer — fertig!

### Option B: Windows 11 — 1-Zeilen PowerShell-Installer (Portable GUI + CLI, SHA-256-geprüft)
```powershell
irm https://raw.githubusercontent.com/JelacicBan/aegis-vault/main/install.ps1 | iex
```

### Option C: Linux (x86_64) — 1-Zeilen-Installer (Desktop-GUI + CLI, SHA-256-geprüft)
```bash
curl -fsSL https://raw.githubusercontent.com/JelacicBan/aegis-vault/main/install.sh | sh
aegis-vault-gui
```

### Option D: Selbst aus dem Quellcode bauen (inkl. eigenem Pro-Lizenz-Pubkey)
```bash
git clone https://github.com/JelacicBan/aegis-vault.git
cd aegis-vault
# Optional: eigener 64-Hex-Ed25519-Public-Key aus `aegis-keygen init-keypair`
# export AEGIS_LICENSE_PUBKEY_HEX="<64-hex-chars>"
cargo build --release --workspace
```

### Verkäufer-Setup (Offline-Lizenzen mit `aegis-keygen` & Landingpage)
1. **Ed25519-Schlüsselpaar lokal erzeugen** (private `.secret`-Datei **niemals** einchecken — ist in `.gitignore`):
   ```bash
   cargo run --release -p aegis-keygen -- init-keypair --out seller.secret
   ```
2. **Public Key in GitHub hinterlegen:** Den ausgegebenen 64-stelligen Hex-Public-Key in GitHub unter **Settings → Secrets and variables → Actions → Variables** als `AEGIS_LICENSE_PUBKEY_HEX` speichern.
3. **Lizenzschlüssel-Batch für Lemon Squeezy / Gumroad erzeugen:**
   ```bash
   cargo run --release -p aegis-keygen -- issue --secret seller.secret --tier pro --count 100 --out keys-batch-1.txt
   ```
4. **Landingpage (`website/`) hosten:** Den Ordner `website/` direkt bei Cloudflare Pages, Netlify, Vercel oder GitHub Pages deployen, `CHECKOUT_URL` in `website/app.js` sowie das Impressum in `website/index.html` ausfüllen.

---

## Bedienung

### Interaktive TUI (Standard bei Start ohne Argumente)
```bash
aegis-vault          # Startet Erst-Einrichtung (falls kein Vault existiert) oder direkt die TUI
aegis-vault tui      # Öffnet explizit die TUI
```

| Taste | Aktion |
|---|---|
| `j` / `k` oder `↑` / `↓` | Durch Einträge navigieren |
| `/` | Suchen |
| `f` | Nur Favoriten anzeigen |
| `r` | Passwort ein-/ausblenden (standardmäßig maskiert) |
| `c` | Passwort kopieren (15 s Auto-Clear, ohne Windows History/Cloud) |
| `u` | Benutzername kopieren (15 s Auto-Clear) |
| `t` | Aktuellen RFC-6238-TOTP-Code kopieren |
| `a` | Neuen Eintrag anlegen |
| `d` | Ausgewählten Eintrag löschen (mit Bestätigung) |
| `g` | CSPRNG-Passwort- & EFF-Diceware-Generator |
| `A` | Offline-Passwort-Audit (schwach, doppelt, alt) |
| `l` | Sofort sperren & alle Schlüssel im RAM löschen (`zeroize`) |
| `?` | Tastenkürzel-Hilfe ein-/ausblenden |
| `q` | Sperren und beenden |

### CLI-Kurzreferenz
Standardpfade (überschreibbar via `--vault` / `AEGIS_VAULT_PATH` und `--key-file` / `AEGIS_SECRET_KEY_PATH`):
- **Windows:** `%APPDATA%\aegis-vault\vault.aegis` & `vault.key`
- **Linux/macOS:** `~/.aegis-vault/vault.aegis` & `vault.key`

```bash
# Vault manuell initialisieren
aegis-vault init

# Eintrag hinzufügen (Passwort & TOTP werden sicher ohne Echo abgefragt — niemals in argv!)
aegis-vault add --title "GitHub" --username "alice@example.com" --url "https://github.com" --tags "dev,work" --with-totp --favorite --generate

# Suchen & Auflisten
aegis-vault list --search "git" --tag "dev" --favorites

# Eintrag abrufen (Passwort maskiert; --copy oder --reveal optional)
aegis-vault get "GitHub" --totp
aegis-vault get "GitHub" --copy

# Passwort ändern (altes Passwort bleibt verschlüsselt im Verlauf)
aegis-vault edit "GitHub" --update-password --generate

# Passwort / EFF-Diceware erzeugen
aegis-vault gen --length 32
aegis-vault gen --diceware --words 6

# Interaktive Sitzung mit 2-Minuten Auto-Lock
aegis-vault unlock
aegis-vault lock

# Offline-Audit & optionaler HIBP k-Anonymity Breach-Check (Opt-In)
aegis-vault audit
aegis-vault audit --breach-check

# Schlüsselverwaltung & Notfall-Recovery
aegis-vault change-master          # Master-Passwort wechseln ohne Neuverschlüsselung der Einträge
aegis-vault rotate-key --new-recovery
aegis-vault recover                # Einmaligen Recovery-Code einlösen

# Export & Import (verschlüsselt oder Bitwarden/KeePass CSV)
aegis-vault export -o backup.aegis
aegis-vault import -i backup.aegis --format encrypted
aegis-vault import -i bitwarden.csv --format bitwarden
aegis-vault import -i keepass.csv --format keepass
aegis-vault export -o danger.json --plaintext   # Nur mit Warnung + doppelter Bestätigung!
```

---

## Backup- & Sicherheits-Empfehlungen

1. **Vault und 128-Bit Secret Key getrennt sichern:** Sichere `vault.aegis` regelmäßig, aber bewahre `vault.key` **getrennt** davon auf (z. B. Ausdruck im Tresor oder zweiter USB-Stick). Eine gestohlene Vault-Datei allein genügt nicht.
2. **Recovery-Code offline aufbewahren:** Drucke den bei der Einrichtung angezeigten einmaligen Recovery-Code aus. Nach einmaliger Nutzung verfällt er automatisch.
3. **Automatisches Backup:** Vor jedem Schreibvorgang sichert Aegis Vault atomar die Vorgängerversion in `vault.aegis.bak`.
4. **Festplattenverschlüsselung aktivieren:** Nutze BitLocker (Windows 11), FileVault (macOS) bzw. LUKS (Linux), da `VirtualLock`/`mlock` nicht gegen Ruhezustand (`hiberfil.sys`) schützt.
