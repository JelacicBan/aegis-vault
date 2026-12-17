# Aegis Vault — Local Offline-First Zero-Knowledge Password Manager

**Aegis Vault** ist ein lokaler, offline-first Zero-Knowledge-Passwort-Manager in Rust für **Windows 11**, **Linux** und **macOS** — mit **schlanker nativer Desktop-GUI**, Terminal-UI (TUI) und CLI.

- **Kommerzielle Obsidian Desktop-GUI (`aegis-vault-gui`):** Gebaut mit **Tauri v2** (natives Windows-11-WebView2, null `node_modules`, strikte Offline-CSP `connect-src 'none'`, eigenes Aegis-App-Icon, kein Konsolenfenster). 3-Spalten-Workspace im Obsidian-Design mit farbcodierter Passwort-Anzeige, animiertem 2FA/TOTP-Countdown-Ring, 1-Klick-Kopieren mit schwebendem 15-s-Auto-Clear-Balken, Slide-Over-Editor, Passwort- & EFF-Diceware-Generator, Security-Score-Dashboard sowie In-App-Backup & CSV-Import.
- **Standard-Modus + Top-Secret USB Suite (neu in `v0.4.0`):**
  - **Standard-Modus (Default):** Einfach lokal mit Master-Passwort entsperren — null Hürden im Alltag.
  - **USB-Hardware-Key (2FA) & Backup-Stick:** Beliebiger USB-Stick als physischer Entsperr-Schlüssel (`AEGIS-KEY/aegis.key`) inkl. 1-Klick-Backup-Stick-Klonen und sicherem Entfernen des lokalen PC-Keys.
  - **Dead-Man's Switch (< 1 s):** USB-Stick abziehen = sofortiges Sperren, RAM-`zeroize` & Clipboard-Löschung.
  - **Portable Top-Secret-USB („Vault to Go“):** 1-Klick Zero-Footprint-USB-Stick (`AegisVault.exe` + Vault auf dem Stick, keine Spuren in `%APPDATA%`, ephemerer WebView2-Cache).
  - **Windows Privacy Shield:** Native `WDA_EXCLUDEFROMCAPTURE`-API blockiert Screenshots, Snipping Tool, OBS & Screen-Share.
  - **Tarn-Tresor (Duress-Passwort):** Zweites Notfall-Passwort öffnet einen glaubwürdigen Köder-Tresor; `VaultFormat v2` nutzt zwei kryptografisch ununterscheidbare Slots + 8-KiB-Padding (100 % rückwärtskompatibel mit `v1`-Vaults).
- **Zero-Knowledge & Offline-First:** Kein Cloud-Zwang, keine Telemetrie, keinerlei Netzwerkzugriffe im Normalbetrieb (optionaler HIBP k-Anonymity Breach-Check standardmäßig AUS).
- **Kryptografie auf Höchststandard:** Argon2id (auf dem Gerät kalibriert, mind. 64 MiB / 3 Iterationen / 4 Lanes) + getrennt gespeicherter **128-Bit Secret Key** (HKDF-SHA256) + zweistufiges **XChaCha20-Poly1305** (192-Bit-Zufallsnonces, Header als AAD).
- **Laufzeithärtung:** `VirtualLock`/`mlock`, Core-/Crash-Dump-Sperre, Auto-Lock (Standard 2 Min.), Windows-11-Clipboard-Schutz (kein Verlauf/Cloud-Sync, 15 s Auto-Clear), persistente Brute-Force-Bremse.

Dokumentation: [THREAT_MODEL.md](THREAT_MODEL.md) · [SECURITY.md](SECURITY.md) · [DEPENDENCIES.md](DEPENDENCIES.md)

---

## 30-Sekunden-Schnellstart (Easy Install)

### Option A: Windows 11 — 1-Zeilen-Installer (empfohlen: Desktop-GUI + CLI, SHA-256-geprüft)
In **PowerShell** einfügen:
```powershell
irm https://raw.githubusercontent.com/JelacicBan/aegis-vault/main/install.ps1 | iex
```
Danach einfach **„Aegis Vault“ auf dem Desktop oder im Startmenü** anklicken! (Für Power-User steht zusätzlich `aegis-vault` im Terminal bereit — beide teilen denselben verschlüsselten Vault.)

### Option B: Windows 11 — Direkt-Download (Portable `.exe`, ohne Installation)
1. Lade `aegis-vault-gui-windows-x86_64.exe` aus den [GitHub Releases](https://github.com/JelacicBan/aegis-vault/releases/latest) herunter.
2. **Doppelklick** auf die `.exe` — beim ersten Start führt dich das Fenster in 2 Schritten durch die Einrichtung, danach bist du direkt im Vault!

### Option C: Linux (x86_64) — 1-Zeilen-Installer (Desktop-GUI + CLI, SHA-256-geprüft)
```bash
curl -fsSL https://raw.githubusercontent.com/JelacicBan/aegis-vault/main/install.sh | sh
aegis-vault-gui
```

### Option D: Selbst aus dem Quellcode bauen
```bash
git clone https://github.com/JelacicBan/aegis-vault.git
cd aegis-vault
cargo build --release --workspace
```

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
