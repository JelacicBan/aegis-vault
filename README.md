# Aegis Vault — Lokaler Zero-Knowledge-Passwort-Manager (Rust)

**Aegis Vault** ist ein lokaler, offline-first Zero-Knowledge-Passwort-Manager für **Windows 11** (portabel auf Linux und macOS) mit Kommandozeile (CLI) und tastaturgesteuerter Terminal-Oberfläche (TUI).

- **Kein Cloud-Zwang, keine Telemetrie, keine Netzwerkzugriffe** im Normalbetrieb.
- **2-Faktor-Schlüsselableitung:** Master-Passwort (Argon2id, >= 64 MiB, kalibriert auf 0,5–1 s) + getrennt gespeicherter **128-Bit Secret Key** (kombiniert per HKDF-SHA256).
- **Zweistufige XChaCha20-Poly1305-Verschlüsselung** mit 192-Bit-Zufallsnonces und authentifiziertem Header (AAD).
- **Laufzeithärtung:** `VirtualLock`/`mlock`, Core-/Crash-Dump-Sperre, Auto-Lock (Standard 2 Min.), privates Windows-11-Clipboard (kein Verlauf/Cloud-Sync, 15 s Auto-Clear), persistente Brute-Force-Bremse.

Weitere Details: [THREAT_MODEL.md](THREAT_MODEL.md) · [SECURITY.md](SECURITY.md) · [DEPENDENCIES.md](DEPENDENCIES.md)

---

## 1. Installation & Start unter Windows 11

### Fertige `.exe` nutzen (empfohlen)
Die kompilierte Windows-11-Release-Binärdatei (x86_64) liegt im Ordner `dist/`:

```powershell
# In Windows Terminal / PowerShell im Projektordner ausführen:
.\dist\aegis-vault.exe --help
```

Optional in einen Ordner im `PATH` kopieren (z. B. `%LOCALAPPDATA%\Programs\aegis-vault\`), danach steht `aegis-vault` systemweit zur Verfügung.

### Selbst kompilieren (Windows / Linux / macOS)
Voraussetzung: Rust Stable (`rust-toolchain.toml` pinnt die exakte Version).

```bash
cargo build --release
# Linux/macOS Binary: target/release/aegis-vault
# Windows Binary:     target/release/aegis-vault.exe
```

Cross-Compile für Windows 11 unter Linux (mit `mingw-w64` und `x86_64-pc-windows-gnu`):

```bash
cargo build --release --target x86_64-pc-windows-gnu
```

---

## 2. Schnellstart & Bedienung

Standardpfade (überschreibbar mit `--vault` / `AEGIS_VAULT_PATH` und `--key-file` / `AEGIS_SECRET_KEY_PATH`):
- **Windows:** `%APPDATA%\aegis-vault\vault.aegis` und `%APPDATA%\aegis-vault\vault.key`
- **Linux/macOS:** `~/.aegis-vault/vault.aegis` und `~/.aegis-vault/vault.key`

### Vault initialisieren (`init`)
```powershell
.\dist\aegis-vault.exe init
```
- Kalibriert Argon2id automatisch auf Ihrer Maschine (Ziel ~0,5–1,0 s, mindestens 64 MiB / 3 Iterationen / 4 Lanes).
- Erzwingt ein starkes Master-Passwort (mind. 14 Zeichen, `zxcvbn`-Score 4/4).
- Erzeugt den **128-Bit Secret Key** sowie einen **einmaligen druckbaren Recovery-Code**.

### Einträge verwalten (CLI)
```powershell
# Eintrag anlegen (Passwort & optionales TOTP-Secret sicher ohne Echo eingeben oder --generate nutzen)
.\dist\aegis-vault.exe add --title "GitHub" --username "alice@example.com" --url "https://github.com" --tags "dev,work" --with-totp --favorite --generate

# Einträge auflisten und filtern
.\dist\aegis-vault.exe list
.\dist\aegis-vault.exe list --search "git" --tag "dev" --favorites

# Eintrag abrufen (Passwort ist standardmäßig maskiert!)
.\dist\aegis-vault.exe get "GitHub"
.\dist\aegis-vault.exe get "GitHub" --copy          # Kopiert ins Clipboard (Auto-Clear nach 15 s)
.\dist\aegis-vault.exe get "GitHub" --reveal --totp # Zeigt Passwort + aktuellen TOTP-Code

# Eintrag bearbeiten (altes Passwort bleibt verschlüsselt im Verlauf erhalten)
.\dist\aegis-vault.exe edit "GitHub" --update-password --generate
```

### Interaktive Sitzung (`unlock` / `lock`) & TUI (`tui`)
```powershell
# Interaktive Zero-Knowledge-CLI-Sitzung mit 2-Minuten Auto-Lock
.\dist\aegis-vault.exe unlock

# Sperren / Zwischenablage leeren
.\dist\aegis-vault.exe lock

# Tastaturgesteuerte Terminal-UI (ratatui + crossterm)
.\dist\aegis-vault.exe tui
```

**TUI-Tastenkürzel:** `j/k` oder Pfeile navigieren · `/` Suche · `f` Favoriten · `r` Passwort ein-/ausblenden · `c` Passwort kopieren (15 s Auto-Clear) · `t` TOTP kopieren · `a` neuer Eintrag · `g` Generator (Random/EFF-Diceware) · `A` Passwort-Audit · `l` sofort sperren & RAM löschen · `q` beenden.

### Passwort-Generator, Audit & optionaler Breach-Check
```powershell
# CSPRNG-Passwort (12-128 Zeichen)
.\dist\aegis-vault.exe gen --length 32

# EFF-Diceware-Passphrase (offizielle 7.776-Wort-Liste)
.\dist\aegis-vault.exe gen --diceware --words 6

# Offline-Passwort-Audit (schwache, doppelte, alte Passwörter)
.\dist\aegis-vault.exe audit

# Optionaler HIBP k-Anonymity Breach-Check (standardmäßig AUS, fragt explizit nach Zustimmung)
.\dist\aegis-vault.exe audit --breach-check
```

### Schlüsselverwaltung, Export & Import
```powershell
# Master-Passwort ändern (ohne Neuverschlüsselung der Einträge!)
.\dist\aegis-vault.exe change-master

# Vault-Key rotieren (verschlüsselt alle Einträge mit neuem 256-Bit-Schlüssel)
.\dist\aegis-vault.exe rotate-key --new-recovery

# Notfall-Wiederherstellung mit einmaligem Recovery-Code (Code wird danach vernichtet)
.\dist\aegis-vault.exe recover

# Verschlüsselter Export / Import
.\dist\aegis-vault.exe export -o backup.aegis
.\dist\aegis-vault.exe import -i backup.aegis --format encrypted

# CSV-Import (Bitwarden / KeePass)
.\dist\aegis-vault.exe import -i bitwarden_export.csv --format bitwarden
.\dist\aegis-vault.exe import -i keepass_export.csv --format keepass

# Klartext-Export (NUR mit Warnung und doppelter Bestätigung!)
.\dist\aegis-vault.exe export -o danger.json --plaintext
```

---

## 3. Backup- und Sicherheits-Empfehlungen

1. **Trennung von Vault und Secret Key:** Sichern Sie `vault.aegis` regelmäßig (z. B. externes Laufwerk / verschlüsseltes Backup), aber bewahren Sie `vault.key` (den 128-Bit Secret Key) **getrennt** von der Vault-Datei auf (z. B. Ausdruck im Tresor oder zweiter USB-Stick). Ein gestohlener Vault allein ist nutzlos.
2. **Recovery-Code ausdrucken:** Drucken Sie den bei `init` angezeigten einmaligen Recovery-Code aus und bewahren Sie ihn offline an einem sicheren Ort auf. Nach einmaliger Nutzung verfällt er automatisch.
3. **Automatisches lokales Backup:** Bei jedem Schreibvorgang erstellt Aegis Vault atomar eine Sicherung der Vorgängerversion (`vault.aegis.bak`).
4. **Windows-11-Festplattenverschlüsselung:** Aktivieren Sie **BitLocker** (Schutz vor Ruhezustands-Abbildern in `hiberfil.sys`) und nutzen Sie den Auto-Lock.
5. **Keine Klartext-Reste:** Falls Sie ausnahmsweise einen CSV-Import oder Klartext-Export durchgeführt haben, löschen Sie die Klartextdatei anschließend unverzüglich.
