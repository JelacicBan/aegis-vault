# Security Architecture & Design — Aegis Vault

Dieses Dokument beschreibt alle kryptografischen, architektonischen und laufzeitsicherheitsrelevanten Designentscheidungen, Parameter sowie bekannte Grenzen von **Aegis Vault**.

---

## 1. Crate-Architektur & `unsafe`-Isolierung

Das Projekt ist als Cargo-Workspace (Rust Edition 2021, gepinnte Toolchain in `rust-toolchain.toml`, eingecheckte `Cargo.lock`) in fünf strikt getrennte Crates aufgeteilt:

| Crate | Verantwortung | `unsafe`-Policy |
|---|---|---|
| `vault-core` | Kryptografie, `VaultFormat v1/v2`, Datenmodell, Passwort-Generator (CSPRNG + EFF Diceware), TOTP (RFC 6238), Offline 2FA QR-PNG-Decoder (`png` + `rqrr`), Shamir's Secret Sharing (`GF(256)`), Dokumenten-Safe (`.aegisdoc`), Offline Vault Sync-Merge, Ed25519-Offline-Lizenzen, Audit (`zxcvbn`), Browser/CSV-Import, Brute-Force-Bremse & Panic-Erase-Policy, atomare Persistenz | `#![forbid(unsafe_code)]` |
| `vault-os` | Betriebssystem-Sicherheitsprimitive: Speichersperre (`VirtualLock`/`mlock`), Core-Dump-Deaktivierung (`SetErrorMode`/`WerSetFlags` bzw. `setrlimit`/`prctl`), restriktive Dateirechte (Windows Owner-Only DACL / Unix `0600` & `0700`), sicheres Schreddern (`secure_delete_file`), privates Windows-Clipboard + 15-Sekunden-Auto-Clear, natives Offline Auto-Type (`SendInput` mit `KEYEVENTF_UNICODE` + sofortiges Überschreiben des `INPUT`-Puffers) | Einziger Ort für `unsafe`; jeder `unsafe`-Block trägt einen `// SAFETY:`-Kommentar mit Invariantenbegründung |
| `vault-cli` | CLI (`clap`), Tastatur-TUI (`ratatui` + `crossterm`), Auto-Lock-Session, Panic-Hook, optionaler HIBP k-Anonymity Client (`ureq` + `rustls`) | `#![forbid(unsafe_code)]` |
| `vault-gui` | Native Desktop-App (Tauri v2, strikte Offline-CSP `connect-src 'none'`, System-Tray, 500-ms-Watchdog für Auto-Lock & Dead-Man's Switch, Windows Privacy Shield `WDA_EXCLUDEFROMCAPTURE`, Opt-In HIBP & SHA-256-verifizierter In-App-Updater) | `#![forbid(unsafe_code)]` |
| `aegis-keygen` | Privates Herausgeber-Werkzeug für Ed25519-Offline-Lizenzschlüssel (`AEGIS-PRO`, `AEGIS-FAM`, `AEGIS-TEAM`) | `#![forbid(unsafe_code)]` |

Compiler- und Lint-Härtung für den gesamten Workspace:
- `#![deny(warnings)]`
- `clippy::pedantic`, `clippy::unwrap_used`, `clippy::expect_used` als Fehler (außerhalb von `#[cfg(test)]`)
- Release-Profil: `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `overflow-checks = true`, `strip = true`

---

## 2. Kryptografisches Design

Es wird **keine selbstgebaute Kryptografie** verwendet. Alle Primitive stammen aus etablierten, geprüften RustCrypto- bzw. Standard-Crates.

### 2.1 Zufallszahlen
- Ausschließliche Quelle: `getrandom` / `rand_core::OsRng` (unter Windows `BCryptGenRandom`, unter Linux `getrandom(2)`, unter macOS `getentropy`/`SecRandomCopyBytes`).

### 2.2 Schlüsselableitung (2SKD: Argon2id + 128-Bit Secret Key + HKDF-SHA256)
1. **Master-Passwort-Stärkeprüfung:**
   - Mindestens **14 Zeichen** (`chars().count() >= 14`)
   - `zxcvbn`-Score mindestens **4** (Höchststufe)
2. **Argon2id** (`argon2`-Crate, Version `0x13`):
   - Salz: 32 Bytes (256 Bit) CSPRNG (`kdf_salt`).
   - Untergrenzen beim Öffnen **hart erzwungen** (Schutz gegen KDF-Downgrade-Angriffe):
     - Speicher `m_cost >= 65_536 KiB` (64 MiB)
     - Iterationen `t_cost >= 3`
     - Parallelität `p_cost >= 4`
   - Obergrenzen beim Öffnen (Schutz gegen Speicher-/CPU-DoS durch manipulierte Dateien):
     - `m_cost <= 2_097_152 KiB` (2 GiB), `t_cost <= 32`, `p_cost <= 16`
   - **Kalibrierung beim Erstellen (`init`):** Misst die Laufzeit beginnend bei `(64 MiB, t=3, p=4)` und skaliert `m_cost` / `t_cost` automatisch auf eine Ziel-Laufzeit von ca. **0,5–1,0 Sekunden** auf der Zielmaschine.
   - Ausgabe: 32 Bytes `argon2_out` (in `Zeroizing<[u8; 32]>`).
3. **128-Bit Secret Key:**
   - 16 zufällige Bytes aus `OsRng`, dargestellt als `AEGIS-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XX` (Crockford/RFC-4648 Base32 ohne Padding, mit eindeutigem Format).
   - Getrennt von der Vault-Datei gespeichert (`<name>.key` mit Eigentümer-Rechten).
4. **Kombination via HKDF-SHA256** (`hkdf` + `sha2`):
   - `IKM = argon2_out || secret_key` (48 Bytes in `Zeroizing<[u8; 48]>`)
   - `Salt = kdf_salt` (32 Bytes)
   - `Info = b"aegis-vault/v1/kek"`
   - Ausgabe: 32 Bytes `KEK` (Key Encryption Key) in `SecretBox<[u8; 32]>` / `LockedBuffer`.

### 2.3 Zweistufige Schlüsselhierarchie (Key Wrapping)
- **Vault Key (`VK`, 256 Bit):** Zufällig per `OsRng` generiert. Verschlüsselt die eigentliche Vault-Payload.
- **Wrapping unter `KEK`:**
  - `wrapped_vk = XChaCha20-Poly1305.encrypt(key = KEK, nonce = wrap_nonce, plaintext = VK, aad = key_envelope_aad)`
  - `key_envelope_aad` authentifiziert deterministisch:
    - Magic Bytes (`AEGISVLT`), Formatversion (`1`), `vault_id`, `key_generation`, `kdf_params` (`memory_kib`, `iterations`, `parallelism`), `kdf_salt`, `wrap_nonce`, `payload_nonce` sowie den serialisierten `recovery_slot` (falls vorhanden).
- **Payload-Verschlüsselung unter `VK`:**
  - `payload_ciphertext = XChaCha20-Poly1305.encrypt(key = VK, nonce = payload_nonce, plaintext = postcard_payload, aad = payload_envelope_aad)`
  - `payload_envelope_aad` authentifiziert:
    - Magic Bytes (`AEGISVLT`), Formatversion (`1`), `vault_id`, `key_generation`, `payload_nonce`.
- **Vorteil beim Master-Passwort-Wechsel (`change-master`):**
  - Nur `kdf_salt`, `kdf_params`, `wrap_nonce` und `wrapped_vk` werden neu berechnet. `VK`, `payload_nonce` und `payload_ciphertext` bleiben unverändert — kein Neuverschlüsseln aller Einträge nötig, während jeder Bit-Flip im Header oder in der Payload weiterhin vollständig durch AEAD erkannt wird.
- **Vault-Key-Rotation (`rotate-key`):**
  - Erzeugt einen neuen 256-Bit `VK'`, erhöht `key_generation`, generiert frische 192-Bit-Nonces (`wrap_nonce'`, `payload_nonce'`) und verschlüsselt die gesamte Payload sowie den Recovery-Slot (falls aktiv) neu.

### 2.4 Einmaliger druckbarer Recovery-Code
- 256-Bit zufälliges Secret aus `OsRng`, formatiert in lesbare Base32-Blöcke (mit Prüfsumme / exakter 32-Byte-Dekodierung).
- Ableitung: `RK = HKDF-SHA256(salt = recovery_salt, ikm = recovery_bytes, info = b"aegis-vault/v1/recovery-kek")`.
- Wraps `VK` mittels XChaCha20-Poly1305 (`recovery_nonce`, AAD = `magic || version || vault_id || key_generation || recovery_salt || recovery_nonce || payload_nonce`).
- Gespeichert im `VaultHeader.recovery_slot` und zusätzlich in `key_envelope_aad` gebunden.
- **Einmalverwendung:** Beim Wiederherstellen (`recover`) wird `recovery_slot` zwingend auf `None` gesetzt, bevor der Vault mit dem neuen Master-Passwort gespeichert wird.

### 2.5 AEAD & Nonces
- Algorithmus: **XChaCha20-Poly1305** (`chacha20poly1305`-Crate).
- Nonce: **192 Bit (24 Bytes)**, für **jede** Verschlüsselung frisch aus `OsRng` erzeugt. Die Kollisionswahrscheinlichkeit bei 192-Bit-Zufallsnonces ist vernachlässigbar (Geburtstagsgrenze bei $2^{96}$ Verschlüsselungen).

---

## 3. Binäres Vault-Format (`v1` & `v2`) & Parser-Sicherheit

### `VaultFormat v2` (Standard ab `v0.4.0`, voll rückwärtskompatibel zu `v1`)
```
+------------+----------+-----------+----------------------+---------------+----------------+---------------+--------------------+
| Magic (8B) | Ver (2B) | HLen (4B) | HeaderV2 (N B)       | PLenA (4B)    | CipherA (M B)  | PLenB (4B)    | CipherB (K B)      |
| "AEGISVLT" | u16 = 2  | <= 4096   | Primary + SecSlot    | <= 64 MiB     | Primary AEAD   | <= 64 MiB     | Duress / Chaff     |
+------------+----------+-----------+----------------------+---------------+----------------+---------------+--------------------+
```

- **Indistinguishable Dual-Slot-Design (Tarn-Tresor):** `HeaderV2` enthält immer sowohl den `Primary`-Header als auch den fixen 128-Byte-`SecondaryKeySlot` (ohne `Option`-Tag oder `bool`-Flag). Ist kein Tarn-Tresor eingerichtet, sind `SecondaryKeySlot` und `CipherB` (8 KiB + 16 B Tag) mit CSPRNG-Zufallsdaten befüllt.
- **8-KiB-Bucket-Padding:** Jeder `v2`-Payload wird vor der XChaCha20-Poly1305-Verschlüsselung als `[u32_le raw_len][postcard(VaultPayload)][CSPRNG-Padding]` auf volle 8-KiB-Blöcke aufgefüllt.
- **Unabhängige AAD-Domänen:** `KEY-ENVELOPE`, `KEY-ENV-SEC!`, `PAYLOAD-ENV!`, `PAYLOAD-SEC!` und `RECOVERY-ENV` verhindern Slot-Swapping- und Cross-Slot-Angriffe und erlauben unabhängiges Aktualisieren beider Slots.
- **Harte Grenzen:**
  - `MAX_HEADER_BYTES = 4_096`
  - `MAX_PAYLOAD_BYTES = 64 * 1024 * 1024` (64 MiB pro Slot)
  - `MIN_CIPHERTEXT_BYTES = 16` (Poly1305 Tag)
  - `MAX_ENTRIES = 100_000`
  - **Exact-EOF-Prüfung:** Nach dem letzten Ciphertext-Block dürfen keine überzähligen Bytes folgen.
- **Serialisierung:** `postcard` (kompakt, deterministisch, ohne Self-Describing-Overhead, robust gegen Fuzzing).
- **USB-Hardware-Key & Laufzeithärtung:** `AEGIS-KEY/aegis.key` bindet den 128-Bit `SecretKey` an die `vault_id` (inkl. verpflichtender Rücklese-Verifikation vor lokalem `secure_delete_file`), ein 500-ms-Watchdog erzwingt den **Dead-Man's Switch** bei USB-Abzug, Portable-Mode (`aegis-portable.marker`) nutzt ein ephemeres WebView2-Datenverzeichnis (beim Beenden gelöscht) und kopiert ausschließlich Anhänge des aktiven `VaultKey` (Duress-Stealth), und Windows **Privacy Shield** aktiviert `WDA_EXCLUDEFROMCAPTURE`.
- **2-von-3 Familien- & Notfall-Erbe (Shamir's Secret Sharing):** Konstantzeit-GF(256)-Arithmetik (AES-Polynom `0x11B`, keine geheimnisabhängigen Lookup-Tabellen), 32-Bit-SHA-256-Prüfsumme pro Share (`AEGIS-SHR-2OF3-...`), alle Zwischenpuffer in `Zeroizing`.
- **Verschlüsselter Dokumenten-Safe (`safe/<32-hex>.aegisdoc`):** Pro-Dokument-Subkey via `HKDF-SHA256(salt = doc_id, ikm = VK, info = "AEGIS-DOCSAFE-V1" || doc_id)`, XChaCha20-Poly1305 mit 192-Bit-Zufallsnonce & Header als AAD, `ZeroizeOnDrop` auf `EncryptedDocPayload`, Owner-Only-Ordner (`0700` unter Unix/macOS), 15-MiB-Limit, automatische Neuverschlüsselung bei `rotate_vault_key`.
- **Panic-Erase (Opt-In):** Persistente Policy in `panic-policy.cfg` (`0` = Aus, oder `3..=50` Fehlversuche); bei Erreichen des Limits wird die lokale `vault.key` via `secure_delete_file` überschrieben und entfernt, während USB-Key/Notfall-PDF/Shamir-Anteile erhalten bleiben.
- **Offline Auto-Type & 2FA-QR-Scanner:** Windows-11-`SendInput` (`KEYEVENTF_UNICODE`, layout-unabhängig, 60-ms-Fokus-Pause nach `Tab`, sofortiges `write_volatile`-Überschreiben des `INPUT`-Puffers); Pure-Rust-PNG-QR-Decoder (`png` + `rqrr`) mit harten Limits (max. 4 MiB Dateigröße, max. 4096×4096 Pixel, max. 64 MiB dekodierter Puffer).

---

## 4. Persistenz, Atomares Schreiben & Dateirechte

1. Zielverzeichnis bestimmen; zufälligen temporären Dateinamen im **selben Verzeichnis** via `OsRng` generieren (`.<filename>.<hex>.tmp`).
2. Temp-Datei mit `create_new(true)` (Unix: `O_CREAT | O_EXCL`, Mode `0600`) anlegen — verhindert Symlink-Angriffe und Race Conditions.
3. Unter Windows sofort restriktive **Owner-Only DACL** setzen (`SetNamedSecurityInfoW` mit `PROTECTED_DACL_SECURITY_INFORMATION`, ausschließlich aktueller Benutzer-SID mit `GENERIC_ALL`).
4. Daten schreiben und `sync_all()` (`FlushFileBuffers` / `fsync`) aufrufen.
5. Falls Zieldatei bereits existiert: Vorgängerversion atomar als `<vault>.bak` sichern (ebenfalls Owner-Only + `fsync`).
6. Temp-Datei atomar auf Zieldatei umbenennen (`MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` unter Windows bzw. `rename(2)` + Verzeichnis-`fsync` unter Unix).

---

## 5. Laufzeit-Sicherheit

| Maßnahme | Windows 11 | Linux / macOS | Verhalten bei Fehler |
|---|---|---|---|
| **Speichersperre** | `VirtualLock` / `VirtualUnlock` | `mlock` / `munlock` | Warnung wird an Aufrufer/Benutzer gemeldet, niemals verschwiegen |
| **Crash-/Core-Dumps aus** | `SetErrorMode` + `WerSetFlags(WER_FAULT_REPORTING_NO_UI)` | `setrlimit(RLIMIT_CORE, 0)` + Linux `prctl(PR_SET_DUMPABLE, 0)` | Fehler wird explizit gemeldet |
| **Speicherlöschung** | `zeroize` / `ZeroizeOnDrop` / `SecretBox` | `zeroize` / `ZeroizeOnDrop` / `SecretBox` | Deterministisch bei Drop, Lock und Auto-Lock |
| **Konstante Vergleiche** | `subtle::ConstantTimeEq` | `subtle::ConstantTimeEq` | Für Passwort-, Secret-Key- und Clipboard-Prüfung |
| **Auto-Lock** | Standard 120 s Inaktivität | Standard 120 s Inaktivität | Sofortiges Zeroize von VK und entschlüsselter Payload |
| **Clipboard-Schutz** | `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory=0`, `CanUploadToCloudClipboard=0` + 15 s Auto-Clear bei Übereinstimmung | Stdin-Pipe (`wl-copy`/`xclip`/`pbcopy`, keine Secrets in `argv`) + 15 s Auto-Clear bei Übereinstimmung | Fehler wird gemeldet; fremde Clipboard-Inhalte werden nicht überschrieben |
| **Panic-Hygiene** | `panic = "abort"` + eigener Panic-Hook ohne Payload/Backtrace | `panic = "abort"` + eigener Panic-Hook ohne Payload/Backtrace | Kein Leak sensibler Variablen im Absturzfall |
| **Brute-Force-Bremse** | `<vault>.lockstate`, exponentieller Backoff bis 300 s | `<vault>.lockstate`, exponentieller Backoff bis 300 s | Verzögerung vor KDF-Versuch erzwungen |

---

## 6. Bekannte Grenzen & Bewusste Einschränkungen

1. **Windows `VirtualLock`-Arbeitsbereich (Working Set):** Windows begrenzt die standardmäßig sperrbare Seitenanzahl pro Prozess (oft ca. 200 KiB bis einige MiB). `vault-os` sperrt gezielt die kompakten Schlüsselpuffer (KEK, VK, Secret Key, Master-Passwort-Puffer) statt großer UI-Strukturen, um das Limit nicht zu sprengen.
2. **Linux `RLIMIT_MEMLOCK`:** In Containern oder unprivilegierten Umgebungen kann `RLIMIT_MEMLOCK` klein sein (z. B. 64 KiB). Auch hier werden gezielt kleine Schlüsselpuffer gesperrt; bei Überschreitung wird eine klare Warnung ausgegeben.
3. **Ruhezustand (`hiberfil.sys`):** `VirtualLock` schützt gegen `pagefile.sys`, nicht gegen Hibernation. Nutzer sollten Festplattenverschlüsselung (BitLocker / FileVault / LUKS) aktivieren.
4. **Terminal-Verlauf / Scrollback:** Passwörter werden standardmäßig maskiert; wer `--reveal` nutzt, sollte beachten, dass der Terminal-Emulator die Ausgabe im Scrollback-Puffer halten kann. Bevorzugt `--copy` oder die TUI nutzen.
5. **CLI-Argumente:** Geheimnisse (Master-Passwort, Eintragspasswörter, Secret Key) werden **niemals** als Kommandozeilen-Flags akzeptiert (Vermeidung von Leaks in `ps`/Prozessliste/Shell-History), sondern ausschließlich über interaktive TTY-Eingabe ohne Echo (oder `stdin` / geschützte Dateien) eingelesen.
6. **SHA-1-Nutzung:** SHA-1 wird **ausschließlich** für RFC 6238 TOTP (Standardkompatibilität mit Authenticator-Systemen) und das HIBP k-Anonymity-Protokoll verwendet — niemals für Vault-Verschlüsselung, Integrität oder Schlüsselableitung.
