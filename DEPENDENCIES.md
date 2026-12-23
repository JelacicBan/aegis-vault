# Dependencies — Aegis Vault

Jede direkte Abhängigkeit im Workspace ist bewusst gewählt, aktiv gewartet, unter permissiver Open-Source-Lizenz veröffentlicht und wird über `cargo audit` und `cargo deny check` laufend geprüft.

---

## `vault-os` (Plattformspezifische Sicherheitsprimitive)

| Crate | Zweck & Sicherheitsbegründung |
|---|---|
| `libc` *(Unix)* | Aufrufe von `mlock`/`munlock`, `setrlimit(RLIMIT_CORE, 0)` und Linux `prctl(PR_SET_DUMPABLE, 0)`. |
| `windows-sys` *(Windows)* | Offizielle Microsoft-Win32-Bindings ohne C-Wrapper für `VirtualLock`/`VirtualUnlock`, `SetErrorMode`/`WerSetFlags`, Owner-Only-DACL (`SetNamedSecurityInfoW`), `MoveFileExW` (`MOVEFILE_WRITE_THROUGH`), privates Windows-Clipboard (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory`, `CanUploadToCloudClipboard`) und natives layout-unabhängiges Offline Auto-Type (`SendInput` / `KEYEVENTF_UNICODE`). |
| `zeroize` | Deterministisches Überschreiben sensibler Speicherbereiche mittels `write_volatile` und Compiler-Barriere vor dem Freigeben/Entsperren. |
| `subtle` | Konstantzeit-Vergleiche (`ConstantTimeEq`) zur Prüfung, ob die Zwischenablage vor dem Auto-Clear noch unseren kopierten Wert enthält. |
| `thiserror` | Strukturierte, fehlertypisierte Error-Enums ohne Preisgabe sensibler Daten. |

## `vault-core` (`#![forbid(unsafe_code)]`)

| Crate | Zweck & Sicherheitsbegründung |
|---|---|
| `argon2` | Etablierte RustCrypto-Implementierung von Argon2id (RFC 9106) für speicherharte Schlüsselableitung. |
| `chacha20poly1305` | Etablierte RustCrypto-Implementierung von XChaCha20-Poly1305 (AEAD mit 192-Bit-Nonces) für Vaults und den verschlüsselten Dokumenten-Safe (`.aegisdoc`). |
| `hkdf` | Etablierte RustCrypto-Implementierung von HKDF (RFC 5869) zur Kombination von Argon2id-Ausgabe und 128-Bit Secret Key, Recovery-KEK-Ableitung sowie Pro-Dokument-Schlüsselableitung. |
| `sha2` | SHA-256 für HKDF-SHA256, Shamir-Share-Integritätstags und kurzlebige, zufallsgeschlüsselte Duplikat-Prüfung im Passwort-Audit. |
| `sha1` | **Ausschließlich** für das HIBP-k-Anonymity-Protokoll (nur 5 Hex-Zeichen Präfix verlassen nach expliziter Zustimmung das Gerät). Niemals für Verschlüsselung oder Integrität. |
| `getrandom` | Direkter Zugriff auf den CSPRNG des Betriebssystems (`BCryptGenRandom` / `getrandom(2)` / `getentropy`). |
| `secrecy` | `SecretBox<T>` verhindert `Debug`, `Display` und `Clone` auf geheimen Strings/Puffern und zeroized beim Drop. |
| `zeroize` | `Zeroizing`, `Zeroize`, `ZeroizeOnDrop` für Schlüssel, Einträge, Verlauf, Shamir-Koeffizienten und Dokumenten-Puffer. |
| `subtle` | Konstantzeit-Vergleiche für Passwörter, Schlüssel und HIBP-Suffixe. |
| `serde` | Typsichere Datenmodell-Serialisierung (ohne dynamische Typen). |
| `postcard` | Kompaktes, deterministisches binäres Serialisierungsformat ohne Self-Describing-Angriffsfläche, robust unter Fuzzing. |
| `data-encoding` | Strenge RFC-4648-Base32- und Hex-Kodierung/Dekodierung für Secret Key, Recovery-Code, Shamir-Anteile, TOTP-Secrets und IDs. |
| `totp-rs` | Standardkonforme RFC-6238-TOTP-Implementierung (ohne überflüssige Default-Features). |
| `png` | Reiner Rust-PNG-Decoder (bereits durch Tauri im Dependency-Graph) mit harten Auflösungs- und Größenlimits für den Offline-2FA-QR-Import. |
| `rqrr` *(ohne Default-Features)* | Minimaler Pure-Rust-QR-Code-Decoder ohne `image`-Crate-Abhängigkeit für 100 % offline `otpauth://`-QR-Scanning. |
| `zxcvbn` | Realistische Passwort-Entropie- und Musterbewertung für Master-Passwort-Zwang (Score 4/4, >= 14 Zeichen) und Audit. |
| `csv` | RFC-4180-CSV-Parser für den Auto-Import aus Chrome, Edge, Brave, Firefox, Bitwarden und KeePass. |
| `ed25519-dalek` | Etablierte Pure-Rust-Ed25519-Signaturprüfung (RFC 8032) für 100 % offline verifizierte Open-Core Pro-, Family- und Team-Lizenzschlüssel (ohne Lizenzserver oder Netzwerkzugriff). |
| `thiserror` | Strukturierte Fehlerbehandlung ohne Secret-Leaks. |

## `vault-cli` (`#![forbid(unsafe_code)]`)

| Crate | Zweck & Sicherheitsbegründung |
|---|---|
| `clap` | Deklarativer CLI-Parser (`derive`) für alle Unterbefehle. |
| `ratatui` | Tastaturgesteuerte Terminal-UI ohne Grafik-/Browser-Angriffsfläche. |
| `crossterm` | Plattformübergreifende Terminalsteuerung (Windows 11 Console, Linux, macOS). |
| `rpassword` | Sichere Passworteingabe im Terminal ohne Echo auf Windows, Linux und macOS. |
| `ureq` *(Feature `rustls`, kein OpenSSL)* | Minimaler, synchroner HTTPS-Client **ausschließlich** für den standardmäßig deaktivierten HIBP-k-Anonymity-Check mit reinem Rust-TLS (`rustls`). |
| `serde_json` | Strukturierte Ausgabe beim explizit doppelt bestätigten Klartext-Export. |
| `secrecy`, `zeroize`, `subtle`, `thiserror` | Durchgängige Secret-Hygiene auch in der UI/CLI-Schicht. |

## `vault-gui` (`#![forbid(unsafe_code)]`)

| Crate | Zweck & Sicherheitsbegründung |
|---|---|
| `tauri` *(v2, Feature `tray-icon`)* + `tauri-plugin-dialog` | Schlanke native Desktop-App (Windows 11 WebView2 / Linux WebKitGTK) mit System-Tray, strikter Offline-CSP (`connect-src 'none'`), zero `node_modules` und 100 % Rust-Zero-Knowledge-Backend (`vault-core` + `vault-os`). |
| `ureq` + `rustls` *(ring, kein OpenSSL)* | Ausschließlich für den strikt opt-in HIBP-k-Anonymity-Breach-Check per Button im GUI-Audit-Dashboard (nur 5-Zeichen-SHA-1-Präfixe verlassen das Gerät; WebView bleibt komplett offline). |
| `serde`, `serde_json`, `zxcvbn`, `zeroize` | Typisierte IPC-DTOs, Live-Stärkebewertung und deterministisches Überschreiben von Passwort-Puffern. |

## `aegis-keygen` *(privates Verkäufer-Werkzeug, nicht in öffentlichen Release-Assets)*

| Crate | Zweck & Sicherheitsbegründung |
|---|---|
| `clap`, `ed25519-dalek`, `data-encoding`, `getrandom`, `zeroize` | Erzeugt das Ed25519-Signatur-Schlüsselpaar des Herausgebers sowie signierte Offline-Lizenzschlüssel-Batches (`AEGIS-PRO-...`) für Lemon Squeezy / Gumroad. |

## Entwicklungs- & Test-Abhängigkeiten (`dev-dependencies` / `fuzz`)

| Crate | Zweck |
|---|---|
| `proptest` | Property-Based-Testing für Vault-Serialisierung, Parser-Robustheit und Passwort-Generator. |
| `tempfile` | Isolierte temporäre Verzeichnisse für Atomaritäts- und Ende-zu-Ende-Tests. |
| `libfuzzer-sys` *(nur `fuzz/`)* | Coverage-geführtes Fuzzing (`cargo-fuzz`) des binären Vault-Parsers. |
