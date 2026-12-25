# Threat Model — Aegis Vault

**Version:** 1.2.1  
**Scope:** Local, offline-first Zero-Knowledge Password Manager (`vault-core`, `vault-os`, `vault-cli`, `vault-gui`, `aegis-keygen`) targeting Windows 11, macOS (Universal), and Linux.

---

## 1. Schutzziele (Assets & Security Objectives)

| Asset | Schutzziele | Beschreibung |
|---|---|---|
| **Vault-Einträge & Dokumenten-Safe** (Passwörter, TOTP-Secrets, Notizen, URLs, Passwortverlauf, `.aegisdoc`-Dateianhänge bis 15 MiB) | Vertraulichkeit, Integrität, Verfügbarkeit | Dürfen im Ruhezustand (at rest) niemals im Klartext vorliegen; Dateinamen angehängter Dokumente sind ebenfalls verschlüsselt (`safe/<32-hex>.aegisdoc`, `0700`); jede Manipulation wird per AEAD abgelehnt. |
| **Vault Key (VK, 256 Bit)** | Vertraulichkeit, flüchtige Lebensdauer | Darf niemals unverschlüsselt auf Massenspeicher geschrieben werden; muss im RAM gegen Auslagerung (Swap/Pagefile) gesperrt und bei Sperrung/Beendigung gezeroized werden. |
| **Key Encryption Key (KEK, 256 Bit)** | Vertraulichkeit, Ableitungsstärke | Wird aus Master-Passwort + 128-Bit Secret Key mittels Argon2id + HKDF-SHA256 abgeleitet; sofort nach Unwrap/Wrap des VK gezeroized. |
| **Master-Passwort, 128-Bit Secret Key & Shamir-Anteile** | Vertraulichkeit, getrennte Speicherung | Master-Passwort verlässt niemals den Kopf des Benutzers / gesperrten RAM; Secret Key wird getrennt (lokal, auf USB-Hardware-Key oder als 2-von-3 GF(256)-Shamir-Anteile) verwahrt; ein einzelner Shamir-Anteil verrät 0 Bit. |
| **Einmaliger Recovery-Code (256 Bit)** | Vertraulichkeit, Einmaligkeit | Darf nur zum Notfall-Entsperren dienen und wird nach erfolgreicher Nutzung kryptografisch aus dem Header entfernt. |
| **Zwischenablage & Auto-Type** | Temporäre Vertraulichkeit | Kopierte Secrets landen nicht in Windows Clipboard-History/Cloud-Sync (15 s Auto-Clear); Offline Auto-Type (`SendInput`) umgeht die Zwischenablage vollständig und überschreibt den `INPUT`-Puffer sofort im RAM. |
| **Metadaten & KDF-Parameter im Header** | Integrität, Anti-Downgrade | Version, Magic Bytes, KDF-Parameter, Salze und Nonces sind per AEAD Associated Data (AAD) kryptografisch authentifiziert. |

---

## 2. Angreifermodell: Wogegen wird geschützt?

### 2.1 Gestohlene Vault-Datei (Offline-Diebstahl / Backup-Leak)
- **Bedrohung:** Ein Angreifer erlangt Zugriff auf die verschlüsselte `.aegis`-Datei (z. B. durch gestohlenes Backup, Cloud-Sync-Ordner, verlorenen USB-Stick oder Dateizugriff auf ein einzelnes Verzeichnis).
- **Gegenmaßnahmen:**
  - Vollständige Payload-Verschlüsselung mit **XChaCha20-Poly1305** (256-Bit zufälliger Vault Key, eindeutige 192-Bit-Nonce pro Schreibvorgang).
  - **2-Faktor-Schlüsselableitung (2SKD):** KEK benötigt sowohl das Master-Passwort als auch den getrennt gespeicherten **128-Bit Secret Key** (kombiniert via HKDF-SHA256). Ohne Secret Key besitzt selbst ein schwächeres Passwort noch 128 Bit kryptografische Entropie gegen Offline-Angriffe.

### 2.2 Offline-Brute-Force-Angriffe (inkl. GPU/ASIC-Cluster)
- **Bedrohung:** Ein Angreifer erlangt sowohl die Vault-Datei als auch den Secret Key (oder greift das Master-Passwort direkt an) und testet Milliarden Passwortkandidaten offline.
- **Gegenmaßnahmen:**
  - **Argon2id** (memory-hard, zeit- und speicherintensiv) mit kalibrierten Parametern (Ziel 0,5–1,0 s auf der Zielmaschine) und harten Mindestgrenzen (`>= 64 MiB` RAM, `>= 3` Iterationen, `>= 4` Lanes).
  - Erzwungene Master-Passwort-Stärke bei Erstellung/Änderung via `zxcvbn`: **Mindestlänge 14 Zeichen** und **Mindestscore 4/4**.

### 2.3 KDF-Downgrade- und Manipulation-Angriffe (Tampering / Bit-Flips)
- **Bedrohung:** Ein Angreifer manipuliert die Vault-Datei (z. B. senkt `m_cost`/`t_cost` im Header, verändert Nonces, Ciphertext oder Recovery-Slot).
- **Gegenmaßnahmen:**
  - Harte Validierung der KDF-Untergrenzen (`m_cost >= 65536 KiB`, `t_cost >= 3`, `p_cost >= 4`) und Obergrenzen (Anti-DoS/OOM) noch vor KDF-Ausführung.
  - Vollständige Authentifizierung von Magic Bytes, Version, Vault-ID, Key-Generation, KDF-Parametern, Salt, Nonces und Recovery-Slot als **Associated Data (AAD)** in XChaCha20-Poly1305. Jeder einzelne Bit-Flip in einem beliebigen Bereich der Datei führt zu einem Authentifizierungsfehler.
  - Strenge Längenlimits beim Deserialisieren (`postcard`) und Ablehnung nachgestellter Bytes (Trailing Data).

### 2.4 Lokaler Online-Brute-Force am Gerät
- **Bedrohung:** Ein lokaler Angreifer oder Skript versucht wiederholt, die lokale Vault-Datei durch Durchprobieren zu entsperren.
- **Gegenmaßnahmen:**
  - Persistente Brute-Force-Bremse (`<vault>.lockstate`) mit exponentiell steigender Wartezeit (bis 300 s) nach Fehlversuchen, die bei erfolgreichem Entsperren zurückgesetzt wird.

### 2.5 Neugierige unprivilegierte Prozesse & Forensik nach Prozessende (Swap, Crash-Dumps, Dateirechte)
- **Bedrohung:** Andere lokale Benutzerkonten lesen die Vault-Datei; das Betriebssystem lagert Schlüssel in `pagefile.sys` / Swap aus; ein Absturz erzeugt einen Core-Dump / WER-Minidump mit Klartext-Schlüsseln; verbleibende Secrets im RAM nach Lock.
- **Gegenmaßnahmen:**
  - Restriktive Dateirechte: nur Eigentümer (Windows Owner-Only DACL via `SetNamedSecurityInfoW` / Unix `0600`).
  - Atomares Schreiben (Temp-Datei im selben Verzeichnis mit `create_new` + restriktiven Rechten -> `fsync` -> Backup -> atomares `rename`) verhindert korrupte Zustände und Symlink-Angriffe.
  - Sperren sensibler Speicherbereiche gegen Auslagerung mittels `VirtualLock` (Windows) bzw. `mlock` (Unix); Fehlschläge werden explizit gemeldet.
  - Deaktivierung von Crash-/Core-Dumps (`SetErrorMode` + `WerSetFlags` unter Windows; `setrlimit(RLIMIT_CORE, 0)` + `prctl(PR_SET_DUMPABLE, 0)` unter Linux).
  - Deterministisches Überschreiben (`zeroize`) aller Schlüssel, Passwörter und Eintragsdaten bei Drop, Lock und Auto-Lock (Standard 2 Min.).
  - Release-Profil mit `panic = "abort"` und eigenem Panic-Hook ohne Ausgabe sensibler Daten oder Backtraces.

### 2.6 Shoulder-Surfing & Clipboard-Leaks
- **Bedrohung:** Zuschauer sehen Passwörter auf dem Bildschirm; Windows Clipboard History (`Win+V`) oder Cloud-Clipboard synchronisiert kopierte Passwörter in die Cloud; vergessene Passwörter bleiben dauerhaft in der Zwischenablage.
- **Gegenmaßnahmen:**
  - Alle Passwörter sind standardmäßig maskiert (CLI & TUI) und werden nur auf explizite Aktion angezeigt.
  - Windows-Clipboard-Formate `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0` und `CanUploadToCloudClipboard = 0` schließen kopierte Secrets von Historie und Cloud-Sync aus.
  - Automatisches Löschen der Zwischenablage nach 15 Sekunden — aber nur, wenn der aktuelle Inhalt noch in konstanter Zeit (`subtle`) unserem kopierten Wert entspricht.

### 2.7 Netzwerk-Leaks & Passwort-Exfiltration beim Breach-Check
- **Bedrohung:** Unbeabsichtigte Telemetrie, Cloud-Synchronisation oder Übertragung von Klartext-Passwörtern über das Netzwerk.
- **Gegenmaßnahmen:**
  - Strikte Offline-First-Architektur: keinerlei Netzwerkzugriffe im Normalbetrieb.
  - Optionaler HIBP-Breach-Check ist standardmäßig **deaktiviert**, erfordert explizite Zustimmung und nutzt das **k-Anonymity-Verfahren** (nur die ersten 5 Hex-Zeichen des SHA-1-Hashes verlassen das Gerät über TLS 1.2/1.3 via `rustls` + `Add-Padding: true`).

---

## 3. Explizit NICHT abgedeckte Bedrohungen (Out of Scope)

Kein reiner Benutzerraum-Passwort-Manager kann Sicherheit gegen eine kompromittierte Plattform garantieren. Folgende Bedrohungen sind **ausdrücklich außerhalb des Schutzbereichs**:

1. **Kompromittiertes Betriebssystem / Kernel-Rootkits / Malware mit gleichen oder höheren Rechten:**
   - Ein Prozess mit Administrator-/SYSTEM-/root-Rechten oder derselben Benutzer-SID/UID (ohne Plattform-Sandboxing) kann Prozessspeicher auslesen (`ReadProcessMemory`, `ptrace`), Tastatureingaben abfangen oder die Binärdatei manipulieren.
2. **Keylogger, Screen-Scraper & kompromittierte Terminal-Emulatoren:**
   - Software- oder Hardware-Keylogger zeichnen das Master-Passwort bei der Eingabe auf; Screen-Capture-Malware liest sichtbar geschaltete Passwörter mit.
3. **Physische & Hardware-Angriffe:**
   - Cold-Boot-Attacken auf unverschlüsselten DRAM, DMA-Angriffe (Thunderbolt/PCIe), bösartige Firmware (UEFI/Intel ME/AMD PSP) oder physische Seitenkanalangriffe (EM/Power-Analysis).
4. **Kompromittierte Clipboard-Zielanwendungen:**
   - Sobald der Benutzer ein Passwort in eine fremde Anwendung einfügt, liegt dessen Schutz in der Verantwortung der Zielanwendung.
5. **Social Engineering & Verlust aller Zugangsdaten:**
   - Bei Verlust von Master-Passwort **und** Recovery-Code (oder Secret Key) sind die Daten wegen Zero-Knowledge unwiederbringlich verloren.
6. **Manipulation der Brute-Force-Lockstate-Datei durch lokalen Angreifer mit Schreibrechten:**
   - Die lokale `.lockstate`-Datei erschwert opportunistische/automatisierte lokale Versuche, kann aber einen Angreifer mit Dateisystem-Schreibrechten nicht daran hindern, die Datei zu löschen oder die Vault-Datei auf eine andere Maschine zu kopieren (hier greifen Argon2id + 128-Bit Secret Key).
7. **SSD-Wear-Leveling beim Entfernen der lokalen `vault.key` (USB-Only-Modus):**
   - `vault_os::secure_delete_file` überschreibt die Datei vor dem Löschen mehrfach (Nullen + CSPRNG + `fsync`), was u. a. NTFS-resident MFT-Daten bereinigt. Auf SSDs mit Wear-Leveling können jedoch frühere Flash-Blöcke technisch nicht durch User-Space-Überschreiben garantiert gelöscht werden (Abhilfe: BitLocker / Festplattenverschlüsselung).
8. **Plausible Deniability (Tarn-Tresor / `VaultFormat v2`) bei Multi-Snapshot-Forensik:**
   - Ein einzelner Schnappschuss von `vault.aegis` verrät nicht, ob ein Tarn-Tresor eingerichtet ist (beide Slots + 8-KiB-Blobs sind stets mit AEAD-Ciphertext oder CSPRNG-Chaff befüllt). Besitzt ein Angreifer jedoch **zwei Kopien** derselben Vault-Datei zu unterschiedlichen Zeitpunkten, kann er erkennen, welcher der beiden Ciphertext-Blöcke aktualisiert wurde.
9. **FAT32/exFAT-USB-Sticks & Windows Privacy Shield:**
   - FAT32/exFAT-Wechseldatenträger bieten keine NTFS-ACLs (physischer Schutz des USB-Sticks + Master-Passwort bleiben entscheidend). Windows `SetWindowDisplayAffinity (WDA_EXCLUDEFROMCAPTURE)` schützt zuverlässig vor Standard-Screenshot-/Recording-APIs (Snipping Tool, OBS, Screen-Share), aber nicht vor Hardware-Capture-Karten oder einer externen Handykamera.

---

## 4. Vertrauensgrenzen & Datenfluss

```
+-------------------------------------------------------------------+
| Benutzer (Terminal / TUI)                                         |
|  - Eingabe: Master-Passwort (Echo aus), Secret Key                |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
| vault-cli (#![forbid(unsafe_code)])                               |
|  - CLI (clap) & TUI (ratatui/crossterm)                           |
|  - Auto-Lock Timer (120 s), Maskierung, doppelte Bestätigung      |
|  - Optionaler HIBP k-Anonymity Client (rustls, Opt-In)            |
+----------------+---------------------------------+----------------+
                 |                                 |
                 v                                 v
+---------------------------------+ +-------------------------------+
| vault-core                      | | vault-os (isoliertes unsafe)  |
| (#![forbid(unsafe_code)])       | | - VirtualLock / mlock         |
| - Argon2id + HKDF-SHA256        | | - WER / setrlimit Core-Dumps  |
| - XChaCha20-Poly1305 (AEAD)     | | - Owner-Only ACL / 0600       |
| - Vault-Format + Hard Limits    | | - Windows Private Clipboard   |
| - Generator, TOTP, Audit, CSV   | |   + 15s Auto-Clear            |
+----------------+----------------+ +-------------------------------+
                 |
                 v
+-------------------------------------------------------------------+
| Lokales Dateisystem (Owner-Only Rechte, atomares Schreiben)       |
|  - vault.aegis       (verschlüsselter Vault)                      |
|  - vault.aegis.bak   (Backup der Vorgängerversion)                |
|  - vault.key         (128-Bit Secret Key, getrennt aufbewahren!)  |
|  - vault.aegis.lockstate (Brute-Force-Zähler)                     |
+-------------------------------------------------------------------+
```

---

## 5. Restrisiken & Bewusste Abwägungen

- **String-Allokationen in UI-Widgets / Serde-Puffern:** `vault-core` nutzt `Zeroizing`/`SecretBox` und `ZeroizeOnDrop` für alle Schlüssel, Passwörter und Eintragsfelder. Dennoch können temporäre Reallokationen (z. B. `Vec::push` bei Größenänderung oder Terminal-Bibliotheken wie `crossterm`/`ratatui`) kurze Kopien im Heap hinterlassen. Zur Minimierung werden Passwörter standardmäßig nicht gerendert (maskiert) und geheime Puffer mit fester Kapazität bzw. `LockedBuffer` in `vault-os` gehalten.
- **Hibernate / Ruhezustand unter Windows:** `VirtualLock` verhindert das Auslagern in `pagefile.sys`, nicht jedoch ein vollständiges RAM-Abbild bei System-Ruhezustand (`hiberfil.sys`). Empfehlung in `README.md`: BitLocker aktivieren und Vault vor Ruhezustand sperren (Auto-Lock).
- **HIBP k-Anonymity:** Trotz 5-Zeichen-Präfix (~1/1.048.576) und Padding (`Add-Padding: true`) offenbart die Nutzung des Breach-Checks gegenüber dem Netzwerk/HIBP-Server den Zeitpunkt der Prüfung und die Anzahl der abgefragten Präfixe. Daher standardmäßig aus und nur nach expliziter Zustimmung.
