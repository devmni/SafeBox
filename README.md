# SafeBox

[Deutsch](#deutsch) | [English](#english)

---

## Deutsch

SafeBox ist ein portabler, verschlüsselter Datentresor für Windows, geschrieben in Python mit PySide6. Die Anwendung schützt vertrauliche Dateien und Ordner auf USB-Sticks, externen Festplatten oder lokal auf dem PC und zeigt sie direkt im Programm aus dem Arbeitsspeicher an, ohne unverschlüsselte Kopien auf der Festplatte abzulegen.

### Entwicklung und Sicherheitshinweis

SafeBox wurde mit **Antigravity** entwickelt. Bei der Umsetzung lag der Fokus auf sauberer Kryptografie, Speicherhygiene und typischen Desktop-Fehlerquellen. Zusätzlich wurde der gesamte Quellcode gezielt mit KI auf Sicherheitslücken (unter anderem entlang der OWASP Top 10, Path Traversal, Kryptografie, Speicher- und Temp-Dateiverwaltung sowie Fehlerbehandlung) geprüft. Alle dabei gefundenen Punkte wurden behoben und mit automatisierten Regressionstests abgesichert.

Trotz dieser Sorgfalt gilt wie bei jedem Open-Source-Krypto-Tool: Es liegt kein formelles externes Security-Audit durch ein unabhängiges Prüfunternehmen vor. Wer den Code für besonders kritische Daten nutzt, sollte ihn selbst prüfen und immer verschlüsselte Backups seiner Tresore bereithalten.

### Screenshots

**Startbildschirm & Tresor-Auswahl**

![SafeBox Startbildschirm](screenshots/start.png)

**Neuen Tresor erstellen**

![SafeBox Tresor erstellen](screenshots/create.png)

**Hauptfenster (Hellmodus) mit lokalem Browser**

![SafeBox Hauptfenster](screenshots/main.png)

**Miniaturansicht mit In-RAM-Bildvorschau (Dark Mode)**

![SafeBox Miniaturansicht im Dark Mode](screenshots/dark%20and%20preview.png)

**Galerieansicht mit Filmstreifen & Sortiermenü (Dark Mode)**

![SafeBox Galerieansicht](screenshots/gallery.png)

**Listen-/Baumansicht & Auto-Lock-Einstellungen (Dark Mode)**

![SafeBox Baumansicht und Auto-Lock](screenshots/autolock.png)

**PDF-Vorschau im Arbeitsspeicher**

![SafeBox PDF-Vorschau](screenshots/document.png)

**Video-Vorschau im Arbeitsspeicher**

![SafeBox Video-Vorschau](screenshots/video.png)

**Dateien verschlüsseln (Fortschritt mit Durchsatz & ETA)**

![SafeBox Verschlüsselungsdialog](screenshots/import.png)

**Integritätsprüfung**

![SafeBox Integritätsprüfung](screenshots/integrity_check.png)

### Funktionen im Überblick

SafeBox kombiniert starke Einzeldatei-Verschlüsselung mit einer vertrauten Datei-Explorer-Oberfläche – ausgelegt für den mobilen Einsatz auf USB-Sticks, externen Festplatten und lokalen Laufwerken.

**Verschlüsselung und Schutzmechanismen**
- **Einzeldatei-Verschlüsselung (AES-256-XTS + HMAC-SHA256, V1 Chunked Encrypt-then-MAC)**: Jede Datei (`.sbf`, `SBXF\x01\x00\x00\x00`) und der Tresor-Index (`index.sbm`, `SBXI\x01\x00\x00\x00`) werden im einheitlichen Containerformat (`CONTAINER_FORMAT_VERSION = 1`) in **1-MiB-Chunks** mit einem eigenen 512-Bit-Schlüssel verschlüsselt und nach dem Prinzip *Encrypt-then-MAC* chunk-weise per HMAC-SHA256 (gebunden an Header-Hash, Chunk-Index, `is_final`-Flag und Länge) geschützt. Dank Full-Duplex-Streaming mit `4-MiB`-Dateipufferung werden Quell- und Ziellaufwerk parallel ausgelastet (auch bei einzelnen großen Dateien).
- **Moderne Schlüsselableitung (KDF)**: Wahlweise **Argon2id** (Standard, speicherhart gegen GPU-/ASIC-Angriffe) oder **PBKDF2-HMAC-SHA256** (600.000 Iterationen) zum Schutz des Passworts.
- **Kryptografische Schlüsselbindung (HKDF-SHA256)**: Datei- und Index-Schlüssel werden unabhängig voneinander abgeleitet und fest an Tresor-ID und Blob-ID gebunden (Schutz vor vertauschten oder untergeschobenen Dateien).
- **Authentifizierte Metadaten & versteckte Namen**: Die Tresor-Konfiguration (`vault.sbx`) wird über *Associated Data (AAD)* gegen Manipulationen geschützt; Dateinamen und Ordnerstruktur liegen ausschließlich im verschlüsselten Index (`index.sbm`), sodass auf dem Datenträger keinerlei Klartext-Namen sichtbar sind.
- **Passwortrichtlinie & Hauptschlüssel-Rotation**: Mindestens 12 Zeichen (mit Zeichenvielfalt) bei neuen Tresoren und Passwortwechseln. Optional lässt sich beim Passwortwechsel der gesamte Hauptschlüssel erneuern – alle Dateien werden im Stream neu verschlüsselt, inklusive Fortschrittsdialog mit Restzeit (ETA) und vollständigem Rollback bei Abbruch.
- **Automatische Sperre & Speicherhygiene**: Konfigurierbarer Inaktivitäts-Auto-Lock (während laufender Verschlüsselungs-, Export-, Lösch-, Prüf- und Rotationsvorgänge pausiert) sowie sofortiges Sperren bei Windows-Bildschirmsperre oder Ruhezustand. Schlüsselmaterial wird beim Sperren oder Schließen im Arbeitsspeicher mit Nullbytes überschrieben.
- **Fehlversuchs-Verzögerung (Rate-Limiting)**: Exponentielles Warteintervall nach wiederholt falschen Passworteingaben mit Countdown auf dem Entsperren-Button.
- **Integrierte Integritätsprüfung**: Unter `Einstellungen -> Integritätsprüfung starten` prüft SafeBox sämtliche HMAC-SHA256-Prüfsummen im Hintergrund (inkl. ETA), erkennt beschädigte oder fehlende Dateien und bietet die Bereinigung verwaister Restdateien im `data`-Ordner an.

**Dateiverwaltung, Komfort und Bedienung**
- **Multi-Vault-Verwaltung & Anmeldeseite**: Beliebig viele Tresore parallel verwalten. Ein Standard-Tresor (`MyVault`) neben der Anwendung oder im Stammverzeichnis des Laufwerks wird beim Start automatisch erkannt und vorausgewählt. Gespeicherte Einträge lassen sich über ein Mülleimer-Symbol direkt im Dropdown aus `vaults.json` entfernen (Dateien bleiben auf dem Datenträger unverändert). Ein Caps-Lock-Symbol warnt bei aktiver Feststelltaste. Die Verlaufsliste lässt sich zudem unter `Datei -> Liste zuletzt geöffneter Tresore löschen` leeren.
- **Vier umschaltbare Ansichten**:
  - *Ordneransicht (Symbole)* für klassisches Navigieren.
  - *Kombinierte Listen-/Baumansicht* mit Lazy-Loading, klickbarer Spaltensortierung (Name, Typ, numerische Größe, Änderungsdatum) und frei veränderbaren, verschiebbaren sowie dauerhaft gespeicherten Spaltenbreiten.
  - *Miniaturansicht* mit asynchronen In-RAM-Vorschaubildern (inkl. schnellem JPEG-Draft-Downscaling für große Bilderordner).
  - *Galerieansicht* mit großer Vorschau und horizontal scrollbarem Filmstreifen (Navigation per Pfeiltasten).
- **Einheitliches Sortieren**: `Name`, `Typ`, `Größe` und `Datum` (jeweils auf-/absteigend) über `Ansicht -> Sortieren nach`, als Toolbar-Button sowie synchron zu den klickbaren Spaltenköpfen der Baumansicht – dauerhaft gespeichert.
- **Vollbildmodus (`F11` / `Esc`)**: Direkt aus dem Vorschaufenster in allen vier Ansichten verfügbar.
- **Anpassbare Oberfläche**: Titelleiste, Vorschaufenster, Statusleiste und der Bereich *„Mein Computer“* lassen sich separat unter `Ansicht` ein- und ausblenden. Alle Fenster- und Dialogtitel folgen einheitlich dem Format `SafeBox: …`.
- **Einklappbarer Bereich „Mein Computer“**: Lokaler Laufwerks- und Dateibrowser mit Schnellzugriffen (Desktop, Dokumente, Downloads), Drag & Drop direkt in den Tresor, Import-Button sowie interaktiv skalierbaren Spalten.
- **Zwischenablage, Navigation & Suche**: Dateioperationen (`Strg+C`, `Strg+X`, `Strg+V`, `F2`, `Entf`), Zurück-/Vorwärts-/Aufwärts-Buttons (inkl. Maus Vor-/Zurücktasten), anklickbare Breadcrumb-Pfadleiste (`Pfad: /…`) und Echtzeit-Suche (`Strg+F`) im aktuellen Ordner samt Unterordnern mit Pfad-Tooltips und aufklappbaren Treffer-Ordnern in der Baumansicht.
- **Sichere Konfliktbehandlung beim Einfügen**: Bei Namenskollisionen fragt SafeBox nach **Überschreiben** (atomar per *Copy-on-Write* mit neuer `blob_id`), **Zusammenführen** (bei Ordnern bleiben unbeteiligte Dateien erhalten), **Umbenennen** (automatische Ketten-Nummerierung und validierter Name), **Überspringen** oder **Abbrechen** – optional für alle weiteren Konflikte.
- **Hintergrund-Löschen & optionales Null-Überschreiben**: SSD-schonendes Batch-Löschen schreibt den Index beim normalen Löschen genau **1×** neu statt pro Datei. Optional lässt sich per Checkbox *„Freiwerdenden Speicherplatz mit Nullen überschreiben“* (standardmäßig aus) ein Null-Überschreiben mit `fsync` aktivieren.
- **Ordner-Eigenschaften & ressourcenschonende Statusleiste**: *„Eigenschaften“* zeigt rekursive Elementzahlen (Dateien, Unterordner, gesamt), Speicherplatz (formatiert und in Bytes) und Zeitstempel. Die untere Statusleiste zeigt dieselbe Zusammenfassung und wird nur berechnet, solange sie sichtbar ist.
- **Animierte Dateioperations-Dialoge mit ETA**: Verschlüsseln/Import, Entschlüsseln/Export (mit Datei-genauem Fortschritt auch bei großen Ordnern), Löschen, Integritätsprüfung und Hauptschlüssel-Rotation zeigen ein einheitliches Header-Banner im Windows-Vista/7-Stil mit eigener Animation je Vorgang, Prozentbalken, **Dateien/s**, **MB/s**, **Restelementen** und konservativ geschätzter **Restzeit (ETA)**.

**Direkte In-RAM-Vorschau und externes Öffnen**
- **Vorschau komplett im Arbeitsspeicher** (keine temporären Klartext-Dateien auf der Festplatte):
  - *Bilder*: JPG, PNG, WEBP, BMP, ICO, TIFF sowie animierte GIFs.
  - *Text & Code*: TXT, MD, Python, JS/TS, C/C++, HTML/CSS, XML, YAML, INI, SQL, Logs u. v. m. – inkl. formatierter **JSON-Ansicht**, umschaltbarem Zeilenumbruch und **CSV/TSV-Tabellenansicht**.
  - *PDF-Dokumente*: Mehrseitige Darstellung direkt aus dem RAM (`pypdfium2`) mit Seitennavigation und Zoom.
  - *Video & Audio*: Direkte Wiedergabe über `QtMultimedia` / `QBuffer` (MP4, AVI, MKV, MOV, WEBM, MP3, WAV, FLAC, OGG, M4A u. a.) mit optionalem stummem Auto-Play.
- **Zoom per `Strg + Mausrad`** in allen vier Dateiansichten (Symbole, Baum/Liste, Miniaturen, Galerie-Filmstreifen – je 6 Stufen mit echter Element-Skalierung) sowie in der Bild-, PDF- und Textvorschau.
- **Schutzlimits für den Arbeitsspeicher**: Klare Hinweis-Meldung in Megabyte bei Überschreiten der Limits (Text: 10 MB, Bild: 100 MB, PDF: 150 MB, Video/Audio: 512 MB).
- **Geschütztes externes Öffnen**: Doppelklick öffnet Dateien im Windows-Standardprogramm über einen privaten Sitzungsordner mit zufälligen Dateinamen, restriktiver Windows-ACL (nur aktueller Benutzer & SYSTEM) sowie *Mark-of-the-Web*-Kennzeichnung. Beim Sperren, Abmelden, Beenden und beim nächsten Start nach Abstürzen werden temporäre Dateien mit Nullbytes und `fsync` überschrieben und gelöscht. Ausführbare Dateitypen und Skripte (`.exe`, `.bat`, `.ps1`, `.vbs`, `.lnk`, `.svg`, `.html` usw.) sind blockiert.

**Design, Sprachen & Portabilität**
- **Hell- und Dunkelmodus** mit kontrastreichem Qt-Design, unabhängig vom Windows-Farbschema.
- **Mehrsprachige Oberfläche (23 integrierte Sprachen)**: Englisch (Standard) und Deutsch sowie 21 weitere Sprachen direkt fest integriert – umschaltbar per Sprachkürzel unten links auf der Startseite oder unter `Einstellungen -> Sprache`. Externe Drop-in-Sprachdateien im Ordner `locales/` werden aus Sicherheitsgründen nicht dynamisch geladen; alle gebündelten Sprachdateien sind im Release per SHA-256-Manifest geschützt.
  - *Unterstützte Sprachen:* Bosnisch (`bs`), Chinesisch (traditionell, `zh-tw`), Chinesisch (vereinfacht, `zh-cn`), Dänisch (`da`), Deutsch (`de`), Englisch (Standard, `en`), Französisch (`fr`), Italienisch (`it`), Japanisch (`ja`), Koreanisch (`ko`), Kroatisch (`hr`), Polnisch (`pl`), Portugiesisch (Brasilien, `pt-br`), Portugiesisch (Portugal, `pt-pt`), Rumänisch (`ro`), Russisch (`ru`), Schwedisch (`sv`), Serbisch (`sr`), Slowakisch (`sk`), Spanisch (`es`), Tschechisch (`cs`), Türkisch (`tr`), Ungarisch (`hu`).
  - *Hinweis zu den Übersetzungen:* Außer **Englisch** und **Deutsch** wurden alle weiteren Sprachen maschinell übersetzt und können daher vereinzelte Ungenauigkeiten enthalten.
- **Echte Portabilität**: Einstellungen (`settings.json`) und Tresor-Verlauf (`vaults.json`) liegen portabel neben der Anwendung; auf schreibgeschützten Medien fällt SafeBox spurenfrei auf den RAM zurück.

### Installation und Start aus dem Quellcode

Voraussetzung ist Python 3.11 oder neuer unter Windows.

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Anwendung starten
python src/main.py
```

### Tests ausführen

```powershell
pytest -v tests/
```

### Portable Windows-EXE bauen

Mit `py2exe` lässt sich eine eigenständige Version bauen, die ohne installierte Python-Umgebung direkt vom USB-Stick läuft:

```powershell
.\venv\Scripts\python.exe setup.py py2exe
```

Das fertige Paket liegt danach unter `dist/` mit `SafeBox.exe`, den benötigten Qt6-, FFmpeg- und PDFium-Bibliotheken sowie den Sprachdateien.

> **Hinweis zu Windows SmartScreen:** Die vorgefertigten Release-Binärdateien (`SafeBox.exe`) sind nicht mit einem kostenpflichtigen Code-Signing-Zertifikat signiert. Beim ersten Start nach dem Download zeigt Windows Defender SmartScreen daher voraussichtlich eine Warnung (*„Der Computer wurde durch Windows geschützt“*) an. Über **Weitere Informationen → Trotzdem ausführen** lässt sich die Anwendung starten – alternativ kannst du `SafeBox.exe` wie oben beschrieben jederzeit selbst aus dem Quellcode bauen.

### Projektstruktur

Eine genaue Beschreibung aller Module und Dateien findet sich in [ARCHITECTURE.md](ARCHITECTURE.md).

### Lizenz & Projekt

Copyright © 2026 Alexander Mülders  
GitHub: <https://github.com/devmni/SafeBox>

Dieses Projekt steht unter der [BSD-3-Clause-Lizenz](LICENSE).

---

## English

SafeBox is a portable encrypted file vault for Windows, written in Python with PySide6. It protects private files and folders on USB drives, external disks, or a local PC and previews them directly from memory without leaving unencrypted copies on disk.

### Development and Security Note

SafeBox was developed with **Antigravity**. The implementation focused on solid cryptography, careful memory handling, and avoiding common desktop security pitfalls. In addition, the codebase was audited for security vulnerabilities with AI (covering areas such as OWASP Top 10, path traversal, cryptography, memory and temp-file handling, and error handling). All reported findings were fixed and covered by automated regression tests.

Even with this care, please keep in mind that SafeBox has not undergone a formal external audit by an independent security firm. If you store high-stakes data, review the source code yourself and always keep encrypted backups of your vaults.

### Screenshots

**Start Screen & Vault Selection**

![SafeBox Start Screen](screenshots/start.png)

**Create New Vault**

![SafeBox Create Vault](screenshots/create.png)

**Main Window (Light Mode) with Local Browser**

![SafeBox Main Window](screenshots/main.png)

**Thumbnail View with In-RAM Image Preview (Dark Mode)**

![SafeBox Thumbnail View in Dark Mode](screenshots/dark%20and%20preview.png)

**Gallery View with Filmstrip & Sort Menu (Dark Mode)**

![SafeBox Gallery View](screenshots/gallery.png)

**List / Tree View & Auto-Lock Settings (Dark Mode)**

![SafeBox Tree View and Auto-Lock](screenshots/autolock.png)

**In-RAM PDF Preview**

![SafeBox PDF Preview](screenshots/document.png)

**In-RAM Video Preview**

![SafeBox Video Preview](screenshots/video.png)

**Encrypting Files (Progress with Throughput & ETA)**

![SafeBox Encryption Progress](screenshots/import.png)

**Integrity Check**

![SafeBox Integrity Check](screenshots/integrity_check.png)

### Features Overview

SafeBox combines strong per-file encryption with a familiar desktop file explorer interface – designed for portable use on USB sticks, external drives, and local storage.

**Encryption and Security**
- **Per-file encryption (AES-256-XTS + HMAC-SHA256, V1 Chunked Encrypt-then-MAC)**: Every file (`.sbf`, `SBXF\x01\x00\x00\x00`) and the vault index (`index.sbm`, `SBXI\x01\x00\x00\x00`) use a single unified container format (`CONTAINER_FORMAT_VERSION = 1`), encrypted in **1 MiB chunks** with a unique 512-bit key and protected per chunk with HMAC-SHA256 (*Encrypt-then-MAC*, bound to header hash, chunk index, `is_final` flag, and length). Full-duplex streaming with `4 MiB` file buffering saturates source and destination drives simultaneously (even for single large files).
- **Modern key derivation (KDF)**: Choose between **Argon2id** (default, memory-hard against GPU/ASIC attacks) and **PBKDF2-HMAC-SHA256** (600,000 iterations) to protect the password.
- **Cryptographic key binding (HKDF-SHA256)**: File and index keys are derived independently and cryptographically bound to both vault ID and blob ID to prevent file-swapping attacks.
- **Authenticated metadata & hidden filenames**: Vault configuration (`vault.sbx`) is authenticated via *Associated Data (AAD)*, while all filenames and folders live exclusively inside the encrypted index (`index.sbm`) – zero plaintext names are visible on disk.
- **Password policy & master key rotation**: Minimum 12 characters with character diversity for new vaults and password changes. Optionally rotate the master secret to stream-re-encrypt every file in the vault, complete with a progress dialog with ETA and full rollback if cancelled.
- **Auto-lock & memory hygiene**: Configurable inactivity auto-lock (paused during encryption, export, deletion, integrity check, and key-rotation jobs) plus immediate locking on Windows screen lock or sleep. Key material is wiped with zeros in RAM when locking or closing.
- **Brute-force backoff**: Exponential cooldown after repeated incorrect password attempts with a countdown shown on the unlock button.
- **Built-in integrity check**: `Settings -> Run integrity check` verifies all HMAC-SHA256 tags in the background (with ETA), flags corrupted or missing files, and offers cleanup of orphaned files in `data/`.

**File Management and Usability**
- **Multi-vault & login screen**: Manage any number of vaults. A default vault (`MyVault`) next to the executable or at the drive root is automatically discovered and preselected at startup. Saved entries can be removed from `vaults.json` via a trash icon directly inside the dropdown (files on disk remain untouched), and a Caps Lock indicator warns when Caps Lock is active. History can also be cleared via `File -> Clear recent vaults list`.
- **Four switchable views**:
  - *Folder view (Icons)* for classic browsing.
  - *Combined list/tree view* with lazy expansion, clickable column sorting (name, type, numeric size, modification date), and resizable, movable, persisted column widths.
  - *Thumbnail view* with asynchronous in-RAM thumbnails (including fast JPEG DCT draft downscaling for large photo folders).
  - *Gallery view* with a large preview stage and horizontal filmstrip (keyboard arrow navigation).
- **Consistent sorting**: Sort by `Name`, `Type`, `Size`, or `Date` (ascending/descending) via `View -> Sort by`, the toolbar sort button, or clickable tree column headers – synchronized and persisted.
- **Fullscreen preview (`F11` / `Esc`)**: Available directly from the preview pane in all four view modes.
- **Customizable layout**: Title bar, preview pane, status bar, and *My Computer* can each be toggled under `View`. All window and dialog titles follow the uniform `SafeBox: …` format.
- **Collapsible "My Computer" browser**: Local drive/file explorer with quick shortcuts (Desktop, Documents, Downloads), drag and drop straight into the vault, an import button, and resizable columns.
- **Clipboard, navigation & search**: Full file operations (`Ctrl+C`, `Ctrl+X`, `Ctrl+V`, `F2`, `Del`), Back/Forward/Up navigation (including mouse Back/Forward buttons), clickable breadcrumb path bar (`Path: /…`), and instant search (`Ctrl+F`) scoped to the current folder and subfolders with path tooltips and expandable matching folders in tree view.
- **Safe conflict handling on insert**: On name collisions, SafeBox asks whether to **Overwrite** (atomic *Copy-on-Write* with a fresh `blob_id`), **Merge** (for folders, preserving unrelated files), **Rename** (automatic chain numbering and validated name), **Skip**, or **Cancel** – optionally applied to all remaining conflicts.
- **Background deletion & optional zero-overwrite**: SSD-friendly batch deletion updates the index **once** per normal delete instead of once per file. An opt-in checkbox (*"Overwrite freed space with zeros"*, off by default) enables zero-byte overwriting with `fsync`.
- **Folder properties & lazy status bar**: *Properties* shows recursive item counts (files, subfolders, total), storage used (formatted and exact bytes), and timestamps. The bottom status bar displays the same summary and is computed only while visible.
- **Animated operation dialogs with ETA**: Encrypt/import, decrypt/export (with per-file folder progress), delete, integrity check, and master key rotation share a Windows Vista/7-style gradient header banner with custom per-operation animations alongside percentage, **files/s**, **MB/s**, **remaining items**, and conservative **ETA**.

**In-RAM Preview and External Open**
- **Direct in-memory preview** (no temporary plaintext files on disk):
  - *Images*: JPG, PNG, WEBP, BMP, ICO, TIFF, and animated GIFs.
  - *Text & code*: TXT, MD, Python, JS/TS, C/C++, HTML/CSS, XML, YAML, INI, SQL, logs, etc. – including pretty-printed **JSON**, word wrap toggle, and **CSV/TSV table view**.
  - *PDF documents*: Multi-page rendering directly from RAM (`pypdfium2`) with page navigation and zoom.
  - *Video & audio*: Playback via `QtMultimedia` / `QBuffer` (MP4, AVI, MKV, MOV, WEBM, MP3, WAV, FLAC, OGG, M4A, etc.) with optional muted auto-play.
- **Zoom with `Ctrl + Mouse Wheel`** in all four file views (Icons, Tree/List, Thumbnails, Gallery filmstrip – 6 levels each with true element scaling) as well as in image, PDF, and text previews.
- **RAM protection limits**: Clear notice in megabytes when a file exceeds the in-RAM limit (text: 10 MB, image: 100 MB, PDF: 150 MB, video/audio: 512 MB).
- **Protected external open**: Double-clicking decrypts a file into a private temporary session folder with randomized filenames, restrictive Windows ACLs (current user & SYSTEM only), and *Mark-of-the-Web* tagging, then launches it in the default app. Temp files are overwritten with zeros (`fsync`) and deleted on lock, logout, exit, and startup recovery. Executable and active-content extensions (`.exe`, `.bat`, `.ps1`, `.vbs`, `.lnk`, `.svg`, `.html`, etc.) are blocked.

**Themes, Languages & Portability**
- **Light and Dark themes** with high-contrast Qt palettes independent of the Windows color scheme.
- **Multilingual UI (23 built-in languages)**: English (default) and German plus 21 additional languages built directly into the application – switchable via the compact language selector at the bottom left of the login screen or under `Settings -> Language`. Arbitrary drop-in locale files placed in `locales/` are ignored for security; all bundled locale files are verified by SHA-256 manifest in frozen builds.
  - *Supported languages:* Bosnian (`bs`), Chinese (Simplified, `zh-cn`), Chinese (Traditional, `zh-tw`), Croatian (`hr`), Czech (`cs`), Danish (`da`), English (Default, `en`), French (`fr`), German (`de`), Hungarian (`hu`), Italian (`it`), Japanese (`ja`), Korean (`ko`), Polish (`pl`), Portuguese (Brazil, `pt-br`), Portuguese (Portugal, `pt-pt`), Romanian (`ro`), Russian (`ru`), Serbian (`sr`), Slovak (`sk`), Spanish (`es`), Swedish (`sv`), Turkish (`tr`).
  - *Translation note:* Except for **English** and **German**, all other languages were machine-translated and may contain minor inaccuracies.
- **True portability**: Settings (`settings.json`) and vault history (`vaults.json`) are stored next to the app; on read-only media, SafeBox falls back to RAM without leaving host traces.

### Setup and Running from Source

Requires Python 3.11 or newer on Windows.

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Run the application
python src/main.py
```

### Running Tests

```powershell
pytest -v tests/
```

### Building the Portable Windows Executable

You can package a standalone Windows build with `py2exe` that runs from a USB stick without Python installed on the target machine:

```powershell
.\venv\Scripts\python.exe setup.py py2exe
```

The standalone bundle is created in `dist/` containing `SafeBox.exe`, the required Qt6, FFmpeg, and PDFium libraries, and the localization files.

> **Windows SmartScreen Note:** The prebuilt release binaries (`SafeBox.exe`) are not signed with a commercial code-signing certificate. On first launch after downloading from GitHub, Windows Defender SmartScreen will likely show a warning (*"Windows protected your PC"*). You can click **More info → Run anyway** to launch it, or build `SafeBox.exe` directly from source as shown above.

### Project Structure

See [ARCHITECTURE.md](ARCHITECTURE.md) for a file-by-file technical overview.

### License & Project

Copyright © 2026 Alexander Mülders  
GitHub: <https://github.com/devmni/SafeBox>

This project is licensed under the [BSD 3-Clause License](LICENSE).
