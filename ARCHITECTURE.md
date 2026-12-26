# SafeBox Quelldatei-Dokumentation (v1.0.2)

Übersicht über alle Quelldateien des Projekts, ihren Zweck und die wichtigsten Klassen und Funktionen.

---

## Projekt-Root

### `pyproject.toml`
Projekt-Metadaten (`safebox`, Version `1.0.2`, Lizenz `BSD-3-Clause`, Python `>=3.11`) und `pytest`-Konfiguration (`pythonpath = ["src"]`, `testpaths = ["tests"]`).

### `requirements.txt`
Liste aller Python-Abhängigkeiten (`cryptography`, `argon2-cffi`, `PySide6-Essentials`, `PySide6-Addons`, `pypdfium2`, `Pillow`, `py2exe`, `setuptools`, `pytest`).

### `setup.py`
Build-Skript für `py2exe`.
- `_collect_data_files()`: Sammelt MSVC-Runtime-DLLs und `LICENSE` (Root), Qt6-/FFmpeg-/Shiboken-DLLs (`bin/`), Qt6-Plugins (`plugins/platforms`, `styles`, `imageformats`, `iconengines`, `multimedia`), `pypdfium2`, `pypdfium2_cfg` und `pypdfium2_raw` (`modules/`), alle JSON-Sprachdateien (`locales/`) sowie `assets/safebox.ico` (`assets/`).
- `_write_frozen_manifest()` / `_reset_frozen_manifest()`: Berechnet SHA-256-Prüfsummen aller externen Laufzeitdateien und bettet sie während des Builds vorübergehend in `src/safebox/_frozen_manifest.py` (und damit in `lib/library.zip`) ein.
- `build_exe()`: Erzeugt das eigenständige Windows-Bundle unter `dist/SafeBox.exe` inklusive Anwendungsicon, Versionsinformationen und `qt.conf` (mit automatischer Wiederholung bei kurzzeitigen Windows-Dateisperren). Entfernt ungenutztes `PIL._avif.pyd`.

### `assets/`
- `safebox.ico` und `icon.png`: Externes Programm-, Fenster- und EXE-Icon (wird von `get_app_icon()` geladen und von `setup.py` eingebunden).

---

## Einstiegspunkt (`src/main.py`)

### `src/main.py`
Einstiegspunkt der Anwendung.
- `_NullStream`: Leitet `stdout`/`stderr` im `py2exe`-GUI-Build ins Leere um, damit keine Logdateien in `%APPDATA%` entstehen.
- `_safe_excepthook()` / `_safe_thread_excepthook()`: Verhindern das Schreiben unbehandelter Tracebacks in Logdateien.
- `_verify_frozen_external_assets()`: Prüft beim Start der `.exe` alle externen Dateien in `bin/`, `plugins/`, `modules/`, `locales/`, `assets/` und im Root per SHA-256 gegen `FROZEN_FILE_HASHES` und lehnt unerwartete fremde DLLs sowie `.py`/`.pyc`/`.pyd`-Dateien ab.
- `_configure_frozen_runtime()`: Richtet im `py2exe`-Build die Pfade für Qt-Plugins (`QT_PLUGIN_PATH`), `modules/` (per `append`, damit `lib/library.zip` Vorrang hat) und native DLLs (`os.add_dll_directory()` + `PATH`) ein, bevor PySide6 geladen wird.
- `_set_windows_app_id()`: Setzt die Windows-AppUserModelID für die Taskleiste.
- `_run_frozen_self_test()`: Optionaler Headless-Selbsttest (`SAFEBOX_ENABLE_SELF_TEST=1` + `--self-test`) zum Prüfen der kompilierten `.exe` (AES-256-XTS, Argon2id, Integritätsprüfung, Temp-Bereinigung, PDFium, Pillow, Light/Dark-Theme, i18n, QtMultimedia).
- `main()`: Bereinigt verwaiste Temp-Ordner aus früheren Sitzungen, lädt `AppSettings`, setzt Sprache und Theme und steuert die `while True`-Schleife zwischen `LoginDialog` und `MainWindow` inkl. `finally`-Block (`active_vault.lock()` und `temp_session.cleanup()`).

---

## Paket `src/safebox/`

### `src/safebox/__init__.py`
Paket-Initialisierung; exportiert `APP_NAME`, `APP_VERSION` und `__version__`.

### `src/safebox/constants.py`
Zentrale Konstanten für Dateinamen (`vault.sbx`, `index.sbm`, `data/`, `vaults.json`, `MyVault`), Binär-Header (`SBXF`, `SBXI`), Schlüssel- und Sektorgrößen (512-Bit AES-256-XTS, 256-Bit HMAC-SHA256, 32-Byte-Master-Secret, 64 KiB Sektoren, max. 1 MiB), KDF-Standardwerte und Sicherheitsgrenzen (Argon2id und PBKDF2-HMAC-SHA256), Passwortrichtlinie (mind. 12 Zeichen, mind. 4 verschiedene), Auto-Lock-Standard (10 Min.), Allowlist (`SAFE_EXTERNAL_OPEN_EXTENSIONS`) und Blocklist (`DANGEROUS_EXTERNAL_EXTENSIONS`) für `os.startfile()`, RAM-Vorschaulimits sowie unterstützte Dateiendungen für Bilder, Text/Code, PDFs, Videos und Audio.

### `src/safebox/_frozen_manifest.py`
Im Quellcode-Repository leer (`FROZEN_FILE_HASHES = {}`). Wird während des `py2exe`-Builds temporär von `setup.py` mit SHA-256-Hashes der externen Laufzeitdateien befüllt.

### `src/safebox/i18n.py` und `src/safebox/locales/` (23 Sprachdateien)
JSON-basierte Mehrsprachigkeit für 23 fest eingebaute Sprachen (`en`, `de`, `bs`, `cs`, `da`, `es`, `fr`, `hr`, `hu`, `it`, `ja`, `ko`, `pl`, `pt-br`, `pt-pt`, `ro`, `ru`, `sk`, `sr`, `sv`, `tr`, `zh-cn`, `zh-tw`).
- `SUPPORTED_LANGUAGES`: Feste Allowlist erlaubter Sprachcodes (fremde Drop-in-Dateien in `locales/` werden ignoriert).
- `get_supported_languages()`, `set_language()`, `get_language()`, `tr()`: Lädt die gewählte JSON-Datei aus `src/safebox/locales/` (bzw. `dist/locales/` im Frozen-Build) mit Symlink-/Junction-Prüfung und 512-KiB-Limit; `tr()` ersetzt Platzhalter sicher per Regex statt `str.format()`.
- `ask_yes_no()`: Erzeugt einen PlainText-Bestätigungsdialog (`QMessageBox`) mit übersetzten Schaltflächen. Einzige Stelle außerhalb von `ui/`, die PySide6 importiert.

---

## Kryptografie (`src/safebox/crypto/`)

Enthält **keinen Qt-Code** und öffnet keine Fenster.

### `src/safebox/crypto/__init__.py`
Re-Export der öffentlichen Krypto-Funktionen und Ausnahmeklassen (`CryptoError`, `InvalidFormatError`, `IntegrityError`, `InvalidPasswordError`, `OperationCancelledError`, `PreviewLimitError`).

### `src/safebox/crypto/secure_mem.py`
Speicherhygiene für Schlüsselmaterial im RAM.
- `zero_bytearray()`: Überschreibt veränderbare `bytearray`-Puffer in-place über `ctypes.memset` mit Nullbytes.
- `SecureBuffer`: Context-Manager für sensitive Schlüsselbytes, der den Puffer mit einem `memoryview` pinnt, nach Möglichkeit per `VirtualLock`/`mlock` im RAM sperrt und beim Schließen (`close()`, `__exit__()`, `__del__()`) sicher nullt.

### `src/safebox/crypto/kdf.py`
Schlüsselableitung aus Passwörtern und HKDF-Expansion.
- `KDFParams`: Serialisierbare KDF-Konfiguration für Argon2id (`time_cost`, `memory_cost`, `parallelism`) und PBKDF2-HMAC-SHA256 (`iterations`) mit strikter Grenzenprüfung via `validate_kdf_params()`.
- `_argon2id_raw_into_bytearray()`: Ruft `argon2`-CFFI (`lib.argon2_hash`) direkt über einen löschbaren `bytearray`-Puffer auf.
- `derive_kek_secure()` / `derive_kek()`: Leiten aus Passwort und Salt das KEK-Paar (`kek_xts` 64 Bytes, `kek_mac` 32 Bytes) ab (`info=b"safebox-kek-v1"`).
- `derive_subkeys_secure()` / `derive_subkeys()`: Leiten per HKDF-SHA256 mit eigenem Salt und Verwendungszweck (`purpose`) unabhängige 512-Bit-XTS- und 256-Bit-HMAC-Schlüssel ab.

### `src/safebox/crypto/xts.py`
Chunk-basierte AES-256-XTS-Verschlüsselung mit einheitlichem V1 Chunked Encrypt-then-MAC-Format (`HMAC-SHA256`, `SBXF\x01\x00\x00\x00` / `SBXI\x01\x00\x00\x00`, `CONTAINER_FORMAT_VERSION = 1`, `1-MiB`-Chunks und Full-Duplex-Streaming).
- `xts_encrypt_sector()` / `xts_decrypt_sector()`: Einzel-Sektor-Operationen mit 512-Bit-Schlüssel und 128-Bit-Tweak.
- `wrap_master_secret()` / `unwrap_master_secret_secure()` / `unwrap_master_secret()`: Verschlüsselt und authentifiziert den 32-Byte-Tresor-Hauptschlüssel für `vault.sbx` (`SBXK`, optional mit AAD-Domäne `SBXAADv1`; nutzt `update_into()` gegen unnötige `bytes`-Kopien).
- `encrypt_stream()` / `decrypt_stream()`: Single-Pass-Streaming-Ver-/Entschlüsselung in Chunks (Standard `1 MiB`). Dateien kleiner als 16 Bytes (inkl. 0-Byte-Dateien) werden zufällig auf 16 Bytes aufgefüllt. `decrypt_stream()` prüft jeden Chunk per HMAC-SHA256 vor der Entschlüsselung und ohne `seek()` (TOCTOU-frei).
- `reencrypt_file_stream()`: Atomare O(1)-RAM-Streaming-Neuverschlüsselung einer `.sbf`-Datei mit neuem Salt, Tweak und optional neuem Master-Secret (inkl. Sektor-Resizing).
- `encrypt_bytes()` / `decrypt_bytes()`: In-RAM-Varianten für Index und kleine Nutzdaten.
- `encrypt_file_from_path()`: Atomares Streaming-Verschlüsseln einer Host-Datei in eine `.sbf`-Datei (erkennt während des Lesens wachsende Dateien).
- `decrypt_file_to_bytes()`: Entschlüsselt eine `.sbf`-Datei direkt in den Arbeitsspeicher ohne temporäre Dateien.
- `verify_file_integrity()`: Streaming-Integritätsprüfung einer `.sbf`-Datei (Header, Dateilänge, HMAC-SHA256) ohne RAM-Vollkopie und ohne Schreibzugriffe.

---

## Tresor-Verwaltung (`src/safebox/vault/`)

Enthält **keinen Qt-Code** und öffnet keine Fenster. Kommunikation mit der UI erfolgt ausschließlich über Rückgabewerte, Exceptions (`VaultError`, `CryptoError`) und optionale Callbacks (`progress_cb`, `file_cb`, `item_cb`, `cancel_check`).

### `src/safebox/vault/__init__.py`
Re-Export der Tresor-, Discovery-, Einstellungs- und Temp-Session-Klassen.

### `src/safebox/vault/models.py`
Datenmodelle:
- `ROOT_ENTRY_ID = "root"`
- `VaultEntry`: Eintrag im verschlüsselten Index (ID, Eltern-ID, Name, Ordner-Flag, Größe, Zeitstempel, `blob_id`).
- `VaultInfo`: Nicht-sensitive Metadaten aus `vault.sbx` für die Tresor-Auswahl vor dem Entsperren.
- `VaultStats`: Datei-/Ordneranzahl, geschützte Datenmenge und Laufwerksbelegung.
- `SubtreeStats`: Rekursive Datei-/Ordneranzahl und Byte-Summe für einen Ordner oder eine Mehrfachauswahl.
- `IntegrityIssue` / `IntegrityReport`: Ergebnisstruktur der Tresor-Integritätsprüfung.

### `src/safebox/vault/discovery.py`
Multi-Vault-Erkennung, Pfadsicherheit und Verlaufsliste.
- `get_app_base_dir()` / `get_drive_root()` / `get_default_new_vault_path()`: Ermittelt Anwendungsordner, Laufwerks-Root und Standardpfad für neue Tresore (auf `C:\` oder POSIX: Benutzer-Dokumenteordner).
- `is_safe_local_path()`: Blockiert UNC-/SMB-Netzwerkpfade (`\\server\share`) und laufwerksrelative Pfade.
- `is_valid_vault_dir()` / `read_vault_info()`: Validieren Tresor-Ordner und lesen `vault.sbx` mit Größenlimit, Reparse-Point-Prüfung und bereinigten Anzeigetexten.
- `VaultRegistry`: Speichert bekannte Tresor-Pfade portabel in `vaults.json` neben der Anwendung (auf demselben Laufwerk relativ; bei Schreibschutz im RAM ohne Host-Spuren). Prüft relative Zwischenordner auf Symlinks/Junctions vor `.resolve()`.
- `discover_vaults()`: Sucht priorisiert nach `MyVault` parallel zur `.exe`, nach `MyVault` im Laufwerks-Root, nach weiteren Tresoren in beiden Verzeichnissen sowie nach gespeicherten Tresoren aus `VaultRegistry`.

### `src/safebox/vault/settings.py`
- `AppSettings`: Speichert leichte UI-Einstellungen (`theme`, `view_mode`, `computer_collapsed`, `computer_visible`, `preview_visible`, `title_bar_visible`, `status_bar_visible`, `video_autoplay`, `language`, `auto_lock_minutes`, `tree_column_widths`, `computer_column_widths`, `sort_by`, `sort_order`) atomar und portabel in `settings.json` neben der Anwendung (mit In-RAM-Fallback bei Schreibschutz).

### `src/safebox/vault/temp_session.py`
Sichere Verwaltung temporärer Dateien für das Öffnen per Doppelklick im Standardprogramm.
- `TempSessionManager`: Erstellt erst bei Bedarf einen privaten Sitzungsordner (`safebox_open_*`) mit restriktiver Windows-NTFS-DACL (nur aktueller Benutzer + `SYSTEM`; POSIX `0o700`) und exklusivem PID-Lockfile (`.session.lock`), entschlüsselt Dateien unter opaken Zufallsnamen (`sbx_<16-hex>.<ext>`) mit Mark-of-the-Web (`ZoneId=3`) für `os.startfile(...)` und überschreibt alle temporären Dateien beim Sperren, Abmelden, Schließen und per `atexit` TOCTOU-sicher mit Nullbytes + `fsync`, bevor sie gelöscht werden.
- `cleanup_stale_sessions()`: Entfernt beim Programmstart liegengebliebene `safebox_open_*`-Ordner toter Prozesse ohne Symlinks oder NTFS-Junctions zu folgen.

### `src/safebox/vault/manager.py`
Thread-sichere Kernlogik des verschlüsselten Tresors (`VaultManager`, geschützt durch `threading.RLock()`).
- **Lebenszyklus:** `create_vault()`, `open_vault()`, `lock()`, `change_password()`, `_rotate_master_key_locked()` (optionale Rotation des 256-Bit-Master-Secrets mit Streaming-Neuverschlüsselung aller Blobs und atomarem Rollback).
- **Domain-Binding v3:** Bindet Datei-Subkeys an `safebox-file-v2:<vault_id>:<blob_id>` und den Index-Subkey an `safebox-index-v2:<vault_id>` (mit Rückwärtskompatibilität für Legacy-Tresore über `blob_binding`).
- **Abfragen & Suche:** `get_entry()`, `get_ancestor_chain()`, `get_virtual_path()`, `has_children()`, `list_children()`, `list_all_folders()`, `search()`, `get_subtree_stats()`, `get_multi_stats()`, `find_child_by_name()`, `list_child_names_lower()`, `find_unique_name()`, `get_stats()`.
- **Import, Export & RAM-Vorschau:** `create_folder()`, `import_file()` (Copy-on-Write bei Überschreiben), `import_bytes()`, `import_folder()` (`os.walk(..., followlinks=False)`, Merge, Konfliktentscheidungen, atomares Index-Speichern in `finally`), `decrypt_to_ram()`, `export_entry_to_path()`, `export_entry()`. Datei-Streaming läuft ohne gehaltenes `_lock`.
- **Datei-/Ordnerverwaltung:** `rename_entry()`, `move_entry()` (inkl. sicherem Ordner-Merge), `copy_entry()` (O(1)-RAM-Streaming-Neuverschlüsselung mit neuem Salt/Tweak/Blob-ID), `delete_entry()`, `delete_entries()` (SSD-freundlich: ohne `secure_wipe` genau **ein** atomarer Index-Schreibvorgang; mit `secure_wipe` in Batches à ≤ 25 Einträge / ~16 MiB).
- **Wartung:** `verify_integrity()`, `cleanup_orphaned_blobs()`.
- **Validierung & Persistenz:** `_sanitize_entry_name()`, `_sanitize_vault_name()`, `_validate_blob_id()`, `_validate_new_password()`, `_config_aad()`, `_write_config_atomic()`, `_save_index_atomic()` (mit `generation`-Zähler), `_load_index()` (inkl. Zyklenerkennung und 64-MiB-Limit).

---

## Benutzeroberfläche (`src/safebox/ui/`)

### `src/safebox/ui/__init__.py`
Paket-Initialisierung der PySide6-Oberfläche.

### `src/safebox/ui/icons.py`
38 eingebettete Inline-SVG-Strings im Dict `_SVGS` (Schloss, Ordner, Dateitypen, Toolbar-Symbole, Galerie, Baumansicht, Dark/Light, Integritätsschild, Vollbild usw.). Rendert Icons über `QSvgRenderer` + `@lru_cache` (`render_svg_pixmap()`, `get_icon()`, `get_entry_icon()`). `get_app_icon()` lädt das externe Anwendungsicon aus `assets/safebox.ico` bzw. `assets/icon.png` (Fallback: SVG `"app_lock"`).

### `src/safebox/ui/styles.py`
Hell- und Dunkel-Design (`apply_theme`, `apply_light_theme`, `apply_dark_theme`, `LIGHT_STYLESHEET`, `DARK_STYLESHEET`). Setzt explizit `Qt.ColorScheme` und eine vollständige `QPalette`, damit Kontraste unabhängig vom Windows-Farbschema korrekt bleiben.

### `src/safebox/ui/dialogs.py`
Wiederverwendbare PlainText-sichere Dialoge:
- `DeleteConfirmDialog`: Löschbestätigung mit optionaler Zero-Wipe-Checkbox (standardmäßig **AUS**).
- `ConflictInfo` / `ConflictDialog`: Konfliktdialog (*Überschreiben/Zusammenführen*, *Umbenennen* mit Live-Validierung, *Überspringen*, *Abbrechen*, *Für alle übernehmen*).
- `EntryPropertiesDialog`: Zeigt rekursive Elementanzahl, Dateigröße und Zeitstempel für Dateien und Ordner.

### `src/safebox/ui/progress.py`
Fortschritts-Tracking und prozedurale Animationen (ohne externe GIF-/Videodateien):
- `format_eta()` / `ProgressEtaTracker`: Berechnet Dateien/s, MB/s und konservative Restzeit über `time.monotonic()` mit Warmup, Drosselung (Throttle) und EMA-Glättung.
- `OperationBannerWidget`: Zeichnet die 5 Vista/7-inspirierten Header-Animationen (`encrypt`, `export`, `integrity`, `delete`, `rotate`) prozedural per `QPainter` und `QTimer` (33 ms ≈ 30 FPS).
- `OperationProgressDialog`: Modaler Fortschrittsdialog mit `OperationBannerWidget`, PlainText-Statusfeld, Fortschrittsbalken und sicherer Abbruch-Logik.

### `src/safebox/ui/login_dialog.py`
Anmelde- und Tresor-Dialoge:
- `_CapsLockWatcher`, `_VaultComboDelegate`, `_VaultPopupClickFilter`, `_BrandHeader`: Caps-Lock-Warnicon, Mülleimer-Schaltfläche im Dropdown zum Entfernen aus `vaults.json` und Kopfbanner.
- `CreateVaultDialog`: Anlegen neuer Tresore mit KDF-Auswahl und Passwortstärke-Anzeige.
- `_ChangePasswordWorker` / `ChangePasswordDialog`: Passwortwechsel mit optionaler Master-Key-Rotation im Hintergrund-Thread sowie Rate-Limiting nach Fehlversuchen.
- `LoginDialog`: Auto-Discovery-Auswahl, Öffnen bestehender Tresor-Ordner, Passworteingabe mit Rate-Limiting und direkter Sprachumschaltung.

### `src/safebox/ui/preview_panel.py`
Rechtes Vorschaufenster (und Galerie-Hauptbühne) mit reiner In-RAM-Entschlüsselung (`PreviewPanel`). Kennt `VaultManager` nicht direkt, sondern erhält `decrypt_fn`- und `export_callback`-Callbacks von `MainWindow`.
- Bilder (JPG, PNG, WEBP, animierte GIFs via `QMovie`), Text/Code/JSON (inkl. `RecursionError`-Schutz)/CSV-Tabellen, PDFs (`pypdfium2` direkt aus `bytes`) sowie Video/Audio (`QMediaPlayer` + `QBuffer` mit opaker `safebox.<ext>`-URL).
- Videos starten beim Auswählen optional automatisch stumm (Standardlautstärke 0, umschaltbar über *Ansicht → Videos automatisch abspielen*).
- Schutz gegen Decompression-Bombs (`Image.MAX_IMAGE_PIXELS`, `QImageReader.setAllocationLimit`, GIF-Frame-Limit, CSV-Zeilen-/Spaltenlimit).
- `eventFilter()`: Ermöglicht Zoomen per `Strg + Mausrad` in der Bild-, PDF- und Textvorschau.
- `_release_resources()`: Stoppt laufende Medien, überschreibt genutzte `QByteArray`-Puffer im RAM mit Nullen, schließt PDF-Dokumente und leert `QPixmapCache`.

### `src/safebox/ui/computer_panel.py`
Einklappbarer unterer Bereich „Mein Computer“ (`ComputerPanel`) mit zwei `QFileSystemModel`-Instanzen (lokaler Ordnerbaum und Dateiliste), Schnellzugriffen (Desktop, Dokumente, Downloads), Drag-Only-Quelle, persistierten Spaltenbreiten und `import_requested`-Signal an `MainWindow`.

### `src/safebox/ui/main_window.py`
Zentraler Koordinator (`MainWindow`) mit Menüleiste, Header-Balken (`_HeaderBannerWidget`), klickbarer Breadcrumb-Pfadleiste (`_BreadcrumbBar`), Toolbar, Suchfeld, Statusleiste und:
- Vier Darstellungsmodi: Ordneransicht (`VaultIconListWidget`), kombinierte sortierbare Lazy-Listen-/Baumansicht (`VaultTreeListWidget` mit `_VaultTreeWidgetItem`), Miniaturansicht und Galerieansicht (Filmstreifen). Alle vier Ansichten unterstützen Zoomen per `Strg + Mausrad` (6 Stufen mit echter Icon-/Thumbnail-/Zeilenhöhen-Skalierung). Dieselbe einzelne `PreviewPanel`-Instanz wird per `_place_preview_panel()` zwischen Seitenleiste und Galerie-Bühne umgehängt. Der Vollbildmodus (`F11`/`Esc`) ist in allen Ansichten verfügbar.
- Hintergrund-Threads (`QThread`): `_ThumbnailWorker` (JPEG-Draft-Downscaling + LRU-Cache), `_ImportWorker`, `_ExportWorker`, `_IntegrityWorker`, `_DeleteWorker`. Konfliktdialoge laufen bewusst **vor** dem Start von Workern auf dem GUI-Thread (Deadlock-Schutz). Beim Schließen werden hängende Worker sicher in `_DETACHED_WORKERS` abgekoppelt.
- Synchron auf dem GUI-Thread laufen aktuell noch Einzeldatei-Vorschau (`decrypt_to_ram`), Kopieren (`copy_entry`) und Verschieben (`move_entry`).
- `_IntegrityReportDialog`: Zeigt Prüfergebnisse und erlaubt das Bereinigen verwaister Blobs in `data/`.
- Auto-Lock-Idle-Timer (pausiert während laufender Worker), Windows-Session-Lock-/Standby-Erkennung (`nativeEvent()`), Maus-Vor-/Zurücktasten, Dark Mode, Sortierung, Video-Autoplay, Sprachumschaltung und Löschen der Zugriffsliste.

---

## Tests (`tests/`)

93 Testmethoden in 20 Klassen:

### `tests/test_crypto.py`
14 Tests in 3 Klassen: `SecureBuffer`, Argon2id, PBKDF2-HMAC-SHA256, HKDF-Domain-Separation, AES-256-XTS (inkl. Randgrößen), Manipulationsschutz, Key-Wrapping und Streaming-Ver-/Entschlüsselung.

### `tests/test_vault.py`
9 Tests in 4 Klassen: Tresor-Lebenszyklus, Schutz vor Klartext-Leaks, CRUD/Ordnerbaum, Integritätsprüfung, Verwaiste-Dateien-Bereinigung, `TempSessionManager` und Auto-Discovery.

### `tests/test_preview.py`
4 Tests in 2 Klassen: GUI- und In-RAM-Tests für Bild-, Text-, JSON-, CSV-, PDF-, Audio- und Video-Vorschau (ohne Temp-Dateien) sowie `MainWindow`-Integration (Ansichten, Dark Mode, „Mein Computer“).

### `tests/test_security_and_bugs.py`
46 Tests in 5 Klassen: Regressionstests für Krypto-Härtung (Blob-Substitution, AAD-Schutz, KDF-/Header-Grenzen), Eingabevalidierung & Zugriffskontrolle (Path-Traversal, UNC, sichere i18n-Formatierung, Blockieren ausführbarer Dateien), UI-Bugfixes, Audit-Fixes und UI-Overhaul-Funktionen.

### `tests/test_v102_features.py`
20 Tests in 6 Klassen: Versionsprüfung (`1.0.2`), `ProgressEtaTracker` & `format_eta()`, Batch-Delete & Secure-Wipe, skalierbare Spaltenbreiten, Ordnereigenschaften & Lazy-Statusleiste, Konfliktlösung sowie Fortschrittsanzeige bei Master-Key-Rotation.
