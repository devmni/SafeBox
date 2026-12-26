"""Security hardening and UI bug-fix regression tests for SafeBox."""

from __future__ import annotations

import json
import os
import struct
from pathlib import Path

import pytest
from PySide6.QtCore import QMimeData, QPointF, Qt
from PySide6.QtGui import QDropEvent
from PySide6.QtWidgets import QApplication

from safebox.constants import FILE_MAGIC, INDEX_MAGIC, KDF_ARGON2ID, KDF_PBKDF2, VAULT_CONFIG_FILE, VAULT_DATA_DIR, VAULT_INDEX_FILE
from safebox.crypto import (
    IntegrityError,
    InvalidFormatError,
    InvalidPasswordError,
    KDFParams,
    decrypt_bytes,
    derive_kek,
    encrypt_bytes,
    validate_kdf_params,
)
from safebox.crypto.xts import HEADER_STRUCT
from safebox.i18n import tr
from safebox.ui.main_window import SAFEBOX_ENTRY_MIME, MainWindow
from safebox.ui.preview_panel import PreviewPanel
from safebox.vault import AppSettings, TempSessionManager, VaultError, VaultManager, VaultRegistry
from safebox.vault.manager import _sanitize_entry_name
from safebox.vault.models import ROOT_ENTRY_ID

FAST_KDF = KDFParams(algorithm=KDF_ARGON2ID, time_cost=2, memory_cost=19456, parallelism=1)


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


class TestCryptographyHardening:
    def test_blob_substitution_swap_attack_is_detected(self, tmp_path: Path) -> None:
        vault_dir = tmp_path / "SwapVault"
        vm = VaultManager.create_vault(vault_dir, "StrongMasterPass!1", kdf_params=FAST_KDF)
        e1 = vm.import_bytes(b"Contract A content 1234", "contract_a.txt")
        e2 = vm.import_bytes(b"Contract B content 5678", "contract_b.txt")
        assert e1.blob_id and e2.blob_id

        # Swap the two encrypted blobs on disk (same size!)
        p1 = next((vault_dir / VAULT_DATA_DIR).rglob(f"{e1.blob_id}.sbf"))
        p2 = next((vault_dir / VAULT_DATA_DIR).rglob(f"{e2.blob_id}.sbf"))
        b1, b2 = p1.read_bytes(), p2.read_bytes()
        p1.write_bytes(b2)
        p2.write_bytes(b1)

        with pytest.raises(IntegrityError):
            vm.decrypt_to_ram(e1.entry_id)

        report = vm.verify_integrity()
        assert report.is_healthy is False
        assert len(report.issues) == 2
        vm.lock()

    def test_vault_config_aad_detects_metadata_tampering_and_strip_attempt(self, tmp_path: Path) -> None:
        vault_dir = tmp_path / "AadVault"
        vm = VaultManager.create_vault(vault_dir, "StrongMasterPass!1", name="OriginalName", kdf_params=FAST_KDF)
        vm.lock()

        cfg_path = vault_dir / VAULT_CONFIG_FILE
        original_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))

        # Tamper with vault display name
        tampered = dict(original_cfg)
        tampered["name"] = "SpoofedName"
        cfg_path.write_text(json.dumps(tampered), encoding="utf-8")
        with pytest.raises(InvalidPasswordError):
            VaultManager.open_vault(vault_dir, "StrongMasterPass!1")

        # Attempt to strip aad_authenticated flag
        stripped = dict(original_cfg)
        stripped.pop("aad_authenticated", None)
        cfg_path.write_text(json.dumps(stripped), encoding="utf-8")
        with pytest.raises(InvalidPasswordError):
            VaultManager.open_vault(vault_dir, "StrongMasterPass!1")

        # Restoring original succeeds
        cfg_path.write_text(json.dumps(original_cfg), encoding="utf-8")
        vm2 = VaultManager.open_vault(vault_dir, "StrongMasterPass!1")
        assert vm2.name == "OriginalName"
        vm2.lock()

    def test_kdf_bounds_and_sector_size_dos_protection(self) -> None:
        with pytest.raises(ValueError):
            validate_kdf_params(KDFParams(algorithm=KDF_ARGON2ID, memory_cost=99_999_999))
        with pytest.raises(ValueError):
            validate_kdf_params(KDFParams(algorithm=KDF_ARGON2ID, memory_cost=64))
        with pytest.raises(ValueError):
            validate_kdf_params(KDFParams(algorithm=KDF_PBKDF2, iterations=1))
        with pytest.raises(ValueError):
            validate_kdf_params(KDFParams(algorithm=KDF_PBKDF2, iterations=100_000_000))
        with pytest.raises(ValueError):
            derive_kek("StrongMasterPass!1", os.urandom(32), KDFParams(algorithm=KDF_PBKDF2, iterations=5))

        # Forged header with huge sector_size (> 1 MiB) must fail before allocating RAM
        fake_header = HEADER_STRUCT.pack(FILE_MAGIC, 0, 0x1000_0000, 0x1000_0000, os.urandom(32), os.urandom(8))
        with pytest.raises(InvalidFormatError):
            decrypt_bytes(os.urandom(32), fake_header + b"\x00" * 64)

    def test_master_key_rotation_invalidates_old_vault_backup(self, tmp_path: Path) -> None:
        vault_dir = tmp_path / "RotateVault"
        vm = VaultManager.create_vault(vault_dir, "OldStrongPass!123", kdf_params=FAST_KDF)
        e = vm.import_bytes(b"Top secret rotated content", "secret.txt")
        old_blob_id = e.blob_id
        old_cfg_backup = (vault_dir / VAULT_CONFIG_FILE).read_text(encoding="utf-8")

        vm.change_password("OldStrongPass!123", "NewStrongPass!456", rotate_master_key=True)
        assert vm.get_entry(e.entry_id).blob_id != old_blob_id
        vm.lock()

        # New password decrypts rotated data cleanly
        vm_new = VaultManager.open_vault(vault_dir, "NewStrongPass!456")
        assert vm_new.decrypt_to_ram(e.entry_id) == b"Top secret rotated content"
        assert vm_new.verify_integrity().is_healthy is True
        vm_new.lock()

        # Restoring old vault.sbx + old password can NO LONGER decrypt the rotated index/blobs
        (vault_dir / VAULT_CONFIG_FILE).write_text(old_cfg_backup, encoding="utf-8")
        with pytest.raises(IntegrityError):
            VaultManager.open_vault(vault_dir, "OldStrongPass!123")


class TestInputValidationAndAccessControl:
    @pytest.mark.parametrize(
        "bad_name",
        [
            "../evil.txt",
            "..\\evil.txt",
            "C:secret.txt",
            "file.txt:ads",
            "CON",
            "nul.txt",
            "COM1.log",
            "invoice\u202efdp.exe",
            "bad<name>.txt",
            "   ",
            "...",
        ],
    )
    def test_sanitize_entry_name_blocks_hazards(self, bad_name: str) -> None:
        with pytest.raises(VaultError):
            _sanitize_entry_name(bad_name)

    def test_password_policy_rejects_short_or_low_entropy(self, tmp_path: Path) -> None:
        with pytest.raises(VaultError):
            VaultManager.create_vault(tmp_path / "Weak1", "short1!", kdf_params=FAST_KDF)
        with pytest.raises(VaultError):
            VaultManager.create_vault(tmp_path / "Weak2", "aaaaaaaaaaaa", kdf_params=FAST_KDF)

    def test_index_traversal_and_bad_blob_id_rejected_on_load(self, tmp_path: Path) -> None:
        vault_dir = tmp_path / "EvilIndexVault"
        vm = VaultManager.create_vault(vault_dir, "StrongMasterPass!1", kdf_params=FAST_KDF)
        secret_copy = vm._master_secret.to_bytes()
        index_purpose = vm._index_purpose()
        vm.lock()

        # Craft an authenticated index containing a path-traversal filename
        bad_payload = {
            "version": 1,
            "updated_at": 1.0,
            "entries": [
                {"entry_id": ROOT_ENTRY_ID, "parent_id": None, "name": "/", "is_dir": True, "size": 0},
                {
                    "entry_id": "abc",
                    "parent_id": ROOT_ENTRY_ID,
                    "name": "../../escape.bat",
                    "is_dir": False,
                    "size": 4,
                    "blob_id": "0" * 32,
                },
            ],
        }
        (vault_dir / VAULT_INDEX_FILE).write_bytes(
            encrypt_bytes(secret_copy, json.dumps(bad_payload).encode("utf-8"), magic=INDEX_MAGIC, purpose=index_purpose)
        )
        with pytest.raises(InvalidFormatError):
            VaultManager.open_vault(vault_dir, "StrongMasterPass!1")

        # Craft an authenticated index with a traversal blob_id
        bad_payload["entries"][1]["name"] = "harmless.txt"
        bad_payload["entries"][1]["blob_id"] = "../../outside"
        (vault_dir / VAULT_INDEX_FILE).write_bytes(
            encrypt_bytes(secret_copy, json.dumps(bad_payload).encode("utf-8"), magic=INDEX_MAGIC, purpose=index_purpose)
        )
        with pytest.raises(InvalidFormatError):
            VaultManager.open_vault(vault_dir, "StrongMasterPass!1")

    def test_temp_session_uses_opaque_name_and_respects_active_lock(self, tmp_path: Path) -> None:
        vault = VaultManager.create_vault(tmp_path / "TmpVault", "StrongMasterPass!1", kdf_params=FAST_KDF)
        entry = vault.import_bytes(b"Confidential HR data", "Gehaltsliste_2026.txt")

        temp_root = tmp_path / "temp_area"
        temp_root.mkdir()
        session = TempSessionManager(base_temp_dir=temp_root)
        extracted = session.extract_for_external_open(vault, entry.entry_id)

        # Plaintext filename must NOT appear on disk in %TEMP%
        assert "Gehaltsliste" not in extracted.name
        assert extracted.suffix == ".txt"
        assert extracted.read_bytes() == b"Confidential HR data"

        # A second instance running cleanup_stale_sessions must NOT wipe this active session
        removed = TempSessionManager.cleanup_stale_sessions(base_temp_dir=temp_root)
        assert removed == 0
        assert extracted.is_file()

        locked = session.cleanup()
        assert locked == []
        assert not extracted.exists()
        vault.lock()

    def test_i18n_tr_blocks_format_attribute_traversal(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import safebox.i18n as i18n_mod

        monkeypatch.setitem(i18n_mod._translations, "test.evil", "Leak: {err.__class__.__name__} / {ok}")
        rendered = tr("test.evil", err=ValueError("boom"), ok="safe")
        assert "ValueError" not in rendered
        assert "{err.__class__.__name__}" in rendered
        assert "safe" in rendered


class TestUIBugFixesAndHardening:
    def test_tree_view_builds_full_upward_hierarchy_from_deep_subfolder(
        self, qapp: QApplication, tmp_path: Path
    ) -> None:
        vault = VaultManager.create_vault(tmp_path / "TreeVault", "TreeTestMaster!99", kdf_params=FAST_KDF)
        lvl1 = vault.create_folder(ROOT_ENTRY_ID, "Ebene1")
        lvl2 = vault.create_folder(lvl1.entry_id, "Ebene2")
        lvl3 = vault.create_folder(lvl2.entry_id, "Ebene3")
        vault.import_bytes(b"deep file content", "tief.txt", parent_id=lvl3.entry_id)
        vault.create_folder(ROOT_ENTRY_ID, "AndererOrdner")

        win = MainWindow(
            vault=vault,
            registry=VaultRegistry(tmp_path / "vaults.json"),
            settings=AppSettings(tmp_path / "settings.json"),
            temp_session=TempSessionManager(base_temp_dir=tmp_path),
        )
        qapp.processEvents()

        # Navigate deep inside Icons mode -> /Ebene1/Ebene2/Ebene3
        win._set_view_mode("icons")
        win._navigate_to(lvl1.entry_id)
        win._navigate_to(lvl2.entry_id)
        win._navigate_to(lvl3.entry_id)
        assert win._icon_list.count() == 1

        # Switch to Tree View: upward tree from ROOT must be built and expanded down to Ebene3!
        win._set_view_mode("tree")
        assert win._tree_list.topLevelItemCount() == 2  # AndererOrdner + Ebene1

        ebene1_node = None
        for i in range(win._tree_list.topLevelItemCount()):
            it = win._tree_list.topLevelItem(i)
            if it is not None and it.text(0) == "Ebene1":
                ebene1_node = it
                break
        assert ebene1_node is not None
        assert ebene1_node.isExpanded() is True
        assert ebene1_node.childCount() == 1

        ebene2_node = ebene1_node.child(0)
        assert ebene2_node is not None and ebene2_node.text(0) == "Ebene2"
        assert ebene2_node.isExpanded() is True
        assert ebene2_node.childCount() == 1

        ebene3_node = ebene2_node.child(0)
        assert ebene3_node is not None and ebene3_node.text(0) == "Ebene3"
        assert ebene3_node.isExpanded() is True
        assert ebene3_node.childCount() == 1
        assert ebene3_node.child(0).text(0) == "tief.txt"

        win.close()

    def test_fullscreen_button_visible_and_works_in_all_non_gallery_views(
        self, qapp: QApplication, tmp_path: Path
    ) -> None:
        vault = VaultManager.create_vault(tmp_path / "FsVault", "FullscreenPass!99", kdf_params=FAST_KDF)
        vault.import_bytes(b"Hello fullscreen preview!", "note.txt")

        win = MainWindow(
            vault=vault,
            registry=VaultRegistry(tmp_path / "vaults.json"),
            settings=AppSettings(tmp_path / "settings.json"),
            temp_session=TempSessionManager(base_temp_dir=tmp_path),
        )
        qapp.processEvents()

        for mode in ("icons", "tree", "thumbnails", "gallery"):
            win._set_view_mode(mode)
            assert not win._preview_panel._fullscreen_btn.isHidden(), f"Fullscreen button hidden in {mode}"

        # Enter fullscreen directly from icons view: stays in icons view, hides file stack, shows preview
        win._set_view_mode("icons")
        win._icon_list.setCurrentRow(0)
        qapp.processEvents()
        assert win._preview_panel.active_preview_page() == PreviewPanel.PAGE_TEXT

        win._set_gallery_fullscreen(True)
        assert win.is_gallery_fullscreen is True
        assert win._view_mode == "icons"
        assert win._file_stack.isVisible() is False
        assert not win._preview_panel.isHidden()

        # Exit fullscreen restores file stack and remains in icons view
        win._set_gallery_fullscreen(False)
        assert win.is_gallery_fullscreen is False
        assert win._view_mode == "icons"
        assert not win._file_stack.isHidden()

        win.close()

    def test_dangerous_extension_blocked_from_external_launch_and_bad_mime_ignored(
        self, qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        vault = VaultManager.create_vault(tmp_path / "SecUiVault", "SecUiMasterPass!1", kdf_params=FAST_KDF)
        exe_entry = vault.import_bytes(b"MZfake", "installer.exe")

        win = MainWindow(
            vault=vault,
            registry=VaultRegistry(tmp_path / "vaults.json"),
            settings=AppSettings(tmp_path / "settings.json"),
            temp_session=TempSessionManager(base_temp_dir=tmp_path),
        )
        launched: list[str] = []
        warnings: list[str] = []
        monkeypatch.setattr(os, "startfile", lambda p: launched.append(p), raising=False)
        monkeypatch.setattr(
            "safebox.ui.main_window._show_plain_box",
            lambda _p, _i, title, text: warnings.append(f"{title}: {text}"),
        )

        win._open_entry_externally(exe_entry.entry_id)
        assert launched == []
        assert len(warnings) == 1

        # Malformed MIME drop must not raise an unhandled exception
        bad_mime = QMimeData()
        bad_mime.setData(SAFEBOX_ENTRY_MIME, b"{not valid json")
        ev = QDropEvent(
            QPointF(5, 5),
            Qt.DropAction.MoveAction,
            bad_mime,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
        )
        win._icon_list.dropEvent(ev)
        win._tree_list.dropEvent(ev)

        # CSV column cap prevents widget explosion
        huge_csv = (",".join(f"c{i}" for i in range(250)) + "\n" + ",".join("x" for _ in range(250))).encode("utf-8")
        csv_entry = vault.import_bytes(huge_csv, "wide.csv")
        win._preview_panel.preview_entry(csv_entry, lambda eid, mb: vault.decrypt_to_ram(eid, max_bytes=mb))
        assert win._preview_panel._csv_table.columnCount() == 100

        win.close()

    def test_tree_view_sorts_by_name_type_numeric_size_and_modified_date(
        self, qapp: QApplication, tmp_path: Path
    ) -> None:
        vault = VaultManager.create_vault(tmp_path / "SortVault", "SortMasterPass!12", kdf_params=FAST_KDF)
        e_small = vault.import_bytes(b"x" * 50, "zebra.txt")
        e_mid = vault.import_bytes(b"x" * (900 * 1024), "alpha.png")
        e_big = vault.import_bytes(b"x" * (2 * 1024 * 1024), "middle.pdf")

        # Assign distinct timestamps where alphabetical DD.MM.YYYY order differs from chronological order
        vault._entries[e_small.entry_id].modified_at = 1704067200.0   # 01.01.2024 (oldest)
        vault._entries[e_mid.entry_id].modified_at = 1767225600.0     # 01.01.2026 (newest)
        vault._entries[e_big.entry_id].modified_at = 1737763200.0     # 25.01.2025 (middle)

        win = MainWindow(
            vault=vault,
            registry=VaultRegistry(tmp_path / "vaults.json"),
            settings=AppSettings(tmp_path / "settings.json"),
            temp_session=TempSessionManager(base_temp_dir=tmp_path),
        )
        win._set_view_mode("tree")
        assert win._tree_list.isSortingEnabled() is True
        assert win._tree_list.header().sectionsClickable() is True

        def _top_names() -> list[str]:
            return [
                win._tree_list.topLevelItem(i).text(0)
                for i in range(win._tree_list.topLevelItemCount())
            ]

        # Sort by Name ascending & descending
        win._tree_list.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        assert _top_names() == ["alpha.png", "middle.pdf", "zebra.txt"]
        win._tree_list.sortByColumn(0, Qt.SortOrder.DescendingOrder)
        assert _top_names() == ["zebra.txt", "middle.pdf", "alpha.png"]

        # Sort by numeric Size (2.00 MB > 900.00 KB > 50 B, NOT alphabetical "900" > "50" > "2")
        win._tree_list.sortByColumn(2, Qt.SortOrder.DescendingOrder)
        assert _top_names() == ["middle.pdf", "alpha.png", "zebra.txt"]
        win._tree_list.sortByColumn(2, Qt.SortOrder.AscendingOrder)
        assert _top_names() == ["zebra.txt", "alpha.png", "middle.pdf"]

        # Sort by Modified date chronologically (2024 < 2025 < 2026)
        win._tree_list.sortByColumn(3, Qt.SortOrder.AscendingOrder)
        assert _top_names() == ["zebra.txt", "middle.pdf", "alpha.png"]
        win._tree_list.sortByColumn(3, Qt.SortOrder.DescendingOrder)
        assert _top_names() == ["alpha.png", "middle.pdf", "zebra.txt"]

        # Sort by Type
        win._tree_list.sortByColumn(1, Qt.SortOrder.AscendingOrder)
        assert _top_names() == ["middle.pdf", "alpha.png", "zebra.txt"]

        win.close()

    def test_preview_too_large_shows_mb_warning_instead_of_raw_bytes(
        self, qapp: QApplication, tmp_path: Path
    ) -> None:
        from safebox.crypto import PreviewLimitError, decrypt_file_to_bytes, encrypt_file_from_path
        from safebox.vault.models import VaultEntry

        panel = PreviewPanel()
        # Simulate a 650 MB video entry (exceeds 512 MB media preview limit)
        huge_video = VaultEntry(
            entry_id="vid1",
            parent_id=ROOT_ENTRY_ID,
            name="holiday_4k.mp4",
            is_dir=False,
            size=650 * 1024 * 1024,
            created_at=1700000000.0,
            modified_at=1700000000.0,
            blob_id="a" * 32,
        )
        called: list[str] = []
        panel.preview_entry(huge_video, lambda eid, _mb: called.append(eid) or b"")
        assert called == []  # Short-circuited without attempting to decrypt into RAM
        assert panel.active_preview_page() == PreviewPanel.PAGE_EMPTY
        msg = panel._empty_text.text()
        assert "650 MB" in msg
        assert "512 MB" in msg
        assert "Bytes" not in msg
        assert not panel._empty_export_btn.isHidden()

        # Also verify decrypt_file_to_bytes raises PreviewLimitError formatted in MB
        key = os.urandom(32)
        src = tmp_path / "big.txt"
        dst = tmp_path / "big.sbf"
        src.write_bytes(b"a" * (2 * 1024 * 1024))  # 2 MB
        encrypt_file_from_path(key, src, dst)
        with pytest.raises(PreviewLimitError) as exc_info:
            decrypt_file_to_bytes(key, dst, max_bytes=1 * 1024 * 1024)
        assert "2.00 MB" in str(exc_info.value)
        assert "1 MB" in str(exc_info.value)
        assert "Bytes" not in str(exc_info.value)


class TestAuditFixesAndNewFeatures:
    def test_decrypt_stream_single_pass_no_seek_eliminates_toctou(self) -> None:
        import io
        from safebox.crypto import decrypt_stream

        key = os.urandom(32)
        payload = b"Confidential payload " * 100
        blob = encrypt_bytes(key, payload, magic=FILE_MAGIC)

        class _NoSeekStream(io.BytesIO):
            def seek(self, offset: int, whence: int = 0) -> int:
                raise AssertionError("V1 chunked decrypt_stream must never seek (TOCTOU-free single pass).")

        out = io.BytesIO()
        assert decrypt_stream(key, _NoSeekStream(blob), out) == len(payload)
        assert out.getvalue() == payload

    def test_v1_chunk_security_tamper_swap_truncation_version_and_resizing(
        self, tmp_path: Path
    ) -> None:
        import io
        from safebox.constants import CONTAINER_FORMAT_VERSION, INDEX_MAGIC
        from safebox.crypto import (
            decrypt_stream,
            reencrypt_file_stream,
            verify_file_integrity,
        )

        assert CONTAINER_FORMAT_VERSION == 1
        assert FILE_MAGIC == b"SBXF\x01\x00\x00\x00"
        assert INDEX_MAGIC == b"SBXI\x01\x00\x00\x00"

        key = os.urandom(32)
        # Multi-chunk file (4 chunks of 1 MiB + tail)
        payload = os.urandom(3 * 1024 * 1024 + 55)
        raw = encrypt_bytes(key, payload, magic=FILE_MAGIC, sector_size=1024 * 1024)
        assert raw[:8] == FILE_MAGIC

        # 1. Valid roundtrip & zero trailing bytes tolerance
        out = io.BytesIO()
        assert decrypt_stream(key, io.BytesIO(raw), out) == len(payload)
        assert out.getvalue() == payload

        # 2. Trailing byte rejected
        with pytest.raises(InvalidFormatError):
            decrypt_stream(key, io.BytesIO(raw + b"\x00"), io.BytesIO())

        # 3. Truncation (missing final chunk) rejected
        with pytest.raises(InvalidFormatError):
            decrypt_stream(key, io.BytesIO(raw[:-100]), io.BytesIO())

        # 4. Chunk swap (chunk 0 <-> chunk 1) rejected by chunk_index HMAC binding
        chunk_frame = 1024 * 1024 + 32
        c0_start = HEADER_STRUCT.size
        c1_start = c0_start + chunk_frame
        swapped = bytearray(raw)
        swapped[c0_start:c1_start] = raw[c1_start : c1_start + chunk_frame]
        swapped[c1_start : c1_start + chunk_frame] = raw[c0_start:c1_start]
        with pytest.raises(IntegrityError):
            decrypt_stream(key, io.BytesIO(bytes(swapped)), io.BytesIO())

        # 5. Flip bit in chunk 2 ciphertext -> IntegrityError
        flipped = bytearray(raw)
        flipped[c1_start + chunk_frame + 50] ^= 0x01
        with pytest.raises(IntegrityError):
            decrypt_stream(key, io.BytesIO(bytes(flipped)), io.BytesIO())

        # 6. Unknown container version or type confusion strictly rejected
        for bad_magic in (b"SBXF\x00\x00\x00\x00", b"SBXF\x02\x00\x00\x00", INDEX_MAGIC):
            bad_ver = bytearray(raw)
            bad_ver[:8] = bad_magic
            with pytest.raises(InvalidFormatError):
                decrypt_stream(key, io.BytesIO(bytes(bad_ver)), io.BytesIO())

        # 7. Index container uses the exact same V1 chunked Encrypt-then-MAC format
        idx_payload = b'{"entries": []}'
        idx_blob = encrypt_bytes(key, idx_payload, magic=INDEX_MAGIC, purpose=b"safebox-index-v1")
        assert idx_blob[:8] == INDEX_MAGIC
        assert decrypt_bytes(key, idx_blob, expected_magic=INDEX_MAGIC, purpose=b"safebox-index-v1") == idx_payload
        with pytest.raises(InvalidFormatError):
            decrypt_bytes(key, idx_blob, expected_magic=FILE_MAGIC, purpose=b"safebox-index-v1")

        # 8. Sector resizing during reencrypt_file_stream stays V1 chunked
        src_64k = tmp_path / "src_64k.sbf"
        dst_1m = tmp_path / "dst_1m.sbf"
        src_64k.write_bytes(encrypt_bytes(key, payload[:200_000], magic=FILE_MAGIC, sector_size=65536))
        assert src_64k.read_bytes()[:8] == FILE_MAGIC
        reencrypt_file_stream(key, key, src_64k, dst_1m, sector_size=1024 * 1024)
        assert dst_1m.read_bytes()[:8] == FILE_MAGIC
        assert verify_file_integrity(key, dst_1m) == 200_000
        out2 = io.BytesIO()
        assert decrypt_stream(key, io.BytesIO(dst_1m.read_bytes()), out2) == 200_000
        assert out2.getvalue() == payload[:200_000]

    def test_small_file_single_read_export_creates_no_temp_file_on_tampering(
        self, tmp_path: Path
    ) -> None:
        from safebox.vault.models import VaultEntry

        vault_dir = tmp_path / "SingleReadExportVault"
        vm = VaultManager.create_vault(vault_dir, "SingleReadPass!12", kdf_params=FAST_KDF)
        entry = vm.import_bytes(b"Confidential single-read export data" * 20, "doc.txt")
        assert entry.blob_id is not None
        blob_path = vm._blob_path(entry.blob_id)

        # Tamper with ciphertext on disk
        raw = bytearray(blob_path.read_bytes())
        raw[-40] ^= 0xAA
        blob_path.write_bytes(bytes(raw))

        export_dir = tmp_path / "out_dir"
        export_dir.mkdir()
        dst_file = export_dir / "doc.txt"
        with pytest.raises(IntegrityError):
            vm.export_entry_to_path(entry.entry_id, dst_file)

        # Must never leave a plaintext destination or temporary file behind
        assert not dst_file.exists()
        assert list(export_dir.iterdir()) == []
        vm.lock()

    def test_large_file_export_wipes_temp_on_size_mismatch(self, tmp_path: Path) -> None:
        vault_dir = tmp_path / "LargeWipeVault"
        vm = VaultManager.create_vault(vault_dir, "LargeWipePass!123", kdf_params=FAST_KDF)
        src_file = tmp_path / "big.bin"
        src_file.write_bytes(os.urandom(17 * 1024 * 1024))  # > 16 MiB => streaming pipeline path
        entry = vm.import_file(src_file)
        export_dir = tmp_path / "exp"
        export_dir.mkdir()

        # Corrupt expected size in index to trigger post-stream IntegrityError
        vm._entries[entry.entry_id].size += 1
        with pytest.raises(IntegrityError):
            vm.export_entry_to_path(entry.entry_id, export_dir / "big.bin")

        assert not (export_dir / "big.bin").exists()
        assert list(export_dir.iterdir()) == []
        vm.lock()

    def test_unc_paths_are_rejected_in_discovery_and_registry(self, tmp_path: Path) -> None:
        from safebox.vault import is_safe_local_path, is_valid_vault_dir

        assert is_safe_local_path(r"\\attacker-server\share\MyVault") is False
        assert is_safe_local_path("//attacker-server/share/MyVault") is False
        assert is_valid_vault_dir(Path(r"\\attacker-server\share\MyVault")) is False

        reg_file = tmp_path / "vaults.json"
        reg_file.write_text(
            json.dumps({"vaults": [r"\\attacker-server\share\MyVault", "//evil/share"]}),
            encoding="utf-8",
        )
        reg = VaultRegistry(reg_file)
        assert reg.load_paths() == []

    def test_unique_name_stays_within_255_chars_and_vault_reopens(self, tmp_path: Path) -> None:
        vault_dir = tmp_path / "LongNameVault"
        vm = VaultManager.create_vault(vault_dir, "StrongMasterPass!1", kdf_params=FAST_KDF)
        long_name = "a" * 251 + ".txt"
        assert len(long_name) == 255
        e1 = vm.import_bytes(b"first", long_name)
        e2 = vm.import_bytes(b"second", long_name)
        assert len(e1.name) <= 255
        assert len(e2.name) <= 255
        assert e1.name != e2.name
        vm.lock()

        # Reopening must succeed without InvalidFormatError
        vm2 = VaultManager.open_vault(vault_dir, "StrongMasterPass!1")
        assert len(vm2.list_children()) == 2
        vm2.lock()

    def test_allowlist_blocks_macro_and_script_extensions_on_external_open(
        self, qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        vault = VaultManager.create_vault(tmp_path / "AllowVault", "AllowMasterPass!1", kdf_params=FAST_KDF)
        docm = vault.import_bytes(b"PKfake", "invoice.docm")
        chm = vault.import_bytes(b"ITSF", "help.chm")
        py_script = vault.import_bytes(b"print(1)", "tool.py")
        txt = vault.import_bytes(b"hello safe", "readme.txt")

        win = MainWindow(
            vault=vault,
            registry=VaultRegistry(tmp_path / "vaults.json"),
            settings=AppSettings(tmp_path / "settings.json"),
            temp_session=TempSessionManager(base_temp_dir=tmp_path),
        )
        launched: list[str] = []
        warnings: list[str] = []
        monkeypatch.setattr(os, "startfile", lambda p: launched.append(p), raising=False)
        monkeypatch.setattr(
            "safebox.ui.main_window._show_plain_box",
            lambda _p, _i, title, text: warnings.append(f"{title}: {text}"),
        )

        for entry in (docm, chm, py_script):
            win._open_entry_externally(entry.entry_id)
        assert launched == []
        assert len(warnings) == 3

        win._open_entry_externally(txt.entry_id)
        assert len(launched) == 1
        win.close()

    def test_default_new_vault_path_drive_root_or_documents_on_c(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from safebox.vault import discovery

        fake_docs = Path(r"C:\Users\Tester\Documents")
        monkeypatch.setattr(discovery, "_get_user_documents_dir", lambda: fake_docs)

        # On C:\ -> Documents\MyVault
        assert discovery.get_default_new_vault_path(Path(r"C:\Tools\SafeBox")) == fake_docs / "MyVault"
        # On external/other drive E:\ -> E:\MyVault (drive root)
        assert discovery.get_default_new_vault_path(Path(r"E:\Apps\SafeBox")) == Path(r"E:\MyVault")

    def test_login_dialog_language_selector_retranslates_and_persists(
        self, qapp: QApplication, tmp_path: Path
    ) -> None:
        from safebox.i18n import set_language
        from safebox.ui.login_dialog import LoginDialog

        set_language("de")
        settings = AppSettings(tmp_path / "settings.json")
        dlg = LoginDialog(registry=VaultRegistry(tmp_path / "vaults.json"), settings=settings)
        qapp.processEvents()

        assert dlg._lang_combo.count() >= 2
        assert dlg.windowTitle() == "SafeBox: Anmelden"

        en_idx = dlg._lang_combo.findData("en")
        assert en_idx >= 0
        dlg._lang_combo.setCurrentIndex(en_idx)
        qapp.processEvents()
        assert dlg.windowTitle() == "SafeBox: Unlock Vault"
        assert settings.get("language") == "en"

        de_idx = dlg._lang_combo.findData("de")
        dlg._lang_combo.setCurrentIndex(de_idx)
        qapp.processEvents()
        assert dlg.windowTitle() == "SafeBox: Anmelden"
        assert settings.get("language") == "de"
        dlg.close()

    def test_status_bar_toggle_under_view_persists_and_respects_fullscreen(
        self, qapp: QApplication, tmp_path: Path
    ) -> None:
        vault = VaultManager.create_vault(tmp_path / "StatusVault", "StatusMasterPass!1", kdf_params=FAST_KDF)
        settings = AppSettings(tmp_path / "settings.json")
        win = MainWindow(
            vault=vault,
            registry=VaultRegistry(tmp_path / "vaults.json"),
            settings=settings,
            temp_session=TempSessionManager(base_temp_dir=tmp_path),
        )
        qapp.processEvents()

        # Visible by default
        assert win._act_toggle_status_bar.isChecked() is True
        assert not win._status_bar.isHidden()

        # Hide status bar via View menu action
        win._act_toggle_status_bar.setChecked(False)
        qapp.processEvents()
        assert win._status_bar.isHidden() is True
        assert settings.get("status_bar_visible") is False

        # Entering & exiting fullscreen must keep status bar hidden!
        win._set_gallery_fullscreen(True)
        win._set_gallery_fullscreen(False)
        assert win._status_bar.isHidden() is True

        # Re-enable status bar
        win._act_toggle_status_bar.setChecked(True)
        qapp.processEvents()
        assert not win._status_bar.isHidden()
        assert settings.get("status_bar_visible") is True
        win.close()

    def test_master_key_rotation_rolls_back_cleanly_on_config_write_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        vault_dir = tmp_path / "RollbackVault"
        vm = VaultManager.create_vault(vault_dir, "OldStrongPass!123", kdf_params=FAST_KDF)
        e = vm.import_bytes(b"Critical data that must survive", "critical.txt")
        orig_blob_id = e.blob_id

        # Simulate disk failure right when writing vault.sbx after index.sbm was written
        def _boom() -> None:
            raise OSError("Simulated disk full while writing vault.sbx")

        monkeypatch.setattr(vm, "_write_config_atomic", _boom)
        with pytest.raises(OSError):
            vm.change_password("OldStrongPass!123", "NewStrongPass!456", rotate_master_key=True)

        # In-memory state must be rolled back cleanly
        assert vm.get_entry(e.entry_id).blob_id == orig_blob_id
        assert vm.decrypt_to_ram(e.entry_id) == b"Critical data that must survive"
        vm.lock()

        # On-disk vault must still unlock cleanly with old password and have zero orphans!
        vm2 = VaultManager.open_vault(vault_dir, "OldStrongPass!123")
        assert vm2.decrypt_to_ram(e.entry_id) == b"Critical data that must survive"
        report = vm2.verify_integrity()
        assert report.is_healthy is True
        vm2.lock()

    def test_copy_entry_rolls_back_entries_and_blobs_on_mid_folder_failure(self, tmp_path: Path) -> None:
        vault_dir = tmp_path / "CopyRollbackVault"
        vm = VaultManager.create_vault(vault_dir, "CopyStrongPass!12", kdf_params=FAST_KDF)
        folder = vm.create_folder(ROOT_ENTRY_ID, "Docs")
        e1 = vm.import_bytes(b"file one ok", "a_ok.txt", parent_id=folder.entry_id)
        e2 = vm.import_bytes(b"file two missing", "b_bad.txt", parent_id=folder.entry_id)
        assert e1.blob_id and e2.blob_id

        # Remove second blob to trigger mid-copy failure
        next((vault_dir / VAULT_DATA_DIR).rglob(f"{e2.blob_id}.sbf")).unlink()

        entry_count_before = len(vm._entries)
        blobs_before = set((vault_dir / VAULT_DATA_DIR).rglob("*.sbf"))

        with pytest.raises(VaultError):
            vm.copy_entry(folder.entry_id, ROOT_ENTRY_ID)

        # No ghost entries in RAM and no orphaned new blobs on disk
        assert len(vm._entries) == entry_count_before
        assert set((vault_dir / VAULT_DATA_DIR).rglob("*.sbf")) == blobs_before
        vm.lock()

    def test_encrypt_file_no_temp_leak_and_reencrypt_honors_sector_size(self, tmp_path: Path) -> None:
        from safebox.crypto import decrypt_file_to_bytes, encrypt_file_from_path, reencrypt_file_stream

        key = os.urandom(32)
        out_dir = tmp_path / "enc_out"
        out_dir.mkdir()
        with pytest.raises(FileNotFoundError):
            encrypt_file_from_path(key, tmp_path / "does_not_exist.bin", out_dir / "out.sbf")
        assert list(out_dir.iterdir()) == []

        # Re-encrypt with a different sector_size (16 KiB) and verify header & plaintext
        src_plain = tmp_path / "payload.bin"
        payload = os.urandom(90_000)
        src_plain.write_bytes(payload)
        blob1 = out_dir / "b1.sbf"
        blob2 = out_dir / "b2.sbf"
        encrypt_file_from_path(key, src_plain, blob1)
        reencrypt_file_stream(key, key, blob1, blob2, sector_size=16384)
        _, _, new_sector_size, _, _, _ = HEADER_STRUCT.unpack(blob2.read_bytes()[: HEADER_STRUCT.size])
        assert new_sector_size == 16384
        assert decrypt_file_to_bytes(key, blob2) == payload

    def test_discovery_path_edge_cases_and_invalid_timestamps(self, tmp_path: Path) -> None:
        from safebox.ui.preview_panel import format_timestamp
        from safebox.vault import is_safe_local_path

        assert is_safe_local_path(r"\\?\C:\SafeBox\MyVault") is True
        assert is_safe_local_path(r"\\?\UNC\evil\share\MyVault") is False
        assert is_safe_local_path("C:relative\\vault") is False
        assert is_safe_local_path(r"C:\SafeBox\MyVault") is True

        # Portable same-drive sibling path stored relative in vaults.json
        app_sub = tmp_path / "Apps" / "SafeBox"
        app_sub.mkdir(parents=True)
        sibling_vault = tmp_path / "RootVault"
        VaultManager.create_vault(sibling_vault, "PortStrongPass!12", kdf_params=FAST_KDF).lock()
        reg = VaultRegistry(app_sub / "vaults.json")
        reg.register(sibling_vault)
        saved_json = json.loads((app_sub / "vaults.json").read_text(encoding="utf-8"))
        assert not Path(saved_json["vaults"][0]).is_absolute()
        assert reg.load_paths() == [sibling_vault.resolve()]

        # Safe timestamp formatting for extreme/NaN values without raising
        assert isinstance(format_timestamp(0.0), str) and len(format_timestamp(0.0)) > 0
        assert format_timestamp(-1e15) == "-"
        assert format_timestamp(1e20) == "-"
        assert format_timestamp(float("nan")) == "-"

    def test_computer_panel_full_hide_toggle_and_create_dialog_path_sync(
        self, qapp: QApplication, tmp_path: Path
    ) -> None:
        from safebox.ui.login_dialog import CreateVaultDialog

        vault = VaultManager.create_vault(tmp_path / "CompVisVault", "CompVisPass!1234", kdf_params=FAST_KDF)
        settings = AppSettings(tmp_path / "settings.json")
        win = MainWindow(
            vault=vault,
            registry=VaultRegistry(tmp_path / "vaults.json"),
            settings=settings,
            temp_session=TempSessionManager(base_temp_dir=tmp_path),
        )
        qapp.processEvents()

        # Visible by default
        assert win._act_show_computer.isChecked() is True
        assert not win._computer_panel.isHidden()

        # Completely hide My Computer via View menu action
        win._act_show_computer.setChecked(False)
        qapp.processEvents()
        assert win._computer_panel.isHidden() is True
        assert settings.get("computer_visible") is False

        # Fullscreen enter & exit must keep My Computer hidden
        win._set_gallery_fullscreen(True)
        win._set_gallery_fullscreen(False)
        assert win._computer_panel.isHidden() is True

        # Language switch in gallery mode keeps _act_toggle_preview disabled
        win._set_view_mode("gallery")
        win._set_language("en")
        assert win._act_toggle_preview.isEnabled() is False
        win._set_language("de")

        # Show My Computer again
        win._act_show_computer.setChecked(True)
        qapp.processEvents()
        assert not win._computer_panel.isHidden()
        assert settings.get("computer_visible") is True
        win.close()

        # CreateVaultDialog syncs name changes into folder path
        dlg = CreateVaultDialog()
        parent_before = Path(dlg._path_edit.text()).parent
        dlg._name_edit.setText("SteuerTresor2026")
        assert Path(dlg._path_edit.text()) == parent_before / "SteuerTresor2026"
        dlg.close()

    def test_v101_lock_before_temp_warning_and_session_lock_retained(
        self, qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        vault = VaultManager.create_vault(tmp_path / "LockOrderVault", "LockOrderPass!12", kdf_params=FAST_KDF)
        settings = AppSettings(tmp_path / "settings.json")
        temp_root = tmp_path / "temp_area"
        temp_root.mkdir()
        session = TempSessionManager(base_temp_dir=temp_root)

        win = MainWindow(
            vault=vault,
            registry=VaultRegistry(tmp_path / "vaults.json"),
            settings=settings,
            temp_session=session,
        )
        # Simulate a still-locked temp file and record lock state when warning dialog fires
        locked_state_at_warning: list[bool] = []
        warning_count = 0

        def _fake_cleanup() -> list[Path]:
            return [temp_root / "still_open.pdf"]

        def _fake_box(_p, _i, _t, _m) -> None:
            nonlocal warning_count
            warning_count += 1
            locked_state_at_warning.append(vault.is_locked)

        monkeypatch.setattr(session, "cleanup", _fake_cleanup)
        monkeypatch.setattr("safebox.ui.main_window._show_plain_box", _fake_box)

        win._request_logout()
        assert locked_state_at_warning == [True]
        assert warning_count == 1  # No duplicate dialog in closeEvent

    def test_v101_silent_logout_and_auto_lock_defers_for_active_worker(
        self, qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        vault = VaultManager.create_vault(tmp_path / "SilentVault", "SilentLockPass!1", kdf_params=FAST_KDF)
        win = MainWindow(
            vault=vault,
            registry=VaultRegistry(tmp_path / "vaults.json"),
            settings=AppSettings(tmp_path / "settings.json"),
            temp_session=TempSessionManager(base_temp_dir=tmp_path),
        )

        class _FakeRunningWorker:
            def isRunning(self) -> bool:
                return True

        win._auto_lock_minutes = 5
        win._active_worker = _FakeRunningWorker()  # type: ignore[assignment]
        win._on_auto_lock_timeout()
        assert vault.is_locked is False  # Deferred while worker runs
        win._active_worker = None

        shown: list[str] = []
        monkeypatch.setattr(win._temp_session, "cleanup", lambda: [tmp_path / "locked.pdf"])
        monkeypatch.setattr("safebox.ui.main_window._show_plain_box", lambda *_a: shown.append("shown"))
        win._request_logout(silent=True)
        assert vault.is_locked is True
        assert shown == []  # No blocking dialog on silent lock/suspend

    def test_v101_temp_session_keeps_lock_while_files_remain_locked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import safebox.vault.temp_session as ts_mod

        vault = VaultManager.create_vault(tmp_path / "TsLockVault", "TempLockPass!123", kdf_params=FAST_KDF)
        entry = vault.import_bytes(b"locked content", "doc.txt")
        temp_root = tmp_path / "temp_lock_area"
        temp_root.mkdir()
        session = TempSessionManager(base_temp_dir=temp_root)
        extracted = session.extract_for_external_open(vault, entry.entry_id)
        session_dir = session.session_dir
        assert session_dir is not None

        orig_unlink = ts_mod._secure_unlink
        monkeypatch.setattr(ts_mod, "_secure_unlink", lambda p: False if p == extracted else orig_unlink(p))

        remaining = session.cleanup()
        assert extracted in remaining
        assert (session_dir / ".session.lock").is_file()
        assert session._lock_fh is not None
        assert session.session_dir == session_dir

        # A second instance must treat the session dir as active and NOT delete it
        assert TempSessionManager.cleanup_stale_sessions(base_temp_dir=temp_root) == 0

        # Once the external lock is released, cleanup removes everything including .session.lock
        monkeypatch.setattr(ts_mod, "_secure_unlink", orig_unlink)
        assert session.cleanup() == []
        assert session.session_dir is None
        assert not session_dir.exists()
        vault.lock()

    def test_v101_vault_manager_rollbacks_on_index_and_config_write_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        vault_dir = tmp_path / "RbVault"
        vm = VaultManager.create_vault(vault_dir, "RollbackMaster!1", kdf_params=FAST_KDF)
        existing = vm.import_bytes(b"keep me safe", "keep.txt")
        blobs_before = set((vault_dir / VAULT_DATA_DIR).rglob("*.sbf"))
        entries_before = set(vm._entries.keys())
        gen_before = vm.index_generation

        def _fail_disk() -> None:
            raise OSError("Simulated USB disk full")

        # create_folder rollback
        monkeypatch.setattr(vm, "_save_index_atomic", _fail_disk)
        with pytest.raises(OSError):
            vm.create_folder(ROOT_ENTRY_ID, "GhostFolder")
        assert set(vm._entries.keys()) == entries_before

        # import_bytes rollback (no ghost entry, no orphan blob)
        with pytest.raises(OSError):
            vm.import_bytes(b"should vanish", "ghost.txt")
        assert set(vm._entries.keys()) == entries_before
        assert set((vault_dir / VAULT_DATA_DIR).rglob("*.sbf")) == blobs_before

        # rename_entry rollback
        with pytest.raises(OSError):
            vm.rename_entry(existing.entry_id, "renamed.txt")
        assert vm.get_entry(existing.entry_id).name == "keep.txt"

        # move_entry rollback
        monkeypatch.undo()
        sub = vm.create_folder(ROOT_ENTRY_ID, "Sub")
        monkeypatch.setattr(vm, "_save_index_atomic", _fail_disk)
        with pytest.raises(OSError):
            vm.move_entry(existing.entry_id, sub.entry_id)
        assert vm.get_entry(existing.entry_id).parent_id == ROOT_ENTRY_ID
        assert vm.get_entry(existing.entry_id).name == "keep.txt"

        # delete_entry rollback
        with pytest.raises(OSError):
            vm.delete_entry(existing.entry_id)
        assert existing.entry_id in vm._entries

        # Non-rotating change_password rollback on vault.sbx write error
        old_cfg_snapshot = dict(vm._config)
        monkeypatch.setattr(vm, "_write_config_atomic", _fail_disk)
        with pytest.raises(OSError):
            vm.change_password("RollbackMaster!1", "NewRollbackPass!2", rotate_master_key=False)
        assert vm._config == old_cfg_snapshot

        monkeypatch.undo()
        assert vm.index_generation == gen_before + 1
        vm.lock()

    def test_v101_create_vault_no_partial_config_and_csv_error_fallback(
        self, qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # create_vault must NOT leave vault.sbx if index write fails
        broken_dir = tmp_path / "BrokenCreate"
        monkeypatch.setattr(
            VaultManager,
            "_save_index_atomic",
            lambda _self: (_ for _ in ()).throw(OSError("Disk full on index")),
        )
        with pytest.raises(OSError):
            VaultManager.create_vault(broken_dir, "CreateStrongPass!1", kdf_params=FAST_KDF)
        assert not (broken_dir / VAULT_CONFIG_FILE).exists()
        monkeypatch.undo()

        # Oversized CSV field (>131072 bytes) falls back cleanly to plain text without raising
        panel = PreviewPanel()
        huge_field_csv = ("col1,col2\n" + ("A" * 150_000) + ",ok\n").encode("utf-8")
        panel._load_text_in_ram(huge_field_csv, ".csv")
        assert panel._format_btn.isHidden() is True
        assert panel.active_preview_page() == PreviewPanel.PAGE_TEXT

    def test_v101_decompression_bomb_not_bypassed_and_discovery_size_limit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from PIL import Image
        from safebox.ui.main_window import _decode_thumbnail_qimage
        from safebox.vault.discovery import read_vault_info

        def _raise_bomb(_fp):
            raise Image.DecompressionBombError("pixel limit exceeded")

        monkeypatch.setattr(Image, "open", _raise_bomb)
        assert _decode_thumbnail_qimage(b"not-checked-by-qt", (128, 128)) is None

        # Oversized vault.sbx (> 1 MiB) is skipped safely by read_vault_info and rejected by open_vault
        huge_vault = tmp_path / "HugeCfgVault"
        huge_vault.mkdir()
        (huge_vault / VAULT_CONFIG_FILE).write_bytes(b" " * (1024 * 1024 + 10))
        assert read_vault_info(huge_vault) is None
        with pytest.raises(VaultError):
            VaultManager.open_vault(huge_vault, "StrongMasterPass!1")


class TestUiOverhaulFeatures:
    def test_all_dialog_titles_start_with_safebox_prefix(self) -> None:
        from safebox.i18n import get_supported_languages

        en_keys = set(json.loads(Path("src/safebox/locales/en.json").read_text(encoding="utf-8")).keys())
        for lang in get_supported_languages():
            data = json.loads(Path(f"src/safebox/locales/{lang}.json").read_text(encoding="utf-8"))
            assert set(data.keys()) == en_keys, f"{lang} key mismatch vs en.json"
            for key, value in data.items():
                if (
                    (key.endswith("_title") and key != "vault.section_title")
                    or key in ("common.error", "common.success", "dlg.import_warnings", "dlg.new_folder_err")
                ):
                    assert value.startswith("SafeBox: "), f"{lang} {key} = {value!r}"

    def test_builtin_languages_only_ignores_drop_in_locale_files(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import safebox.i18n as i18n_mod

        (tmp_path / "en.json").write_text(json.dumps({"_language_name": "English", "common.yes": "Yes"}), encoding="utf-8")
        (tmp_path / "xx.json").write_text(json.dumps({"_language_name": "Custom", "common.yes": "CustomYes"}), encoding="utf-8")
        (tmp_path / "nl.json").write_text(json.dumps({"_language_name": "Nederlands", "common.yes": "Ja"}), encoding="utf-8")
        (tmp_path / "invalid_name.json").write_text(json.dumps({"common.yes": "Bad"}), encoding="utf-8")

        monkeypatch.setattr(i18n_mod, "_locales_dir", lambda: tmp_path)
        langs = i18n_mod.get_supported_languages()
        assert len(langs) == 23
        assert list(langs.keys())[:2] == ["en", "de"]
        assert "xx" not in langs
        assert "nl" not in langs
        assert "invalid_name" not in langs
        assert i18n_mod.set_language("xx") == "en"
        assert i18n_mod.tr("common.yes") == "Yes"
        assert i18n_mod.set_language("nl") == "en"
        assert i18n_mod.tr("common.yes") == "Yes"
        assert i18n_mod.set_language("de") == "de"

    def test_login_dialog_layout_enter_behavior_and_error_dialog(
        self, qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from safebox.i18n import set_language
        from safebox.ui.login_dialog import LoginDialog

        set_language("de")
        vault_dir = tmp_path / "EnterVault"
        VaultManager.create_vault(vault_dir, "CorrectPass!2026", kdf_params=FAST_KDF).lock()
        reg = VaultRegistry(tmp_path / "vaults.json")
        reg.register(vault_dir)

        dlg = LoginDialog(registry=reg, settings=AppSettings(tmp_path / "settings.json"))
        # Language selector shows compact uppercase code
        assert dlg._lang_combo.currentText() == "DE"
        # Discovery banner hidden when at least one vault exists
        assert dlg._discovery_banner.isHidden() is True
        # Only unlock button is default/autoDefault; New & Exit must NOT autoDefault
        assert dlg._unlock_btn.isDefault() is True
        assert dlg._new_vault_btn.autoDefault() is False
        assert dlg._cancel_btn.autoDefault() is False
        assert dlg._browse_btn.autoDefault() is False

        shown_boxes: list[tuple[str, str]] = []
        create_called = [0]
        monkeypatch.setattr(
            "safebox.ui.login_dialog._show_plain_message",
            lambda _p, _i, title, text: shown_boxes.append((title, text)),
        )
        monkeypatch.setattr(dlg, "_create_new_vault", lambda: create_called.__setitem__(0, create_called[0] + 1))

        dlg._pw_edit.setText("WrongPassword!123")
        dlg._unlock_selected()
        assert create_called[0] == 0
        assert len(shown_boxes) == 1
        assert shown_boxes[0][1] == (
            "Der Tresor konnte nicht geöffnet werden. Stellen Sie sicher, dass Sie das Passwort "
            "richtig eingegeben haben und der Tresor nicht beschädigt oder manipuliert wurde."
        )
        dlg.close()

    def test_main_window_title_bar_toggle_auto_lock_pause_and_breadcrumb(
        self, qapp: QApplication, tmp_path: Path
    ) -> None:
        from PySide6.QtCore import QPoint
        from PySide6.QtGui import QMouseEvent

        vault = VaultManager.create_vault(tmp_path / "OverhaulVault", "OverhaulPass!123", kdf_params=FAST_KDF)
        f1 = vault.create_folder(ROOT_ENTRY_ID, "Alpha")
        f2 = vault.create_folder(f1.entry_id, "Beta")
        vault.import_bytes(b"hello", "nested_match.txt", parent_id=f2.entry_id)
        settings = AppSettings(tmp_path / "settings.json")

        win = MainWindow(
            vault=vault,
            registry=VaultRegistry(tmp_path / "vaults.json"),
            settings=settings,
            temp_session=TempSessionManager(base_temp_dir=tmp_path),
        )
        qapp.processEvents()

        # Title bar toggle persists and survives fullscreen exit
        assert win._act_toggle_title_bar.isChecked() is True
        assert not win._header.isHidden()
        win._act_toggle_title_bar.setChecked(False)
        assert win._header.isHidden() is True
        assert settings.get("title_bar_visible") is False
        win._set_gallery_fullscreen(True)
        win._set_gallery_fullscreen(False)
        assert win._header.isHidden() is True

        # Breadcrumb navigation + mouse Back/Forward buttons
        win._navigate_to(f1.entry_id)
        win._navigate_to(f2.entry_id)
        assert "/Alpha/Beta" in win._breadcrumb.text()

        back_ev = QMouseEvent(
            QMouseEvent.Type.MouseButtonPress,
            QPointF(10, 10),
            Qt.MouseButton.BackButton,
            Qt.MouseButton.BackButton,
            Qt.KeyboardModifier.NoModifier,
        )
        assert win.eventFilter(win._icon_list, back_ev) is True
        assert win._current_folder_id == f1.entry_id

        fwd_ev = QMouseEvent(
            QMouseEvent.Type.MouseButtonPress,
            QPointF(10, 10),
            Qt.MouseButton.ForwardButton,
            Qt.MouseButton.ForwardButton,
            Qt.KeyboardModifier.NoModifier,
        )
        assert win.eventFilter(win._icon_list, fwd_ev) is True
        assert win._current_folder_id == f2.entry_id

        # Recursive search inside current folder + expandable folder in tree view
        win._navigate_to(f1.entry_id)
        win._search_edit.setText("nested_match")
        assert win._icon_list.count() == 1
        assert "/Alpha/Beta/nested_match.txt" in win._icon_list.item(0).toolTip()
        win._search_edit.clear()

        # Auto-lock pause suspends timer and prevents locking
        win._auto_lock_minutes = 5
        win._pause_auto_lock()
        assert win._idle_timer.isActive() is False
        win._on_auto_lock_timeout()
        assert vault.is_locked is False
        win._resume_auto_lock()
        assert win._idle_timer.isActive() is True

        win.close()

    def test_folder_export_reports_per_file_progress(self, qapp: QApplication, tmp_path: Path) -> None:
        from safebox.ui.main_window import _ExportWorker

        vault = VaultManager.create_vault(tmp_path / "ExpProgVault", "ExpProgPass!123", kdf_params=FAST_KDF)
        folder = vault.create_folder(ROOT_ENTRY_ID, "Batch")
        for i in range(5):
            vault.import_bytes(f"payload-{i}".encode() * 10, f"doc_{i}.txt", parent_id=folder.entry_id)

        out_dir = tmp_path / "out"
        out_dir.mkdir()
        seen_files: list[tuple[str, int, int]] = []
        vault.export_entry(
            folder.entry_id,
            out_dir,
            file_cb=lambda fname, done, total: seen_files.append((fname, done, total)),
        )
        assert len(seen_files) == 10  # before & after for 5 files
        assert seen_files[0][0] == "doc_0.txt"
        assert seen_files[-1] == ("doc_4.txt", 5, 5)

        emitted_labels: list[str] = []
        emitted_vals: list[int] = []
        out_dir2 = tmp_path / "out2"
        out_dir2.mkdir()
        worker = _ExportWorker(vault, [folder.entry_id], out_dir2)
        worker.progress_changed.connect(lambda text, val, _m: (emitted_labels.append(text), emitted_vals.append(val)))
        worker.run()
        assert any("doc_4.txt" in lbl for lbl in emitted_labels)
        assert emitted_vals == sorted(emitted_vals)  # Never jumps backwards
        assert any("0 von 5" in lbl or "0 of 5" in lbl for lbl in emitted_labels)
        vault.lock()

    def test_sort_by_syncs_across_views_and_qmessagebox_icon_not_stretched(
        self, qapp: QApplication, tmp_path: Path
    ) -> None:
        from PySide6.QtWidgets import QLabel, QMessageBox
        from safebox.ui.styles import apply_theme

        apply_theme(qapp, "light")
        box = QMessageBox(QMessageBox.Icon.Information, "SafeBox: Test", "Kurztext")
        box.ensurePolished()
        box.adjustSize()
        icon_lbl = box.findChild(QLabel, "qt_msgboxex_icon_label")
        assert icon_lbl is not None
        assert icon_lbl.minimumWidth() < 100
        assert icon_lbl.width() < 100

        vault = VaultManager.create_vault(tmp_path / "SortByVault", "SortByPass!1234", kdf_params=FAST_KDF)
        e_small = vault.import_bytes(b"a" * 10, "zebra.txt")
        e_big = vault.import_bytes(b"b" * 5000, "alpha.pdf")
        e_mid = vault.import_bytes(b"c" * 500, "middle.png")
        vault._entries[e_small.entry_id].modified_at = 1704067200.0
        vault._entries[e_big.entry_id].modified_at = 1737763200.0
        vault._entries[e_mid.entry_id].modified_at = 1767225600.0

        settings = AppSettings(tmp_path / "settings.json")
        win = MainWindow(
            vault=vault,
            registry=VaultRegistry(tmp_path / "vaults.json"),
            settings=settings,
            temp_session=TempSessionManager(base_temp_dir=tmp_path),
        )
        try:
            def _icon_names() -> list[str]:
                return [win._icon_list.item(i).text() for i in range(win._icon_list.count())]

            win._apply_sort("size", "desc")
            assert _icon_names() == ["alpha.pdf", "middle.png", "zebra.txt"]
            assert settings.get("sort_by") == "size"
            assert settings.get("sort_order") == "desc"
            assert win._view_sort_actions[("size", "desc")].isChecked() is True
            assert win._tb_sort_actions[("size", "desc")].isChecked() is True

            win._apply_sort("date", "asc")
            assert _icon_names() == ["zebra.txt", "alpha.pdf", "middle.png"]

            # Sync from Tree header sort change back to actions & settings
            win._on_tree_sort_changed(0, Qt.SortOrder.DescendingOrder)
            assert settings.get("sort_by") == "name"
            assert settings.get("sort_order") == "desc"
            assert win._view_sort_actions[("name", "desc")].isChecked() is True
            assert win._tb_sort_actions[("name", "desc")].isChecked() is True
        finally:
            win.close()

    def test_operation_progress_dialog_animation_and_cancel(self, qapp: QApplication) -> None:
        from safebox.ui.progress import OperationProgressDialog

        dlg = OperationProgressDialog(
            "SafeBox: Dateien verschlüsseln",
            "Verschlüssele Datei: test.bin\nVerbleibend: 4 von 10 Elementen\n2.5 Dateien/s  •  12.00 MB/s  •  Restzeit: ~2 s",
            1000,
            kind="encrypt",
        )
        dlg.setValue(420)
        assert dlg.value() == 420
        assert dlg.maximum() == 1000
        assert dlg._banner._title_lbl.text() == "Dateien verschlüsseln"
        assert dlg._label.textFormat() == Qt.TextFormat.PlainText

        cancels = [0]
        dlg.canceled.connect(lambda: cancels.__setitem__(0, cancels[0] + 1))
        dlg._on_cancel_clicked()
        dlg._on_cancel_clicked()
        assert cancels[0] == 1  # Emits strictly once

        dlg.close()
        assert dlg._banner._timer.isActive() is False

    def test_audit_unc_drag_drop_rejected_without_touching_filesystem(
        self, qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from PySide6.QtCore import QUrl

        vault = VaultManager.create_vault(tmp_path / "UncDropVault", "UncDropPass!123", kdf_params=FAST_KDF)
        win = MainWindow(
            vault=vault,
            registry=VaultRegistry(tmp_path / "vaults.json"),
            settings=AppSettings(tmp_path / "settings.json"),
            temp_session=TempSessionManager(base_temp_dir=tmp_path),
        )
        try:
            emitted: list[list[Path]] = []
            win._icon_list.external_drop.connect(lambda paths, _dst: emitted.append(paths))
            win._tree_list.external_drop.connect(lambda paths, _dst: emitted.append(paths))

            orig_exists = Path.exists

            def _guarded_exists(self_path: Path) -> bool:
                assert not str(self_path).startswith(("\\\\", "//")), f"UNC path touched: {self_path}"
                return orig_exists(self_path)

            monkeypatch.setattr(Path, "exists", _guarded_exists)

            unc_mime = QMimeData()
            unc_mime.setUrls([QUrl("file://evil.example/share/secret.txt")])
            ev = QDropEvent(
                QPointF(5, 5),
                Qt.DropAction.CopyAction,
                unc_mime,
                Qt.MouseButton.LeftButton,
                Qt.KeyboardModifier.NoModifier,
            )
            win._icon_list.dropEvent(ev)
            win._tree_list.dropEvent(ev)
            assert emitted == []
        finally:
            win.close()

    def test_audit_argon2id_uses_cffi_bytearray_path_without_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import argon2.low_level as al
        from safebox.crypto.kdf import _argon2id_raw_into_bytearray

        pw = bytearray(b"StrongTestPass!99")
        salt = os.urandom(32)
        expected = al.hash_secret_raw(
            bytes(pw), salt, time_cost=2, memory_cost=19456, parallelism=1, hash_len=32, type=al.Type.ID
        )

        def _forbid_fallback(*_args, **_kwargs):
            raise AssertionError("hash_secret_raw fallback must not be used when CFFI binding is available")

        monkeypatch.setattr("safebox.crypto.kdf.hash_secret_raw", _forbid_fallback)
        out = _argon2id_raw_into_bytearray(
            pw, salt, time_cost=2, memory_cost=19456, parallelism=1, hash_len=32
        )
        assert isinstance(out, bytearray)
        assert bytes(out) == expected

    def test_audit_open_vault_rejects_short_salt_and_bad_legacy_fields(self, tmp_path: Path) -> None:
        import base64

        vault_dir = tmp_path / "BadConfigVault"
        vm = VaultManager.create_vault(vault_dir, "ValidPass!12345", kdf_params=FAST_KDF)
        vm.lock()

        cfg_path = vault_dir / VAULT_CONFIG_FILE
        orig = json.loads(cfg_path.read_text(encoding="utf-8"))

        # Short salt -> VaultError (not uncaught ValueError)
        short_salt = dict(orig)
        short_salt["salt"] = base64.b64encode(b"1234").decode("ascii")
        cfg_path.write_text(json.dumps(short_salt), encoding="utf-8")
        with pytest.raises(VaultError):
            VaultManager.open_vault(vault_dir, "ValidPass!12345")

        # Non-integer blob_binding -> VaultError
        bad_binding = dict(orig)
        bad_binding["blob_binding"] = "invalid"
        cfg_path.write_text(json.dumps(bad_binding), encoding="utf-8")
        with pytest.raises(VaultError):
            VaultManager.open_vault(vault_dir, "ValidPass!12345")

        # Non-ASCII vault_id -> VaultError (not uncaught UnicodeEncodeError)
        bad_vid = dict(orig)
        bad_vid["vault_id"] = "äöü123"
        cfg_path.write_text(json.dumps(bad_vid), encoding="utf-8")
        with pytest.raises(VaultError):
            VaultManager.open_vault(vault_dir, "ValidPass!12345")

    def test_audit_frozen_integrity_rejects_unexpected_plugin_and_pyc(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import hashlib
        import main as app_main
        import safebox._frozen_manifest as fm

        exe_dir = tmp_path / "dist_fake"
        (exe_dir / "plugins" / "styles").mkdir(parents=True)
        (exe_dir / "bin").mkdir(parents=True)
        (exe_dir / "modules" / "pypdfium2" / "__pycache__").mkdir(parents=True)
        good_dll = exe_dir / "plugins" / "styles" / "qmodernwindowsstyle.dll"
        good_dll.write_bytes(b"ok")
        good_bin = exe_dir / "bin" / "Qt6Core.dll"
        good_bin.write_bytes(b"qt")
        manifest = {
            "plugins/styles/qmodernwindowsstyle.dll": hashlib.sha256(b"ok").hexdigest(),
            "bin/Qt6Core.dll": hashlib.sha256(b"qt").hexdigest(),
        }
        monkeypatch.setattr(fm, "FROZEN_FILE_HASHES", manifest)

        # Baseline passes
        app_main._verify_frozen_external_assets(exe_dir)

        # Unexpected plugin DLL must fail
        evil_dll = exe_dir / "plugins" / "styles" / "evil.dll"
        evil_dll.write_bytes(b"evil")
        with pytest.raises(RuntimeError, match="unexpected plugin"):
            app_main._verify_frozen_external_assets(exe_dir)
        evil_dll.unlink()

        # Unexpected DLL in bin/ must fail
        evil_bin = exe_dir / "bin" / "evil.dll"
        evil_bin.write_bytes(b"evil")
        with pytest.raises(RuntimeError, match="unexpected binary"):
            app_main._verify_frozen_external_assets(exe_dir)
        evil_bin.unlink()

        # Unexpected .pyc in modules/pypdfium2/__pycache__ must fail
        evil_pyc = exe_dir / "modules" / "pypdfium2" / "__pycache__" / "evil.cpython-315.pyc"
        evil_pyc.write_bytes(b"pyc")
        with pytest.raises(RuntimeError, match="unexpected module"):
            app_main._verify_frozen_external_assets(exe_dir)

    def test_audit_frozen_windows_exe_suppresses_appdata_stderr_log(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import sys
        import main as app_main

        written: list[str] = []

        class _FakePy2exeStderr:
            def write(self, text: str) -> int:
                written.append(text)
                return len(text)

            def flush(self) -> None:
                pass

        monkeypatch.setattr(sys, "frozen", "windows_exe", raising=False)
        monkeypatch.setattr(sys, "stderr", _FakePy2exeStderr())
        monkeypatch.setattr(app_main, "_verify_frozen_external_assets", lambda _d: None)
        app_main._configure_frozen_runtime()
        assert isinstance(sys.stderr, app_main._NullStream)
        app_main._safe_excepthook(RuntimeError, RuntimeError("secret path"), None)
        assert written == []

    def test_messagebox_long_path_not_clipped_and_progress_spacing(self, qapp: QApplication) -> None:
        from PySide6.QtWidgets import QLabel, QMessageBox
        from safebox.ui.progress import ProgressEtaTracker
        from safebox.ui.styles import apply_theme

        apply_theme(qapp, "light")
        long_path = r"C:\Users\Alexander\Documents\SehrLangerOrdnername\ExportierteDateien\Unterverzeichnis2026"
        box = QMessageBox()
        box.setIcon(QMessageBox.Icon.Information)
        box.setTextFormat(Qt.TextFormat.PlainText)
        box.setWindowTitle(tr("dlg.export_done_title"))
        box.setText(tr("dlg.export_done_msg", count=3, path=long_path))
        lbl = box.findChild(QLabel, "qt_msgbox_label")
        assert lbl is not None
        lbl.setWordWrap(True)
        box.show()
        qapp.processEvents()
        try:
            assert "\n\n" in lbl.text()
            assert lbl.width() >= lbl.sizeHint().width()
        finally:
            box.close()

        tracker = ProgressEtaTracker(total_files=10, total_bytes=1024)
        headline = tr("dlg.integrity_step", path="/a/b/c.txt")
        assert "(" not in headline
        label_text = tracker.format_label(headline, 1, 10, 100, 1024)
        assert label_text.startswith(f"{headline}\n\n")

    def test_deleting_selected_folder_in_tree_view_refreshes_cleanly(
        self, qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        vault = VaultManager.create_vault(tmp_path / "DelTreeVault", "DeleteTreePass!1", kdf_params=FAST_KDF)
        parent_dir = vault.create_folder(ROOT_ENTRY_ID, "Parent")
        target_dir = vault.create_folder(parent_dir.entry_id, "ToDelete")
        vault.import_bytes(b"inside", "file.txt", parent_id=target_dir.entry_id)

        win = MainWindow(
            vault=vault,
            registry=VaultRegistry(tmp_path / "vaults.json"),
            settings=AppSettings(tmp_path / "settings.json"),
            temp_session=TempSessionManager(base_temp_dir=tmp_path),
        )
        try:
            win._set_view_mode("tree")
            qapp.processEvents()

            # Expand Parent and select ToDelete (which syncs _current_folder_id = target_dir.entry_id)
            parent_item = win._tree_list.topLevelItem(0)
            assert parent_item is not None and parent_item.text(0) == "Parent"
            parent_item.setExpanded(True)
            qapp.processEvents()
            child_item = parent_item.child(0)
            assert child_item is not None and child_item.text(0) == "ToDelete"
            win._tree_list.setCurrentItem(child_item)
            qapp.processEvents()
            assert win._current_folder_id == target_dir.entry_id

            # Auto-accept delete confirmation dialog
            from PySide6.QtWidgets import QDialog
            from safebox.ui.dialogs import DeleteConfirmDialog

            monkeypatch.setattr(DeleteConfirmDialog, "exec", lambda _self: QDialog.DialogCode.Accepted)
            win._action_delete()

            # Wait for background delete worker to finish and deliver finished_delete signal
            for _ in range(100):
                qapp.processEvents()
                if win._active_worker is None:
                    break
                import time
                time.sleep(0.02)

            assert win._active_worker is None
            assert win._current_folder_id == parent_dir.entry_id
            assert target_dir.entry_id not in win._history
            new_parent = win._tree_list.topLevelItem(0)
            assert new_parent is not None and new_parent.text(0) == "Parent"
            assert new_parent.childCount() == 0
        finally:
            win.close()
