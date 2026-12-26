"""Unit tests for encrypted folder vault storage, CRUD, multi-vault, and auto-discovery."""

from __future__ import annotations

from pathlib import Path

import pytest

from safebox.constants import DEFAULT_VAULT_NAME, KDF_ARGON2ID, KDF_PBKDF2, VAULT_DATA_DIR
from safebox.crypto import InvalidPasswordError, KDFParams
from safebox.vault import (
    VaultError,
    VaultManager,
    VaultRegistry,
    discover_vaults,
    is_valid_vault_dir,
)
from safebox.vault.models import ROOT_ENTRY_ID

FAST_KDF = KDFParams(algorithm=KDF_ARGON2ID, time_cost=2, memory_cost=19456, parallelism=1)


class TestVaultLifecycleAndStorage:
    def test_create_lock_reopen_and_wrong_password(self, tmp_path: Path) -> None:
        vault_dir = tmp_path / "MyVault"
        vm = VaultManager.create_vault(vault_dir, "MasterPass!123", name="USB Tresor", kdf_params=FAST_KDF)
        assert is_valid_vault_dir(vault_dir)
        assert vm.name == "USB Tresor"
        assert vm.cipher_name == "AES-256-XTS"

        entry = vm.import_bytes(b"Geheimer Textinhalt", "geheim_steuer_2026.txt")
        vm.lock()
        assert vm.is_locked

        with pytest.raises(VaultError):
            vm.list_children()

        with pytest.raises(InvalidPasswordError):
            VaultManager.open_vault(vault_dir, "FalschesPasswort")

        vm2 = VaultManager.open_vault(vault_dir, "MasterPass!123")
        children = vm2.list_children()
        assert len(children) == 1
        assert children[0].entry_id == entry.entry_id
        assert children[0].name == "geheim_steuer_2026.txt"
        assert vm2.decrypt_to_ram(entry.entry_id) == b"Geheimer Textinhalt"
        vm2.lock()

    def test_encrypted_folder_structure_hides_filenames_and_plaintext(self, tmp_path: Path) -> None:
        vault_dir = tmp_path / "VaultSecret"
        vm = VaultManager.create_vault(vault_dir, "SecretPass#99", kdf_params=FAST_KDF)
        folder = vm.create_folder(ROOT_ENTRY_ID, "VertraulicheVertraege")
        vm.import_bytes(b"SUPER_SECRET_MARKER_XYZ_987", "Gehaltsabrechnung_Chef.pdf", parent_id=folder.entry_id)
        vm.lock()

        # Verify no plaintext filename or payload bytes appear anywhere on disk inside vault_dir
        all_files = list(vault_dir.rglob("*"))
        blob_files = list((vault_dir / VAULT_DATA_DIR).rglob("*.sbf"))
        assert len(blob_files) == 1

        for path in all_files:
            assert "VertraulicheVertraege" not in path.name
            assert "Gehaltsabrechnung" not in path.name
            if path.is_file():
                raw = path.read_bytes()
                assert b"SUPER_SECRET_MARKER_XYZ_987" not in raw
                assert b"Gehaltsabrechnung_Chef.pdf" not in raw
                assert b"VertraulicheVertraege" not in raw

    def test_per_file_incremental_writes_do_not_modify_other_blobs(self, tmp_path: Path) -> None:
        vault_dir = tmp_path / "IncrementalVault"
        vm = VaultManager.create_vault(vault_dir, "IncrementalPass!1", kdf_params=FAST_KDF)
        e1 = vm.import_bytes(b"First file payload", "first.txt")
        blob1_path = next((vault_dir / VAULT_DATA_DIR).rglob(f"{e1.blob_id}.sbf"))
        blob1_bytes_before = blob1_path.read_bytes()

        # Adding a second file must create a separate .sbf and leave the first blob untouched
        e2 = vm.import_bytes(b"Second file payload", "second.txt")
        blob2_path = next((vault_dir / VAULT_DATA_DIR).rglob(f"{e2.blob_id}.sbf"))
        assert blob1_path != blob2_path
        assert blob1_path.read_bytes() == blob1_bytes_before
        vm.lock()

    def test_change_password_preserves_files(self, tmp_path: Path) -> None:
        vault_dir = tmp_path / "PassChangeVault"
        vm = VaultManager.create_vault(vault_dir, "OldMasterPass!1", kdf_params=FAST_KDF)
        e = vm.import_bytes(b"Persistent data", "keep.bin")

        with pytest.raises(InvalidPasswordError):
            vm.change_password("WrongOldPass123!", "NewMasterPass!2")

        new_kdf = KDFParams(algorithm=KDF_PBKDF2, iterations=600_000)
        vm.change_password("OldMasterPass!1", "NewMasterPass!2", kdf_params=new_kdf)
        vm.lock()

        with pytest.raises(InvalidPasswordError):
            VaultManager.open_vault(vault_dir, "OldMasterPass!1")

        vm2 = VaultManager.open_vault(vault_dir, "NewMasterPass!2")
        assert vm2.kdf_name == KDF_PBKDF2
        assert vm2.decrypt_to_ram(e.entry_id) == b"Persistent data"
        vm2.lock()


class TestVaultCRUDAndTree:
    def test_folder_import_export_rename_move_copy_delete_search(self, tmp_path: Path) -> None:
        host_src = tmp_path / "host_src"
        (host_src / "SubA").mkdir(parents=True)
        (host_src / "hello.txt").write_text("Hallo Welt!", encoding="utf-8")
        (host_src / "SubA" / "nested.json").write_text('{"ok": true}', encoding="utf-8")

        vault_dir = tmp_path / "CrudVault"
        vm = VaultManager.create_vault(vault_dir, "CrudMasterPass!1", kdf_params=FAST_KDF)

        imported_folder = vm.import_folder(host_src)
        assert vm.get_virtual_path(imported_folder.entry_id) == "/host_src"

        # Search
        results = vm.search("nested")
        assert len(results) == 1
        nested_entry = results[0]
        assert vm.get_virtual_path(nested_entry.entry_id) == "/host_src/SubA/nested.json"

        # Rename
        vm.rename_entry(nested_entry.entry_id, "renamed.json")
        assert vm.get_virtual_path(nested_entry.entry_id) == "/host_src/SubA/renamed.json"

        # Copy
        target_dir = vm.create_folder(ROOT_ENTRY_ID, "Archiv")
        copied = vm.copy_entry(nested_entry.entry_id, target_dir.entry_id)
        assert copied.entry_id != nested_entry.entry_id
        assert copied.blob_id != nested_entry.blob_id
        assert vm.decrypt_to_ram(copied.entry_id) == b'{"ok": true}'

        # Move
        vm.move_entry(copied.entry_id, ROOT_ENTRY_ID)
        assert vm.get_virtual_path(copied.entry_id) == "/renamed.json"

        # Guard against moving folder into itself
        with pytest.raises(VaultError):
            vm.move_entry(imported_folder.entry_id, imported_folder.entry_id)

        # Export entire folder recursively to host
        export_dst = tmp_path / "exported"
        exported_root = vm.export_entry(imported_folder.entry_id, export_dst)
        assert (exported_root / "hello.txt").read_text(encoding="utf-8") == "Hallo Welt!"
        assert (exported_root / "SubA" / "renamed.json").read_text(encoding="utf-8") == '{"ok": true}'

        # Stats check
        stats = vm.get_stats()
        assert stats.file_count == 3  # hello.txt, renamed.json, moved copy
        assert stats.dir_count == 3   # host_src, SubA, Archiv

        # Delete folder subtree and verify blobs removed from disk
        deleted = vm.delete_entry(imported_folder.entry_id)
        assert deleted == 4  # host_src + SubA + hello.txt + renamed.json
        remaining_blobs = list((vault_dir / VAULT_DATA_DIR).rglob("*.sbf"))
        assert len(remaining_blobs) == 1  # only the moved copy remains
        vm.lock()

    def test_multi_folder_import_handles_large_trees_and_progress(self, tmp_path: Path) -> None:
        vault = VaultManager.create_vault(tmp_path / "BatchVault", "BatchMasterPass!1", kdf_params=FAST_KDF)
        folders = []
        for idx in range(3):
            fdir = tmp_path / f"Ordner_{idx + 1}"
            (fdir / "Unterordner").mkdir(parents=True)
            for j in range(10):
                (fdir / f"file_{j}.bin").write_bytes(bytes([idx, j]) * 512)
            (fdir / "Unterordner" / "deep.txt").write_text(f"Folder {idx + 1}", encoding="utf-8")
            folders.append(fdir)

        progress_events: list[tuple[str, int, int]] = []
        errors: list[str] = []
        for fdir in folders:
            vault.import_folder(
                fdir,
                ROOT_ENTRY_ID,
                file_cb=lambda fn, done, tot: progress_events.append((fn, done, tot)),
                errors=errors,
            )

        assert errors == []
        assert len(progress_events) > 0
        stats = vault.get_stats()
        assert stats.dir_count == 6   # 3 top folders + 3 subfolders
        assert stats.file_count == 33  # 3 * 11 files
        vault.lock()


class TestIntegrityAndTempSession:
    def test_verify_integrity_detects_corrupted_missing_and_orphaned_files(self, tmp_path: Path) -> None:
        vault_dir = tmp_path / "IntegrityVault"
        vm = VaultManager.create_vault(vault_dir, "CheckMasterPass!1", kdf_params=FAST_KDF)
        ok_entry = vm.import_bytes(b"intact data 12345", "ok.txt")
        bad_entry = vm.import_bytes(b"corrupt me later" * 20, "damaged.bin")
        missing_entry = vm.import_bytes(b"delete my blob", "missing.txt")

        # Healthy initially
        report0 = vm.verify_integrity()
        assert report0.is_healthy is True
        assert report0.checked_files == 3
        assert report0.ok_files == 3

        # Corrupt one blob on disk
        bad_blob = next((vault_dir / VAULT_DATA_DIR).rglob(f"{bad_entry.blob_id}.sbf"))
        raw = bytearray(bad_blob.read_bytes())
        raw[-5] ^= 0xFF
        bad_blob.write_bytes(bytes(raw))

        # Delete another blob on disk
        missing_blob = next((vault_dir / VAULT_DATA_DIR).rglob(f"{missing_entry.blob_id}.sbf"))
        missing_blob.unlink()

        # Plant an orphaned temp file in data/
        orphan = vault_dir / VAULT_DATA_DIR / "orphan_leftover.sbf.tmp"
        orphan.write_bytes(b"partial crash data")

        report1 = vm.verify_integrity()
        assert report1.is_healthy is False
        assert report1.checked_files == 3
        assert report1.ok_files == 1
        assert len(report1.issues) == 2
        assert len(report1.orphaned_blobs) == 1
        assert orphan in report1.orphaned_blobs

        # Clean orphan blobs and re-check
        removed = vm.cleanup_orphaned_blobs(report1.orphaned_blobs)
        assert removed == 1
        assert not orphan.exists()
        assert vm.decrypt_to_ram(ok_entry.entry_id) == b"intact data 12345"
        vm.lock()

    def test_temp_session_manager_wipes_and_removes_files_on_cleanup(self, tmp_path: Path) -> None:
        from safebox.vault import TempSessionManager

        vault = VaultManager.create_vault(tmp_path / "TempVault", "TempMasterPass!1", kdf_params=FAST_KDF)
        entry = vault.import_bytes(b"Sensitive file opened externally", "vertrag.txt")

        temp_root = tmp_path / "temp_area"
        temp_root.mkdir()
        session = TempSessionManager(base_temp_dir=temp_root)

        extracted = session.extract_for_external_open(vault, entry.entry_id)
        assert extracted.is_file()
        assert extracted.read_bytes() == b"Sensitive file opened externally"
        session_dir = session.session_dir
        assert session_dir is not None and session_dir.is_dir()

        session.cleanup()
        assert not extracted.exists()
        assert not session_dir.exists()
        assert list(temp_root.rglob("*")) == []
        vault.lock()


class TestMultiVaultDiscovery:
    def test_auto_discovery_prioritizes_default_myvault(self, tmp_path: Path) -> None:
        app_dir = tmp_path / "usb_app"
        app_dir.mkdir()
        reg = VaultRegistry(tmp_path / "vaults.json")

        # Create a secondary vault and register it
        other_vault = tmp_path / "WorkVault"
        VaultManager.create_vault(other_vault, "WorkMasterPass!1", name="Arbeit", kdf_params=FAST_KDF).lock()
        reg.register(other_vault)

        # Create default MyVault parallel to app_dir
        default_vault = app_dir / DEFAULT_VAULT_NAME
        VaultManager.create_vault(default_vault, "DefaultMasterPass!2", name="Mein USB Tresor", kdf_params=FAST_KDF).lock()

        found = discover_vaults(base_dir=app_dir, registry=reg)
        assert len(found) >= 2
        assert found[0].path == default_vault.resolve()
        assert found[0].is_default_discovered is True
        assert any(v.path == other_vault.resolve() for v in found)

        # Clearing recent vault list empties registry cleanly
        reg.clear()
        assert reg.load_paths() == []
