"""Comprehensive tests for SafeBox v1.0.2 features and security invariants."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QHeaderView, QLabel

from safebox.constants import APP_VERSION, VAULT_DATA_DIR
from safebox.crypto import KDFParams, OperationCancelledError
from safebox.i18n import set_language
from safebox.ui.computer_panel import ComputerPanel
from safebox.ui.dialogs import ConflictDialog, ConflictInfo, DeleteConfirmDialog, EntryPropertiesDialog
from safebox.ui.main_window import MainWindow, VaultTreeListWidget, _validate_column_widths
from safebox.ui.progress import ProgressEtaTracker, format_eta
from safebox.vault import AppSettings, VaultError, VaultManager, VaultRegistry
from safebox.vault.manager import _secure_wipe_and_unlink_blob
from safebox.vault.models import ROOT_ENTRY_ID

_FAST_KDF = KDFParams(time_cost=2, memory_cost=19456, parallelism=1)
_TEST_PW = "SafeBoxTest!2026"


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def _make_vault(tmp_path: Path, name: str = "TestVault") -> VaultManager:
    return VaultManager.create_vault(tmp_path / name, _TEST_PW, kdf_params=_FAST_KDF)


class TestVersionAndEta:
    def test_version_is_110(self) -> None:
        assert APP_VERSION == "1.0.2"

    def test_progress_eta_tracker_rates_and_mixed_workload(self) -> None:
        now = [0.0]
        tracker = ProgressEtaTracker(
            total_files=100,
            total_bytes=100 * 1024 * 1024,
            warmup_seconds=0.4,
            clock=lambda: now[0],
        )
        # During warmup -> ETA must be None
        now[0] = 0.1
        fps, mbps, eta = tracker.compute(1, 1024 * 1024)
        assert eta is None
        assert fps == pytest.approx(10.0)
        assert mbps == pytest.approx(10.0)

        # After warmup: 10 files & 50 MiB done in 10s -> 1 file/s (90s rem), 5 MiB/s (10s rem)
        # Conservative max must pick ~90s (not falsely report 10s!)
        now[0] = 10.0
        fps, mbps, eta = tracker.compute(10, 50 * 1024 * 1024)
        assert fps == pytest.approx(1.0)
        assert mbps == pytest.approx(5.0)
        assert eta == pytest.approx(90.0)

        # Reverse mixed workload: 90 files done, only 10 MiB done in 10s -> byte ETA ~90s wins
        now[0] = 10.0
        tracker2 = ProgressEtaTracker(
            total_files=100,
            total_bytes=100 * 1024 * 1024,
            warmup_seconds=0.4,
            clock=lambda: now[0],
        )
        now[0] = 20.0
        _fps, _mbps, eta2 = tracker2.compute(90, 10 * 1024 * 1024)
        assert eta2 == pytest.approx(90.0)

        # Completion -> ETA is 0.0
        _fps, _mbps, eta_done = tracker2.compute(100, 100 * 1024 * 1024)
        assert eta_done == 0.0

    def test_format_eta_localized(self) -> None:
        set_language("de")
        assert format_eta(None) == "Berechne..."
        assert format_eta(12) == "~12 s"
        assert format_eta(125) == "~2:05 min"
        assert format_eta(3661) == "~1:01:01 h"
        set_language("en")
        assert format_eta(None) == "Calculating..."
        set_language("de")

    def test_eta_label_contains_remaining_and_throughput(self) -> None:
        now = [0.0]
        tracker = ProgressEtaTracker(total_files=10, total_bytes=10 * 1024 * 1024, clock=lambda: now[0])
        now[0] = 2.0
        text = tracker.format_label("Working...", 4, 10, 4 * 1024 * 1024, 10 * 1024 * 1024)
        assert "6" in text and "10" in text
        assert "Dateien/s" in text
        assert "MB/s" in text
        assert "Restzeit" in text


class TestDeleteAndSecureWipe:
    def test_delete_confirm_dialog_defaults_off_and_plaintext(self, qapp: QApplication) -> None:
        xss_msg = '<b>Injected</b><img src="x">'
        dlg = DeleteConfirmDialog(xss_msg)
        assert dlg.secure_wipe is False
        labels = dlg.findChildren(QLabel)
        assert any(lbl.textFormat() == Qt.TextFormat.PlainText and lbl.text() == xss_msg for lbl in labels)
        dlg.close()

    def test_batch_delete_ssd_friendly_single_index_write(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        vm = _make_vault(tmp_path)
        ids = [vm.import_bytes(f"data-{i}".encode(), f"file_{i}.txt").entry_id for i in range(40)]

        save_calls = 0
        orig_save = vm._save_index_atomic

        def _counting_save() -> None:
            nonlocal save_calls
            save_calls += 1
            orig_save()

        monkeypatch.setattr(vm, "_save_index_atomic", _counting_save)
        deleted, errors, cancelled = vm.delete_entries(ids, secure_wipe=False)

        assert deleted == 40
        assert errors == []
        assert cancelled is False
        # Must save index EXACTLY ONCE for all 40 files (SSD-friendly!)
        assert save_calls == 1
        assert vm.list_children(ROOT_ENTRY_ID) == []
        assert list((vm.vault_dir / VAULT_DATA_DIR).rglob("*.sbf")) == []
        vm.lock()

    def test_secure_wipe_zeroes_blob_before_unlink(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        vm = _make_vault(tmp_path)
        entry = vm.import_bytes(b"SECRET" * 1000, "wipe_me.bin")
        assert entry.blob_id is not None
        blob_path = vm._blob_path(entry.blob_id)
        data_root = (vm.vault_dir / VAULT_DATA_DIR).resolve()
        assert blob_path.is_file()

        observed_contents: list[bytes] = []
        orig_unlink = Path.unlink

        def _spy_unlink(self_path: Path, missing_ok: bool = False) -> None:
            if self_path.resolve() == blob_path.resolve() and self_path.exists():
                observed_contents.append(self_path.read_bytes())
            orig_unlink(self_path, missing_ok=missing_ok)

        monkeypatch.setattr(Path, "unlink", _spy_unlink)
        ok, cancelled = _secure_wipe_and_unlink_blob(blob_path, data_root)
        assert ok is True
        assert cancelled is False
        assert not blob_path.exists()
        assert len(observed_contents) == 1
        assert observed_contents[0] == b"\x00" * len(observed_contents[0])
        vm.lock()

    def test_secure_wipe_refuses_outside_data_root(self, tmp_path: Path) -> None:
        data_root = tmp_path / "data"
        data_root.mkdir()
        outside = tmp_path / "important.txt"
        outside.write_bytes(b"DO_NOT_WIPE")

        ok, _cancelled = _secure_wipe_and_unlink_blob(outside, data_root)
        assert ok is False
        assert outside.read_bytes() == b"DO_NOT_WIPE"

    def test_secure_wipe_batch_delete_cancel_preserves_remaining_batches(
        self, tmp_path: Path
    ) -> None:
        vm = _make_vault(tmp_path)
        # 30 files -> batch 1 has 25 files, batch 2 has 5 files
        ids = [vm.import_bytes(b"x" * 128, f"f_{i:02d}.bin").entry_id for i in range(30)]

        cancel_flag = [False]

        def _on_item(_name: str, done_items: int, _total_items: int) -> None:
            if done_items >= 5:
                cancel_flag[0] = True

        deleted, errors, cancelled = vm.delete_entries(
            ids,
            secure_wipe=True,
            item_cb=_on_item,
            cancel_check=lambda: cancel_flag[0],
        )
        assert errors == []
        assert cancelled is True
        assert deleted == 25
        remaining = vm.list_children(ROOT_ENTRY_ID)
        assert len(remaining) == 5
        vm.lock()


class TestResizableColumns:
    def test_validate_column_widths_sanitizes_malformed_values(self) -> None:
        defaults = [380, 120, 110, 150]
        assert _validate_column_widths([500, 10, 99999, "bad"], defaults) == [500, 60, 2000, 150]
        assert _validate_column_widths([True, 100, 100, 100], defaults) == [380, 100, 100, 100]
        assert _validate_column_widths("invalid", defaults) == defaults
        assert _validate_column_widths([100, 200], defaults) == defaults

    def test_tree_and_computer_columns_are_interactive_and_resizable(self, qapp: QApplication) -> None:
        tree = VaultTreeListWidget()
        hdr = tree.header()
        for col in range(4):
            assert hdr.sectionResizeMode(col) == QHeaderView.ResizeMode.Interactive
        tree.setColumnWidth(1, 215)
        assert tree.columnWidth(1) == 215
        tree.set_column_widths([420, 160, 130, 180])
        assert [tree.columnWidth(c) for c in range(4)] == [420, 160, 130, 180]

        comp = ComputerPanel()
        chdr = comp._file_view.header()
        for col in (0, 1, 3):
            assert chdr.sectionResizeMode(col) == QHeaderView.ResizeMode.Interactive
        comp.set_column_widths([350, 140, 190])
        assert [comp._file_view.columnWidth(c) for c in (0, 1, 3)] == [350, 140, 190]


class TestFolderPropertiesAndLazyStatusBar:
    def test_subtree_stats_and_multi_stats_deduplicate(self, tmp_path: Path) -> None:
        vm = _make_vault(tmp_path)
        f1 = vm.create_folder(ROOT_ENTRY_ID, "Docs")
        f2 = vm.create_folder(f1.entry_id, "Sub")
        a = vm.import_bytes(b"a" * 100, "a.txt", parent_id=f1.entry_id)
        vm.import_bytes(b"b" * 250, "b.txt", parent_id=f2.entry_id)

        st = vm.get_subtree_stats(f1.entry_id)
        assert st.file_count == 2
        assert st.dir_count == 1
        assert st.total_items == 3
        assert st.total_bytes == 350

        # Passing both parent folder and a child file must NOT double-count
        mst = vm.get_multi_stats([f1.entry_id, a.entry_id])
        assert mst.file_count == 2
        assert mst.dir_count == 2  # f1 + f2
        assert mst.total_bytes == 350
        vm.lock()

    def test_status_bar_not_computed_when_hidden_and_updates_when_shown(
        self, qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        vm = _make_vault(tmp_path)
        folder = vm.create_folder(ROOT_ENTRY_ID, "Photos")
        vm.import_bytes(b"p" * 512, "img.bin", parent_id=folder.entry_id)
        settings = AppSettings(settings_path=tmp_path / "settings.json")
        settings.set("status_bar_visible", False)

        stat_calls = [0]
        orig_get_stats = vm.get_stats
        orig_sub_stats = vm.get_subtree_stats

        def _spy_stats():
            stat_calls[0] += 1
            return orig_get_stats()

        def _spy_sub(eid: str):
            stat_calls[0] += 1
            return orig_sub_stats(eid)

        monkeypatch.setattr(vm, "get_stats", _spy_stats)
        monkeypatch.setattr(vm, "get_subtree_stats", _spy_sub)

        win = MainWindow(vault=vm, registry=VaultRegistry(tmp_path / "vaults.json"), settings=settings)
        try:
            assert stat_calls[0] == 0  # Hidden at startup -> zero computation!
            win._update_status_bar()
            win._on_selection_changed()
            assert stat_calls[0] == 0  # Still hidden -> zero computation!

            # Show status bar -> computes immediately
            win._toggle_status_bar(True)
            assert stat_calls[0] > 0

            # Fullscreen -> stops computing again
            prev = stat_calls[0]
            win._set_gallery_fullscreen(True)
            win._update_status_bar()
            assert stat_calls[0] == prev
        finally:
            win._suppress_temp_warning = True
            win.close()

    def test_entry_properties_dialog_plaintext(self, qapp: QApplication, tmp_path: Path) -> None:
        from safebox.vault.models import SubtreeStats, VaultEntry

        # Even if a crafted entry bypassed validation, EntryPropertiesDialog must render PlainText
        crafted = VaultEntry(
            entry_id="crafted1",
            parent_id=ROOT_ENTRY_ID,
            name="<b>Test</b>",
            is_dir=True,
            size=0,
            created_at=1700000000.0,
            modified_at=1700000000.0,
            blob_id=None,
        )
        dlg = EntryPropertiesDialog(crafted, "/<b>Test</b>", SubtreeStats(file_count=2, dir_count=1, total_bytes=1024))
        labels = dlg.findChildren(QLabel)
        assert all(lbl.textFormat() == Qt.TextFormat.PlainText for lbl in labels)
        assert any("<b>Test</b>" in lbl.text() for lbl in labels)
        assert any("1.024" in lbl.text() for lbl in labels)
        dlg.close()


class TestConflictResolution:
    def test_find_unique_name_handles_chain_collisions(self) -> None:
        existing = {"photo.jpg", "photo (2).jpg", "photo (3).jpg", "photo (4).jpg"}
        assert VaultManager.find_unique_name(existing, "photo.jpg") == "photo (5).jpg"
        assert VaultManager.find_unique_name(existing, "PHOTO.JPG") == "PHOTO (5).JPG"
        assert VaultManager.find_unique_name(existing, "new.jpg") == "new.jpg"

    def test_import_file_atomic_overwrite_and_rollback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        vm = _make_vault(tmp_path)
        orig = vm.import_bytes(b"ORIGINAL_DATA", "report.txt")
        orig_blob_id = orig.blob_id
        assert orig_blob_id is not None
        orig_blob_path = vm._blob_path(orig_blob_id)

        new_src = tmp_path / "report.txt"
        new_src.write_bytes(b"UPDATED_DATA_123")

        # 1. Simulated index write failure must keep original file & blob 100% intact
        orig_save = vm._save_index_atomic
        monkeypatch.setattr(
            vm,
            "_save_index_atomic",
            lambda: (_ for _ in ()).throw(OSError("Disk full")),
        )
        with pytest.raises(OSError):
            vm.import_file(new_src, ROOT_ENTRY_ID, overwrite_entry_id=orig.entry_id)

        assert vm.decrypt_to_ram(orig.entry_id) == b"ORIGINAL_DATA"
        assert vm.get_entry(orig.entry_id).blob_id == orig_blob_id
        assert orig_blob_path.is_file()

        # 2. Successful atomic overwrite swaps blob_id and removes old blob
        monkeypatch.setattr(vm, "_save_index_atomic", orig_save)
        updated = vm.import_file(new_src, ROOT_ENTRY_ID, overwrite_entry_id=orig.entry_id)
        assert updated.entry_id == orig.entry_id
        assert updated.blob_id != orig_blob_id
        assert vm.decrypt_to_ram(orig.entry_id) == b"UPDATED_DATA_123"
        assert not orig_blob_path.exists()
        vm.lock()

    def test_import_folder_merge_preserves_unrelated_files(self, tmp_path: Path) -> None:
        vm = _make_vault(tmp_path)
        existing_dir = vm.create_folder(ROOT_ENTRY_ID, "Docs")
        keep = vm.import_bytes(b"KEEP_ME", "keep.txt", parent_id=existing_dir.entry_id)
        collide = vm.import_bytes(b"OLD", "same.txt", parent_id=existing_dir.entry_id)

        host_docs = tmp_path / "host" / "Docs"
        host_docs.mkdir(parents=True)
        (host_docs / "same.txt").write_bytes(b"NEW")
        (host_docs / "added.txt").write_bytes(b"ADDED")

        vm.import_folder(
            host_docs,
            ROOT_ENTRY_ID,
            merge_into_folder_id=existing_dir.entry_id,
            conflict_decisions={"same.txt": ("overwrite", None)},
        )

        assert vm.decrypt_to_ram(keep.entry_id) == b"KEEP_ME"
        assert vm.decrypt_to_ram(collide.entry_id) == b"NEW"
        names = {e.name for e in vm.list_children(existing_dir.entry_id)}
        assert names == {"keep.txt", "same.txt", "added.txt"}
        vm.lock()

    def test_copy_and_move_refuse_type_mismatch_and_self_overwrite(self, tmp_path: Path) -> None:
        vm = _make_vault(tmp_path)
        sub = vm.create_folder(ROOT_ENTRY_ID, "Sub")
        file_root = vm.import_bytes(b"hello", "item", parent_id=ROOT_ENTRY_ID)
        _dir_sub = vm.create_folder(sub.entry_id, "item")

        # Cross-type overwrite (file -> folder) must raise
        with pytest.raises(VaultError):
            vm.copy_entry(file_root.entry_id, sub.entry_id, conflict_action="overwrite")
        with pytest.raises(VaultError):
            vm.move_entry(file_root.entry_id, sub.entry_id, conflict_action="overwrite")

        # Self-copy overwrite into same folder must raise
        with pytest.raises(VaultError):
            vm.copy_entry(file_root.entry_id, ROOT_ENTRY_ID, conflict_action="overwrite")
        vm.lock()

    def test_conflict_dialog_disables_overwrite_on_mismatch_and_validates_rename(
        self, qapp: QApplication
    ) -> None:
        info = ConflictInfo(
            name="data",
            target_path="/",
            incoming_is_dir=False,
            existing_is_dir=True,
            existing_size=0,
            existing_modified=0.0,
            new_size=123,
            new_modified=0.0,
            suggested_name="data (2)",
            existing_names_lower=frozenset({"data"}),
        )
        dlg = ConflictDialog(info)
        assert dlg._overwrite_btn.isEnabled() is False
        # Entering an already existing name shows error and keeps dialog open
        dlg._name_edit.setText("data")
        dlg._choose_rename()
        assert not dlg._error_lbl.isHidden()
        # Entering invalid path traversal chars is rejected
        dlg._name_edit.setText("../evil")
        dlg._choose_rename()
        assert not dlg._error_lbl.isHidden()
        dlg.close()


class TestMasterKeyRotationProgress:
    def test_rotation_reports_progress_and_cancel_rolls_back(self, tmp_path: Path) -> None:
        vm = _make_vault(tmp_path)
        entries = [vm.import_bytes(f"payload-{i}".encode() * 100, f"r_{i}.bin") for i in range(5)]

        progress_events: list[tuple[int, int, int, int]] = []
        with pytest.raises(OperationCancelledError):
            vm.change_password(
                _TEST_PW,
                "NewMasterPass!2026",
                rotate_master_key=True,
                progress_cb=lambda df, tf, db, tb: progress_events.append((df, tf, db, tb)),
                cancel_check=lambda: len(progress_events) >= 2,
            )

        assert len(progress_events) >= 2
        # Original password & data must remain completely intact after cancel!
        vm.lock()
        reopened = VaultManager.open_vault(tmp_path / "TestVault", _TEST_PW)
        for i, e in enumerate(entries):
            assert reopened.decrypt_to_ram(e.entry_id) == f"payload-{i}".encode() * 100
        reopened.lock()
