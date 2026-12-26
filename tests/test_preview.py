"""Automated tests for 100% in-RAM preview (Images, Text/Code/CSV, PDF, Audio) and MainWindow UI."""

from __future__ import annotations

import io
import os
import struct
import tempfile
import wave
from pathlib import Path

import pytest
from PIL import Image
from PySide6.QtCore import QPoint, QPointF, Qt
from PySide6.QtGui import QWheelEvent
from PySide6.QtWidgets import QApplication

from safebox.constants import KDF_ARGON2ID
from safebox.crypto import KDFParams
from safebox.ui.main_window import MainWindow
from safebox.ui.preview_panel import PreviewPanel, classify_preview_kind
from safebox.vault import AppSettings, TempSessionManager, VaultManager, VaultRegistry
from safebox.vault.models import ROOT_ENTRY_ID

FAST_KDF = KDFParams(algorithm=KDF_ARGON2ID, time_cost=2, memory_cost=19456, parallelism=1)


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def _make_png_bytes() -> bytes:
    img = Image.new("RGB", (64, 48), color=(42, 128, 210))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def _make_webp_bytes() -> bytes:
    img = Image.new("RGB", (40, 30), color=(200, 90, 40))
    buf = io.BytesIO()
    img.save(buf, format="WEBP")
    return buf.getvalue()


def _make_animated_gif_bytes() -> bytes:
    f1 = Image.new("RGB", (32, 32), color=(255, 0, 0))
    f2 = Image.new("RGB", (32, 32), color=(0, 255, 0))
    buf = io.BytesIO()
    f1.save(buf, format="GIF", save_all=True, append_images=[f2], duration=100, loop=0)
    return buf.getvalue()


def _make_minimal_pdf_bytes() -> bytes:
    """Create a valid 1-page PDF document purely in memory."""
    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 100] /Contents 4 0 R >>\nendobj\n",
        b"4 0 obj\n<< /Length 26 >>\nstream\n0.2 0.4 0.8 rg 10 10 50 50 re f\nendstream\nendobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def _make_wav_bytes() -> bytes:
    """Generate a valid 0.25-second 16-bit PCM WAV tone purely in memory."""
    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(8000)
        samples = [int(8000 * ((i % 20) / 20.0 - 0.5)) for i in range(2000)]
        wf.writeframes(struct.pack("<" + "h" * len(samples), *samples))
    return buf.getvalue()


class TestInRamPreview:
    def test_all_preview_types_run_strictly_in_ram_without_temp_files(
        self, qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # Isolate temp dir to verify ZERO unencrypted temp files are ever written
        isolated_tmp = tmp_path / "isolated_tmp"
        isolated_tmp.mkdir()
        monkeypatch.setenv("TEMP", str(isolated_tmp))
        monkeypatch.setenv("TMP", str(isolated_tmp))
        tempfile.tempdir = str(isolated_tmp)

        vault = VaultManager.create_vault(tmp_path / "PreviewVault", "PreviewPass!1", kdf_params=FAST_KDF)
        png_entry = vault.import_bytes(_make_png_bytes(), "photo.png")
        webp_entry = vault.import_bytes(_make_webp_bytes(), "graphic.webp")
        gif_entry = vault.import_bytes(_make_animated_gif_bytes(), "anim.gif")
        json_entry = vault.import_bytes(b'{"cipher":"AES-256-XTS","ok":true}', "config.json")
        csv_entry = vault.import_bytes(b"Name,Wert\nTresor,Sicher\nMode,XTS\n", "daten.csv")
        pdf_entry = vault.import_bytes(_make_minimal_pdf_bytes(), "dokument.pdf")
        wav_entry = vault.import_bytes(_make_wav_bytes(), "audio.wav")

        panel = PreviewPanel()
        assert not hasattr(panel, "_ram_badge")
        decrypt_fn = lambda eid, max_b: vault.decrypt_to_ram(eid, max_bytes=max_b)

        # PNG + Ctrl+Wheel zoom
        assert classify_preview_kind(png_entry) == "image"
        panel.preview_entry(png_entry, decrypt_fn)
        assert panel.active_preview_page() == PreviewPanel.PAGE_IMAGE
        assert panel._image_pixmap is not None and panel._image_pixmap.width() == 64
        wheel_in = QWheelEvent(
            QPointF(10, 10),
            QPointF(10, 10),
            QPoint(0, 0),
            QPoint(0, 120),
            Qt.MouseButton.NoButton,
            Qt.KeyboardModifier.ControlModifier,
            Qt.ScrollPhase.NoScrollPhase,
            False,
        )
        assert panel.eventFilter(panel._img_scroll.viewport(), wheel_in) is True
        assert panel._image_fit is False

        # WEBP
        panel.preview_entry(webp_entry, decrypt_fn)
        assert panel.active_preview_page() == PreviewPanel.PAGE_IMAGE
        assert panel._image_pixmap is not None and panel._image_pixmap.width() == 40

        # Animated GIF
        panel.preview_entry(gif_entry, decrypt_fn)
        assert panel.active_preview_page() == PreviewPanel.PAGE_IMAGE
        assert panel._gif_movie is not None

        # JSON
        panel.preview_entry(json_entry, decrypt_fn)
        assert panel.active_preview_page() == PreviewPanel.PAGE_TEXT
        assert '"AES-256-XTS"' in panel._text_edit.toPlainText()

        # CSV + table view
        panel.preview_entry(csv_entry, decrypt_fn)
        assert panel.active_preview_page() == PreviewPanel.PAGE_TEXT
        assert panel._csv_table.rowCount() == 2

        # PDF in RAM + Ctrl+Wheel zoom
        panel.preview_entry(pdf_entry, decrypt_fn)
        assert panel.active_preview_page() == PreviewPanel.PAGE_PDF
        assert panel._pdf_doc is not None and len(panel._pdf_doc) == 1
        assert panel._pdf_label.pixmap() is not None and not panel._pdf_label.pixmap().isNull()
        pdf_zoom_before = panel._pdf_zoom
        wheel_pdf = QWheelEvent(
            QPointF(10, 10),
            QPointF(10, 10),
            QPoint(0, 0),
            QPoint(0, 120),
            Qt.MouseButton.NoButton,
            Qt.KeyboardModifier.ControlModifier,
            Qt.ScrollPhase.NoScrollPhase,
            False,
        )
        assert panel.eventFilter(panel._pdf_scroll.viewport(), wheel_pdf) is True
        assert panel._pdf_zoom > pdf_zoom_before

        # Audio WAV in RAM via QBuffer (starts muted at volume 0)
        panel.preview_entry(wav_entry, decrypt_fn)
        assert panel.active_preview_page() == PreviewPanel.PAGE_MEDIA
        assert panel._media_buffer is not None and panel._media_buffer.isOpen()
        assert panel._vol_slider.value() == 0
        assert panel._audio_output.isMuted() is True
        assert panel._audio_output.volume() == 0.0
        panel._toggle_play_pause()
        qapp.processEvents()
        panel._stop_media()

        # Video MP4 triggers automatic silent playback (volume 0, muted) when autoplay is enabled
        mp4_entry = vault.import_bytes(b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom", "clip.mp4")
        played_called = []
        orig_play = panel._player.play
        monkeypatch.setattr(panel._player, "play", lambda: played_called.append(True))
        panel.set_video_autoplay(True)
        panel.preview_entry(mp4_entry, decrypt_fn)
        assert panel.active_preview_page() == PreviewPanel.PAGE_MEDIA
        assert played_called == [True]
        assert panel._audio_output.isMuted() is True
        assert panel._audio_output.volume() == 0.0

        # When autoplay is disabled, selecting a video does not auto-call play()
        played_called.clear()
        panel.set_video_autoplay(False)
        panel.preview_entry(mp4_entry, decrypt_fn)
        assert played_called == []
        panel.set_video_autoplay(True)
        monkeypatch.setattr(panel._player, "play", orig_play)

        # Cleanup releases RAM buffers
        panel.clear()
        assert panel._media_buffer is None
        assert panel._pdf_doc is None
        assert panel._gif_movie is None

        # Verify ZERO temp files were created anywhere in isolated_tmp
        assert list(isolated_tmp.rglob("*")) == []
        vault.lock()


class TestMainWindowIntegration:
    def test_mainwindow_views_gallery_darkmode_collapse_and_temp_cleanup(
        self, qapp: QApplication, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        vault = VaultManager.create_vault(tmp_path / "MyVault", "UiTestMaster!99", kdf_params=FAST_KDF)
        sub = vault.create_folder(ROOT_ENTRY_ID, "Dokumente")
        txt = vault.import_bytes(b"Hallo aus dem verschluesselten Tresor!", "notiz.txt", parent_id=sub.entry_id)
        vault.import_bytes(_make_png_bytes(), "bild.png", parent_id=sub.entry_id)
        reg = VaultRegistry(tmp_path / "vaults.json")
        settings = AppSettings(tmp_path / "settings.json")
        temp_root = tmp_path / "ext_tmp"
        temp_root.mkdir()
        temp_session = TempSessionManager(base_temp_dir=temp_root)

        win = MainWindow(vault=vault, registry=reg, settings=settings, temp_session=temp_session)
        qapp.processEvents()

        # SafeBox title with active vault name
        assert win.windowTitle() == f"SafeBox: {vault.name}"

        # Navigate to subfolder in Icons mode
        win._navigate_to(sub.entry_id)
        assert "/Dokumente" in win._breadcrumb.text()
        assert win._icon_list.count() == 2

        # Select text file and verify in-RAM preview activates automatically
        for i in range(win._icon_list.count()):
            if win._icon_list.item(i).text() == "notiz.txt":
                win._icon_list.setCurrentRow(i)
                break
        qapp.processEvents()
        assert win._preview_panel.active_preview_page() == PreviewPanel.PAGE_TEXT
        assert "Hallo aus dem verschluesselten Tresor!" in win._preview_panel._text_edit.toPlainText()

        # Switch to fused Tree/List View from subfolder: full upward tree from root is built & expanded
        win._set_view_mode("tree")
        assert win._tree_list.topLevelItemCount() == 1
        top_doc = win._tree_list.topLevelItem(0)
        assert top_doc is not None and top_doc.text(0) == "Dokumente"
        assert top_doc.isExpanded() is True
        assert top_doc.childCount() == 2

        # Fullscreen button is visible in PreviewPanel even outside Gallery mode
        assert not win._preview_panel._fullscreen_btn.isHidden()

        # Switch to Miniaturansicht (async in-RAM thumbnails)
        win._set_view_mode("thumbnails")
        assert win._thumb_list.count() == 2
        if win._thumb_worker is not None:
            win._thumb_worker.wait(5000)
        qapp.processEvents()
        assert len(win._thumb_cache) >= 1

        # Switch to Galerieansicht (big preview on top + horizontal filmstrip below)
        win._set_view_mode("gallery")
        assert win._workspace_stack.currentIndex() == 1
        assert win._filmstrip_list.count() == 2
        assert win._preview_panel.parentWidget() is win._gallery_preview_host
        if win._thumb_worker is not None:
            win._thumb_worker.wait(5000)
        qapp.processEvents()

        # Gallery Fullscreen + background Left/Right arrow stepping
        win._set_gallery_fullscreen(True)
        assert win.is_gallery_fullscreen is True
        assert win._filmstrip_list.isVisible() is False
        row_before = win._filmstrip_list.currentRow()
        win.step_gallery(1 if row_before == 0 else -1)
        qapp.processEvents()
        assert win._filmstrip_list.currentRow() != row_before
        win._set_gallery_fullscreen(False)
        assert win.is_gallery_fullscreen is False
        assert win._filmstrip_list.isVisible() is True

        # Live i18n language switching (DE <-> EN) and locale key parity
        import json
        de_keys = set(json.loads(Path("src/safebox/locales/de.json").read_text("utf-8")).keys())
        en_keys = set(json.loads(Path("src/safebox/locales/en.json").read_text("utf-8")).keys())
        assert de_keys == en_keys

        win._set_language("en")
        assert settings.get("language") == "en"
        assert "Path:" in win._breadcrumb.text()
        win._set_language("de")
        assert settings.get("language") == "de"
        assert "Pfad:" in win._breadcrumb.text()

        # Switch back to Miniaturansicht restores right-hand preview host
        win._set_view_mode("thumbnails")
        assert win._workspace_stack.currentIndex() == 0
        assert win._preview_panel.parentWidget() is win._right_preview_host

        # Search filter works across views
        win._search_edit.setText("notiz")
        assert win._thumb_list.count() == 1
        win._search_edit.setText("nichtvorhanden")
        assert win._thumb_list.count() == 0
        win._search_edit.clear()

        # Dark Mode toggle persists
        win._set_dark_mode(True)
        assert settings.get("theme") == "dark"
        win._set_dark_mode(False)
        assert settings.get("theme") == "light"

        # Collapsible Mein Computer panel
        win._computer_panel.set_collapsed(True)
        assert win._computer_panel.is_collapsed is True
        assert settings.get("computer_collapsed") is True
        win._computer_panel.set_collapsed(False)
        assert win._computer_panel.is_collapsed is False

        # Verify Drag & Drop is active on viewport for ALL 4 view modes
        from PySide6.QtCore import QMimeData, QUrl
        from PySide6.QtGui import QDropEvent

        sample_file = tmp_path / "drop_sample.txt"
        sample_file.write_text("dropped", encoding="utf-8")
        imported_via_drop: list[list[Path]] = []
        monkeypatch.setattr(win, "_import_host_paths", lambda paths, _dst: imported_via_drop.append(paths))

        for view_widget in (win._icon_list, win._tree_list, win._thumb_list, win._filmstrip_list):
            assert view_widget.acceptDrops() is True
            assert view_widget.viewport().acceptDrops() is True
            mime = QMimeData()
            mime.setUrls([QUrl.fromLocalFile(str(sample_file))])
            ev = QDropEvent(
                QPointF(10, 10),
                Qt.DropAction.CopyAction,
                mime,
                Qt.MouseButton.LeftButton,
                Qt.KeyboardModifier.NoModifier,
            )
            view_widget.dropEvent(ev)
        qapp.processEvents()
        assert len(imported_via_drop) == 4
        assert all(p == [sample_file] for p in imported_via_drop)

        # Simulate externally extracted temp file and confirm close() wipes it
        extracted = temp_session.extract_for_external_open(vault, txt.entry_id)
        assert extracted.is_file()

        win.close()
        qapp.processEvents()
        assert vault.is_locked
        assert not extracted.exists()
        assert list(temp_root.rglob("*")) == []

    def test_arrow_key_navigation_all_views_and_inputs(self, qapp: QApplication, tmp_path: Path) -> None:
        from PySide6.QtTest import QTest

        vault = VaultManager.create_vault(tmp_path / "NavVault", "NavTestPass!99", kdf_params=FAST_KDF)
        folder = vault.create_folder(ROOT_ENTRY_ID, "Ordner")
        vault.import_bytes(b"inside", "inside.txt", parent_id=folder.entry_id)
        for i in range(16):
            vault.import_bytes(f"file {i}".encode("utf-8"), f"f{i}.txt")

        win = MainWindow(
            vault=vault,
            registry=VaultRegistry(tmp_path / "vaults.json"),
            settings=AppSettings(tmp_path / "settings.json"),
            temp_session=TempSessionManager(base_temp_dir=tmp_path / "tmp"),
        )
        win.resize(900, 700)
        win.show()
        qapp.processEvents()

        try:
            # 1. Icons view: Left/Right AND Up/Down work natively on QListWidget
            win._set_view_mode("icons")
            win._icon_list.doItemsLayout()
            qapp.processEvents()
            win._icon_list.setFocus()
            win._icon_list.setCurrentRow(0)
            QTest.keyClick(win._icon_list, Qt.Key.Key_Right)
            assert win._icon_list.currentRow() == 1
            QTest.keyClick(win._icon_list, Qt.Key.Key_Left)
            assert win._icon_list.currentRow() == 0
            assert (
                win._icon_list.visualItemRect(win._icon_list.item(win._icon_list.count() - 1)).y()
                > win._icon_list.visualItemRect(win._icon_list.item(0)).y()
            ), f"vp={win._icon_list.viewport().size()}"
            QTest.keyClick(win._icon_list, Qt.Key.Key_Down)
            down_row = win._icon_list.currentRow()
            assert down_row > 0
            QTest.keyClick(win._icon_list, Qt.Key.Key_Up)
            assert win._icon_list.currentRow() == 0

            # 2. Thumbnails view: Left/Right AND Up/Down work natively
            win._set_view_mode("thumbnails")
            win._thumb_list.doItemsLayout()
            qapp.processEvents()
            win._thumb_list.setFocus()
            win._thumb_list.setCurrentRow(0)
            QTest.keyClick(win._thumb_list, Qt.Key.Key_Right)
            assert win._thumb_list.currentRow() == 1
            QTest.keyClick(win._thumb_list, Qt.Key.Key_Left)
            assert win._thumb_list.currentRow() == 0
            QTest.keyClick(win._thumb_list, Qt.Key.Key_Down)
            assert win._thumb_list.currentRow() > 0
            QTest.keyClick(win._thumb_list, Qt.Key.Key_Up)
            assert win._thumb_list.currentRow() == 0

            # 3. Tree view: Right expands folder, Down/Up navigates rows, Left collapses folder
            win._set_view_mode("tree")
            qapp.processEvents()
            win._tree_list.setFocus()
            top = win._tree_list.topLevelItem(0)
            assert top is not None and top.text(0) == "Ordner"
            win._tree_list.setCurrentItem(top)
            assert top.isExpanded() is False
            QTest.keyClick(win._tree_list, Qt.Key.Key_Right)
            assert top.isExpanded() is True
            QTest.keyClick(win._tree_list, Qt.Key.Key_Down)
            assert win._tree_list.currentItem().text(0) == "inside.txt"
            QTest.keyClick(win._tree_list, Qt.Key.Key_Up)
            assert win._tree_list.currentItem() is top
            QTest.keyClick(win._tree_list, Qt.Key.Key_Left)
            assert top.isExpanded() is False

            # Fullscreen in tree mode: Left/Right steps visible items
            win._set_gallery_fullscreen(True)
            qapp.processEvents()
            QTest.keyClick(win._preview_panel, Qt.Key.Key_Right)
            assert win._tree_list.currentItem().text(0) == "f0.txt"
            QTest.keyClick(win._preview_panel, Qt.Key.Key_Left)
            assert win._tree_list.currentItem() is top
            win._set_gallery_fullscreen(False)

            # 4. Fullscreen in icons and thumbnails modes: Left/Right steps hidden list widget
            win._navigate_to(ROOT_ENTRY_ID)
            for mode, widget in (("icons", win._icon_list), ("thumbnails", win._thumb_list)):
                win._set_view_mode(mode)
                qapp.processEvents()
                widget.setCurrentRow(1)
                win._set_gallery_fullscreen(True)
                qapp.processEvents()
                QTest.keyClick(win._preview_panel, Qt.Key.Key_Right)
                assert widget.currentRow() == 2
                QTest.keyClick(win._preview_panel, Qt.Key.Key_Left)
                assert widget.currentRow() == 1
                win._set_gallery_fullscreen(False)

            # 5. Gallery view: Left/Right steps filmstrip from both filmstrip and preview panel
            win._set_view_mode("gallery")
            qapp.processEvents()
            assert win._filmstrip_list.count() >= 3
            win._filmstrip_list.setFocus()
            win._filmstrip_list.setCurrentRow(1)
            QTest.keyClick(win._filmstrip_list, Qt.Key.Key_Right)
            assert win._filmstrip_list.currentRow() == 2
            QTest.keyClick(win._filmstrip_list, Qt.Key.Key_Left)
            assert win._filmstrip_list.currentRow() == 1
            win._preview_panel.setFocus()
            QTest.keyClick(win._preview_panel, Qt.Key.Key_Right)
            assert win._filmstrip_list.currentRow() == 2
            QTest.keyClick(win._preview_panel, Qt.Key.Key_Left)
            assert win._filmstrip_list.currentRow() == 1

            # 6. Search input preserves Left/Right cursor movement even in gallery mode
            win._search_edit.setFocus()
            win._search_edit.setText("f1")
            qapp.processEvents()
            assert win._filmstrip_list.count() >= 2
            win._filmstrip_list.setCurrentRow(0)
            win._search_edit.setCursorPosition(2)
            QTest.keyClick(win._search_edit, Qt.Key.Key_Left)
            assert win._search_edit.cursorPosition() == 1
            assert win._filmstrip_list.currentRow() == 0
            QTest.keyClick(win._search_edit, Qt.Key.Key_Right)
            assert win._search_edit.cursorPosition() == 2
            assert win._filmstrip_list.currentRow() == 0

            # 7. ComputerPanel, inputs, sliders, tables, and menuBar preserve Left/Right arrows
            assert win._should_preserve_widget_arrows(win._computer_panel._dir_tree) is True
            assert win._should_preserve_widget_arrows(win._computer_panel._file_view) is True
            assert win._should_preserve_widget_arrows(win._preview_panel._text_edit) is True
            assert win._should_preserve_widget_arrows(win._preview_panel._csv_table) is True
            assert win._should_preserve_widget_arrows(win.menuBar()) is True
        finally:
            win.close()
            qapp.processEvents()

    def test_selection_preserved_when_switching_views(self, qapp: QApplication, tmp_path: Path) -> None:
        vault = VaultManager.create_vault(tmp_path / "SelVault", "SelectPass!99", kdf_params=FAST_KDF)
        folder = vault.create_folder(ROOT_ENTRY_ID, "Sub")
        vault.import_bytes(b"first", "a_first.txt", parent_id=folder.entry_id)
        mid = vault.import_bytes(b"middle", "b_middle.txt", parent_id=folder.entry_id)
        last = vault.import_bytes(b"last", "c_last.txt", parent_id=folder.entry_id)

        win = MainWindow(
            vault=vault,
            registry=VaultRegistry(tmp_path / "vaults.json"),
            settings=AppSettings(tmp_path / "settings.json"),
            temp_session=TempSessionManager(base_temp_dir=tmp_path / "tmp"),
        )
        qapp.processEvents()

        try:
            win._navigate_to(folder.entry_id)
            win._set_view_mode("icons")
            # Select the last file in Icons view
            for i in range(win._icon_list.count()):
                if win._icon_list.item(i).data(Qt.ItemDataRole.UserRole) == last.entry_id:
                    win._icon_list.setCurrentRow(i)
                    break
            qapp.processEvents()
            assert win._selected_entry_ids() == [last.entry_id]

            # Switch Icons -> Gallery: must NOT jump back to a_first.txt
            win._set_view_mode("gallery")
            qapp.processEvents()
            assert win._selected_entry_ids() == [last.entry_id]
            assert win._filmstrip_list.currentItem().data(Qt.ItemDataRole.UserRole) == last.entry_id
            assert "last" in win._preview_panel._text_edit.toPlainText()

            # Switch Gallery -> Thumbnails -> Tree -> Icons: selection stays on c_last.txt
            win._set_view_mode("thumbnails")
            qapp.processEvents()
            assert win._selected_entry_ids() == [last.entry_id]
            assert win._thumb_list.currentItem().data(Qt.ItemDataRole.UserRole) == last.entry_id

            win._set_view_mode("tree")
            qapp.processEvents()
            assert win._selected_entry_ids() == [last.entry_id]
            assert win._tree_list.currentItem().data(0, Qt.ItemDataRole.UserRole) == last.entry_id

            win._set_view_mode("icons")
            qapp.processEvents()
            assert win._selected_entry_ids() == [last.entry_id]
            assert win._icon_list.currentItem().data(Qt.ItemDataRole.UserRole) == last.entry_id

            # Multi-selection in Icons -> Tree preserves all; -> Gallery (SingleSelection) keeps current item
            win._icon_list.clearSelection()
            for i in range(win._icon_list.count()):
                it = win._icon_list.item(i)
                eid = it.data(Qt.ItemDataRole.UserRole)
                if eid in (mid.entry_id, last.entry_id):
                    it.setSelected(True)
                    if eid == last.entry_id:
                        win._icon_list.selectionModel().setCurrentIndex(
                            win._icon_list.indexFromItem(it),
                            win._icon_list.selectionModel().SelectionFlag.NoUpdate,
                        )
            qapp.processEvents()
            assert set(win._selected_entry_ids()) == {mid.entry_id, last.entry_id}

            win._set_view_mode("tree")
            qapp.processEvents()
            assert set(win._selected_entry_ids()) == {mid.entry_id, last.entry_id}

            win._set_view_mode("gallery")
            qapp.processEvents()
            assert win._selected_entry_ids() == [last.entry_id]
            assert win._filmstrip_list.currentItem().data(Qt.ItemDataRole.UserRole) == last.entry_id
            assert "last" in win._preview_panel._text_edit.toPlainText()

            # Folder selected in ROOT stays selected when switching Icons -> Tree without entering it
            win._navigate_to(ROOT_ENTRY_ID)
            win._set_view_mode("icons")
            win._icon_list.setCurrentRow(0)
            qapp.processEvents()
            assert win._selected_entry_ids() == [folder.entry_id]
            win._set_view_mode("tree")
            qapp.processEvents()
            assert win._selected_entry_ids() == [folder.entry_id]
            assert win._current_folder_id == ROOT_ENTRY_ID

            # With nothing selected, switching to Gallery still picks the first file
            win._navigate_to(folder.entry_id)
            win._set_view_mode("icons")
            win._icon_list.clearSelection()
            qapp.processEvents()
            win._set_view_mode("gallery")
            qapp.processEvents()
            assert win._filmstrip_list.currentRow() == 0
            assert win._filmstrip_list.item(0).text() == "a_first.txt"
        finally:
            win.close()
            qapp.processEvents()
