"""Main SafeBox window with folder, tree, thumbnail, gallery/fullscreen views, and i18n."""

from __future__ import annotations

import ctypes
import datetime
import html
import io
import json
import os
import sys
from collections import OrderedDict
from pathlib import Path

from PIL import Image, ImageOps
from PySide6.QtCore import (
    QEvent,
    QItemSelectionModel,
    QMimeData,
    QPoint,
    QPointF,
    QSize,
    Qt,
    QThread,
    QTimer,
    QUrl,
    Signal,
)
from PySide6.QtGui import (
    QAction,
    QActionGroup,
    QColor,
    QDesktopServices,
    QDrag,
    QDragEnterEvent,
    QDragMoveEvent,
    QDropEvent,
    QIcon,
    QImage,
    QKeyEvent,
    QKeySequence,
    QPainter,
    QPixmap,
    QPixmapCache,
    QPolygonF,
    QShortcut,
)
from PySide6.QtWidgets import (
    QAbstractItemView,
    QAbstractSpinBox,
    QApplication,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListView,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMenuBar,
    QMessageBox,
    QPlainTextEdit,
    QProgressDialog,
    QPushButton,
    QScrollBar,
    QSlider,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTextEdit,
    QToolButton,
    QTreeWidget,
    QTreeWidgetItem,
    QTreeWidgetItemIterator,
    QVBoxLayout,
    QWidget,
)

from safebox.constants import (
    APP_DISPLAY_NAME,
    APP_LICENSE_NAME,
    APP_VERSION,
    DANGEROUS_EXTERNAL_EXTENSIONS,
    DEFAULT_AUTO_LOCK_MINUTES,
    IMAGE_EXTENSIONS,
    MAX_IMAGE_PREVIEW_BYTES,
    SAFE_EXTERNAL_OPEN_EXTENSIONS,
)
from safebox.crypto import CryptoError, OperationCancelledError
from safebox.i18n import ask_yes_no, get_language, get_supported_languages, set_language, tr
from safebox.ui.computer_panel import ComputerPanel
from safebox.ui.dialogs import ConflictDialog, ConflictInfo, DeleteConfirmDialog, EntryPropertiesDialog
from safebox.ui.icons import get_app_icon, get_entry_icon, get_icon, render_svg_pixmap
from safebox.ui.login_dialog import ChangePasswordDialog, CreateVaultDialog
from safebox.ui.preview_panel import PreviewPanel, format_size, format_timestamp
from safebox.ui.progress import OperationBannerWidget, OperationProgressDialog, ProgressEtaTracker
from safebox.ui.styles import apply_theme
from safebox.vault import (
    AppSettings,
    IntegrityReport,
    SubtreeStats,
    TempSessionManager,
    VaultEntry,
    VaultError,
    VaultManager,
    VaultRegistry,
    is_safe_local_path,
)
from safebox.vault.manager import _is_reparse_point, _sanitize_entry_name
from safebox.vault.models import ROOT_ENTRY_ID

SAFEBOX_ENTRY_MIME = "application/x-safebox-entries"
_MAX_THUMB_CACHE = 400
_ICON_ZOOM_LEVELS: tuple[int, ...] = (32, 40, 52, 68, 88, 112)
_TREE_ZOOM_LEVELS: tuple[tuple[int, int], ...] = (
    (16, 22),
    (18, 26),
    (22, 30),
    (28, 36),
    (36, 46),
    (48, 58),
)
_THUMB_ZOOM_LEVELS: tuple[tuple[int, int], ...] = (
    (84, 62),
    (112, 82),
    (148, 108),
    (192, 140),
    (248, 180),
    (312, 226),
)
_FILMSTRIP_ZOOM_LEVELS: tuple[tuple[int, int], ...] = (
    (72, 50),
    (88, 62),
    (108, 76),
    (136, 96),
    (168, 118),
    (204, 144),
)
_DEFAULT_ZOOM_IDX = 2
_LAZY_PLACEHOLDER = "__safebox_lazy_placeholder__"
_DETACHED_WORKERS: list[QThread] = []

Image.MAX_IMAGE_PIXELS = 50_000_000


_WM_POWERBROADCAST = 0x0218
_PBT_APMSUSPEND = 0x0004
_WM_WTSSESSION_CHANGE = 0x02B1
_WTS_SESSION_LOCK = 0x7


def _format_safe_error(exc: Exception) -> str:
    """Return a user-friendly error message without exposing internal host filesystem paths."""
    if isinstance(exc, (VaultError, CryptoError)):
        return str(exc)
    if isinstance(exc, PermissionError):
        return tr("err.permission_denied")
    if isinstance(exc, FileNotFoundError):
        return tr("err.file_not_found")
    return tr("err.unexpected", kind=type(exc).__name__)


def _show_plain_box(
    parent: QWidget | None,
    icon: QMessageBox.Icon,
    title: str,
    text: str,
) -> None:
    """Show a QMessageBox strictly as PlainText to prevent HTML/Rich-Text injection."""
    box = QMessageBox(parent)
    box.setIcon(icon)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setWindowTitle(title)
    box.setText(text)
    msg_lbl = box.findChild(QLabel, "qt_msgbox_label")
    if msg_lbl is not None:
        msg_lbl.setWordWrap(True)
    box.exec()


def _make_plain_progress(
    title: str,
    init_text: str,
    maximum: int,
    parent: QWidget,
    *,
    kind: str = "encrypt",
) -> OperationProgressDialog:
    """Create a Vista/7-style animated progress dialog whose status label renders strictly as PlainText."""
    return OperationProgressDialog(title, init_text, maximum, parent, kind=kind)


def _parse_entry_mime_ids(mime: QMimeData) -> list[str] | None:
    """Safely parse internal drag-and-drop entry IDs from MIME data."""
    try:
        raw = json.loads(bytes(mime.data(SAFEBOX_ENTRY_MIME)).decode("utf-8"))
        if isinstance(raw, list) and all(isinstance(item, str) for item in raw):
            return raw
    except (ValueError, UnicodeDecodeError):
        pass
    return None


def _decode_thumbnail_qimage(raw_bytes: bytes, thumb_size: tuple[int, int]) -> QImage | None:
    """Fast, low-RAM in-memory thumbnail decode (uses JPEG DCT draft downscaling)."""
    tw, th = thumb_size
    try:
        with Image.open(io.BytesIO(raw_bytes)) as pil_img:
            try:
                pil_img.draft("RGB", (tw * 2, th * 2))
            except Exception:
                pass
            pil_img = ImageOps.exif_transpose(pil_img)
            pil_img.thumbnail((tw, th), Image.Resampling.LANCZOS)
            rgba = pil_img.convert("RGBA")
            data = rgba.tobytes("raw", "RGBA")
            return QImage(
                data, rgba.width, rgba.height, rgba.width * 4, QImage.Format.Format_RGBA8888
            ).copy()
    except Image.DecompressionBombError:
        return None
    except Exception:
        qimg = QImage.fromData(raw_bytes)
        if qimg.isNull():
            return None
        return qimg.scaled(
            tw,
            th,
            Qt.AspectRatioMode.KeepAspectRatio,
            Qt.TransformationMode.SmoothTransformation,
        )


def _qimage_to_centered_icon(qimg: QImage, canvas_size: tuple[int, int]) -> QIcon:
    """Center a QImage onto a transparent canvas QIcon (must run on GUI thread)."""
    cw, ch = canvas_size
    scaled = QPixmap.fromImage(qimg).scaled(
        cw,
        ch,
        Qt.AspectRatioMode.KeepAspectRatio,
        Qt.TransformationMode.SmoothTransformation,
    )
    canvas = QPixmap(cw, ch)
    canvas.fill(Qt.GlobalColor.transparent)
    painter = QPainter(canvas)
    painter.drawPixmap((cw - scaled.width()) // 2, (ch - scaled.height()) // 2, scaled)
    painter.end()
    return QIcon(canvas)


class _ThumbnailWorker(QThread):
    """Background worker generating in-RAM thumbnails without blocking the UI thread."""

    thumbnail_ready = Signal(int, str, str, object)  # (generation, entry_id, cache_key, QImage)

    def __init__(
        self,
        vault: VaultManager,
        tasks: list[tuple[str, str]],
        generation: int,
        thumb_size: tuple[int, int],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._vault = vault
        self._tasks = tasks
        self._generation = generation
        self._thumb_size = thumb_size
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        for entry_id, cache_key in self._tasks:
            if self._cancelled or self._vault.is_locked:
                return
            try:
                raw = self._vault.decrypt_to_ram(entry_id, max_bytes=MAX_IMAGE_PREVIEW_BYTES)
                if self._cancelled:
                    return
                qimg = _decode_thumbnail_qimage(raw, self._thumb_size)
                if qimg is not None and not qimg.isNull() and not self._cancelled:
                    self.thumbnail_ready.emit(self._generation, entry_id, cache_key, qimg)
            except Exception:
                continue


def _validate_column_widths(raw: object, defaults: list[int], min_w: int = 60, max_w: int = 2000) -> list[int]:
    """Validate persisted column widths strictly to guard against malformed settings.json."""
    if isinstance(raw, (list, tuple)) and len(raw) == len(defaults):
        cleaned: list[int] = []
        for val, default in zip(raw, defaults):
            if isinstance(val, int) and not isinstance(val, bool):
                cleaned.append(max(min_w, min(max_w, val)))
            else:
                cleaned.append(default)
        return cleaned
    return list(defaults)


def _scan_host_import_totals(paths: list[Path]) -> tuple[int, int]:
    """Count files and total bytes for host import paths safely (followlinks=False)."""
    total_files = 0
    total_bytes = 0
    for src in paths:
        try:
            if _is_reparse_point(src):
                continue
            if src.is_file():
                total_files += 1
                total_bytes += src.stat().st_size
            elif src.is_dir():
                for root_str, dirs, files in os.walk(str(src), topdown=True, followlinks=False):
                    dirs[:] = [d for d in dirs if not _is_reparse_point(os.path.join(root_str, d))]
                    for fname in files:
                        fpath = os.path.join(root_str, fname)
                        if _is_reparse_point(fpath):
                            continue
                        try:
                            total_bytes += os.path.getsize(fpath)
                            total_files += 1
                        except OSError:
                            continue
        except OSError:
            continue
    return total_files, total_bytes


class _ImportWorker(QThread):
    """Background worker thread for encrypting dropped/selected files and folders with ETA."""

    progress_changed = Signal(str, int, int)
    finished_with_errors = Signal(list)

    def __init__(
        self,
        vault: VaultManager,
        import_plan: list[dict],
        target_folder_id: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._vault = vault
        self._import_plan = import_plan
        self._target_folder_id = target_folder_id
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        errors: list[str] = []
        paths = [item["path"] for item in self._import_plan]
        per_item_totals: list[tuple[int, int]] = []
        total_files = 0
        total_bytes = 0
        for p in paths:
            pf, pb = _scan_host_import_totals([p])
            per_item_totals.append((pf, pb))
            total_files += pf
            total_bytes += pb
        tracker = ProgressEtaTracker(total_files=total_files, total_bytes=total_bytes)
        done_files = 0
        done_bytes = 0

        def _emit(headline: str, d_files: int, d_bytes: int, *, force: bool = False) -> None:
            if not tracker.should_emit(force=force):
                return
            if total_bytes > 0:
                pct_max = 1000
                pct_val = int(round((min(d_bytes, total_bytes) / total_bytes) * pct_max))
            else:
                pct_max = max(1, total_files)
                pct_val = min(d_files, pct_max)
            self.progress_changed.emit(
                tracker.format_label(headline, d_files, max(1, total_files), d_bytes, total_bytes),
                min(pct_val, pct_max),
                pct_max,
            )

        for item, item_totals in zip(self._import_plan, per_item_totals):
            if self._cancelled:
                break
            src: Path = item["path"]
            try:
                if src.is_dir():
                    base_files = done_files
                    base_bytes = done_bytes
                    last_folder_bytes = [0]
                    last_folder_files = [0]
                    cur_fname = [src.name]
                    actual_stats: list[int] = []

                    def _on_file(
                        fname: str,
                        f_done: int,
                        f_total: int,
                        folder_name: str = src.name,
                    ) -> None:
                        cur_fname[0] = fname
                        last_folder_files[0] = f_done
                        _emit(
                            tr("dlg.encrypt_file", name=fname),
                            base_files + f_done,
                            base_bytes + last_folder_bytes[0],
                            force=(f_done == f_total),
                        )

                    def _on_bytes(b_cur: int, _b_tot: int, folder_name: str = src.name) -> None:
                        last_folder_bytes[0] = b_cur
                        _emit(
                            tr("dlg.encrypt_file", name=cur_fname[0] or folder_name),
                            base_files + last_folder_files[0],
                            base_bytes + b_cur,
                        )

                    _emit(tr("dlg.encrypt_scan", name=src.name), done_files, done_bytes, force=True)
                    self._vault.import_folder(
                        src,
                        self._target_folder_id,
                        root_name_override=item.get("root_name_override"),
                        merge_into_folder_id=item.get("merge_into_folder_id"),
                        conflict_decisions=item.get("conflict_decisions"),
                        default_conflict=item.get("default_conflict", "rename"),
                        progress_cb=_on_bytes,
                        file_cb=_on_file,
                        cancel_check=lambda: self._cancelled,
                        errors=errors,
                        precomputed_totals=item_totals,
                        stats_out=actual_stats,
                    )
                    if len(actual_stats) == 2:
                        done_files += actual_stats[0]
                        done_bytes += actual_stats[1]
                    else:
                        done_files += item_totals[0]
                        done_bytes += item_totals[1]
                elif src.is_file():
                    file_size = 0
                    try:
                        file_size = src.stat().st_size
                    except OSError:
                        pass
                    base_bytes = done_bytes

                    def _on_file_bytes(b_cur: int, _b_tot: int, name: str = src.name) -> None:
                        _emit(tr("dlg.encrypt_file", name=name), done_files, base_bytes + b_cur)

                    _emit(tr("dlg.encrypt_file", name=src.name), done_files, done_bytes, force=True)
                    self._vault.import_file(
                        src,
                        self._target_folder_id,
                        name=item.get("name_override"),
                        overwrite_entry_id=item.get("overwrite_entry_id"),
                        progress_cb=_on_file_bytes,
                        cancel_check=lambda: self._cancelled,
                    )
                    done_files += 1
                    done_bytes += file_size
            except OperationCancelledError:
                break
            except Exception as exc:
                errors.append(f"{src.name}: {_format_safe_error(exc)}")

            _emit(tr("dlg.encrypt_done", name=src.name), done_files, done_bytes, force=True)

        self.finished_with_errors.emit(errors)


class _ExportWorker(QThread):
    """Background worker thread for decrypting and exporting entries with byte-level ETA."""

    progress_changed = Signal(str, int, int)
    finished_export = Signal(int, list)

    def __init__(
        self,
        vault: VaultManager,
        entry_ids: list[str],
        target_dir: Path,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._vault = vault
        self._entry_ids = entry_ids
        self._target_dir = target_dir
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        errors: list[str] = []
        exported = 0
        try:
            totals = self._vault.get_multi_stats(self._entry_ids)
            total_files = max(1, totals.file_count or len(self._entry_ids))
            total_bytes = totals.total_bytes
        except Exception:
            total_files = max(1, len(self._entry_ids))
            total_bytes = 0

        tracker = ProgressEtaTracker(total_files=total_files, total_bytes=total_bytes)
        done_files = 0
        done_bytes = 0

        def _emit(headline: str, d_files: int, d_bytes: int, *, force: bool = False) -> None:
            if not tracker.should_emit(force=force):
                return
            if total_bytes > 0:
                pct_max = 1000
                pct_val = int(round((min(d_bytes, total_bytes) / total_bytes) * pct_max))
            else:
                pct_max = max(1, total_files)
                pct_val = min(d_files, pct_max)
            self.progress_changed.emit(
                tracker.format_label(headline, d_files, total_files, d_bytes, total_bytes),
                min(pct_val, pct_max),
                pct_max,
            )

        for eid in self._entry_ids:
            if self._cancelled:
                break
            try:
                entry = self._vault.get_entry(eid)
                sub_stats = self._vault.get_subtree_stats(eid)
                base_files = done_files
                base_bytes = done_bytes
                last_folder_files = [0]
                last_folder_bytes = [0]
                current_name = [entry.name]

                def _on_file(
                    fname: str,
                    f_done: int,
                    f_total: int,
                    cur_name_ref: list[str] = current_name,
                    folder_files_ref: list[int] = last_folder_files,
                    folder_bytes_ref: list[int] = last_folder_bytes,
                ) -> None:
                    cur_name_ref[0] = fname
                    folder_files_ref[0] = f_done
                    _emit(
                        tr("dlg.export_item", name=fname),
                        base_files + f_done,
                        base_bytes + folder_bytes_ref[0],
                        force=(f_done == f_total),
                    )

                def _on_bytes(
                    b_cur: int,
                    _b_tot: int,
                    cur_name_ref: list[str] = current_name,
                    folder_files_ref: list[int] = last_folder_files,
                    folder_bytes_ref: list[int] = last_folder_bytes,
                ) -> None:
                    folder_bytes_ref[0] = b_cur
                    _emit(
                        tr("dlg.export_item", name=cur_name_ref[0]),
                        base_files + folder_files_ref[0],
                        base_bytes + b_cur,
                    )

                _emit(tr("dlg.export_item", name=entry.name), done_files, done_bytes, force=True)
                self._vault.export_entry(
                    eid,
                    self._target_dir,
                    progress_cb=_on_bytes,
                    file_cb=_on_file,
                    cancel_check=lambda: self._cancelled,
                )
                done_files += max(1, sub_stats.file_count) if entry.is_dir else 1
                done_bytes += sub_stats.total_bytes
                exported += 1
            except OperationCancelledError:
                break
            except Exception as exc:
                errors.append(_format_safe_error(exc))
            _emit(tr("dlg.export_init"), done_files, done_bytes, force=True)
        self.finished_export.emit(exported, errors)


class _IntegrityWorker(QThread):
    """Background worker verifying HMAC-SHA256 integrity of every file with ETA."""

    progress_changed = Signal(str, int, int)
    finished_report = Signal(object)

    def __init__(self, vault: VaultManager, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._vault = vault
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        tracker = ProgressEtaTracker()

        def _on_progress(vpath: str, done_f: int, total_f: int, done_b: int, total_b: int) -> None:
            tracker.set_totals(total_f, total_b)
            is_end = done_f >= total_f
            if not tracker.should_emit(force=is_end):
                return
            headline = tr("dlg.integrity_step", path=vpath)
            if total_b > 0:
                pct_max = 1000
                pct_val = int(round((min(done_b, total_b) / total_b) * pct_max))
            else:
                pct_max = max(1, total_f)
                pct_val = min(done_f, pct_max)
            self.progress_changed.emit(
                tracker.format_label(headline, done_f, total_f, done_b, total_b),
                min(pct_val, pct_max),
                pct_max,
            )

        report = self._vault.verify_integrity(
            progress_cb=_on_progress,
            cancel_check=lambda: self._cancelled,
        )
        self.finished_report.emit(report)


class _DeleteWorker(QThread):
    """Background worker for SSD-friendly batch deletion with optional zero overwrite and ETA."""

    progress_changed = Signal(str, int, int)
    finished_delete = Signal(int, int, list, bool)  # (deleted, total, errors, cancelled)

    def __init__(
        self,
        vault: VaultManager,
        entry_ids: list[str],
        *,
        secure_wipe: bool = False,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._vault = vault
        self._entry_ids = list(entry_ids)
        self._secure_wipe = bool(secure_wipe)
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        tracker = ProgressEtaTracker()
        current_name = [""]
        last_bytes = [0]
        total_items_ref = [0]

        try:
            stats = self._vault.get_multi_stats(self._entry_ids)
            total_items_ref[0] = max(1, stats.total_items)
            tracker.set_totals(stats.total_items, stats.total_bytes)

            def _headline(name: str) -> str:
                key = "dlg.delete_progress_wipe" if self._secure_wipe else "dlg.delete_progress_item"
                return tr(key, name=name)

            def _on_item(name: str, done_items: int, total_items: int) -> None:
                current_name[0] = name
                total_items_ref[0] = total_items
                if tracker.should_emit(force=(done_items >= total_items)):
                    if total_items > 0:
                        self.progress_changed.emit(
                            tracker.format_label(
                                _headline(name), done_items, total_items, last_bytes[0], 0
                            ),
                            min(done_items, total_items),
                            max(1, total_items),
                        )

            def _on_progress(done_items: int, total_items: int, done_bytes: int, total_bytes: int) -> None:
                last_bytes[0] = done_bytes
                total_items_ref[0] = total_items
                tracker.set_totals(total_items, total_bytes)
                is_end = done_items >= total_items
                if tracker.should_emit(force=is_end):
                    if self._secure_wipe and total_bytes > 0:
                        pct_max = 1000
                        pct_val = int(round((min(done_bytes, total_bytes) / total_bytes) * pct_max))
                    else:
                        pct_max = max(1, total_items)
                        pct_val = min(done_items, pct_max)
                    self.progress_changed.emit(
                        tracker.format_label(
                            _headline(current_name[0] or "..."),
                            done_items,
                            total_items,
                            done_bytes,
                            total_bytes,
                        ),
                        min(pct_val, pct_max),
                        pct_max,
                    )

            deleted, errors, cancelled = self._vault.delete_entries(
                self._entry_ids,
                secure_wipe=self._secure_wipe,
                item_cb=_on_item,
                progress_cb=_on_progress,
                cancel_check=lambda: self._cancelled,
            )
            self.finished_delete.emit(deleted, total_items_ref[0], errors, cancelled)
        except Exception as exc:
            self.finished_delete.emit(0, total_items_ref[0], [_format_safe_error(exc)], False)


class _IntegrityReportDialog(QDialog):
    """Displays full vault integrity verification results with optional orphan cleanup."""

    def __init__(
        self,
        report: IntegrityReport,
        vault: VaultManager,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("dlg.integrity_title"))
        self.setWindowIcon(get_app_icon())
        self.setMinimumSize(660, 480)
        self._report = report
        self._vault = vault

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        root.addWidget(OperationBannerWidget(tr("dlg.integrity_title"), kind="integrity", animated=False))

        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(14)
        root.addWidget(body, 1)

        if report.cancelled:
            status_text = tr("dlg.integrity_cancelled")
        elif report.is_healthy:
            status_text = tr("dlg.integrity_healthy", ok=report.ok_files)
        else:
            status_text = tr(
                "dlg.integrity_summary",
                ok=report.ok_files,
                checked=report.checked_files,
                issues=len(report.issues),
                orphans=len(report.orphaned_blobs),
            )

        summary = QLabel(status_text)
        summary.setTextFormat(Qt.TextFormat.PlainText)
        summary.setWordWrap(True)
        summary.setStyleSheet("font-weight: 700; font-size: 10.5pt;")
        layout.addWidget(summary)

        details = QPlainTextEdit()
        details.setReadOnly(True)
        lines: list[str] = [
            tr("dlg.integrity_report_checked", count=report.checked_files),
            tr("dlg.integrity_report_ok", count=report.ok_files),
            tr("dlg.integrity_report_issues", count=len(report.issues)),
            tr("dlg.integrity_report_orphans", count=len(report.orphaned_blobs)),
            "",
        ]
        if report.issues:
            lines.append(tr("dlg.integrity_section_issues"))
            for issue in report.issues:
                lines.append(f"  - {issue.virtual_path}: {issue.reason}")
            lines.append("")
        if report.orphaned_blobs:
            lines.append(tr("dlg.integrity_section_orphans"))
            for path in report.orphaned_blobs:
                lines.append(f"  - {path.name}")
        if not report.issues and not report.orphaned_blobs and not report.cancelled:
            lines.append(tr("dlg.integrity_none"))
        details.setPlainText("\n".join(lines))
        layout.addWidget(details, 1)

        btn_row = QHBoxLayout()
        if report.orphaned_blobs:
            self._clean_btn = QPushButton(tr("dlg.integrity_clean_btn", count=len(report.orphaned_blobs)))
            self._clean_btn.setObjectName("SecondaryButton")
            self._clean_btn.clicked.connect(self._cleanup_orphans)
            btn_row.addWidget(self._clean_btn)
        btn_row.addStretch()
        close_btn = QPushButton(tr("common.close"))
        close_btn.setObjectName("PrimaryButton")
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)

    def _cleanup_orphans(self) -> None:
        removed = self._vault.cleanup_orphaned_blobs(self._report.orphaned_blobs)
        self._clean_btn.setEnabled(False)
        self._clean_btn.setText(tr("dlg.integrity_cleaned_btn", count=removed))
        _show_plain_box(
            self,
            QMessageBox.Icon.Information,
            tr("dlg.integrity_cleaned_title"),
            tr("dlg.integrity_cleaned_msg", count=removed),
        )


class _BreadcrumbBar(QWidget):
    """Clickable PlainText breadcrumb path bar for vault folders."""

    folder_clicked = Signal(str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._layout = QHBoxLayout(self)
        self._layout.setContentsMargins(0, 0, 0, 0)
        self._layout.setSpacing(1)
        self._plain_text: str = ""

    def text(self) -> str:
        return self._plain_text

    def set_path(self, segments: list[tuple[str, str]], search_query: str = "") -> None:
        """Rebuild breadcrumb buttons from [(entry_id, display_name), ...] starting at ROOT."""
        while self._layout.count():
            item = self._layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()

        prefix = QLabel(tr("vault.path_prefix"))
        prefix.setTextFormat(Qt.TextFormat.PlainText)
        prefix.setObjectName("SectionTitle")
        self._layout.addWidget(prefix)
        self._layout.addSpacing(4)

        path_parts: list[str] = []
        total = len(segments)
        # Keep display compact on very deep paths by eliding middle segments
        if total > 6:
            visible_indices = [0, -1, total - 4, total - 3, total - 2, total - 1]
        else:
            visible_indices = list(range(total))

        for pos, idx in enumerate(visible_indices):
            if idx == -1:
                dots = QLabel("…")
                dots.setObjectName("BreadcrumbSep")
                self._layout.addWidget(dots)
                sep = QLabel("/")
                sep.setObjectName("BreadcrumbSep")
                self._layout.addWidget(sep)
                continue

            entry_id, name = segments[idx]
            is_last = idx == total - 1
            if idx == 0:
                btn_label = "/"
            else:
                btn_label = name if len(name) <= 24 else name[:21] + "…"
                path_parts.append(name)

            btn = QPushButton(btn_label)
            btn.setObjectName("BreadcrumbSegment")
            btn.setFlat(True)
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.setToolTip("/" if idx == 0 else name)
            btn.setProperty("current", "true" if is_last else "false")
            btn.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            btn.clicked.connect(lambda _c=False, eid=entry_id: self.folder_clicked.emit(eid))
            self._layout.addWidget(btn)

            if pos < len(visible_indices) - 1 and idx != 0:
                sep = QLabel("/")
                sep.setObjectName("BreadcrumbSep")
                self._layout.addWidget(sep)

        vpath = "/" + "/".join(path_parts)
        if search_query:
            self._layout.addSpacing(6)
            search_lbl = QLabel(tr("vault.search_tag", query=search_query))
            search_lbl.setTextFormat(Qt.TextFormat.PlainText)
            search_lbl.setObjectName("PreviewMeta")
            self._layout.addWidget(search_lbl)
            self._plain_text = tr("vault.section_search", path=vpath, query=search_query)
        else:
            self._plain_text = tr("vault.section_title", path=vpath)

        self._layout.addStretch(1)


class _HeaderBannerWidget(QFrame):
    """Dark slate header with close-vault button and SafeBox brand corner."""

    close_vault_clicked = Signal()

    def __init__(self, vault_name: str, vault_path: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("HeaderBanner")
        self.setFixedHeight(56)
        self._vault_name = vault_name
        self._vault_path = vault_path

        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 6, 18, 6)
        layout.setSpacing(10)

        self._lock_btn = QPushButton()
        self._lock_btn.setObjectName("HeaderLockButton")
        self._lock_btn.setIcon(get_icon("padlock_gold", 28))
        self._lock_btn.setIconSize(QSize(28, 28))
        self._lock_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._lock_btn.clicked.connect(self.close_vault_clicked.emit)
        layout.addWidget(self._lock_btn)

        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.VLine)
        sep.setStyleSheet("color: rgba(255,255,255,0.22);")
        sep.setFixedHeight(28)
        layout.addWidget(sep)

        self._vault_lbl = QLabel()
        self._vault_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._vault_lbl.setObjectName("HeaderVaultPath")
        layout.addWidget(self._vault_lbl)

        layout.addStretch()

        brand_title = QLabel(APP_DISPLAY_NAME)
        brand_title.setStyleSheet("color: #FFFFFF; font-size: 13pt; font-weight: 700; background: transparent;")
        brand_title.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        layout.addWidget(brand_title)

        self.retranslate_ui()

    def set_vault_info(self, vault_name: str, vault_path: str) -> None:
        self._vault_name = vault_name
        self._vault_path = vault_path
        self.retranslate_ui()

    def retranslate_ui(self) -> None:
        self._lock_btn.setText(tr("header.close_vault"))
        self._lock_btn.setToolTip(tr("header.close_vault_tip"))
        self._vault_lbl.setText(tr("header.active_vault", name=self._vault_name, path=self._vault_path))

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        w = self.width()
        h = self.height()
        poly = QPolygonF([
            QPointF(w - 170, 0),
            QPointF(w, 0),
            QPointF(w, h),
            QPointF(w - 148, h),
        ])
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(214, 222, 232, 62))
        painter.drawPolygon(poly)
        painter.end()


class VaultIconListWidget(QListWidget):
    """Icon, Thumbnail Grid, or Horizontal Filmstrip list widget with drag and drop."""

    external_drop = Signal(list, str)   # (list[Path], target_folder_id_or_empty)
    internal_move = Signal(list, str)   # (list[entry_id], target_folder_id)
    zoom_requested = Signal(int)        # (+1 zoom in, -1 zoom out) across all views

    def __init__(self, *, mode: str = "icons", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._mode = mode
        self.setViewMode(QListWidget.ViewMode.IconMode)
        self.setResizeMode(QListWidget.ResizeMode.Adjust)
        self.setMovement(QListWidget.Movement.Static)

        if mode == "filmstrip":
            self.setFlow(QListView.Flow.LeftToRight)
            self.setWrapping(False)
            self.setWordWrap(False)
            self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
            self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            self.setIconSize(QSize(108, 76))
            self.setGridSize(QSize(124, 108))
            self.setSpacing(6)
            self.setFixedHeight(130)
            self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        elif mode == "thumbnails":
            self.setWrapping(True)
            self.setWordWrap(True)
            self.setIconSize(QSize(148, 108))
            self.setGridSize(QSize(172, 152))
            self.setSpacing(10)
            self.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        else:
            self.setWrapping(True)
            self.setWordWrap(True)
            self.setIconSize(QSize(52, 52))
            self.setGridSize(QSize(112, 98))
            self.setSpacing(6)
            self.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)

        self.setDragDropMode(QAbstractItemView.DragDropMode.DragDrop)
        self.setAcceptDrops(True)
        self.viewport().setAcceptDrops(True)
        self.setDragEnabled(True)
        self.setDropIndicatorShown(True)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)

    def wheelEvent(self, event) -> None:
        if event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            delta = event.angleDelta().y()
            if delta > 0:
                self.zoom_requested.emit(1)
                event.accept()
                return
            if delta < 0:
                self.zoom_requested.emit(-1)
                event.accept()
                return
        super().wheelEvent(event)

    def startDrag(self, supportedActions) -> None:
        items = self.selectedItems()
        if not items:
            return
        ids = [it.data(Qt.ItemDataRole.UserRole) for it in items if it.data(Qt.ItemDataRole.UserRole)]
        if not ids:
            return
        drag = QDrag(self)
        mime = QMimeData()
        mime.setData(SAFEBOX_ENTRY_MIME, json.dumps(ids).encode("utf-8"))
        drag.setMimeData(mime)
        drag.setPixmap(items[0].icon().pixmap(48, 48))
        drag.exec(Qt.DropAction.MoveAction)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        mime = event.mimeData()
        if mime.hasUrls() or mime.hasFormat(SAFEBOX_ENTRY_MIME):
            event.acceptProposedAction()
        else:
            event.ignore()

    def dragMoveEvent(self, event: QDragMoveEvent) -> None:
        mime = event.mimeData()
        if mime.hasUrls() or mime.hasFormat(SAFEBOX_ENTRY_MIME):
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event: QDropEvent) -> None:
        target_folder_id = ""
        hover_item = self.itemAt(event.position().toPoint())
        if hover_item is not None and hover_item.data(Qt.ItemDataRole.UserRole + 1) is True:
            target_folder_id = str(hover_item.data(Qt.ItemDataRole.UserRole))

        mime = event.mimeData()
        if mime.hasFormat(SAFEBOX_ENTRY_MIME):
            if target_folder_id:
                ids = _parse_entry_mime_ids(mime)
                if ids:
                    self.internal_move.emit(ids, target_folder_id)
                    event.acceptProposedAction()
        elif mime.hasUrls():
            raw_paths = [u.toLocalFile() for u in mime.urls() if u.isLocalFile()]
            paths = [Path(rp) for rp in raw_paths if is_safe_local_path(rp) and Path(rp).exists()]
            if paths:
                self.external_drop.emit(paths, target_folder_id)
                event.acceptProposedAction()


_SORT_KEY_ROLE = Qt.ItemDataRole.UserRole + 2


class _VaultTreeWidgetItem(QTreeWidgetItem):
    """QTreeWidgetItem with typed sorting (Name, Type, numeric Size, numeric Modified timestamp)."""

    def __lt__(self, other: QTreeWidgetItem) -> bool:
        tree = self.treeWidget()
        col = tree.sortColumn() if tree is not None else 0
        lhs = self.data(col, _SORT_KEY_ROLE)
        rhs = other.data(col, _SORT_KEY_ROLE)
        if lhs is not None and rhs is not None and type(lhs) is type(rhs):
            if lhs != rhs:
                return lhs < rhs
            # Tie-breaker: case-insensitive name
            lhs_name = self.data(0, _SORT_KEY_ROLE)
            rhs_name = other.data(0, _SORT_KEY_ROLE)
            if isinstance(lhs_name, tuple) and isinstance(rhs_name, tuple):
                return lhs_name < rhs_name
        return self.text(col).casefold() < other.text(col).casefold()


class VaultTreeListWidget(QTreeWidget):
    """Fused lazy-loaded expandable Tree + List detail view with resizable sortable columns."""

    external_drop = Signal(list, str)
    internal_move = Signal(list, str)
    column_widths_changed = Signal(list)
    zoom_requested = Signal(int)

    _DEFAULT_COL_WIDTHS = (380, 120, 110, 150)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setColumnCount(4)
        self.retranslate_headers()
        self.setAlternatingRowColors(True)
        self.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.setAcceptDrops(True)
        self.setDragEnabled(True)
        self.setDropIndicatorShown(True)
        self.setUniformRowHeights(True)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.setSortingEnabled(True)

        self._col_save_timer = QTimer(self)
        self._col_save_timer.setSingleShot(True)
        self._col_save_timer.setInterval(300)
        self._col_save_timer.timeout.connect(self._emit_column_widths)

        hdr = self.header()
        hdr.setSectionsClickable(True)
        hdr.setSortIndicatorShown(True)
        hdr.setStretchLastSection(False)
        hdr.setMinimumSectionSize(60)
        hdr.setSectionsMovable(True)
        for col, width in enumerate(self._DEFAULT_COL_WIDTHS):
            hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.Interactive)
            self.setColumnWidth(col, width)
        hdr.sectionResized.connect(lambda _idx, _old, _new: self._col_save_timer.start())
        self.sortByColumn(0, Qt.SortOrder.AscendingOrder)

    def set_column_widths(self, widths: list[int]) -> None:
        """Apply validated interactive column widths."""
        validated = _validate_column_widths(widths, list(self._DEFAULT_COL_WIDTHS))
        hdr = self.header()
        hdr.blockSignals(True)
        try:
            for col, width in enumerate(validated):
                self.setColumnWidth(col, width)
        finally:
            hdr.blockSignals(False)

    def _emit_column_widths(self) -> None:
        widths = [max(60, min(2000, self.columnWidth(c))) for c in range(4)]
        self.column_widths_changed.emit(widths)

    def retranslate_headers(self) -> None:
        self.setHeaderLabels([
            tr("vault.col.name"),
            tr("vault.col.type"),
            tr("vault.col.size"),
            tr("vault.col.modified"),
        ])

    def wheelEvent(self, event) -> None:
        if event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            delta = event.angleDelta().y()
            if delta > 0:
                self.zoom_requested.emit(1)
                event.accept()
                return
            if delta < 0:
                self.zoom_requested.emit(-1)
                event.accept()
                return
        super().wheelEvent(event)

    def startDrag(self, supportedActions) -> None:
        items = self.selectedItems()
        ids = [
            str(it.data(0, Qt.ItemDataRole.UserRole))
            for it in items
            if it.data(0, Qt.ItemDataRole.UserRole)
        ]
        if not ids:
            return
        drag = QDrag(self)
        mime = QMimeData()
        mime.setData(SAFEBOX_ENTRY_MIME, json.dumps(ids).encode("utf-8"))
        drag.setMimeData(mime)
        drag.exec(Qt.DropAction.MoveAction)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        mime = event.mimeData()
        if mime.hasUrls() or mime.hasFormat(SAFEBOX_ENTRY_MIME):
            event.acceptProposedAction()
        else:
            event.ignore()

    def dragMoveEvent(self, event: QDragMoveEvent) -> None:
        mime = event.mimeData()
        if mime.hasUrls() or mime.hasFormat(SAFEBOX_ENTRY_MIME):
            event.acceptProposedAction()
        else:
            event.ignore()

    def dropEvent(self, event: QDropEvent) -> None:
        target_folder_id = ""
        hover_item = self.itemAt(event.position().toPoint())
        if hover_item is not None:
            if hover_item.data(0, Qt.ItemDataRole.UserRole + 1) is True:
                target_folder_id = str(hover_item.data(0, Qt.ItemDataRole.UserRole))
            else:
                parent_item = hover_item.parent()
                if parent_item is not None and parent_item.data(0, Qt.ItemDataRole.UserRole):
                    target_folder_id = str(parent_item.data(0, Qt.ItemDataRole.UserRole))

        mime = event.mimeData()
        if mime.hasFormat(SAFEBOX_ENTRY_MIME):
            ids = _parse_entry_mime_ids(mime)
            if ids:
                self.internal_move.emit(ids, target_folder_id)
                event.acceptProposedAction()
        elif mime.hasUrls():
            raw_paths = [u.toLocalFile() for u in mime.urls() if u.isLocalFile()]
            paths = [Path(rp) for rp in raw_paths if is_safe_local_path(rp) and Path(rp).exists()]
            if paths:
                self.external_drop.emit(paths, target_folder_id)
                event.acceptProposedAction()


class MainWindow(QMainWindow):
    """Primary SafeBox window with folder, tree, thumbnail, gallery/fullscreen modes, and i18n."""

    logout_requested = Signal()

    def __init__(
        self,
        vault: VaultManager,
        registry: VaultRegistry,
        settings: AppSettings | None = None,
        temp_session: TempSessionManager | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._vault = vault
        self._registry = registry
        self._settings = settings or AppSettings()
        self._temp_session = temp_session or TempSessionManager()

        set_language(str(self._settings.get("language", get_language())))

        self._current_folder_id: str = ROOT_ENTRY_ID
        self._history: list[str] = [ROOT_ENTRY_ID]
        self._history_idx: int = 0

        saved_mode = str(self._settings.get("view_mode", "icons"))
        if saved_mode not in ("icons", "tree", "thumbnails", "gallery"):
            saved_mode = "icons"
        self._view_mode: str = saved_mode

        saved_sort_by = str(self._settings.get("sort_by", "name"))
        if saved_sort_by not in ("name", "type", "size", "date"):
            saved_sort_by = "name"
        self._sort_by: str = saved_sort_by

        saved_sort_order = str(self._settings.get("sort_order", "asc"))
        if saved_sort_order not in ("asc", "desc"):
            saved_sort_order = "asc"
        self._sort_order: str = saved_sort_order

        self._theme_mode: str = str(self._settings.get("theme", "light"))
        self._preview_visible_pref: bool = bool(self._settings.get("preview_visible", True))
        self._title_bar_visible_pref: bool = bool(self._settings.get("title_bar_visible", True))
        self._status_bar_visible_pref: bool = bool(self._settings.get("status_bar_visible", True))
        self._computer_visible_pref: bool = bool(self._settings.get("computer_visible", True))
        self._video_autoplay: bool = bool(self._settings.get("video_autoplay", True))
        try:
            self._auto_lock_minutes: int = max(
                0, int(self._settings.get("auto_lock_minutes", DEFAULT_AUTO_LOCK_MINUTES))
            )
        except (TypeError, ValueError):
            self._auto_lock_minutes = DEFAULT_AUTO_LOCK_MINUTES
        self._auto_lock_pause_count: int = 0
        self._gallery_fullscreen: bool = False
        self._was_maximized_before_fs: bool = False
        self._event_filter_installed: bool = False
        self._wts_registered: bool = False

        self._idle_timer = QTimer(self)
        self._idle_timer.setSingleShot(True)
        self._idle_timer.timeout.connect(self._on_auto_lock_timeout)

        self._clipboard_ids: list[str] = []
        self._clipboard_mode: str = ""
        self._relock_for_switch: bool = False
        self._suppress_temp_warning: bool = False
        self._active_worker: QThread | None = None
        self._saved_computer_height: int = 220

        # Async in-RAM thumbnail worker + LRU cache
        self._thumb_cache: OrderedDict[str, QIcon] = OrderedDict()
        self._thumb_worker: _ThumbnailWorker | None = None
        self._thumb_generation: int = 0
        self._thumb_item_map: dict[str, QListWidgetItem] = {}
        self._zoom_idx_by_view: dict[str, int] = {
            "icons": _DEFAULT_ZOOM_IDX,
            "tree": _DEFAULT_ZOOM_IDX,
            "thumbnails": _DEFAULT_ZOOM_IDX,
            "gallery": _DEFAULT_ZOOM_IDX,
        }
        self._thumb_canvas_size: tuple[int, int] = _THUMB_ZOOM_LEVELS[_DEFAULT_ZOOM_IDX]

        self.setWindowTitle(f"{APP_DISPLAY_NAME}: {self._vault.name}")
        self.setWindowIcon(get_app_icon())
        self.resize(1340, 840)

        self._build_menus()
        self._build_central_ui()
        self._bind_shortcuts()

        # Restore persisted UI state
        self._preview_panel.set_video_autoplay(self._video_autoplay)
        self._act_video_autoplay.setChecked(self._video_autoplay)
        self._apply_sort(self._sort_by, self._sort_order, persist=False, refresh=False)
        self._set_view_mode(self._view_mode, persist=False)
        self._toggle_title_bar(self._title_bar_visible_pref, persist=False)
        self._toggle_status_bar(self._status_bar_visible_pref, persist=False)
        if bool(self._settings.get("computer_collapsed", False)):
            self._computer_panel.set_collapsed(True)
        self._toggle_computer_panel(self._computer_visible_pref, persist=False)
        self._act_dark_mode.setChecked(self._theme_mode == "dark")
        self._retranslate_ui()
        self._refresh_all()
        self._configure_auto_lock_timer()
        self._register_windows_session_lock()

        app = QApplication.instance()
        if app is not None:
            app.installEventFilter(self)
            self._event_filter_installed = True

    @property
    def relock_for_switch(self) -> bool:
        return self._relock_for_switch

    @property
    def is_gallery_fullscreen(self) -> bool:
        return self._gallery_fullscreen

    # ------------------------------------------------------------------
    # Menus & Shortcuts
    # ------------------------------------------------------------------
    def _build_menus(self) -> None:
        mb = self.menuBar()
        mb.clear()

        # File
        file_menu = mb.addMenu(tr("menu.file"))
        act_new_vault = QAction(tr("menu.file.new_vault"), self)
        act_new_vault.triggered.connect(self._action_create_new_vault)
        act_clear_recent = QAction(tr("menu.file.clear_recent"), self)
        act_clear_recent.triggered.connect(self._action_clear_recent_vaults)
        act_add_files = QAction(tr("menu.file.add_files"), self)
        act_add_files.triggered.connect(self._action_add_files)
        act_add_folder = QAction(tr("menu.file.add_folder"), self)
        act_add_folder.triggered.connect(self._action_add_folder)
        act_export = QAction(tr("menu.file.export"), self)
        act_export.triggered.connect(self._action_export_selected)
        act_pw = QAction(tr("menu.file.change_pw"), self)
        act_pw.triggered.connect(self._action_change_password)
        act_lock = QAction(tr("menu.file.close_vault"), self)
        act_lock.triggered.connect(self._request_logout)
        act_exit = QAction(tr("menu.file.exit"), self)
        act_exit.triggered.connect(self.close)

        file_menu.addAction(act_new_vault)
        file_menu.addAction(act_clear_recent)
        file_menu.addSeparator()
        file_menu.addAction(act_add_files)
        file_menu.addAction(act_add_folder)
        file_menu.addAction(act_export)
        file_menu.addSeparator()
        file_menu.addAction(act_pw)
        file_menu.addAction(act_lock)
        file_menu.addSeparator()
        file_menu.addAction(act_exit)

        # Edit
        edit_menu = mb.addMenu(tr("menu.edit"))
        act_new_dir = QAction(tr("menu.edit.new_folder"), self)
        act_new_dir.triggered.connect(self._action_new_folder)
        act_rename = QAction(tr("menu.edit.rename"), self)
        act_rename.triggered.connect(self._action_rename)
        act_copy = QAction(tr("menu.edit.copy"), self)
        act_copy.triggered.connect(self._action_copy)
        act_cut = QAction(tr("menu.edit.cut"), self)
        act_cut.triggered.connect(self._action_cut)
        act_paste = QAction(tr("menu.edit.paste"), self)
        act_paste.triggered.connect(self._action_paste)
        act_delete = QAction(tr("menu.edit.delete"), self)
        act_delete.triggered.connect(self._action_delete)

        edit_menu.addAction(act_new_dir)
        edit_menu.addAction(act_rename)
        edit_menu.addSeparator()
        edit_menu.addAction(act_copy)
        edit_menu.addAction(act_cut)
        edit_menu.addAction(act_paste)
        edit_menu.addSeparator()
        edit_menu.addAction(act_delete)

        # View
        view_menu = mb.addMenu(tr("menu.view"))
        self._act_icons = QAction(tr("menu.view.icons"), self, checkable=True, checked=(self._view_mode == "icons"))
        self._act_icons.triggered.connect(lambda: self._set_view_mode("icons"))
        self._act_tree = QAction(tr("menu.view.tree"), self, checkable=True, checked=(self._view_mode == "tree"))
        self._act_tree.triggered.connect(lambda: self._set_view_mode("tree"))
        self._act_thumbnails = QAction(
            tr("menu.view.thumbnails"), self, checkable=True, checked=(self._view_mode == "thumbnails")
        )
        self._act_thumbnails.triggered.connect(lambda: self._set_view_mode("thumbnails"))
        self._act_gallery = QAction(
            tr("menu.view.gallery"), self, checkable=True, checked=(self._view_mode == "gallery")
        )
        self._act_gallery.triggered.connect(lambda: self._set_view_mode("gallery"))

        self._act_fullscreen = QAction(
            tr("menu.view.fullscreen"), self, checkable=True, checked=self._gallery_fullscreen
        )
        self._act_fullscreen.triggered.connect(self._set_gallery_fullscreen)

        self._act_toggle_title_bar = QAction(
            tr("menu.view.title_bar"), self, checkable=True, checked=self._title_bar_visible_pref
        )
        self._act_toggle_title_bar.toggled.connect(lambda v: self._toggle_title_bar(v))

        self._act_toggle_preview = QAction(
            tr("menu.view.preview"), self, checkable=True, checked=self._preview_visible_pref
        )
        self._act_toggle_preview.toggled.connect(lambda v: self._toggle_preview_pane(v))

        self._act_toggle_status_bar = QAction(
            tr("menu.view.status_bar"), self, checkable=True, checked=self._status_bar_visible_pref
        )
        self._act_toggle_status_bar.toggled.connect(lambda v: self._toggle_status_bar(v))

        self._act_show_computer = QAction(
            tr("menu.view.computer_visible"), self, checkable=True, checked=self._computer_visible_pref
        )
        self._act_show_computer.toggled.connect(lambda v: self._toggle_computer_panel(v))

        self._act_video_autoplay = QAction(
            tr("menu.view.autoplay"), self, checkable=True, checked=self._video_autoplay
        )
        self._act_video_autoplay.toggled.connect(self._set_video_autoplay)

        self._act_dark_mode = QAction(
            tr("menu.view.dark_mode"), self, checkable=True, checked=(self._theme_mode == "dark")
        )
        self._act_dark_mode.toggled.connect(self._set_dark_mode)

        act_refresh = QAction(tr("menu.view.refresh"), self)
        act_refresh.triggered.connect(self._refresh_all)

        view_menu.addAction(self._act_icons)
        view_menu.addAction(self._act_tree)
        view_menu.addAction(self._act_thumbnails)
        view_menu.addAction(self._act_gallery)
        view_menu.addAction(self._act_fullscreen)
        view_menu.addSeparator()
        self._view_sort_menu = view_menu.addMenu(get_icon("sort", 16), tr("menu.view.sort_by"))
        self._view_sort_actions = self._populate_sort_menu(self._view_sort_menu)
        view_menu.addSeparator()
        view_menu.addAction(self._act_toggle_title_bar)
        view_menu.addAction(self._act_toggle_preview)
        view_menu.addAction(self._act_toggle_status_bar)
        view_menu.addAction(self._act_show_computer)
        view_menu.addSeparator()
        view_menu.addAction(self._act_video_autoplay)
        view_menu.addSeparator()
        view_menu.addAction(self._act_dark_mode)
        view_menu.addSeparator()
        view_menu.addAction(act_refresh)

        # Settings (internal key menu.tools)
        tools_menu = mb.addMenu(tr("menu.tools"))
        act_integrity = QAction(get_icon("shield_check", 16), tr("menu.tools.integrity"), self)
        act_integrity.triggered.connect(self._action_verify_integrity)

        autolock_menu = tools_menu.addMenu(tr("menu.tools.autolock"))
        autolock_group = QActionGroup(autolock_menu)
        autolock_group.setExclusive(True)
        for mins in (0, 5, 10, 15, 30):
            label = tr("autolock.off") if mins == 0 else tr("autolock.min", minutes=mins)
            act_al = QAction(label, self, checkable=True, checked=(self._auto_lock_minutes == mins))
            act_al.triggered.connect(lambda _c=False, m=mins: self._set_auto_lock_minutes(m))
            autolock_group.addAction(act_al)
            autolock_menu.addAction(act_al)

        lang_menu = tools_menu.addMenu(tr("menu.tools.language"))
        lang_group = QActionGroup(lang_menu)
        lang_group.setExclusive(True)
        cur_lang = get_language()
        for code, display_name in get_supported_languages().items():
            act_lang = QAction(display_name, self, checkable=True, checked=(code == cur_lang))
            act_lang.triggered.connect(lambda _c=False, lc=code: self._set_language(lc))
            lang_group.addAction(act_lang)
            lang_menu.addAction(act_lang)

        act_info = QAction(tr("menu.tools.properties"), self)
        act_info.triggered.connect(self._action_vault_properties)
        tools_menu.addAction(act_integrity)
        tools_menu.addSeparator()
        tools_menu.addAction(act_info)

        # Help
        help_menu = mb.addMenu(tr("menu.help"))
        act_about = QAction(tr("menu.help.about"), self)
        act_about.triggered.connect(self._action_about)
        help_menu.addAction(act_about)

    def _bind_shortcuts(self) -> None:
        QShortcut(QKeySequence(Qt.Key.Key_F2), self, self._action_rename)
        QShortcut(QKeySequence(Qt.Key.Key_Delete), self, self._action_delete)
        QShortcut(QKeySequence(Qt.Key.Key_F5), self, self._refresh_all)
        QShortcut(QKeySequence(Qt.Key.Key_F11), self, self._toggle_gallery_fullscreen)
        QShortcut(QKeySequence(Qt.Key.Key_Escape), self, self._exit_fullscreen_if_active)
        QShortcut(QKeySequence.StandardKey.Copy, self, self._action_copy)
        QShortcut(QKeySequence.StandardKey.Cut, self, self._action_cut)
        QShortcut(QKeySequence.StandardKey.Paste, self, self._action_paste)
        QShortcut(QKeySequence.StandardKey.Find, self, lambda: self._search_edit.setFocus())

    # ------------------------------------------------------------------
    # Central UI Layout
    # ------------------------------------------------------------------
    def _build_central_ui(self) -> None:
        central = QWidget()
        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # 1. Header Banner
        self._header = _HeaderBannerWidget(self._vault.name, str(self._vault.vault_dir))
        self._header.close_vault_clicked.connect(self._request_logout)
        root_layout.addWidget(self._header)

        # 2. Content area
        content_wrap = QWidget()
        self._content_layout = QVBoxLayout(content_wrap)
        self._content_layout.setContentsMargins(8, 8, 8, 6)
        self._content_layout.setSpacing(0)

        self._main_vsplitter = QSplitter(Qt.Orientation.Vertical)

        # --- TOP: Vault Container ---
        vault_container = QFrame()
        vault_container.setObjectName("VaultContainer")
        vault_layout = QVBoxLayout(vault_container)
        vault_layout.setContentsMargins(0, 0, 0, 0)
        vault_layout.setSpacing(0)

        self._vault_header = QFrame()
        self._vault_header.setObjectName("SectionHeader")
        self._vault_header.setFixedHeight(38)
        vh_layout = QHBoxLayout(self._vault_header)
        vh_layout.setContentsMargins(10, 3, 10, 3)
        vh_layout.setSpacing(4)

        self._breadcrumb = _BreadcrumbBar()
        self._breadcrumb.folder_clicked.connect(self._navigate_to)
        vh_layout.addWidget(self._breadcrumb, 1)

        self._btn_back = self._make_tb_btn("nav_back", "tb.back", self._nav_back)
        self._btn_fwd = self._make_tb_btn("nav_forward", "tb.forward", self._nav_forward)
        self._btn_up = self._make_tb_btn("nav_up", "tb.up", self._nav_up)
        vh_layout.addWidget(self._btn_back)
        vh_layout.addWidget(self._btn_fwd)
        vh_layout.addWidget(self._btn_up)
        vh_layout.addWidget(self._vsep())

        self._btn_add = self._make_tb_btn("add_files", "tb.add_files", self._action_add_files)
        self._btn_export = self._make_tb_btn("export", "tb.export", self._action_export_selected)
        vh_layout.addWidget(self._btn_add)
        vh_layout.addWidget(self._btn_export)
        vh_layout.addWidget(self._vsep())

        self._btn_new_dir = self._make_tb_btn("new_folder", "tb.new_folder", self._action_new_folder)
        self._btn_copy = self._make_tb_btn("copy", "tb.copy", self._action_copy)
        self._btn_cut = self._make_tb_btn("cut", "tb.cut", self._action_cut)
        self._btn_paste = self._make_tb_btn("paste", "tb.paste", self._action_paste)
        self._btn_rename = self._make_tb_btn("rename", "tb.rename", self._action_rename)
        self._btn_delete = self._make_tb_btn("delete", "tb.delete", self._action_delete)
        vh_layout.addWidget(self._btn_new_dir)
        vh_layout.addWidget(self._btn_copy)
        vh_layout.addWidget(self._btn_cut)
        vh_layout.addWidget(self._btn_paste)
        vh_layout.addWidget(self._btn_rename)
        vh_layout.addWidget(self._btn_delete)
        vh_layout.addWidget(self._vsep())

        self._btn_view_icons = self._make_tb_btn(
            "view_icons", "tb.view_icons", lambda: self._set_view_mode("icons"), checkable=True
        )
        self._btn_view_tree = self._make_tb_btn(
            "view_tree", "tb.view_tree", lambda: self._set_view_mode("tree"), checkable=True
        )
        self._btn_view_thumbs = self._make_tb_btn(
            "view_thumbnails", "tb.view_thumbnails", lambda: self._set_view_mode("thumbnails"), checkable=True
        )
        self._btn_view_gallery = self._make_tb_btn(
            "view_gallery", "tb.view_gallery", lambda: self._set_view_mode("gallery"), checkable=True
        )
        self._btn_preview_toggle = self._make_tb_btn(
            "preview", "tb.preview", lambda c: self._toggle_preview_pane(c), checkable=True
        )

        vh_layout.addWidget(self._btn_view_icons)
        vh_layout.addWidget(self._btn_view_tree)
        vh_layout.addWidget(self._btn_view_thumbs)
        vh_layout.addWidget(self._btn_view_gallery)
        vh_layout.addWidget(self._btn_preview_toggle)
        vh_layout.addWidget(self._vsep())

        self._btn_sort = QToolButton()
        self._btn_sort.setIcon(get_icon("sort", 20))
        self._btn_sort.setIconSize(QSize(20, 20))
        self._btn_sort.setProperty("tooltip_key", "tb.sort_by")
        self._btn_sort.setToolTip(tr("tb.sort_by"))
        self._btn_sort.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self._sort_tb_menu = QMenu(self._btn_sort)
        self._tb_sort_actions = self._populate_sort_menu(self._sort_tb_menu)
        self._btn_sort.setMenu(self._sort_tb_menu)
        vh_layout.addWidget(self._btn_sort)
        vh_layout.addWidget(self._vsep())

        self._search_edit = QLineEdit()
        self._search_edit.setObjectName("SearchBox")
        self._search_edit.setClearButtonEnabled(True)
        self._search_edit.textChanged.connect(self._on_search_changed)
        vh_layout.addWidget(self._search_edit)

        vault_layout.addWidget(self._vault_header)

        # Workspace Stack:
        #   Page 0: Standard 2-column splitter (File Stack left | Preview right)
        #   Page 1: Filmstrip Gallery (Big Preview top | Horizontal scrollable strip bottom)
        self._workspace_stack = QStackedWidget()

        # --- Page 0: Standard Splitter ---
        self._vault_hsplitter = QSplitter(Qt.Orientation.Horizontal)

        self._file_stack = QStackedWidget()

        self._icon_list = VaultIconListWidget(mode="icons")
        self._icon_list.itemSelectionChanged.connect(self._on_selection_changed)
        self._icon_list.itemDoubleClicked.connect(self._on_list_item_double_clicked)
        self._icon_list.customContextMenuRequested.connect(self._show_file_context_menu)
        self._icon_list.external_drop.connect(self._on_external_drop)
        self._icon_list.internal_move.connect(self._on_internal_move)
        self._icon_list.zoom_requested.connect(self._on_view_zoom_requested)
        self._file_stack.addWidget(self._icon_list)

        self._tree_list = VaultTreeListWidget()
        self._tree_list.set_column_widths(
            _validate_column_widths(
                self._settings.get("tree_column_widths"),
                list(VaultTreeListWidget._DEFAULT_COL_WIDTHS),
            )
        )
        self._tree_list.column_widths_changed.connect(
            lambda widths: self._settings.set("tree_column_widths", widths)
        )
        self._tree_list.header().sortIndicatorChanged.connect(self._on_tree_sort_changed)
        self._tree_list.itemSelectionChanged.connect(self._on_selection_changed)
        self._tree_list.itemDoubleClicked.connect(self._on_tree_item_double_clicked)
        self._tree_list.itemExpanded.connect(self._on_tree_item_expanded)
        self._tree_list.customContextMenuRequested.connect(self._show_file_context_menu)
        self._tree_list.external_drop.connect(self._on_external_drop)
        self._tree_list.internal_move.connect(self._on_internal_move)
        self._tree_list.zoom_requested.connect(self._on_view_zoom_requested)
        self._file_stack.addWidget(self._tree_list)

        self._thumb_list = VaultIconListWidget(mode="thumbnails")
        self._thumb_list.itemSelectionChanged.connect(self._on_selection_changed)
        self._thumb_list.itemDoubleClicked.connect(self._on_list_item_double_clicked)
        self._thumb_list.customContextMenuRequested.connect(self._show_file_context_menu)
        self._thumb_list.external_drop.connect(self._on_external_drop)
        self._thumb_list.internal_move.connect(self._on_internal_move)
        self._thumb_list.zoom_requested.connect(self._on_view_zoom_requested)
        self._file_stack.addWidget(self._thumb_list)

        self._vault_hsplitter.addWidget(self._file_stack)

        self._right_preview_host = QWidget()
        self._right_preview_layout = QVBoxLayout(self._right_preview_host)
        self._right_preview_layout.setContentsMargins(0, 0, 0, 0)
        self._right_preview_layout.setSpacing(0)

        self._preview_panel = PreviewPanel(export_callback=self._export_single_by_id)
        self._preview_panel.fullscreen_toggled.connect(self._toggle_gallery_fullscreen)
        self._right_preview_layout.addWidget(self._preview_panel)

        self._vault_hsplitter.addWidget(self._right_preview_host)
        self._vault_hsplitter.setSizes([860, 440])
        self._vault_hsplitter.setStretchFactor(0, 2)
        self._vault_hsplitter.setStretchFactor(1, 1)

        self._workspace_stack.addWidget(self._vault_hsplitter)

        # --- Page 1: Filmstrip Gallery ---
        gallery_page = QWidget()
        gallery_layout = QVBoxLayout(gallery_page)
        gallery_layout.setContentsMargins(0, 0, 0, 0)
        gallery_layout.setSpacing(0)

        self._gallery_preview_host = QWidget()
        self._gallery_preview_layout = QVBoxLayout(self._gallery_preview_host)
        self._gallery_preview_layout.setContentsMargins(0, 0, 0, 0)
        self._gallery_preview_layout.setSpacing(0)
        gallery_layout.addWidget(self._gallery_preview_host, 1)

        self._strip_sep = QFrame()
        self._strip_sep.setFrameShape(QFrame.Shape.HLine)
        self._strip_sep.setStyleSheet("color: #B8C3CF;")
        gallery_layout.addWidget(self._strip_sep)

        self._filmstrip_list = VaultIconListWidget(mode="filmstrip")
        self._filmstrip_list.itemSelectionChanged.connect(self._on_selection_changed)
        self._filmstrip_list.itemDoubleClicked.connect(self._on_list_item_double_clicked)
        self._filmstrip_list.customContextMenuRequested.connect(self._show_file_context_menu)
        self._filmstrip_list.external_drop.connect(self._on_external_drop)
        self._filmstrip_list.internal_move.connect(self._on_internal_move)
        self._filmstrip_list.zoom_requested.connect(self._on_view_zoom_requested)
        gallery_layout.addWidget(self._filmstrip_list, 0)

        self._workspace_stack.addWidget(gallery_page)

        vault_layout.addWidget(self._workspace_stack, 1)
        self._main_vsplitter.addWidget(vault_container)

        # --- BOTTOM: Collapsible "Mein Computer" ---
        self._computer_panel = ComputerPanel()
        self._computer_panel.set_column_widths(
            _validate_column_widths(
                self._settings.get("computer_column_widths"),
                list(ComputerPanel._DEFAULT_COL_WIDTHS),
            )
        )
        self._computer_panel.column_widths_changed.connect(
            lambda widths: self._settings.set("computer_column_widths", widths)
        )
        self._computer_panel.import_requested.connect(
            lambda paths: self._import_host_paths(paths, self._current_folder_id)
        )
        self._computer_panel.collapsed_changed.connect(self._on_computer_collapsed_changed)
        self._main_vsplitter.addWidget(self._computer_panel)

        self._main_vsplitter.setSizes([520, 220])
        self._main_vsplitter.setStretchFactor(0, 3)
        self._main_vsplitter.setStretchFactor(1, 1)

        self._content_layout.addWidget(self._main_vsplitter, 1)
        root_layout.addWidget(content_wrap, 1)

        # 3. Bottom Custom Status Bar
        self._status_bar = QFrame()
        self._status_bar.setObjectName("CustomStatusBar")
        self._status_bar.setFixedHeight(50)
        sb_layout = QHBoxLayout(self._status_bar)
        sb_layout.setContentsMargins(12, 5, 12, 5)
        sb_layout.setSpacing(10)

        sb_icon = QLabel()
        sb_icon.setPixmap(render_svg_pixmap("status_vault", 32, 32))
        sb_layout.addWidget(sb_icon)

        sb_text_col = QVBoxLayout()
        sb_text_col.setSpacing(1)
        self._status_primary = QLabel("")
        self._status_primary.setTextFormat(Qt.TextFormat.PlainText)
        self._status_primary.setObjectName("StatusPrimary")
        self._status_secondary = QLabel("")
        self._status_secondary.setTextFormat(Qt.TextFormat.PlainText)
        self._status_secondary.setObjectName("StatusSecondary")
        sb_text_col.addWidget(self._status_primary)
        sb_text_col.addWidget(self._status_secondary)
        sb_layout.addLayout(sb_text_col, 1)

        root_layout.addWidget(self._status_bar)
        self.setCentralWidget(central)

    def _make_tb_btn(
        self,
        icon_name: str,
        tooltip_key: str,
        slot,
        *,
        checkable: bool = False,
    ) -> QToolButton:
        btn = QToolButton()
        btn.setIcon(get_icon(icon_name, 20))
        btn.setIconSize(QSize(20, 20))
        btn.setProperty("tooltip_key", tooltip_key)
        btn.setToolTip(tr(tooltip_key))
        btn.setCheckable(checkable)
        btn.clicked.connect(slot)
        return btn

    @staticmethod
    def _vsep() -> QFrame:
        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.VLine)
        sep.setStyleSheet("color: #9AA6B3;")
        sep.setFixedHeight(20)
        return sep

    # ------------------------------------------------------------------
    # Language, Theme, Fullscreen & Panel State
    # ------------------------------------------------------------------
    def _set_language(self, lang_code: str) -> None:
        actual = set_language(lang_code)
        self._settings.set("language", actual)
        self._retranslate_ui()
        self._refresh_all()

    _SORT_OPTIONS: tuple[tuple[str, str, str], ...] = (
        ("name", "asc", "sort.name_asc"),
        ("name", "desc", "sort.name_desc"),
        ("type", "asc", "sort.type_asc"),
        ("type", "desc", "sort.type_desc"),
        ("size", "asc", "sort.size_asc"),
        ("size", "desc", "sort.size_desc"),
        ("date", "asc", "sort.date_asc"),
        ("date", "desc", "sort.date_desc"),
    )
    _SORT_COL_MAP = {"name": 0, "type": 1, "size": 2, "date": 3}
    _COL_SORT_MAP = {0: "name", 1: "type", 2: "size", 3: "date"}

    def _populate_sort_menu(self, menu: QMenu) -> dict[tuple[str, str], QAction]:
        menu.clear()
        actions: dict[tuple[str, str], QAction] = {}
        group = QActionGroup(menu)
        group.setExclusive(True)
        for field, order, label_key in self._SORT_OPTIONS:
            act = QAction(
                tr(label_key),
                menu,
                checkable=True,
                checked=(self._sort_by == field and self._sort_order == order),
            )
            act.triggered.connect(
                lambda _c=False, f=field, o=order: self._apply_sort(f, o, persist=True, refresh=True)
            )
            group.addAction(act)
            menu.addAction(act)
            actions[(field, order)] = act
        return actions

    def _sync_sort_action_checks(self) -> None:
        key = (self._sort_by, self._sort_order)
        for mapping_name in ("_view_sort_actions", "_tb_sort_actions"):
            mapping = getattr(self, mapping_name, None)
            if isinstance(mapping, dict):
                for k, act in mapping.items():
                    act.blockSignals(True)
                    act.setChecked(k == key)
                    act.blockSignals(False)

    def _sort_entries(self, entries: list[VaultEntry]) -> list[VaultEntry]:
        reverse = self._sort_order == "desc"
        if self._sort_by == "name":
            return sorted(
                entries,
                key=lambda e: (0 if e.is_dir else 1, e.name.casefold()),
                reverse=reverse,
            )
        if self._sort_by == "type":
            def _type_label(e: VaultEntry) -> str:
                if e.is_dir:
                    return tr("common.folder")
                return (
                    tr("common.file_ext", ext=e.extension.lstrip(".").upper())
                    if e.extension
                    else tr("common.file")
                )

            return sorted(
                entries,
                key=lambda e: (0 if e.is_dir else 1, _type_label(e).casefold(), e.name.casefold()),
                reverse=reverse,
            )
        if self._sort_by == "size":
            return sorted(
                entries,
                key=lambda e: (-1 if e.is_dir else int(e.size), e.name.casefold()),
                reverse=reverse,
            )
        # date
        return sorted(
            entries,
            key=lambda e: (float(e.modified_at), e.name.casefold()),
            reverse=reverse,
        )

    def _apply_sort(
        self,
        sort_by: str,
        sort_order: str,
        *,
        persist: bool = True,
        refresh: bool = True,
    ) -> None:
        if sort_by not in self._SORT_COL_MAP:
            sort_by = "name"
        if sort_order not in ("asc", "desc"):
            sort_order = "asc"
        self._sort_by = sort_by
        self._sort_order = sort_order
        if persist:
            self._settings.set("sort_by", sort_by)
            self._settings.set("sort_order", sort_order)

        self._sync_sort_action_checks()
        if hasattr(self, "_tree_list"):
            col = self._SORT_COL_MAP[sort_by]
            qt_order = Qt.SortOrder.DescendingOrder if sort_order == "desc" else Qt.SortOrder.AscendingOrder
            hdr = self._tree_list.header()
            hdr.blockSignals(True)
            try:
                self._tree_list.sortByColumn(col, qt_order)
            finally:
                hdr.blockSignals(False)
        if refresh and not self._vault.is_locked:
            self._populate_active_view()

    def _on_tree_sort_changed(self, logical_index: int, order: Qt.SortOrder) -> None:
        field = self._COL_SORT_MAP.get(logical_index, "name")
        sort_order = "desc" if order == Qt.SortOrder.DescendingOrder else "asc"
        if field == self._sort_by and sort_order == self._sort_order:
            return
        self._sort_by = field
        self._sort_order = sort_order
        self._settings.set("sort_by", field)
        self._settings.set("sort_order", sort_order)
        self._sync_sort_action_checks()

    def _retranslate_ui(self) -> None:
        self._build_menus()
        if hasattr(self, "_sort_tb_menu"):
            self._tb_sort_actions = self._populate_sort_menu(self._sort_tb_menu)
        self._act_toggle_preview.setEnabled(self._view_mode != "gallery")
        self._header.retranslate_ui()
        self._tree_list.retranslate_headers()
        self._computer_panel.retranslate_ui()
        self._preview_panel.retranslate_ui()
        self._search_edit.setPlaceholderText(tr("common.search_placeholder"))
        for btn in self._vault_header.findChildren(QToolButton):
            key = btn.property("tooltip_key")
            if key:
                btn.setToolTip(tr(str(key)))
        if not self._vault.is_locked:
            self._update_breadcrumb()
            self._update_status_bar()

    def _set_dark_mode(self, dark: bool) -> None:
        self._theme_mode = "dark" if dark else "light"
        app = QApplication.instance()
        if isinstance(app, QApplication):
            apply_theme(app, self._theme_mode)
        self._settings.set("theme", self._theme_mode)
        self._act_dark_mode.blockSignals(True)
        self._act_dark_mode.setChecked(dark)
        self._act_dark_mode.blockSignals(False)

    def _set_video_autoplay(self, enabled: bool) -> None:
        self._video_autoplay = bool(enabled)
        self._preview_panel.set_video_autoplay(self._video_autoplay)
        self._settings.set("video_autoplay", self._video_autoplay)

    def _set_auto_lock_minutes(self, minutes: int) -> None:
        self._auto_lock_minutes = max(0, int(minutes))
        self._settings.set("auto_lock_minutes", self._auto_lock_minutes)
        self._configure_auto_lock_timer()

    def _configure_auto_lock_timer(self) -> None:
        self._idle_timer.stop()
        if (
            self._auto_lock_minutes > 0
            and self._auto_lock_pause_count == 0
            and not self._vault.is_locked
        ):
            self._idle_timer.start(self._auto_lock_minutes * 60 * 1000)

    def _pause_auto_lock(self) -> None:
        """Temporarily suspend the idle auto-lock timer during long-running operations."""
        self._auto_lock_pause_count += 1
        self._idle_timer.stop()

    def _resume_auto_lock(self) -> None:
        """Resume the idle auto-lock timer once all paused operations complete."""
        if self._auto_lock_pause_count > 0:
            self._auto_lock_pause_count -= 1
        if self._auto_lock_pause_count == 0:
            self._configure_auto_lock_timer()

    def _is_inside_computer_panel(self, widget: QWidget) -> bool:
        cur: QWidget | None = widget
        while cur is not None and cur is not self:
            if cur is self._computer_panel:
                return True
            cur = cur.parentWidget()
        return False

    def _register_windows_session_lock(self) -> None:
        """Subscribe to Windows session-lock events so locking the desktop auto-locks the vault."""
        if sys.platform != "win32" or self._wts_registered:
            return
        try:
            wtsapi32 = ctypes.windll.wtsapi32
            if wtsapi32.WTSRegisterSessionNotification(ctypes.c_void_p(int(self.winId())), 0):
                self._wts_registered = True
        except Exception:
            pass

    def _unregister_windows_session_lock(self) -> None:
        if sys.platform != "win32" or not self._wts_registered:
            return
        try:
            ctypes.windll.wtsapi32.WTSUnRegisterSessionNotification(ctypes.c_void_p(int(self.winId())))
        except Exception:
            pass
        self._wts_registered = False

    def nativeEvent(self, event_type, message):
        """Immediately lock the vault when Windows locks the screen or enters sleep/hibernate."""
        if sys.platform == "win32" and event_type == b"windows_generic_MSG":
            try:
                import ctypes.wintypes as wt

                msg = wt.MSG.from_address(int(message))
                if (msg.message == _WM_POWERBROADCAST and msg.wParam == _PBT_APMSUSPEND) or (
                    msg.message == _WM_WTSSESSION_CHANGE and msg.wParam == _WTS_SESSION_LOCK
                ):
                    if not self._vault.is_locked:
                        QTimer.singleShot(0, lambda: self._request_logout(silent=True))
            except Exception:
                pass
        return super().nativeEvent(event_type, message)

    def _on_auto_lock_timeout(self) -> None:
        if self._vault.is_locked:
            return
        # Defer auto-lock while an import/export/integrity/delete/rotate operation is running
        if self._auto_lock_pause_count > 0 or (
            self._active_worker is not None and self._active_worker.isRunning()
        ):
            return
        self._request_logout(silent=True)

    def _should_preserve_widget_arrows(self, widget: QWidget) -> bool:
        """Return True when Left/Right arrows belong to the focused input/control widget."""
        cur: QWidget | None = widget
        while cur is not None and cur is not self:
            if isinstance(
                cur,
                (
                    QLineEdit,
                    QPlainTextEdit,
                    QTextEdit,
                    QAbstractSpinBox,
                    QComboBox,
                    QSlider,
                    QTableWidget,
                    QScrollBar,
                    QMenuBar,
                    ComputerPanel,
                ),
            ):
                return True
            cur = cur.parentWidget()
        return False

    def eventFilter(self, watched, event) -> bool:
        if (
            self._auto_lock_minutes > 0
            and self._auto_lock_pause_count == 0
            and event.type()
            in (
                QEvent.Type.KeyPress,
                QEvent.Type.MouseButtonPress,
                QEvent.Type.MouseMove,
                QEvent.Type.Wheel,
            )
        ):
            if not self._vault.is_locked:
                self._idle_timer.start(self._auto_lock_minutes * 60 * 1000)
        if (
            event.type() == QEvent.Type.MouseButtonPress
            and not self._vault.is_locked
            and QApplication.activeModalWidget() is None
            and isinstance(watched, QWidget)
            and watched.window() is self
            and not self._is_inside_computer_panel(watched)
        ):
            btn = event.button()
            if btn == Qt.MouseButton.BackButton:
                self._nav_back()
                event.accept()
                return True
            if btn == Qt.MouseButton.ForwardButton:
                self._nav_forward()
                event.accept()
                return True
        if (
            event.type() == QEvent.Type.KeyPress
            and isinstance(event, QKeyEvent)
            and event.key() in (Qt.Key.Key_Left, Qt.Key.Key_Right)
            and not (
                event.modifiers()
                & (
                    Qt.KeyboardModifier.ControlModifier
                    | Qt.KeyboardModifier.ShiftModifier
                    | Qt.KeyboardModifier.AltModifier
                    | Qt.KeyboardModifier.MetaModifier
                )
            )
            and not self._vault.is_locked
            and isinstance(watched, QWidget)
            and watched.window() is self
            and (self._view_mode == "gallery" or self._gallery_fullscreen)
            and not self._should_preserve_widget_arrows(watched)
        ):
            self._on_arrow_nav(-1 if event.key() == Qt.Key.Key_Left else 1)
            event.accept()
            return True
        return super().eventFilter(watched, event)

    def _toggle_gallery_fullscreen(self) -> None:
        self._set_gallery_fullscreen(not self._gallery_fullscreen)

    def _exit_fullscreen_if_active(self) -> None:
        if self._gallery_fullscreen:
            self._set_gallery_fullscreen(False)

    def _set_gallery_fullscreen(self, enabled: bool) -> None:
        """Toggle fullscreen preview cleanly from ANY view mode without altering the active view mode."""
        if enabled == self._gallery_fullscreen:
            return

        self._gallery_fullscreen = enabled
        self._preview_panel.set_fullscreen_state(enabled)
        self._act_fullscreen.blockSignals(True)
        self._act_fullscreen.setChecked(enabled)
        self._act_fullscreen.blockSignals(False)

        if enabled:
            self._was_maximized_before_fs = self.isMaximized()
            self.menuBar().setVisible(False)
            self._header.setVisible(False)
            self._vault_header.setVisible(False)
            self._computer_panel.setVisible(False)
            self._status_bar.setVisible(False)
            self._content_layout.setContentsMargins(0, 0, 0, 0)
            if self._view_mode == "gallery":
                self._strip_sep.setVisible(False)
                self._filmstrip_list.setVisible(False)
            else:
                self._file_stack.setVisible(False)
                self._right_preview_host.setVisible(True)
                self._preview_panel.setVisible(True)
            self.showFullScreen()
        else:
            self.menuBar().setVisible(True)
            self._header.setVisible(self._title_bar_visible_pref)
            self._vault_header.setVisible(True)
            self._computer_panel.setVisible(self._computer_visible_pref)
            self._status_bar.setVisible(self._status_bar_visible_pref)
            self._content_layout.setContentsMargins(8, 8, 8, 6)
            if self._view_mode == "gallery":
                self._strip_sep.setVisible(True)
                self._filmstrip_list.setVisible(True)
            else:
                self._file_stack.setVisible(True)
                self._right_preview_host.setVisible(self._preview_visible_pref)
                self._preview_panel.setVisible(self._preview_visible_pref)
            if self._was_maximized_before_fs:
                self.showMaximized()
            else:
                self.showNormal()
            self._update_status_bar()

    def _on_arrow_nav(self, delta: int) -> None:
        """Allow Left/Right arrow skipping through items in gallery or fullscreen preview."""
        if self._search_edit.hasFocus():
            return
        if self._view_mode == "gallery":
            self.step_gallery(delta)
        elif self._gallery_fullscreen:
            if self._view_mode == "icons":
                self._step_list_widget(self._icon_list, delta)
            elif self._view_mode == "thumbnails":
                self._step_list_widget(self._thumb_list, delta)
            elif self._view_mode == "tree":
                self._step_tree_widget(self._tree_list, delta)

    @staticmethod
    def _step_list_widget(widget: QListWidget, delta: int) -> None:
        count = widget.count()
        if count == 0:
            return
        current = widget.currentRow()
        next_row = 0 if current < 0 else max(0, min(count - 1, current + delta))
        if next_row != current or current < 0:
            widget.setCurrentRow(next_row)
            item = widget.item(next_row)
            if item is not None:
                widget.scrollToItem(item)

    @staticmethod
    def _step_tree_widget(tree: QTreeWidget, delta: int) -> None:
        cur = tree.currentItem()
        if cur is None:
            nxt = tree.topLevelItem(0)
            while nxt is not None and nxt.data(0, Qt.ItemDataRole.UserRole) == _LAZY_PLACEHOLDER:
                nxt = tree.itemBelow(nxt)
            if nxt is not None:
                tree.setCurrentItem(nxt)
                tree.scrollToItem(nxt)
            return
        candidate = tree.itemBelow(cur) if delta > 0 else tree.itemAbove(cur)
        while candidate is not None and candidate.data(0, Qt.ItemDataRole.UserRole) == _LAZY_PLACEHOLDER:
            candidate = tree.itemBelow(candidate) if delta > 0 else tree.itemAbove(candidate)
        if candidate is not None:
            tree.setCurrentItem(candidate)
            tree.scrollToItem(candidate)

    def step_gallery(self, delta: int) -> None:
        """Move selection in the gallery filmstrip forward/backward (works even when hidden in fullscreen)."""
        self._step_list_widget(self._filmstrip_list, delta)

    def _on_computer_collapsed_changed(self, collapsed: bool) -> None:
        self._settings.set("computer_collapsed", collapsed)

        sizes = self._main_vsplitter.sizes()
        total = sum(sizes)
        if collapsed:
            if len(sizes) == 2 and sizes[1] > 60:
                self._saved_computer_height = sizes[1]
            self._main_vsplitter.setSizes([max(100, total - ComputerPanel.HEADER_HEIGHT - 6), ComputerPanel.HEADER_HEIGHT + 2])
        else:
            restore_h = min(max(140, self._saved_computer_height), max(160, total // 2))
            self._main_vsplitter.setSizes([max(200, total - restore_h), restore_h])

    # ------------------------------------------------------------------
    # Async Thumbnail Engine
    # ------------------------------------------------------------------
    def _stop_thumb_worker(self) -> None:
        self._thumb_generation += 1
        self._thumb_item_map.clear()
        if self._thumb_worker is not None:
            self._thumb_worker.cancel()
            try:
                self._thumb_worker.thumbnail_ready.disconnect(self._on_thumbnail_ready)
            except (TypeError, RuntimeError):
                pass
            if self._thumb_worker.isRunning():
                self._thumb_worker.wait(2000)
            self._thumb_worker.deleteLater()
            self._thumb_worker = None

    def _format_entry_tooltip(self, entry: VaultEntry, *, include_path: bool = False) -> str:
        size_or_kind = tr("common.folder") if entry.is_dir else format_size(entry.size)
        if include_path:
            vpath = self._vault.get_virtual_path(entry.entry_id)
            return html.escape(f"{entry.name}\n{tr('vault.search_path_tip', path=vpath)}\n{size_or_kind}")
        return html.escape(f"{entry.name}\n{size_or_kind}")

    def _update_breadcrumb(self, query: str | None = None) -> None:
        if self._vault.is_locked:
            return
        q = self._search_edit.text().strip() if query is None else query
        segments: list[tuple[str, str]] = [(ROOT_ENTRY_ID, "/")]
        if self._current_folder_id != ROOT_ENTRY_ID:
            try:
                for aid in self._vault.get_ancestor_chain(self._current_folder_id):
                    entry = self._vault.get_entry(aid)
                    segments.append((entry.entry_id, entry.name))
            except VaultError:
                pass
        self._breadcrumb.set_path(segments, search_query=q)

    def _apply_icon_zoom_level(self) -> int:
        idx = self._zoom_idx_by_view["icons"]
        sz = _ICON_ZOOM_LEVELS[idx]
        self._icon_list.setIconSize(QSize(sz, sz))
        self._icon_list.setGridSize(QSize(max(96, sz + 56), sz + 46))
        return sz

    def _apply_tree_zoom_level(self) -> tuple[int, int]:
        idx = self._zoom_idx_by_view["tree"]
        ic_sz, row_h = _TREE_ZOOM_LEVELS[idx]
        self._tree_list.setIconSize(QSize(ic_sz, ic_sz))
        return (ic_sz, row_h)

    def _apply_thumb_zoom_level(self) -> tuple[int, int]:
        idx = self._zoom_idx_by_view["thumbnails"]
        cw, ch = _THUMB_ZOOM_LEVELS[idx]
        self._thumb_list.setIconSize(QSize(cw, ch))
        self._thumb_list.setGridSize(QSize(cw + 24, ch + 44))
        return (cw, ch)

    def _apply_filmstrip_zoom_level(self) -> tuple[int, int]:
        idx = self._zoom_idx_by_view["gallery"]
        cw, ch = _FILMSTRIP_ZOOM_LEVELS[idx]
        self._filmstrip_list.setIconSize(QSize(cw, ch))
        self._filmstrip_list.setGridSize(QSize(cw + 16, ch + 32))
        self._filmstrip_list.setFixedHeight(ch + 54)
        return (cw, ch)

    def _on_view_zoom_requested(self, step: int) -> None:
        mode = self._view_mode
        if mode not in self._zoom_idx_by_view:
            return
        cur_idx = self._zoom_idx_by_view[mode]
        max_idx = 5
        new_idx = max(0, min(max_idx, cur_idx + step))
        if new_idx == cur_idx:
            return
        self._zoom_idx_by_view[mode] = new_idx
        if self._vault.is_locked:
            return
        selected_ids = self._selected_entry_ids()
        current_id = self._current_entry_id()
        self._populate_active_view(preferred_ids=selected_ids, preferred_current_id=current_id)

    def _on_thumb_zoom_requested(self, step: int) -> None:
        self._on_view_zoom_requested(step)

    def _start_async_thumbnails(
        self,
        entries: list[VaultEntry],
        target_widget: QListWidget,
        canvas_size: tuple[int, int],
        *,
        is_search: bool = False,
    ) -> None:
        self._stop_thumb_worker()
        self._thumb_canvas_size = canvas_size
        gen = self._thumb_generation

        target_widget.blockSignals(True)
        target_widget.clear()

        pending_tasks: list[tuple[str, str]] = []
        icon_fallback_px = max(32, min(128, int(round(canvas_size[1] * 0.65))))

        for entry in entries:
            is_img = (
                not entry.is_dir
                and entry.extension in IMAGE_EXTENSIONS
                and entry.size <= MAX_IMAGE_PREVIEW_BYTES
            )
            cache_key = f"{entry.entry_id}:{entry.blob_id}:{canvas_size[0]}x{canvas_size[1]}"
            cached = self._thumb_cache.get(cache_key) if is_img else None

            if cached is not None:
                self._thumb_cache.move_to_end(cache_key)
                icon = cached
            else:
                icon = get_entry_icon(entry.name, entry.is_dir, icon_fallback_px)

            item = QListWidgetItem(icon, entry.name)
            item.setData(Qt.ItemDataRole.UserRole, entry.entry_id)
            item.setData(Qt.ItemDataRole.UserRole + 1, entry.is_dir)
            item.setToolTip(self._format_entry_tooltip(entry, include_path=is_search))
            target_widget.addItem(item)

            if is_img and cached is None:
                self._thumb_item_map[entry.entry_id] = item
                pending_tasks.append((entry.entry_id, cache_key))

        target_widget.blockSignals(False)

        if pending_tasks:
            worker = _ThumbnailWorker(self._vault, pending_tasks, gen, canvas_size, self)
            worker.thumbnail_ready.connect(self._on_thumbnail_ready)
            self._thumb_worker = worker
            worker.start()

    def _on_thumbnail_ready(self, generation: int, entry_id: str, cache_key: str, qimg: QImage) -> None:
        if generation != self._thumb_generation or self._vault.is_locked:
            return
        icon = _qimage_to_centered_icon(qimg, self._thumb_canvas_size)
        self._thumb_cache[cache_key] = icon
        self._thumb_cache.move_to_end(cache_key)
        while len(self._thumb_cache) > _MAX_THUMB_CACHE:
            self._thumb_cache.popitem(last=False)

        item = self._thumb_item_map.pop(entry_id, None)
        if item is not None:
            try:
                item.setIcon(icon)
            except RuntimeError:
                pass

    # ------------------------------------------------------------------
    # Refresh & Navigation
    # ------------------------------------------------------------------
    def _refresh_all(self) -> None:
        if self._vault.is_locked:
            return
        self._populate_active_view()
        self._update_nav_buttons()
        self._update_status_bar()

    def _ensure_valid_current_folder(self, candidate_ancestors: list[str] | None = None) -> None:
        """Ensure _current_folder_id and navigation history refer to existing vault folders."""
        if self._vault.is_locked:
            return
        try:
            cur = self._vault.get_entry(self._current_folder_id)
            if not cur.is_dir:
                raise VaultError("Aktueller Ordner ist kein Verzeichnis.")
        except VaultError:
            resolved = ROOT_ENTRY_ID
            for anc_id in candidate_ancestors or []:
                try:
                    anc = self._vault.get_entry(anc_id)
                    if anc.is_dir:
                        resolved = anc.entry_id
                        break
                except VaultError:
                    continue
            self._current_folder_id = resolved

        valid_history: list[str] = []
        for hid in self._history:
            try:
                if self._vault.get_entry(hid).is_dir:
                    if not valid_history or valid_history[-1] != hid:
                        valid_history.append(hid)
            except VaultError:
                continue
        if not valid_history:
            valid_history = [self._current_folder_id]
        self._history = valid_history
        try:
            self._history_idx = self._history.index(self._current_folder_id)
        except ValueError:
            self._history.append(self._current_folder_id)
            self._history_idx = len(self._history) - 1

    def _populate_active_view(
        self,
        *,
        preferred_ids: list[str] | None = None,
        preferred_current_id: str | None = None,
    ) -> None:
        self._ensure_valid_current_folder()
        query = self._search_edit.text().strip()
        is_search = bool(query)
        if is_search:
            entries = self._vault.search(query, folder_id=self._current_folder_id)
        else:
            entries = self._vault.list_children(self._current_folder_id)
        entries = self._sort_entries(entries)
        self._update_breadcrumb(query=query)

        restored_ids: list[str] = []
        if self._view_mode == "icons":
            self._stop_thumb_worker()
            self._apply_icon_zoom_level()
            self._populate_icon_list(entries, is_search=is_search)
            if preferred_ids:
                restored_ids = self._restore_list_selection(self._icon_list, preferred_ids, preferred_current_id)
        elif self._view_mode == "tree":
            self._stop_thumb_worker()
            self._apply_tree_zoom_level()
            if is_search:
                self._populate_tree_list(entries, is_search=True)
                if preferred_ids:
                    restored_ids = self._restore_tree_selection(preferred_ids, preferred_current_id)
            else:
                restored_ids = self._populate_tree_from_root(
                    expand_to_id=self._current_folder_id,
                    preferred_ids=preferred_ids,
                    preferred_current_id=preferred_current_id,
                )
        elif self._view_mode == "thumbnails":
            thumb_canvas = self._apply_thumb_zoom_level()
            self._start_async_thumbnails(entries, self._thumb_list, thumb_canvas, is_search=is_search)
            if preferred_ids:
                restored_ids = self._restore_list_selection(self._thumb_list, preferred_ids, preferred_current_id)
        elif self._view_mode == "gallery":
            strip_canvas = self._apply_filmstrip_zoom_level()
            self._start_async_thumbnails(entries, self._filmstrip_list, strip_canvas, is_search=is_search)
            if preferred_ids:
                restored_ids = self._restore_list_selection(
                    self._filmstrip_list, preferred_ids, preferred_current_id
                )
            if not restored_ids:
                if self._filmstrip_list.count() > 0:
                    first_file_row = 0
                    for idx, entry in enumerate(entries):
                        if not entry.is_dir:
                            first_file_row = idx
                            break
                    self._filmstrip_list.setCurrentRow(first_file_row)
                else:
                    self._preview_panel.clear(tr("vault.empty_folder"))

        if restored_ids:
            self._sync_after_selection_restore(restored_ids)

    def _populate_icon_list(self, entries: list[VaultEntry], *, is_search: bool = False) -> None:
        ic_sz = _ICON_ZOOM_LEVELS[self._zoom_idx_by_view["icons"]]
        self._icon_list.blockSignals(True)
        self._icon_list.clear()
        for entry in entries:
            item = QListWidgetItem(get_entry_icon(entry.name, entry.is_dir, ic_sz), entry.name)
            item.setData(Qt.ItemDataRole.UserRole, entry.entry_id)
            item.setData(Qt.ItemDataRole.UserRole + 1, entry.is_dir)
            item.setToolTip(self._format_entry_tooltip(entry, include_path=is_search))
            self._icon_list.addItem(item)
        self._icon_list.blockSignals(False)

    def _make_tree_item(self, entry: VaultEntry, *, add_lazy_child: bool = True) -> QTreeWidgetItem:
        typ = (
            tr("common.folder")
            if entry.is_dir
            else (
                tr("common.file_ext", ext=entry.extension.lstrip(".").upper())
                if entry.extension
                else tr("common.file")
            )
        )
        size_str = "" if entry.is_dir else format_size(entry.size)
        mod_str = format_timestamp(entry.modified_at)
        ic_sz, row_h = _TREE_ZOOM_LEVELS[self._zoom_idx_by_view["tree"]]
        node = _VaultTreeWidgetItem([entry.name, typ, size_str, mod_str])
        node.setIcon(0, get_entry_icon(entry.name, entry.is_dir, ic_sz))
        node.setSizeHint(0, QSize(0, row_h))
        node.setData(0, Qt.ItemDataRole.UserRole, entry.entry_id)
        node.setData(0, Qt.ItemDataRole.UserRole + 1, entry.is_dir)
        # Typed sort keys for all 4 columns (Name, Type, numeric Size, numeric Modified)
        node.setData(0, _SORT_KEY_ROLE, (0 if entry.is_dir else 1, entry.name.casefold()))
        node.setData(1, _SORT_KEY_ROLE, (0 if entry.is_dir else 1, typ.casefold()))
        node.setData(2, _SORT_KEY_ROLE, -1 if entry.is_dir else int(entry.size))
        node.setData(3, _SORT_KEY_ROLE, float(entry.modified_at))
        if entry.is_dir and add_lazy_child and self._vault.has_children(entry.entry_id):
            placeholder = _VaultTreeWidgetItem(["..."])
            placeholder.setData(0, Qt.ItemDataRole.UserRole, _LAZY_PLACEHOLDER)
            node.addChild(placeholder)
        return node

    def _populate_tree_list(self, entries: list[VaultEntry], *, is_search: bool) -> None:
        was_sorting = self._tree_list.isSortingEnabled()
        sort_col = self._tree_list.sortColumn()
        sort_order = self._tree_list.header().sortIndicatorOrder()
        self._tree_list.setSortingEnabled(False)
        self._tree_list.blockSignals(True)
        self._tree_list.clear()
        for entry in entries:
            # Keep matching folders expandable in search results
            top_node = self._make_tree_item(entry, add_lazy_child=True)
            if is_search:
                tip = self._format_entry_tooltip(entry, include_path=True)
                for col in range(4):
                    top_node.setToolTip(col, tip)
            self._tree_list.addTopLevelItem(top_node)
        self._tree_list.blockSignals(False)
        self._tree_list.setSortingEnabled(was_sorting)
        if was_sorting:
            self._tree_list.sortItems(sort_col, sort_order)

    def _expand_tree_node(self, item: QTreeWidgetItem) -> None:
        """Replace lazy placeholder with actual vault children for a folder tree node."""
        if item.childCount() != 1:
            return
        first_child = item.child(0)
        if first_child is None or first_child.data(0, Qt.ItemDataRole.UserRole) != _LAZY_PLACEHOLDER:
            return
        folder_id = str(item.data(0, Qt.ItemDataRole.UserRole))
        was_sorting = self._tree_list.isSortingEnabled()
        sort_col = self._tree_list.sortColumn()
        sort_order = self._tree_list.header().sortIndicatorOrder()
        self._tree_list.setSortingEnabled(False)
        item.removeChild(first_child)
        for child in self._vault.list_children(folder_id):
            item.addChild(self._make_tree_item(child, add_lazy_child=True))
        self._tree_list.setSortingEnabled(was_sorting)
        if was_sorting:
            item.sortChildren(sort_col, sort_order)

    def _populate_tree_from_root(
        self,
        expand_to_id: str = ROOT_ENTRY_ID,
        *,
        preferred_ids: list[str] | None = None,
        preferred_current_id: str | None = None,
    ) -> list[str]:
        """Build the full tree from ROOT and auto-expand the ancestor hierarchy down to expand_to_id."""
        was_sorting = self._tree_list.isSortingEnabled()
        sort_col = self._tree_list.sortColumn()
        sort_order = self._tree_list.header().sortIndicatorOrder()
        self._tree_list.setSortingEnabled(False)
        self._tree_list.blockSignals(True)
        self._tree_list.clear()

        root_entries = self._vault.list_children(ROOT_ENTRY_ID)
        for entry in root_entries:
            self._tree_list.addTopLevelItem(self._make_tree_item(entry, add_lazy_child=True))

        target_node: QTreeWidgetItem | None = None
        if expand_to_id and expand_to_id != ROOT_ENTRY_ID:
            chain = self._vault.get_ancestor_chain(expand_to_id)
            current_node: QTreeWidgetItem | None = None
            for depth, ancestor_id in enumerate(chain):
                if depth == 0:
                    for i in range(self._tree_list.topLevelItemCount()):
                        cand = self._tree_list.topLevelItem(i)
                        if cand is not None and str(cand.data(0, Qt.ItemDataRole.UserRole)) == ancestor_id:
                            current_node = cand
                            break
                elif current_node is not None:
                    self._expand_tree_node(current_node)
                    found: QTreeWidgetItem | None = None
                    for i in range(current_node.childCount()):
                        cand = current_node.child(i)
                        if cand is not None and str(cand.data(0, Qt.ItemDataRole.UserRole)) == ancestor_id:
                            found = cand
                            break
                    current_node = found

                if current_node is None:
                    break
                self._expand_tree_node(current_node)
                current_node.setExpanded(True)
                target_node = current_node

        self._tree_list.setSortingEnabled(was_sorting)
        if was_sorting:
            self._tree_list.sortItems(sort_col, sort_order)

        restored_ids: list[str] = []
        if preferred_ids:
            restored_ids = self._restore_tree_selection(preferred_ids, preferred_current_id)
        if not restored_ids and target_node is not None:
            self._tree_list.setCurrentItem(target_node)
            self._tree_list.scrollToItem(target_node)
        self._tree_list.blockSignals(False)
        return restored_ids

    def _on_tree_item_expanded(self, item: QTreeWidgetItem) -> None:
        self._expand_tree_node(item)

    def _update_nav_buttons(self) -> None:
        self._btn_back.setEnabled(self._history_idx > 0)
        self._btn_fwd.setEnabled(self._history_idx < len(self._history) - 1)
        self._btn_up.setEnabled(self._current_folder_id != ROOT_ENTRY_ID)

    def _update_status_bar(self) -> None:
        """Compute and render status bar stats lazily (only when visible and not in fullscreen)."""
        if self._vault.is_locked or not self._status_bar_visible_pref or self._gallery_fullscreen:
            return
        stats = self._vault.get_stats()
        drive_label = self._vault.vault_dir.drive or str(self._vault.vault_dir)
        self._status_primary.setText(
            tr(
                "status.primary",
                drive=drive_label,
                name=self._vault.name,
                cipher=self._vault.cipher_name,
                kdf=self._vault.kdf_name.upper(),
            )
        )
        free_gb = stats.disk_free_bytes / (1024 ** 3)
        total_gb = stats.disk_total_bytes / (1024 ** 3)

        ids = self._selected_entry_ids()
        if len(ids) == 1:
            try:
                sel_entry = self._vault.get_entry(ids[0])
            except VaultError:
                sel_entry = None
            if sel_entry is not None and sel_entry.is_dir:
                sub = self._vault.get_subtree_stats(sel_entry.entry_id)
                self._status_secondary.setText(
                    tr(
                        "status.folder_selected",
                        free=free_gb,
                        total=total_gb,
                        used=stats.disk_used_percent,
                        name=sel_entry.name,
                        items=sub.total_items,
                        files=sub.file_count,
                        dirs=sub.dir_count,
                        size=format_size(sub.total_bytes),
                    )
                )
                return
        elif len(ids) > 1:
            sub = self._vault.get_multi_stats(ids)
            self._status_secondary.setText(
                tr(
                    "status.multi_selected",
                    free=free_gb,
                    total=total_gb,
                    used=stats.disk_used_percent,
                    items=sub.total_items,
                    files=sub.file_count,
                    dirs=sub.dir_count,
                    size=format_size(sub.total_bytes),
                )
            )
            return

        if self._current_folder_id != ROOT_ENTRY_ID:
            sub = self._vault.get_subtree_stats(self._current_folder_id)
            self._status_secondary.setText(
                tr(
                    "status.folder_current",
                    free=free_gb,
                    total=total_gb,
                    used=stats.disk_used_percent,
                    items=sub.total_items,
                    files=sub.file_count,
                    dirs=sub.dir_count,
                    size=format_size(sub.total_bytes),
                )
            )
            return

        self._status_secondary.setText(
            tr(
                "status.secondary",
                free=free_gb,
                total=total_gb,
                used=stats.disk_used_percent,
                files=stats.file_count,
                dirs=stats.dir_count,
                size=format_size(stats.total_plaintext_bytes),
            )
        )

    def _navigate_to(self, folder_id: str, *, push_history: bool = True) -> None:
        try:
            entry = self._vault.get_entry(folder_id)
        except VaultError:
            folder_id = ROOT_ENTRY_ID
            entry = self._vault.get_entry(ROOT_ENTRY_ID)
        if not entry.is_dir:
            return

        self._current_folder_id = folder_id
        if push_history:
            self._history = self._history[: self._history_idx + 1]
            if not self._history or self._history[-1] != folder_id:
                self._history.append(folder_id)
                self._history_idx = len(self._history) - 1

        self._preview_panel.clear()
        self._refresh_all()

    def _nav_back(self) -> None:
        if self._history_idx > 0:
            self._history_idx -= 1
            self._navigate_to(self._history[self._history_idx], push_history=False)

    def _nav_forward(self) -> None:
        if self._history_idx < len(self._history) - 1:
            self._history_idx += 1
            self._navigate_to(self._history[self._history_idx], push_history=False)

    def _nav_up(self) -> None:
        if self._vault.is_locked or self._current_folder_id == ROOT_ENTRY_ID:
            return
        try:
            cur = self._vault.get_entry(self._current_folder_id)
        except VaultError:
            self._navigate_to(ROOT_ENTRY_ID)
            return
        if cur.parent_id:
            self._navigate_to(cur.parent_id)

    def _on_search_changed(self, _text: str) -> None:
        self._populate_active_view()

    def _place_preview_panel(self, in_gallery: bool) -> None:
        """Move the single PreviewPanel cleanly between right sidebar and big gallery stage."""
        if in_gallery:
            if self._preview_panel.parentWidget() is not self._gallery_preview_host:
                self._right_preview_layout.removeWidget(self._preview_panel)
                self._gallery_preview_layout.addWidget(self._preview_panel)
            self._preview_panel.setVisible(True)
            self._preview_panel.set_fullscreen_button_visible(True)
            self._workspace_stack.setCurrentIndex(1)
            self._btn_preview_toggle.setEnabled(False)
            self._act_toggle_preview.setEnabled(False)
        else:
            if self._gallery_fullscreen:
                self._set_gallery_fullscreen(False)
            if self._preview_panel.parentWidget() is not self._right_preview_host:
                self._gallery_preview_layout.removeWidget(self._preview_panel)
                self._right_preview_layout.addWidget(self._preview_panel)
            self._preview_panel.set_fullscreen_button_visible(True)
            self._workspace_stack.setCurrentIndex(0)
            self._btn_preview_toggle.setEnabled(True)
            self._act_toggle_preview.setEnabled(True)
            self._toggle_preview_pane(self._preview_visible_pref, persist=False)

    def _set_view_mode(self, mode: str, *, persist: bool = True) -> None:
        if mode not in ("icons", "tree", "thumbnails", "gallery"):
            mode = "icons"
        prev_selected_ids = self._selected_entry_ids()
        prev_current_id = self._current_entry_id()
        self._view_mode = mode

        if mode == "gallery":
            self._place_preview_panel(in_gallery=True)
        else:
            self._place_preview_panel(in_gallery=False)
            idx_map = {"icons": 0, "tree": 1, "thumbnails": 2}
            self._file_stack.setCurrentIndex(idx_map[mode])

        self._btn_view_icons.setChecked(mode == "icons")
        self._btn_view_tree.setChecked(mode == "tree")
        self._btn_view_thumbs.setChecked(mode == "thumbnails")
        self._btn_view_gallery.setChecked(mode == "gallery")

        self._act_icons.setChecked(mode == "icons")
        self._act_tree.setChecked(mode == "tree")
        self._act_thumbnails.setChecked(mode == "thumbnails")
        self._act_gallery.setChecked(mode == "gallery")

        if persist:
            self._settings.set("view_mode", mode)
        self._populate_active_view(
            preferred_ids=prev_selected_ids,
            preferred_current_id=prev_current_id,
        )

    def _toggle_computer_panel(self, visible: bool, *, persist: bool = True) -> None:
        self._computer_visible_pref = bool(visible)
        if not self._gallery_fullscreen:
            self._computer_panel.setVisible(self._computer_visible_pref)
        if hasattr(self, "_act_show_computer"):
            self._act_show_computer.blockSignals(True)
            self._act_show_computer.setChecked(self._computer_visible_pref)
            self._act_show_computer.blockSignals(False)
        if persist:
            self._settings.set("computer_visible", self._computer_visible_pref)

    def _toggle_title_bar(self, visible: bool, *, persist: bool = True) -> None:
        self._title_bar_visible_pref = bool(visible)
        if not self._gallery_fullscreen:
            self._header.setVisible(self._title_bar_visible_pref)
        if hasattr(self, "_act_toggle_title_bar"):
            self._act_toggle_title_bar.blockSignals(True)
            self._act_toggle_title_bar.setChecked(self._title_bar_visible_pref)
            self._act_toggle_title_bar.blockSignals(False)
        if persist:
            self._settings.set("title_bar_visible", self._title_bar_visible_pref)

    def _toggle_status_bar(self, visible: bool, *, persist: bool = True) -> None:
        self._status_bar_visible_pref = bool(visible)
        if not self._gallery_fullscreen:
            self._status_bar.setVisible(self._status_bar_visible_pref)
        if hasattr(self, "_act_toggle_status_bar"):
            self._act_toggle_status_bar.blockSignals(True)
            self._act_toggle_status_bar.setChecked(self._status_bar_visible_pref)
            self._act_toggle_status_bar.blockSignals(False)
        if persist:
            self._settings.set("status_bar_visible", self._status_bar_visible_pref)
        if self._status_bar_visible_pref and not self._gallery_fullscreen:
            self._update_status_bar()

    def _toggle_preview_pane(self, visible: bool, *, persist: bool = True) -> None:
        self._preview_visible_pref = visible
        if self._view_mode != "gallery":
            self._right_preview_host.setVisible(visible)
            self._preview_panel.setVisible(visible)
        self._btn_preview_toggle.blockSignals(True)
        self._btn_preview_toggle.setChecked(visible)
        self._btn_preview_toggle.blockSignals(False)
        self._act_toggle_preview.blockSignals(True)
        self._act_toggle_preview.setChecked(visible)
        self._act_toggle_preview.blockSignals(False)
        if persist:
            self._settings.set("preview_visible", visible)

    # ------------------------------------------------------------------
    # Selection, In-RAM Preview & Double-Click External Launch
    # ------------------------------------------------------------------
    def _active_file_widget(self) -> QWidget:
        if self._view_mode == "icons":
            return self._icon_list
        if self._view_mode == "tree":
            return self._tree_list
        if self._view_mode == "thumbnails":
            return self._thumb_list
        return self._filmstrip_list

    def _current_entry_id(self) -> str | None:
        if self._view_mode == "icons":
            cur = self._icon_list.currentItem()
            val = cur.data(Qt.ItemDataRole.UserRole) if cur is not None else None
        elif self._view_mode == "thumbnails":
            cur = self._thumb_list.currentItem()
            val = cur.data(Qt.ItemDataRole.UserRole) if cur is not None else None
        elif self._view_mode == "gallery":
            cur = self._filmstrip_list.currentItem()
            val = cur.data(Qt.ItemDataRole.UserRole) if cur is not None else None
        else:
            cur = self._tree_list.currentItem()
            val = cur.data(0, Qt.ItemDataRole.UserRole) if cur is not None else None
            if val == _LAZY_PLACEHOLDER:
                return None
        return str(val) if val else None

    def _restore_list_selection(
        self,
        widget: QListWidget,
        entry_ids: list[str],
        current_id: str | None,
    ) -> list[str]:
        id_set = set(entry_ids)
        if not id_set:
            return []
        matched: list[tuple[str, QListWidgetItem]] = []
        for i in range(widget.count()):
            item = widget.item(i)
            if item is None:
                continue
            raw_id = item.data(Qt.ItemDataRole.UserRole)
            if raw_id and str(raw_id) in id_set:
                matched.append((str(raw_id), item))
        if not matched:
            return []

        focus_eid, focus_item = matched[0]
        if current_id is not None:
            for eid, item in matched:
                if eid == current_id:
                    focus_eid, focus_item = eid, item
                    break

        single_only = widget.selectionMode() == QAbstractItemView.SelectionMode.SingleSelection
        to_select = [(focus_eid, focus_item)] if single_only else matched

        was_blocked = widget.blockSignals(True)
        try:
            sel_model = widget.selectionModel()
            idx = widget.indexFromItem(focus_item)
            if sel_model is not None and idx.isValid():
                sel_model.setCurrentIndex(idx, QItemSelectionModel.SelectionFlag.NoUpdate)
            else:
                widget.setCurrentItem(focus_item, QItemSelectionModel.SelectionFlag.NoUpdate)
            for _eid, item in to_select:
                item.setSelected(True)
            widget.scrollToItem(focus_item)
        finally:
            widget.blockSignals(was_blocked)
        return [eid for eid, _item in to_select]

    def _restore_tree_selection(
        self,
        entry_ids: list[str],
        current_id: str | None,
    ) -> list[str]:
        id_set = set(entry_ids)
        if not id_set:
            return []
        matched: list[tuple[str, QTreeWidgetItem]] = []
        it = QTreeWidgetItemIterator(self._tree_list)
        while it.value() is not None:
            item = it.value()
            raw_id = item.data(0, Qt.ItemDataRole.UserRole)
            if raw_id and raw_id != _LAZY_PLACEHOLDER and str(raw_id) in id_set:
                matched.append((str(raw_id), item))
            it += 1
        if not matched:
            return []

        _focus_eid, focus_item = matched[0]
        if current_id is not None:
            for eid, item in matched:
                if eid == current_id:
                    _focus_eid, focus_item = eid, item
                    break

        was_blocked = self._tree_list.blockSignals(True)
        try:
            sel_model = self._tree_list.selectionModel()
            idx = self._tree_list.indexFromItem(focus_item, 0)
            if sel_model is not None and idx.isValid():
                sel_model.setCurrentIndex(idx, QItemSelectionModel.SelectionFlag.NoUpdate)
            else:
                self._tree_list.setCurrentItem(focus_item, 0, QItemSelectionModel.SelectionFlag.NoUpdate)
            for _eid, item in matched:
                item.setSelected(True)
            self._tree_list.scrollToItem(focus_item)
        finally:
            self._tree_list.blockSignals(was_blocked)
        return [eid for eid, _item in matched]

    def _sync_after_selection_restore(self, restored_ids: list[str]) -> None:
        if not restored_ids:
            return
        if len(restored_ids) == 1:
            cur_preview = self._preview_panel._current_entry
            if cur_preview is not None and cur_preview.entry_id == restored_ids[0]:
                try:
                    entry = self._vault.get_entry(restored_ids[0])
                    if entry.blob_id == cur_preview.blob_id and entry.is_dir == cur_preview.is_dir:
                        self._update_status_bar()
                        return
                except VaultError:
                    pass
        self._on_selection_changed()

    def _selected_entry_ids(self) -> list[str]:
        if self._view_mode == "icons":
            widget = self._icon_list
        elif self._view_mode == "thumbnails":
            widget = self._thumb_list
        elif self._view_mode == "gallery":
            widget = self._filmstrip_list
        else:
            return [
                str(it.data(0, Qt.ItemDataRole.UserRole))
                for it in self._tree_list.selectedItems()
                if it.data(0, Qt.ItemDataRole.UserRole)
                and it.data(0, Qt.ItemDataRole.UserRole) != _LAZY_PLACEHOLDER
            ]
        return [
            str(it.data(Qt.ItemDataRole.UserRole))
            for it in widget.selectedItems()
            if it.data(Qt.ItemDataRole.UserRole)
        ]

    def _on_selection_changed(self) -> None:
        if self._vault.is_locked:
            self._preview_panel.clear()
            return
        ids = self._selected_entry_ids()
        if not ids:
            self._preview_panel.clear()
            self._update_status_bar()
            return
        if len(ids) > 1:
            self._preview_panel.clear(tr("preview.multi_selected", count=len(ids)))
            self._update_status_bar()
            return

        try:
            entry = self._vault.get_entry(ids[0])
        except VaultError:
            self._preview_panel.clear()
            self._update_status_bar()
            return
        if self._view_mode == "tree" and not self._search_edit.text().strip():
            # Keep current folder synced with tree selection so toolbar/view switches match user context
            sync_folder_id = entry.entry_id if entry.is_dir else (entry.parent_id or ROOT_ENTRY_ID)
            if sync_folder_id != self._current_folder_id:
                self._current_folder_id = sync_folder_id
                self._update_breadcrumb(query="")
                self._update_nav_buttons()
        if entry.is_dir:
            children = self._vault.list_children(entry.entry_id)
            self._preview_panel.show_folder_info(entry, len(children))
        else:
            QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
            try:
                self._preview_panel.preview_entry(
                    entry,
                    lambda eid, max_b: self._vault.decrypt_to_ram(eid, max_bytes=max_b),
                )
            finally:
                QApplication.restoreOverrideCursor()
        self._update_status_bar()

    def _on_list_item_double_clicked(self, item: QListWidgetItem) -> None:
        eid = str(item.data(Qt.ItemDataRole.UserRole))
        self._handle_double_click_entry(eid)

    def _on_tree_item_double_clicked(self, item: QTreeWidgetItem, _col: int) -> None:
        if self._vault.is_locked:
            return
        eid = str(item.data(0, Qt.ItemDataRole.UserRole))
        if eid == _LAZY_PLACEHOLDER:
            return
        try:
            entry = self._vault.get_entry(eid)
        except VaultError:
            return
        if not entry.is_dir:
            self._open_entry_externally(eid)

    def _handle_double_click_entry(self, entry_id: str) -> None:
        if self._vault.is_locked:
            return
        try:
            entry = self._vault.get_entry(entry_id)
        except VaultError:
            return
        if entry.is_dir:
            self._navigate_to(entry.entry_id)
        else:
            self._open_entry_externally(entry.entry_id)

    def _open_entry_externally(self, entry_id: str) -> None:
        """Decrypt a file into the managed session temp dir and open with the OS default app."""
        if self._vault.is_locked:
            return
        try:
            entry = self._vault.get_entry(entry_id)
        except VaultError:
            return
        if entry.is_dir:
            return
        if (
            entry.extension not in SAFE_EXTERNAL_OPEN_EXTENSIONS
            or entry.extension in DANGEROUS_EXTERNAL_EXTENSIONS
        ):
            _show_plain_box(
                self,
                QMessageBox.Icon.Warning,
                tr("dlg.exec_blocked_title"),
                tr("dlg.exec_blocked_msg", ext=entry.extension or tr("preview.binary")),
            )
            return
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            temp_path = self._temp_session.extract_for_external_open(self._vault, entry_id)
        except (VaultError, CryptoError, OSError) as exc:
            QApplication.restoreOverrideCursor()
            _show_plain_box(
                self,
                QMessageBox.Icon.Critical,
                tr("dlg.open_fail_title"),
                tr("dlg.open_fail_msg", err=_format_safe_error(exc)),
            )
            return
        QApplication.restoreOverrideCursor()

        try:
            if sys.platform == "win32":
                os.startfile(str(temp_path))  # type: ignore[attr-defined]
            else:
                QDesktopServices.openUrl(QUrl.fromLocalFile(str(temp_path)))
        except OSError as exc:
            _show_plain_box(
                self,
                QMessageBox.Icon.Warning,
                tr("dlg.open_app_title"),
                tr("dlg.open_app_msg", err=_format_safe_error(exc)),
            )

    # ------------------------------------------------------------------
    # Context Menu & File Operations
    # ------------------------------------------------------------------
    def _show_file_context_menu(self, pos: QPoint) -> None:
        sender_widget = self._active_file_widget()
        ids = self._selected_entry_ids()

        menu = QMenu(self)
        if len(ids) == 1:
            entry = self._vault.get_entry(ids[0])
            if entry.is_dir:
                act_open = menu.addAction(tr("ctx.open_folder"))
                act_open.triggered.connect(lambda: self._navigate_to(entry.entry_id))
            else:
                act_ext = menu.addAction(get_icon("open_external", 16), tr("ctx.open_external"))
                act_ext.triggered.connect(lambda: self._open_entry_externally(entry.entry_id))
                act_prev = menu.addAction(tr("ctx.preview_ram"))
                act_prev.triggered.connect(lambda: (self._toggle_preview_pane(True), self._on_selection_changed()))
            menu.addSeparator()

        if ids:
            act_exp = menu.addAction(get_icon("export", 16), tr("ctx.export"))
            act_exp.triggered.connect(self._action_export_selected)
            menu.addSeparator()
            act_copy = menu.addAction(get_icon("copy", 16), tr("ctx.copy"))
            act_copy.triggered.connect(self._action_copy)
            act_cut = menu.addAction(get_icon("cut", 16), tr("ctx.cut"))
            act_cut.triggered.connect(self._action_cut)
            if len(ids) == 1:
                act_ren = menu.addAction(get_icon("rename", 16), tr("ctx.rename"))
                act_ren.triggered.connect(self._action_rename)
            act_del = menu.addAction(get_icon("delete", 16), tr("ctx.delete"))
            act_del.triggered.connect(self._action_delete)
            if len(ids) == 1:
                menu.addSeparator()
                act_props = menu.addAction(tr("ctx.properties"))
                act_props.triggered.connect(lambda _c=False, eid=ids[0]: self._action_entry_properties(eid))
            menu.addSeparator()

        if self._clipboard_ids:
            act_paste = menu.addAction(get_icon("paste", 16), tr("ctx.paste"))
            act_paste.triggered.connect(self._action_paste)
            menu.addSeparator()

        act_new_dir = menu.addAction(get_icon("new_folder", 16), tr("ctx.new_folder"))
        act_new_dir.triggered.connect(self._action_new_folder)
        act_add_files = menu.addAction(get_icon("add_files", 16), tr("ctx.add_files"))
        act_add_files.triggered.connect(self._action_add_files)

        menu.exec(sender_widget.viewport().mapToGlobal(pos))

    def _action_entry_properties(self, entry_id: str) -> None:
        if self._vault.is_locked:
            return
        try:
            entry = self._vault.get_entry(entry_id)
            vpath = self._vault.get_virtual_path(entry_id)
            stats = self._vault.get_subtree_stats(entry_id)
        except VaultError as exc:
            _show_plain_box(self, QMessageBox.Icon.Warning, tr("dlg.entry_props_title"), str(exc))
            return
        dlg = EntryPropertiesDialog(entry, vpath, stats, self)
        dlg.exec()

    def _on_external_drop(self, paths: list[Path], target_folder_id: str) -> None:
        dst_id = target_folder_id or self._current_folder_id
        QTimer.singleShot(0, lambda p=list(paths), d=dst_id: self._import_host_paths(p, d))

    def _resolve_nested_folder_conflicts(
        self,
        src_dir: Path,
        vault_folder_id: str,
        *,
        apply_all_state: list[str | None],
    ) -> tuple[dict[str, tuple[str, str | None]] | None, bool]:
        """Recursively check host folder vs existing vault folder conflicts on the GUI thread.

        Returns (decisions_map_or_None_if_cancelled, cancelled).
        """
        decisions: dict[str, tuple[str, str | None]] = {}
        src_root_str = os.path.normpath(str(src_dir))
        vault_dir_map: dict[str, str] = {src_root_str: vault_folder_id}

        for root_str, dirs, files in os.walk(src_root_str, topdown=True, followlinks=False):
            norm_root = os.path.normpath(root_str)
            cur_parent_id = vault_dir_map.get(norm_root)
            if cur_parent_id is None:
                dirs[:] = []
                continue
            rel_dir = os.path.relpath(norm_root, src_root_str)
            rel_dir_posix = "" if rel_dir == "." else rel_dir.replace("\\", "/")
            target_vpath = self._vault.get_virtual_path(cur_parent_id)
            existing_names = self._vault.list_child_names_lower(cur_parent_id)
            reserved_names = set(existing_names)

            next_dirs: list[str] = []
            for dname in sorted(dirs, key=str.lower):
                dpath = os.path.normpath(os.path.join(norm_root, dname))
                if _is_reparse_point(dpath):
                    continue
                try:
                    clean_d = _sanitize_entry_name(dname)
                except VaultError:
                    continue
                rel_sub = f"{rel_dir_posix}/{clean_d}".lstrip("/").lower()
                existing_sub = self._vault.find_child_by_name(cur_parent_id, clean_d)
                if existing_sub is None:
                    reserved_names.add(clean_d.lower())
                    continue

                suggested = self._vault.find_unique_name(reserved_names, clean_d)
                type_mismatch = not existing_sub.is_dir
                action = apply_all_state[0]
                chosen_name = suggested
                if action is None or (action == ConflictDialog.ACTION_OVERWRITE and type_mismatch):
                    info = ConflictInfo(
                        name=clean_d,
                        target_path=target_vpath,
                        incoming_is_dir=True,
                        existing_is_dir=existing_sub.is_dir,
                        existing_size=existing_sub.size,
                        existing_modified=existing_sub.modified_at,
                        new_size=None,
                        new_modified=None,
                        suggested_name=suggested,
                        existing_names_lower=frozenset(reserved_names),
                    )
                    dlg = ConflictDialog(info, self)
                    if dlg.exec() != QDialog.DialogCode.Accepted or dlg.action == ConflictDialog.ACTION_CANCEL:
                        return None, True
                    action = dlg.action
                    chosen_name = dlg.chosen_name
                    if dlg.apply_to_all:
                        apply_all_state[0] = action
                elif action == ConflictDialog.ACTION_RENAME:
                    chosen_name = suggested

                if action == ConflictDialog.ACTION_OVERWRITE and existing_sub.is_dir:
                    decisions[rel_sub] = ("overwrite", None)
                    vault_dir_map[dpath] = existing_sub.entry_id
                    next_dirs.append(dname)
                elif action == ConflictDialog.ACTION_RENAME:
                    decisions[rel_sub] = ("rename", chosen_name)
                    reserved_names.add(chosen_name.lower())
                else:
                    decisions[rel_sub] = ("skip", None)
            dirs[:] = next_dirs

            for fname in sorted(files, key=str.lower):
                fpath = Path(norm_root) / fname
                if _is_reparse_point(fpath):
                    continue
                try:
                    clean_f = _sanitize_entry_name(fname)
                except VaultError:
                    continue
                rel_file = f"{rel_dir_posix}/{clean_f}".lstrip("/").lower()
                existing_file = self._vault.find_child_by_name(cur_parent_id, clean_f)
                if existing_file is None:
                    reserved_names.add(clean_f.lower())
                    continue

                suggested = self._vault.find_unique_name(reserved_names, clean_f)
                type_mismatch = existing_file.is_dir
                action = apply_all_state[0]
                chosen_name = suggested
                if action is None or (action == ConflictDialog.ACTION_OVERWRITE and type_mismatch):
                    try:
                        st = fpath.stat()
                        new_sz, new_mt = st.st_size, st.st_mtime
                    except OSError:
                        new_sz, new_mt = 0, 0.0
                    info = ConflictInfo(
                        name=clean_f,
                        target_path=target_vpath,
                        incoming_is_dir=False,
                        existing_is_dir=existing_file.is_dir,
                        existing_size=existing_file.size,
                        existing_modified=existing_file.modified_at,
                        new_size=new_sz,
                        new_modified=new_mt,
                        suggested_name=suggested,
                        existing_names_lower=frozenset(reserved_names),
                    )
                    dlg = ConflictDialog(info, self)
                    if dlg.exec() != QDialog.DialogCode.Accepted or dlg.action == ConflictDialog.ACTION_CANCEL:
                        return None, True
                    action = dlg.action
                    chosen_name = dlg.chosen_name
                    if dlg.apply_to_all:
                        apply_all_state[0] = action
                elif action == ConflictDialog.ACTION_RENAME:
                    chosen_name = suggested

                if action == ConflictDialog.ACTION_OVERWRITE and not existing_file.is_dir:
                    decisions[rel_file] = ("overwrite", None)
                elif action == ConflictDialog.ACTION_RENAME:
                    decisions[rel_file] = ("rename", chosen_name)
                    reserved_names.add(chosen_name.lower())
                else:
                    decisions[rel_file] = ("skip", None)

        return decisions, False

    def _resolve_conflicts_for_host_import(
        self,
        paths: list[Path],
        target_folder_id: str,
    ) -> list[dict] | None:
        """Build a deadlock-free import plan on the GUI thread resolving all name collisions."""
        plan: list[dict] = []
        reserved_names = self._vault.list_child_names_lower(target_folder_id)
        target_vpath = self._vault.get_virtual_path(target_folder_id)
        apply_all_state: list[str | None] = [None]

        for p in paths:
            try:
                clean_name = _sanitize_entry_name(p.name)
            except VaultError:
                plan.append({"path": p})
                continue
            is_dir = p.is_dir()
            existing = self._vault.find_child_by_name(target_folder_id, clean_name)

            if existing is None and clean_name.lower() not in reserved_names:
                reserved_names.add(clean_name.lower())
                plan.append({"path": p})
                continue

            suggested = self._vault.find_unique_name(reserved_names, clean_name)
            type_mismatch = (existing is not None) and (existing.is_dir != is_dir)
            action = apply_all_state[0]
            chosen_name = suggested

            if existing is not None:
                if action is None or (action == ConflictDialog.ACTION_OVERWRITE and type_mismatch):
                    try:
                        st = p.stat()
                        new_sz = None if is_dir else st.st_size
                        new_mt = st.st_mtime
                    except OSError:
                        new_sz, new_mt = (None if is_dir else 0), 0.0
                    info = ConflictInfo(
                        name=clean_name,
                        target_path=target_vpath,
                        incoming_is_dir=is_dir,
                        existing_is_dir=existing.is_dir,
                        existing_size=existing.size,
                        existing_modified=existing.modified_at,
                        new_size=new_sz,
                        new_modified=new_mt,
                        suggested_name=suggested,
                        existing_names_lower=frozenset(reserved_names),
                    )
                    dlg = ConflictDialog(info, self)
                    if dlg.exec() != QDialog.DialogCode.Accepted or dlg.action == ConflictDialog.ACTION_CANCEL:
                        return None
                    action = dlg.action
                    chosen_name = dlg.chosen_name
                    if dlg.apply_to_all:
                        apply_all_state[0] = action
                elif action == ConflictDialog.ACTION_RENAME:
                    chosen_name = suggested
            else:
                # Batch-internal collision (e.g. two files with the same name dropped together)
                action = ConflictDialog.ACTION_RENAME
                chosen_name = suggested

            if action == ConflictDialog.ACTION_SKIP:
                continue
            if action == ConflictDialog.ACTION_OVERWRITE and existing is not None and not type_mismatch:
                if is_dir:
                    nested, cancelled = self._resolve_nested_folder_conflicts(
                        p, existing.entry_id, apply_all_state=apply_all_state
                    )
                    if cancelled or nested is None:
                        return None
                    plan.append({
                        "path": p,
                        "merge_into_folder_id": existing.entry_id,
                        "conflict_decisions": nested,
                        "default_conflict": "rename",
                    })
                else:
                    plan.append({"path": p, "overwrite_entry_id": existing.entry_id})
            else:
                reserved_names.add(chosen_name.lower())
                if is_dir:
                    plan.append({"path": p, "root_name_override": chosen_name})
                else:
                    plan.append({"path": p, "name_override": chosen_name})

        return plan

    def _resolve_conflicts_for_vault_entries(
        self,
        entry_ids: list[str],
        target_parent_id: str,
        *,
        mode: str,
    ) -> list[tuple[str, str, str | None]] | None:
        """Resolve conflicts for copy/cut/move operations on the GUI thread.

        Returns list of (entry_id, conflict_action, target_name) or None if cancelled.
        """
        actions: list[tuple[str, str, str | None]] = []
        reserved_names = self._vault.list_child_names_lower(target_parent_id)
        target_vpath = self._vault.get_virtual_path(target_parent_id)
        apply_all_state: list[str | None] = [None]

        for eid in entry_ids:
            try:
                src = self._vault.get_entry(eid)
            except VaultError:
                continue
            # Move/cut into same folder is a no-op (never a conflict)
            if mode in ("cut", "move") and src.parent_id == target_parent_id:
                continue

            existing = self._vault.find_child_by_name(
                target_parent_id,
                src.name,
                exclude_id=eid if mode in ("cut", "move") else None,
            )
            if existing is None:
                reserved_names.add(src.name.lower())
                actions.append((eid, "rename", None))
                continue

            is_self_copy = (mode == "copy") and (existing.entry_id == src.entry_id)
            type_mismatch = existing.is_dir != src.is_dir
            suggested = self._vault.find_unique_name(reserved_names, src.name)
            action = apply_all_state[0]
            chosen_name = suggested

            if action is None or (action == ConflictDialog.ACTION_OVERWRITE and (type_mismatch or is_self_copy)):
                info = ConflictInfo(
                    name=src.name,
                    target_path=target_vpath,
                    incoming_is_dir=src.is_dir,
                    existing_is_dir=existing.is_dir,
                    existing_size=existing.size,
                    existing_modified=existing.modified_at,
                    new_size=None if src.is_dir else src.size,
                    new_modified=src.modified_at,
                    suggested_name=suggested,
                    existing_names_lower=frozenset(reserved_names),
                    is_self_copy=is_self_copy,
                )
                dlg = ConflictDialog(info, self)
                if dlg.exec() != QDialog.DialogCode.Accepted or dlg.action == ConflictDialog.ACTION_CANCEL:
                    return None
                action = dlg.action
                chosen_name = dlg.chosen_name
                if dlg.apply_to_all:
                    apply_all_state[0] = action
            elif action == ConflictDialog.ACTION_RENAME:
                chosen_name = suggested

            if action == ConflictDialog.ACTION_SKIP:
                continue
            if action == ConflictDialog.ACTION_OVERWRITE and (not type_mismatch) and (not is_self_copy):
                actions.append((eid, "overwrite", None))
            else:
                reserved_names.add(chosen_name.lower())
                actions.append((eid, "rename", chosen_name))

        return actions

    def _on_internal_move(self, entry_ids: list[str], target_folder_id: str) -> None:
        dst_id = target_folder_id or self._current_folder_id
        plan = self._resolve_conflicts_for_vault_entries(entry_ids, dst_id, mode="move")
        if plan is None:
            return
        errors: list[str] = []
        for eid, conflict_action, target_name in plan:
            try:
                self._vault.move_entry(
                    eid,
                    dst_id,
                    conflict_action=conflict_action,
                    target_name=target_name,
                )
            except VaultError as exc:
                errors.append(str(exc))
        self._refresh_all()
        if errors:
            _show_plain_box(self, QMessageBox.Icon.Warning, tr("dlg.move_title"), "\n".join(errors))

    def _action_add_files(self) -> None:
        files, _ = QFileDialog.getOpenFileNames(self, tr("dlg.add_files_title"))
        if files:
            self._import_host_paths([Path(f) for f in files], self._current_folder_id)

    def _action_add_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, tr("dlg.add_folder_title"))
        if folder:
            self._import_host_paths([Path(folder)], self._current_folder_id)

    def _import_host_paths(self, paths: list[Path], target_folder_id: str) -> None:
        if not paths:
            return
        if self._active_worker is not None and self._active_worker.isRunning():
            _show_plain_box(self, QMessageBox.Icon.Information, tr("dlg.busy_title"), tr("dlg.busy_msg"))
            return

        vault_resolved = self._vault.vault_dir.resolve()
        valid_paths: list[Path] = []
        for p in paths:
            if not is_safe_local_path(p):
                continue
            try:
                rp = p.resolve()
            except OSError:
                continue
            if rp == vault_resolved or vault_resolved in rp.parents or rp in vault_resolved.parents:
                _show_plain_box(
                    self,
                    QMessageBox.Icon.Warning,
                    tr("dlg.invalid_source_title"),
                    tr("dlg.invalid_source_msg", path=p),
                )
                continue
            valid_paths.append(p)
        if not valid_paths:
            return

        import_plan = self._resolve_conflicts_for_host_import(valid_paths, target_folder_id)
        if not import_plan:
            return

        progress = _make_plain_progress(
            tr("dlg.encrypt_title"), tr("dlg.encrypt_init"), 1000, self, kind="encrypt"
        )
        progress.show()

        self._pause_auto_lock()
        worker = _ImportWorker(self._vault, import_plan, target_folder_id, self)
        self._active_worker = worker

        def _on_progress(text: str, cur: int, maximum: int) -> None:
            progress.setMaximum(max(1, maximum))
            progress.setValue(min(cur, max(1, maximum)))
            progress.setLabelText(text)

        def _on_finished(errors: list[str]) -> None:
            progress.close()
            progress.deleteLater()
            self._active_worker = None
            worker.deleteLater()
            self._resume_auto_lock()
            self._refresh_all()
            if errors:
                preview_errs = "\n".join(errors[:15])
                if len(errors) > 15:
                    preview_errs += "\n" + tr("dlg.more_errors", count=len(errors) - 15)
                _show_plain_box(self, QMessageBox.Icon.Warning, tr("dlg.import_warnings"), preview_errs)

        progress.canceled.connect(worker.cancel)
        worker.progress_changed.connect(_on_progress)
        worker.finished_with_errors.connect(_on_finished)
        worker.start()

    def _action_export_selected(self) -> None:
        ids = self._selected_entry_ids()
        if not ids:
            _show_plain_box(self, QMessageBox.Icon.Information, tr("dlg.export_title"), tr("dlg.export_select_msg"))
            return
        self._export_entry_ids(ids)

    def _export_single_by_id(self, entry_id: str) -> None:
        self._export_entry_ids([entry_id])

    def _export_entry_ids(self, entry_ids: list[str]) -> None:
        if self._active_worker is not None and self._active_worker.isRunning():
            _show_plain_box(self, QMessageBox.Icon.Information, tr("dlg.busy_title"), tr("dlg.busy_msg"))
            return
        target_dir_str = QFileDialog.getExistingDirectory(self, tr("dlg.export_target_title"))
        if not target_dir_str:
            return
        target_dir = Path(target_dir_str)

        progress = _make_plain_progress(
            tr("dlg.export_title"), tr("dlg.export_init"), len(entry_ids), self, kind="export"
        )
        progress.show()

        self._pause_auto_lock()
        worker = _ExportWorker(self._vault, entry_ids, target_dir, self)
        self._active_worker = worker

        def _on_progress(text: str, cur: int, maximum: int) -> None:
            progress.setMaximum(max(1, maximum))
            progress.setValue(min(cur, max(1, maximum)))
            progress.setLabelText(text)

        def _on_finished(exported_count: int, errors: list[str]) -> None:
            progress.close()
            progress.deleteLater()
            self._active_worker = None
            worker.deleteLater()
            self._resume_auto_lock()
            if errors:
                _show_plain_box(self, QMessageBox.Icon.Warning, tr("dlg.export_err_title"), "\n".join(errors[:15]))
            elif exported_count > 0:
                _show_plain_box(
                    self,
                    QMessageBox.Icon.Information,
                    tr("dlg.export_done_title"),
                    tr("dlg.export_done_msg", count=exported_count, path=target_dir),
                )

        progress.canceled.connect(worker.cancel)
        worker.progress_changed.connect(_on_progress)
        worker.finished_export.connect(_on_finished)
        worker.start()

    def _action_verify_integrity(self) -> None:
        if self._active_worker is not None and self._active_worker.isRunning():
            _show_plain_box(self, QMessageBox.Icon.Information, tr("dlg.busy_title"), tr("dlg.busy_msg"))
            return

        progress = _make_plain_progress(
            tr("dlg.integrity_title"), tr("dlg.integrity_init"), 100, self, kind="integrity"
        )
        progress.show()

        self._pause_auto_lock()
        worker = _IntegrityWorker(self._vault, self)
        self._active_worker = worker

        def _on_progress(text: str, cur: int, maximum: int) -> None:
            progress.setMaximum(max(1, maximum))
            progress.setValue(min(cur, max(1, maximum)))
            progress.setLabelText(text)

        def _on_finished(report: IntegrityReport) -> None:
            progress.close()
            progress.deleteLater()
            self._active_worker = None
            worker.deleteLater()
            self._resume_auto_lock()
            dlg = _IntegrityReportDialog(report, self._vault, self)
            dlg.exec()
            self._update_status_bar()

        progress.canceled.connect(worker.cancel)
        worker.progress_changed.connect(_on_progress)
        worker.finished_report.connect(_on_finished)
        worker.start()

    def _action_clear_recent_vaults(self) -> None:
        if ask_yes_no(self, tr("dlg.clear_recent_title"), tr("dlg.clear_recent_msg")):
            self._registry.clear()
            _show_plain_box(
                self,
                QMessageBox.Icon.Information,
                tr("dlg.clear_recent_done_title"),
                tr("dlg.clear_recent_done_msg"),
            )

    def _action_new_folder(self) -> None:
        name, ok = QInputDialog.getText(self, tr("dlg.new_folder_title"), tr("dlg.new_folder_prompt"))
        if not ok or not name.strip():
            return
        try:
            self._vault.create_folder(self._current_folder_id, name.strip())
            self._refresh_all()
        except VaultError as exc:
            _show_plain_box(self, QMessageBox.Icon.Warning, tr("dlg.new_folder_err"), str(exc))

    def _action_rename(self) -> None:
        ids = self._selected_entry_ids()
        if len(ids) != 1:
            return
        entry = self._vault.get_entry(ids[0])
        new_name, ok = QInputDialog.getText(
            self, tr("dlg.rename_title"), tr("dlg.rename_prompt"), text=entry.name
        )
        if not ok or not new_name.strip() or new_name.strip() == entry.name:
            return
        try:
            self._vault.rename_entry(entry.entry_id, new_name.strip())
            self._refresh_all()
        except VaultError as exc:
            _show_plain_box(self, QMessageBox.Icon.Warning, tr("dlg.rename_title"), str(exc))

    def _action_copy(self) -> None:
        ids = self._selected_entry_ids()
        if ids:
            self._clipboard_ids = list(ids)
            self._clipboard_mode = "copy"

    def _action_cut(self) -> None:
        ids = self._selected_entry_ids()
        if ids:
            self._clipboard_ids = list(ids)
            self._clipboard_mode = "cut"

    def _action_paste(self) -> None:
        if not self._clipboard_ids:
            return
        mode = self._clipboard_mode if self._clipboard_mode == "cut" else "copy"
        plan = self._resolve_conflicts_for_vault_entries(
            list(self._clipboard_ids), self._current_folder_id, mode=mode
        )
        if plan is None:
            return
        errors: list[str] = []
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            for eid, conflict_action, target_name in plan:
                try:
                    if mode == "cut":
                        self._vault.move_entry(
                            eid,
                            self._current_folder_id,
                            conflict_action=conflict_action,
                            target_name=target_name,
                        )
                    else:
                        self._vault.copy_entry(
                            eid,
                            self._current_folder_id,
                            conflict_action=conflict_action,
                            target_name=target_name,
                        )
                except (VaultError, CryptoError, OSError) as exc:
                    errors.append(_format_safe_error(exc))
            if mode == "cut":
                self._clipboard_ids.clear()
                self._clipboard_mode = ""
        finally:
            QApplication.restoreOverrideCursor()
        self._refresh_all()
        if errors:
            _show_plain_box(self, QMessageBox.Icon.Warning, tr("dlg.paste_title"), "\n".join(errors))

    def _action_delete(self) -> None:
        ids = self._selected_entry_ids()
        if not ids:
            return
        if self._active_worker is not None and self._active_worker.isRunning():
            _show_plain_box(self, QMessageBox.Icon.Information, tr("dlg.busy_title"), tr("dlg.busy_msg"))
            return

        stats = self._vault.get_multi_stats(ids)
        if len(ids) == 1:
            entry = self._vault.get_entry(ids[0])
            if entry.is_dir:
                sub = self._vault.get_subtree_stats(entry.entry_id)
                msg = tr(
                    "dlg.delete_single_folder",
                    name=entry.name,
                    total=sub.total_items,
                    files=sub.file_count,
                    dirs=sub.dir_count,
                )
            else:
                msg = tr("dlg.delete_single", name=entry.name)
        else:
            msg = tr(
                "dlg.delete_multi",
                count=len(ids),
                total=stats.total_items,
                files=stats.file_count,
                dirs=stats.dir_count,
            )

        dlg = DeleteConfirmDialog(msg, self)
        if dlg.exec() != QDialog.DialogCode.Accepted:
            return
        secure_wipe = dlg.secure_wipe

        # Capture current folder ancestor chain (bottom-up) so deleting the selected/active folder
        # falls back cleanly to its nearest surviving parent instead of raising VaultError.
        fallback_ancestors: list[str] = []
        try:
            chain = self._vault.get_ancestor_chain(self._current_folder_id)
            fallback_ancestors = list(reversed(chain))
        except VaultError:
            pass
        fallback_ancestors.append(ROOT_ENTRY_ID)

        self._stop_thumb_worker()
        self._preview_panel.clear()

        progress = _make_plain_progress(
            tr("dlg.delete_progress_title"),
            tr("dlg.delete_progress_init"),
            max(1, stats.total_items),
            self,
            kind="delete",
        )
        progress.show()

        self._pause_auto_lock()
        worker = _DeleteWorker(self._vault, ids, secure_wipe=secure_wipe, parent=self)
        self._active_worker = worker

        def _on_progress(text: str, cur: int, maximum: int) -> None:
            progress.setMaximum(max(1, maximum))
            progress.setValue(min(cur, max(1, maximum)))
            progress.setLabelText(text)

        def _on_finished(deleted: int, total: int, errors: list[str], cancelled: bool) -> None:
            progress.close()
            progress.deleteLater()
            self._active_worker = None
            worker.deleteLater()
            self._resume_auto_lock()
            self._ensure_valid_current_folder(fallback_ancestors)
            self._refresh_all()
            if errors:
                _show_plain_box(self, QMessageBox.Icon.Warning, tr("dlg.delete_title"), "\n".join(errors[:15]))
            elif cancelled:
                _show_plain_box(
                    self,
                    QMessageBox.Icon.Information,
                    tr("dlg.delete_progress_title"),
                    tr("dlg.delete_cancelled", deleted=deleted, total=total),
                )

        progress.canceled.connect(worker.cancel)
        worker.progress_changed.connect(_on_progress)
        worker.finished_delete.connect(_on_finished)
        worker.start()

    # ------------------------------------------------------------------
    # Vault & Info Actions
    # ------------------------------------------------------------------
    def _cleanup_temp_with_warning(self, *, show_dialog: bool = True) -> None:
        locked_files = self._temp_session.cleanup()
        if locked_files and show_dialog:
            _show_plain_box(
                self,
                QMessageBox.Icon.Warning,
                tr("dlg.temp_locked_title"),
                tr("dlg.temp_locked_msg", count=len(locked_files)),
            )

    def _remove_event_filter(self) -> None:
        self._idle_timer.stop()
        if self._event_filter_installed:
            app = QApplication.instance()
            if app is not None:
                app.removeEventFilter(self)
            self._event_filter_installed = False

    def _action_create_new_vault(self) -> None:
        dlg = CreateVaultDialog(self)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.created_vault is not None:
            new_vault = dlg.created_vault
            self._registry.register(new_vault.vault_dir)
            self._stop_thumb_worker()
            self._preview_panel.clear()
            self._thumb_cache.clear()
            QPixmapCache.clear()
            self._clipboard_ids.clear()
            self._clipboard_mode = ""
            self._search_edit.blockSignals(True)
            self._search_edit.clear()
            self._search_edit.blockSignals(False)
            self._vault.lock()
            self._cleanup_temp_with_warning()
            self._vault = new_vault
            self._current_folder_id = ROOT_ENTRY_ID
            self._history = [ROOT_ENTRY_ID]
            self._history_idx = 0
            self.setWindowTitle(f"{APP_DISPLAY_NAME}: {self._vault.name}")
            self._header.set_vault_info(self._vault.name, str(self._vault.vault_dir))
            self._refresh_all()
            self._configure_auto_lock_timer()

    def _action_change_password(self) -> None:
        dlg = ChangePasswordDialog(self._vault, self)
        paused = [False]

        def _on_busy(busy: bool) -> None:
            if busy and not paused[0]:
                paused[0] = True
                self._pause_auto_lock()
            elif not busy and paused[0]:
                paused[0] = False
                self._resume_auto_lock()

        dlg.busy_changed.connect(_on_busy)
        try:
            dlg.exec()
        finally:
            if paused[0]:
                paused[0] = False
                self._resume_auto_lock()
        self._update_status_bar()

    def _action_vault_properties(self) -> None:
        stats = self._vault.get_stats()
        _show_plain_box(
            self,
            QMessageBox.Icon.Information,
            tr("dlg.props_title"),
            tr(
                "dlg.props_body",
                name=self._vault.name,
                path=self._vault.vault_dir,
                vid=self._vault.vault_id,
                cipher=self._vault.cipher_name,
                kdf=self._vault.kdf_name.upper(),
                files=stats.file_count,
                dirs=stats.dir_count,
                size=format_size(stats.total_plaintext_bytes),
            ),
        )

    def _action_about(self) -> None:
        license_text = ""
        search_roots = []
        if getattr(sys, "frozen", False):
            search_roots.append(Path(sys.executable).resolve().parent)
        else:
            search_roots.append(Path(__file__).resolve().parents[3])
        for root in search_roots:
            lic_path = root / "LICENSE"
            if lic_path.is_file() and not _is_reparse_point(lic_path):
                try:
                    license_text = lic_path.read_text(encoding="utf-8")
                    break
                except OSError:
                    pass
        if not license_text:
            license_text = f"{APP_LICENSE_NAME}\nCopyright (c) 2026 Alexander Mülders"

        dlg = QDialog(self)
        dlg.setWindowTitle(tr("dlg.about_title"))
        dlg.setWindowIcon(get_app_icon())
        dlg.setMinimumWidth(560)
        dlg.setMinimumHeight(420)
        layout = QVBoxLayout(dlg)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)

        safe_desc = html.escape(tr("dlg.about_desc")).replace("\n", "<br>")
        header = QLabel(
            f"<h3>SafeBox {html.escape(APP_VERSION)}</h3>"
            f"<p>{safe_desc}</p>"
            "<p>Copyright © 2026 Alexander Mülders<br>"
            f"License: <b>{html.escape(APP_LICENSE_NAME)}</b><br>"
            '<a href="https://github.com/devmni/SafeBox">https://github.com/devmni/SafeBox</a></p>'
        )
        header.setOpenExternalLinks(True)
        header.setWordWrap(True)
        layout.addWidget(header)

        lic_view = QPlainTextEdit()
        lic_view.setReadOnly(True)
        lic_view.setPlainText(license_text)
        lic_font = lic_view.font()
        lic_font.setPointSize(max(8, lic_font.pointSize() - 1))
        lic_view.setFont(lic_font)
        layout.addWidget(lic_view, 1)

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        ok_btn = QPushButton(tr("common.ok"))
        ok_btn.setDefault(True)
        ok_btn.clicked.connect(dlg.accept)
        btn_row.addWidget(ok_btn)
        layout.addLayout(btn_row)

        dlg.exec()

    def _close_open_dialogs(self) -> None:
        for widget in list(QApplication.topLevelWidgets()):
            if isinstance(widget, QDialog) and widget.isVisible():
                widget.reject()

    def _stop_active_worker(self) -> None:
        worker = self._active_worker
        if worker is None:
            return
        if worker.isRunning():
            if hasattr(worker, "cancel"):
                worker.cancel()
            if not worker.wait(10000):
                # Detach signals and parent so closing the window never destroys a running QThread
                for sig_name in (
                    "progress_changed",
                    "finished_with_errors",
                    "finished_export",
                    "finished_report",
                    "finished_delete",
                ):
                    sig = getattr(worker, sig_name, None)
                    if sig is not None:
                        try:
                            sig.disconnect()
                        except (TypeError, RuntimeError):
                            pass
                worker.setParent(None)
                _DETACHED_WORKERS.append(worker)
                worker.finished.connect(
                    lambda w=worker: (
                        _DETACHED_WORKERS.remove(w) if w in _DETACHED_WORKERS else None,
                        w.deleteLater(),
                    )
                )
                if not worker.isRunning():
                    if worker in _DETACHED_WORKERS:
                        _DETACHED_WORKERS.remove(worker)
                    worker.deleteLater()
        self._active_worker = None

    def _request_logout(self, *, silent: bool = False) -> None:
        if silent:
            self._suppress_temp_warning = True
        self._unregister_windows_session_lock()
        self._remove_event_filter()
        self._close_open_dialogs()
        if self._gallery_fullscreen:
            self._set_gallery_fullscreen(False)
        self._stop_thumb_worker()
        self._stop_active_worker()
        self._relock_for_switch = True
        self._preview_panel.clear()
        self._thumb_cache.clear()
        QPixmapCache.clear()
        # Lock and wipe master key from RAM BEFORE any potentially blocking UI dialog
        if not self._vault.is_locked:
            self._vault.lock()
        self._cleanup_temp_with_warning(show_dialog=not self._suppress_temp_warning)
        self._suppress_temp_warning = True
        self.logout_requested.emit()
        self.close()

    def closeEvent(self, event) -> None:
        self._unregister_windows_session_lock()
        self._remove_event_filter()
        self._close_open_dialogs()
        self._stop_thumb_worker()
        self._stop_active_worker()
        self._preview_panel.clear()
        self._thumb_cache.clear()
        QPixmapCache.clear()
        if not self._vault.is_locked:
            self._vault.lock()
        self._cleanup_temp_with_warning(show_dialog=not self._suppress_temp_warning)
        super().closeEvent(event)
