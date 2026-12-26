"""In-RAM file preview panel (Images, Text/Code/CSV, PDF, Video/Audio) with zoom and fullscreen."""

from __future__ import annotations

import csv
import datetime
import io
import json
from pathlib import Path
from typing import Callable

import pypdfium2 as pdfium
from PIL import Image, ImageOps
from PySide6.QtCore import QBuffer, QByteArray, QEvent, QIODevice, Qt, QUrl, Signal
from PySide6.QtGui import QImage, QImageReader, QMovie, QPixmap, QPixmapCache, QWheelEvent
from PySide6.QtMultimedia import QAudioOutput, QMediaPlayer
from PySide6.QtMultimediaWidgets import QVideoWidget
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSlider,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from safebox.constants import (
    AUDIO_EXTENSIONS,
    IMAGE_EXTENSIONS,
    MAX_IMAGE_PREVIEW_BYTES,
    MAX_MEDIA_PREVIEW_BYTES,
    MAX_PDF_PREVIEW_BYTES,
    MAX_TEXT_PREVIEW_BYTES,
    PDF_EXTENSIONS,
    TEXT_EXTENSIONS,
    VIDEO_EXTENSIONS,
)
from safebox.crypto import CryptoError, PreviewLimitError
from safebox.i18n import tr
from safebox.ui.icons import get_entry_icon, get_icon, render_svg_pixmap
from safebox.vault.models import VaultEntry

# Protect RAM against decompression bombs during image preview (Pillow + Qt)
Image.MAX_IMAGE_PIXELS = 50_000_000
QImageReader.setAllocationLimit(128)
_MAX_CSV_ROWS = 500
_MAX_CSV_COLS = 100
_MAX_CSV_CELL_CHARS = 2000


def _safe_preview_err(exc: Exception) -> str:
    if isinstance(exc, CryptoError):
        return str(exc)
    if isinstance(exc, PermissionError):
        return tr("err.permission_denied")
    if isinstance(exc, FileNotFoundError):
        return tr("err.file_not_found")
    return tr("err.unexpected", kind=type(exc).__name__)


def format_size(num_bytes: int) -> str:
    """Human-readable byte formatter."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    val = float(num_bytes)
    for unit in ("KB", "MB", "GB", "TB"):
        val /= 1024.0
        if val < 1024.0 or unit == "TB":
            return f"{val:.2f} {unit}"
    return f"{num_bytes} B"


def format_mb(num_bytes: int) -> str:
    """Format a byte count explicitly in Megabytes (MB)."""
    mb = num_bytes / (1024 * 1024)
    if num_bytes > 0 and num_bytes % (1024 * 1024) == 0:
        return f"{mb:.0f} MB"
    return f"{mb:.2f} MB"


def format_timestamp(ts: float) -> str:
    """Safely format a UNIX timestamp without raising on pre-1970 or out-of-range Windows timestamps."""
    try:
        return datetime.datetime.fromtimestamp(ts).strftime("%d.%m.%Y %H:%M")
    except (OSError, OverflowError, ValueError):
        return "-"


def classify_preview_kind(entry: VaultEntry) -> str:
    """Return preview category: 'folder', 'image', 'text', 'pdf', 'video', 'audio', or 'other'."""
    if entry.is_dir:
        return "folder"
    ext = entry.extension
    if ext in IMAGE_EXTENSIONS:
        return "image"
    if ext in PDF_EXTENSIONS:
        return "pdf"
    if ext in VIDEO_EXTENSIONS:
        return "video"
    if ext in AUDIO_EXTENSIONS:
        return "audio"
    if ext in TEXT_EXTENSIONS:
        return "text"
    return "other"


def _format_ms(ms: int) -> str:
    total_sec = max(0, ms // 1000)
    minutes, seconds = divmod(total_sec, 60)
    hours, minutes = divmod(minutes, 60)
    if hours > 0:
        return f"{hours}:{minutes:02d}:{seconds:02d}"
    return f"{minutes:02d}:{seconds:02d}"


def decode_text_in_ram(raw_bytes: bytes) -> str:
    """Decode text bytes in RAM with sensible encoding fallbacks."""
    for enc in ("utf-8-sig", "utf-8", "cp1252", "latin-1"):
        try:
            return raw_bytes.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw_bytes.decode("utf-8", errors="replace")


def render_pdf_page_to_qimage(pdf_doc: pdfium.PdfDocument, page_index: int, scale: float = 1.5) -> QImage:
    """Render a single PDF page strictly in RAM into a Qt QImage."""
    page = pdf_doc[page_index]
    try:
        bitmap = page.render(scale=scale)
        pil_img = bitmap.to_pil().convert("RGBA")
        data = pil_img.tobytes("raw", "RGBA")
        qimg = QImage(data, pil_img.width, pil_img.height, pil_img.width * 4, QImage.Format.Format_RGBA8888)
        return qimg.copy()
    finally:
        page.close()


class PreviewPanel(QFrame):
    """Preview pane that decrypts and renders files strictly in RAM."""

    fullscreen_toggled = Signal()

    PAGE_EMPTY = 0
    PAGE_IMAGE = 1
    PAGE_TEXT = 2
    PAGE_PDF = 3
    PAGE_MEDIA = 4

    def __init__(
        self,
        export_callback: Callable[[str], None] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("PreviewPanel")
        self.setMinimumWidth(280)
        self._export_callback = export_callback
        self._current_entry: VaultEntry | None = None

        self._image_pixmap: QPixmap | None = None
        self._image_zoom: float = 1.0
        self._image_fit: bool = True
        self._gif_buffer: QBuffer | None = None
        self._gif_bytearray: QByteArray | None = None
        self._gif_movie: QMovie | None = None

        self._raw_text: str = ""
        self._current_ext: str = ""

        self._pdf_doc: pdfium.PdfDocument | None = None
        self._pdf_page_index: int = 0
        self._pdf_zoom: float = 1.35

        self._media_buffer: QBuffer | None = None
        self._media_bytearray: QByteArray | None = None
        self._is_seeking: bool = False
        self._video_autoplay: bool = True
        self._fullscreen_active: bool = False

        self._build_ui()
        self.retranslate_ui()
        self.clear()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(8)

        # Top header bar (file title + fullscreen toggle button available in ALL views)
        header_row = QHBoxLayout()
        header_row.setSpacing(6)
        self._title_lbl = QLabel()
        self._title_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._title_lbl.setObjectName("PreviewHeaderTitle")
        self._title_lbl.setWordWrap(True)

        self._fullscreen_btn = QPushButton()
        self._fullscreen_btn.setObjectName("SecondaryButton")
        self._fullscreen_btn.setIcon(get_icon("fullscreen", 16))
        self._fullscreen_btn.setFixedHeight(26)
        self._fullscreen_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._fullscreen_btn.clicked.connect(self.fullscreen_toggled.emit)

        header_row.addWidget(self._title_lbl, 1)
        header_row.addWidget(self._fullscreen_btn, 0, Qt.AlignmentFlag.AlignTop)
        layout.addLayout(header_row)

        self._meta_lbl = QLabel()
        self._meta_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._meta_lbl.setObjectName("PreviewMeta")
        self._meta_lbl.setWordWrap(True)
        layout.addWidget(self._meta_lbl)

        # Stacked content area
        self._stack = QStackedWidget()
        layout.addWidget(self._stack, 1)

        # --- Page 0: Empty / Info / Fallback ---
        empty_page = QWidget()
        empty_layout = QVBoxLayout(empty_page)
        empty_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        empty_layout.setSpacing(10)
        self._empty_icon = QLabel()
        self._empty_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._empty_text = QLabel()
        self._empty_text.setTextFormat(Qt.TextFormat.PlainText)
        self._empty_text.setObjectName("PreviewMeta")
        self._empty_text.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._empty_text.setWordWrap(True)
        self._empty_export_btn = QPushButton()
        self._empty_export_btn.setObjectName("SecondaryButton")
        self._empty_export_btn.setIcon(get_icon("export", 16))
        self._empty_export_btn.clicked.connect(self._on_export_clicked)
        self._empty_export_btn.hide()
        empty_layout.addWidget(self._empty_icon)
        empty_layout.addWidget(self._empty_text)
        empty_layout.addWidget(self._empty_export_btn, 0, Qt.AlignmentFlag.AlignCenter)
        self._stack.addWidget(empty_page)

        # --- Page 1: Image Preview ---
        img_page = QWidget()
        img_layout = QVBoxLayout(img_page)
        img_layout.setContentsMargins(0, 0, 0, 0)
        img_layout.setSpacing(6)

        img_bar = QHBoxLayout()
        self._img_dim_lbl = QLabel("")
        self._img_dim_lbl.setObjectName("PreviewMeta")
        self._img_fit_btn = QToolButton()
        self._img_fit_btn.clicked.connect(self._image_zoom_fit)
        img_out_btn = QToolButton()
        img_out_btn.setText("-")
        img_out_btn.clicked.connect(lambda: self._image_zoom_step(0.8))
        img_in_btn = QToolButton()
        img_in_btn.setText("+")
        img_in_btn.clicked.connect(lambda: self._image_zoom_step(1.25))
        img_100_btn = QToolButton()
        img_100_btn.setText("100%")
        img_100_btn.clicked.connect(self._image_zoom_100)
        img_bar.addWidget(self._img_dim_lbl, 1)
        img_bar.addWidget(self._img_fit_btn)
        img_bar.addWidget(img_out_btn)
        img_bar.addWidget(img_in_btn)
        img_bar.addWidget(img_100_btn)
        img_layout.addLayout(img_bar)

        self._img_scroll = QScrollArea()
        self._img_scroll.setObjectName("PreviewScrollArea")
        self._img_scroll.setWidgetResizable(True)
        self._img_scroll.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._img_label = QLabel()
        self._img_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._img_scroll.setWidget(self._img_label)
        self._img_scroll.viewport().installEventFilter(self)
        self._img_label.installEventFilter(self)
        img_layout.addWidget(self._img_scroll, 1)
        self._stack.addWidget(img_page)

        # --- Page 2: Text / Code / CSV Preview ---
        text_page = QWidget()
        text_layout = QVBoxLayout(text_page)
        text_layout.setContentsMargins(0, 0, 0, 0)
        text_layout.setSpacing(6)

        text_bar = QHBoxLayout()
        self._text_info_lbl = QLabel("")
        self._text_info_lbl.setObjectName("PreviewMeta")
        self._wrap_btn = QToolButton()
        self._wrap_btn.setCheckable(True)
        self._wrap_btn.setChecked(True)
        self._wrap_btn.toggled.connect(self._toggle_word_wrap)

        self._format_btn = QToolButton()
        self._format_btn.setCheckable(True)
        self._format_btn.hide()
        self._format_btn.toggled.connect(self._toggle_structured_view)

        text_bar.addWidget(self._text_info_lbl, 1)
        text_bar.addWidget(self._format_btn)
        text_bar.addWidget(self._wrap_btn)
        text_layout.addLayout(text_bar)

        self._text_stack = QStackedWidget()
        self._text_edit = QPlainTextEdit()
        self._text_edit.setObjectName("PreviewTextEdit")
        self._text_edit.setReadOnly(True)
        self._text_edit.viewport().installEventFilter(self)
        self._csv_table = QTableWidget()
        self._csv_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self._csv_table.setAlternatingRowColors(True)
        self._text_stack.addWidget(self._text_edit)
        self._text_stack.addWidget(self._csv_table)
        text_layout.addWidget(self._text_stack, 1)
        self._stack.addWidget(text_page)

        # --- Page 3: PDF Preview ---
        pdf_page = QWidget()
        pdf_layout = QVBoxLayout(pdf_page)
        pdf_layout.setContentsMargins(0, 0, 0, 0)
        pdf_layout.setSpacing(6)

        pdf_bar = QHBoxLayout()
        self._pdf_prev_btn = QToolButton()
        self._pdf_prev_btn.setText("◀")
        self._pdf_prev_btn.clicked.connect(lambda: self._pdf_step(-1))
        self._pdf_page_lbl = QLabel("")
        self._pdf_page_lbl.setObjectName("PreviewMeta")
        self._pdf_next_btn = QToolButton()
        self._pdf_next_btn.setText("▶")
        self._pdf_next_btn.clicked.connect(lambda: self._pdf_step(1))

        pdf_zout = QToolButton()
        pdf_zout.setText("-")
        pdf_zout.clicked.connect(lambda: self._pdf_zoom_step(0.85))
        pdf_zin = QToolButton()
        pdf_zin.setText("+")
        pdf_zin.clicked.connect(lambda: self._pdf_zoom_step(1.2))

        pdf_bar.addWidget(self._pdf_prev_btn)
        pdf_bar.addWidget(self._pdf_page_lbl)
        pdf_bar.addWidget(self._pdf_next_btn)
        pdf_bar.addStretch()
        pdf_bar.addWidget(pdf_zout)
        pdf_bar.addWidget(pdf_zin)
        pdf_layout.addLayout(pdf_bar)

        self._pdf_scroll = QScrollArea()
        self._pdf_scroll.setObjectName("PreviewScrollArea")
        self._pdf_scroll.setWidgetResizable(True)
        self._pdf_scroll.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._pdf_label = QLabel()
        self._pdf_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._pdf_scroll.setWidget(self._pdf_label)
        self._pdf_scroll.viewport().installEventFilter(self)
        self._pdf_label.installEventFilter(self)
        pdf_layout.addWidget(self._pdf_scroll, 1)
        self._stack.addWidget(pdf_page)

        # --- Page 4: Video / Audio Preview ---
        media_page = QWidget()
        media_layout = QVBoxLayout(media_page)
        media_layout.setContentsMargins(0, 0, 0, 0)
        media_layout.setSpacing(8)

        self._media_visual_stack = QStackedWidget()

        video_frame = QFrame()
        video_frame.setStyleSheet("background-color: #11161C; border-radius: 4px;")
        vf_layout = QVBoxLayout(video_frame)
        vf_layout.setContentsMargins(0, 0, 0, 0)
        self._video_widget = QVideoWidget()
        self._video_widget.setMinimumHeight(180)
        self._video_widget.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        vf_layout.addWidget(self._video_widget)
        self._media_visual_stack.addWidget(video_frame)

        audio_card = QFrame()
        audio_card.setStyleSheet(
            "background: qlineargradient(x1:0, y1:0, x2:0, y2:1, stop:0 #2B3542, stop:1 #1C232C);"
            "border-radius: 6px;"
        )
        audio_card_layout = QVBoxLayout(audio_card)
        audio_card_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        audio_icon = QLabel()
        audio_icon.setPixmap(render_svg_pixmap("file_audio", 72, 72))
        audio_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._audio_title_lbl = QLabel("")
        self._audio_title_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._audio_title_lbl.setStyleSheet("color: #EEF3F8; font-weight: 600; font-size: 10pt;")
        self._audio_title_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._audio_title_lbl.setWordWrap(True)
        audio_card_layout.addWidget(audio_icon)
        audio_card_layout.addWidget(self._audio_title_lbl)
        self._media_visual_stack.addWidget(audio_card)

        media_layout.addWidget(self._media_visual_stack, 1)

        seek_row = QHBoxLayout()
        self._time_pos_lbl = QLabel("00:00")
        self._time_pos_lbl.setObjectName("PreviewMeta")
        self._seek_slider = QSlider(Qt.Orientation.Horizontal)
        self._seek_slider.setRange(0, 0)
        self._seek_slider.sliderPressed.connect(self._on_seek_pressed)
        self._seek_slider.sliderReleased.connect(self._on_seek_released)
        self._seek_slider.sliderMoved.connect(self._on_seek_moved)
        self._time_dur_lbl = QLabel("00:00")
        self._time_dur_lbl.setObjectName("PreviewMeta")
        seek_row.addWidget(self._time_pos_lbl)
        seek_row.addWidget(self._seek_slider, 1)
        seek_row.addWidget(self._time_dur_lbl)
        media_layout.addLayout(seek_row)

        ctrl_row = QHBoxLayout()
        self._play_btn = QPushButton()
        self._play_btn.setObjectName("PrimaryButton")
        self._play_btn.clicked.connect(self._toggle_play_pause)

        self._stop_btn = QPushButton()
        self._stop_btn.setObjectName("SecondaryButton")
        self._stop_btn.clicked.connect(self._stop_media)

        self._mute_btn = QToolButton()
        self._mute_btn.setText("🔇")
        self._mute_btn.setCheckable(True)
        self._mute_btn.setChecked(True)
        self._mute_btn.toggled.connect(self._toggle_mute)

        self._vol_slider = QSlider(Qt.Orientation.Horizontal)
        self._vol_slider.setRange(0, 100)
        self._vol_slider.setValue(0)
        self._vol_slider.setMaximumWidth(80)
        self._vol_slider.valueChanged.connect(self._on_volume_changed)

        ctrl_row.addWidget(self._play_btn)
        ctrl_row.addWidget(self._stop_btn)
        ctrl_row.addStretch()
        ctrl_row.addWidget(self._mute_btn)
        ctrl_row.addWidget(self._vol_slider)
        media_layout.addLayout(ctrl_row)

        self._media_status_lbl = QLabel("")
        self._media_status_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._media_status_lbl.setObjectName("PreviewMeta")
        self._media_status_lbl.setWordWrap(True)
        media_layout.addWidget(self._media_status_lbl)

        self._stack.addWidget(media_page)

        # Configure QtMultimedia player (in-RAM streaming via QBuffer, default volume 0 / muted)
        self._audio_output = QAudioOutput(self)
        self._audio_output.setVolume(0.0)
        self._audio_output.setMuted(True)
        self._player = QMediaPlayer(self)
        self._player.setAudioOutput(self._audio_output)
        self._player.setVideoOutput(self._video_widget)
        self._player.positionChanged.connect(self._on_player_position)
        self._player.durationChanged.connect(self._on_player_duration)
        self._player.playbackStateChanged.connect(self._on_player_state)
        self._player.errorOccurred.connect(self._on_player_error)

    # ------------------------------------------------------------------
    # Public API & Localization
    # ------------------------------------------------------------------
    def retranslate_ui(self) -> None:
        self._empty_export_btn.setText(tr("preview.export_btn"))
        self._img_fit_btn.setText(tr("preview.fit"))
        self._wrap_btn.setText(tr("preview.wrap"))
        self._format_btn.setText(tr("preview.table_view"))
        self._stop_btn.setText(tr("preview.stop"))
        self._update_fullscreen_btn()
        self._on_player_state(self._player.playbackState())
        if self._current_entry is None:
            self._title_lbl.setText(tr("preview.title"))
            self._meta_lbl.setText(tr("preview.select_hint"))
            self._empty_text.setText(tr("preview.select_hint"))
        if self._pdf_doc is not None:
            self._pdf_page_lbl.setText(
                tr("preview.page", current=self._pdf_page_index + 1, total=len(self._pdf_doc))
            )

    def set_fullscreen_button_visible(self, visible: bool) -> None:
        self._fullscreen_btn.setVisible(visible)

    def set_fullscreen_state(self, active: bool) -> None:
        self._fullscreen_active = active
        self._update_fullscreen_btn()

    def _update_fullscreen_btn(self) -> None:
        if self._fullscreen_active:
            self._fullscreen_btn.setText(tr("preview.exit_fullscreen"))
            self._fullscreen_btn.setIcon(get_icon("exit_fullscreen", 16))
        else:
            self._fullscreen_btn.setText(tr("preview.fullscreen"))
            self._fullscreen_btn.setIcon(get_icon("fullscreen", 16))
        self._fullscreen_btn.setToolTip(tr("preview.fullscreen_tip"))

    def clear(self, message: str | None = None) -> None:
        """Stop all playback and release every decrypted RAM buffer immediately."""
        self._release_resources()
        self._current_entry = None
        msg = message if message is not None else tr("preview.select_hint")
        self._title_lbl.setText(tr("preview.title"))
        self._meta_lbl.setText(msg)
        self._empty_icon.setPixmap(render_svg_pixmap("preview", 84, 84))
        self._empty_text.setStyleSheet("")
        self._empty_text.setText(msg)
        self._empty_export_btn.hide()
        self._stack.setCurrentIndex(self.PAGE_EMPTY)

    def show_folder_info(self, entry: VaultEntry, child_count: int) -> None:
        self._release_resources()
        self._current_entry = entry
        self._title_lbl.setText(entry.name)
        mod_str = format_timestamp(entry.modified_at)
        self._meta_lbl.setText(tr("preview.folder_meta", count=child_count, modified=mod_str))
        self._empty_icon.setPixmap(render_svg_pixmap("folder", 64, 64))
        self._empty_text.setStyleSheet("")
        self._empty_text.setText(tr("preview.folder_body", name=entry.name))
        self._empty_export_btn.show()
        self._stack.setCurrentIndex(self.PAGE_EMPTY)

    def _show_too_large_notice(self, entry: VaultEntry, file_size: int, max_bytes: int) -> None:
        self._empty_icon.setPixmap(get_entry_icon(entry.name, False, 64).pixmap(64, 64))
        self._empty_text.setStyleSheet("")
        self._empty_text.setText(
            tr("preview.too_large", size=format_mb(file_size), limit=format_mb(max_bytes))
        )
        self._empty_export_btn.show()
        self._stack.setCurrentIndex(self.PAGE_EMPTY)

    def preview_entry(
        self,
        entry: VaultEntry,
        decrypt_fn: Callable[[str, int | None], bytes],
    ) -> None:
        """Decrypt the selected entry strictly into RAM and display its preview."""
        self._release_resources()
        self._current_entry = entry
        self._current_ext = entry.extension
        self._title_lbl.setText(entry.name)
        self._empty_text.setStyleSheet("")

        mod_str = format_timestamp(entry.modified_at)
        self._meta_lbl.setText(tr("preview.file_meta", size=format_size(entry.size), modified=mod_str))

        kind = classify_preview_kind(entry)
        if kind == "other":
            self._empty_icon.setPixmap(get_entry_icon(entry.name, False, 64).pixmap(64, 64))
            self._empty_text.setText(
                tr("preview.unsupported", ext=entry.extension or tr("preview.binary"))
            )
            self._empty_export_btn.show()
            self._stack.setCurrentIndex(self.PAGE_EMPTY)
            return

        limit_map = {
            "image": MAX_IMAGE_PREVIEW_BYTES,
            "text": MAX_TEXT_PREVIEW_BYTES,
            "pdf": MAX_PDF_PREVIEW_BYTES,
            "video": MAX_MEDIA_PREVIEW_BYTES,
            "audio": MAX_MEDIA_PREVIEW_BYTES,
        }
        max_bytes = limit_map.get(kind)

        if max_bytes is not None and entry.size > max_bytes:
            self._show_too_large_notice(entry, entry.size, max_bytes)
            return

        try:
            raw_bytes = decrypt_fn(entry.entry_id, max_bytes)
        except PreviewLimitError as exc:
            self._show_too_large_notice(entry, exc.file_size, exc.max_bytes)
            return
        except MemoryError:
            self._empty_icon.setPixmap(get_entry_icon(entry.name, False, 64).pixmap(64, 64))
            self._empty_text.setStyleSheet("")
            self._empty_text.setText(tr("preview.too_large_mem", size=format_mb(entry.size)))
            self._empty_export_btn.show()
            self._stack.setCurrentIndex(self.PAGE_EMPTY)
            return
        except Exception as exc:
            self._empty_icon.setPixmap(get_entry_icon(entry.name, False, 64).pixmap(64, 64))
            self._empty_text.setText(tr("preview.error", err=_safe_preview_err(exc)))
            self._empty_export_btn.show()
            self._stack.setCurrentIndex(self.PAGE_EMPTY)
            return

        if kind == "image":
            self._load_image_in_ram(raw_bytes, entry.extension)
        elif kind == "text":
            self._load_text_in_ram(raw_bytes, entry.extension)
        elif kind == "pdf":
            self._load_pdf_in_ram(raw_bytes)
        elif kind in ("video", "audio"):
            self._load_media_in_ram(raw_bytes, entry.name, is_audio=(kind == "audio"))

    def active_preview_page(self) -> int:
        return self._stack.currentIndex()

    @property
    def video_autoplay(self) -> bool:
        return self._video_autoplay

    def set_video_autoplay(self, enabled: bool) -> None:
        self._video_autoplay = bool(enabled)

    # ------------------------------------------------------------------
    # Image Preview (in RAM)
    # ------------------------------------------------------------------
    def _load_image_in_ram(self, raw_bytes: bytes, ext: str) -> None:
        if ext == ".gif":
            probe_ba = QByteArray(raw_bytes)
            try:
                probe_buf = QBuffer(probe_ba)
                probe_buf.open(QIODevice.OpenModeFlag.ReadOnly)
                probe_reader = QImageReader(probe_buf)
                gif_size = probe_reader.size()
                gif_frames = probe_reader.imageCount()
                probe_buf.close()
                if (
                    (gif_size.isValid() and (gif_size.width() * gif_size.height()) > Image.MAX_IMAGE_PIXELS)
                    or (gif_frames > 1000)
                ):
                    self._show_preview_error(tr("preview.too_large_mem", size=format_mb(len(raw_bytes))))
                    return
            finally:
                probe_ba.fill(0)
                probe_ba.clear()

            self._gif_bytearray = QByteArray(raw_bytes)
            self._gif_buffer = QBuffer(self._gif_bytearray)
            self._gif_buffer.open(QIODevice.OpenModeFlag.ReadOnly)
            movie = QMovie(self._gif_buffer, QByteArray(b"gif"))
            if movie.isValid() and movie.frameCount() != 1:
                self._gif_movie = movie
                self._img_label.setMovie(movie)
                movie.start()
                sz = movie.currentPixmap().size()
                self._img_dim_lbl.setText(tr("preview.img_gif", w=sz.width(), h=sz.height()))
                self._stack.setCurrentIndex(self.PAGE_IMAGE)
                return
            self._gif_buffer.close()
            self._gif_buffer = None
            self._gif_bytearray.fill(0)
            self._gif_bytearray.clear()
            self._gif_bytearray = None

        qimg = QImage()
        ba = QByteArray(raw_bytes)
        try:
            buf = QBuffer(ba)
            buf.open(QIODevice.OpenModeFlag.ReadOnly)
            reader = QImageReader(buf)
            reader.setAutoTransform(True)
            img_size = reader.size()
            if img_size.isValid() and (img_size.width() * img_size.height()) > Image.MAX_IMAGE_PIXELS:
                buf.close()
                self._show_preview_error(tr("preview.too_large_mem", size=format_mb(len(raw_bytes))))
                return
            qimg = reader.read()
            buf.close()
        except Exception:
            qimg = QImage()
        finally:
            ba.fill(0)
            ba.clear()
        if qimg.isNull():
            try:
                with Image.open(io.BytesIO(raw_bytes)) as pil_img:
                    rgba = ImageOps.exif_transpose(pil_img).convert("RGBA")
                    data = rgba.tobytes("raw", "RGBA")
                    qimg = QImage(
                        data, rgba.width, rgba.height, rgba.width * 4, QImage.Format.Format_RGBA8888
                    ).copy()
            except Image.DecompressionBombError:
                if self._current_entry is not None:
                    self._show_too_large_notice(
                        self._current_entry,
                        self._current_entry.size,
                        MAX_IMAGE_PREVIEW_BYTES,
                    )
                else:
                    self._show_preview_error(tr("preview.too_large_mem", size=format_mb(len(raw_bytes))))
                return
            except Exception as exc:
                self._show_preview_error(tr("preview.img_decode_err", err=_safe_preview_err(exc)))
                return

        self._image_pixmap = QPixmap.fromImage(qimg)
        self._image_fit = True
        self._image_zoom = 1.0
        self._img_dim_lbl.setText(
            tr("preview.img_dim", w=self._image_pixmap.width(), h=self._image_pixmap.height())
        )
        self._stack.setCurrentIndex(self.PAGE_IMAGE)
        self._render_image()

    def _render_image(self) -> None:
        if self._image_pixmap is None or self._gif_movie is not None:
            return
        if self._image_fit:
            vp = self._img_scroll.viewport().size()
            target_w = max(80, vp.width() - 16)
            target_h = max(80, vp.height() - 16)
            scaled = self._image_pixmap.scaled(
                target_w,
                target_h,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
            self._img_label.setPixmap(scaled)
        else:
            w = max(16, int(self._image_pixmap.width() * self._image_zoom))
            h = max(16, int(self._image_pixmap.height() * self._image_zoom))
            scaled = self._image_pixmap.scaled(
                w,
                h,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
            self._img_label.setPixmap(scaled)

    def _image_zoom_fit(self) -> None:
        self._image_fit = True
        self._render_image()

    def _image_zoom_100(self) -> None:
        self._image_fit = False
        self._image_zoom = 1.0
        self._render_image()

    def _image_zoom_step(self, factor: float) -> None:
        self._image_fit = False
        self._image_zoom = max(0.1, min(6.0, self._image_zoom * factor))
        self._render_image()

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        if self._stack.currentIndex() == self.PAGE_IMAGE and self._image_fit:
            self._render_image()

    def eventFilter(self, watched, event) -> bool:
        """Handle Ctrl+MouseWheel zoom inside Image, PDF, and Text preview viewports."""
        if event.type() == QEvent.Type.Wheel and isinstance(event, QWheelEvent):
            if event.modifiers() & Qt.KeyboardModifier.ControlModifier:
                delta = event.angleDelta().y()
                if delta == 0:
                    return True
                factor = 1.15 if delta > 0 else (1.0 / 1.15)
                if watched in (self._img_scroll.viewport(), self._img_label):
                    if self._image_fit and self._image_pixmap is not None:
                        vp = self._img_scroll.viewport().size()
                        fit_ratio = min(
                            max(80, vp.width() - 16) / max(1, self._image_pixmap.width()),
                            max(80, vp.height() - 16) / max(1, self._image_pixmap.height()),
                        )
                        self._image_zoom = max(0.1, min(6.0, fit_ratio))
                    self._image_zoom_step(factor)
                    event.accept()
                    return True
                if watched in (self._pdf_scroll.viewport(), self._pdf_label):
                    self._pdf_zoom_step(factor)
                    event.accept()
                    return True
                if watched is self._text_edit.viewport():
                    if delta > 0:
                        self._text_edit.zoomIn(1)
                    else:
                        self._text_edit.zoomOut(1)
                    event.accept()
                    return True
        return super().eventFilter(watched, event)

    # ------------------------------------------------------------------
    # Text / Code / JSON / CSV Preview (in RAM)
    # ------------------------------------------------------------------
    def _load_text_in_ram(self, raw_bytes: bytes, ext: str) -> None:
        text = decode_text_in_ram(raw_bytes)
        self._raw_text = text
        display_text = text

        self._format_btn.blockSignals(True)
        self._format_btn.setChecked(False)
        self._format_btn.hide()
        self._text_stack.setCurrentIndex(0)

        if ext == ".json":
            try:
                parsed = json.loads(text)
                display_text = json.dumps(parsed, indent=2, ensure_ascii=False)
            except (ValueError, RecursionError):
                pass
        elif ext in (".csv", ".tsv"):
            if self._populate_csv_table(text, delimiter="\t" if ext == ".tsv" else ","):
                self._format_btn.setText(tr("preview.table_view"))
                self._format_btn.show()

        self._format_btn.blockSignals(False)

        line_count = display_text.count("\n") + (1 if display_text else 0)
        self._text_info_lbl.setText(tr("preview.text_info", lines=line_count, chars=len(display_text)))
        self._text_edit.setPlainText(display_text)
        self._stack.setCurrentIndex(self.PAGE_TEXT)

    def _populate_csv_table(self, text: str, delimiter: str = ",") -> bool:
        try:
            reader = csv.reader(io.StringIO(text), delimiter=delimiter)
            rows = []
            for idx, row in enumerate(reader):
                rows.append(row[:_MAX_CSV_COLS])
                if idx >= _MAX_CSV_ROWS:
                    break
        except csv.Error:
            self._csv_table.clear()
            self._csv_table.setRowCount(0)
            self._csv_table.setColumnCount(0)
            return False
        if not rows:
            self._csv_table.clear()
            self._csv_table.setRowCount(0)
            self._csv_table.setColumnCount(0)
            return False
        max_cols = min(_MAX_CSV_COLS, max(len(r) for r in rows))
        header = rows[0] if len(rows) > 1 else [tr("preview.csv_col", index=i + 1) for i in range(max_cols)]
        data_rows = rows[1:] if len(rows) > 1 else rows
        self._csv_table.setColumnCount(max_cols)
        self._csv_table.setHorizontalHeaderLabels(
            [
                header[i][:_MAX_CSV_CELL_CHARS] if i < len(header) else tr("preview.csv_col", index=i + 1)
                for i in range(max_cols)
            ]
        )
        self._csv_table.setRowCount(len(data_rows))
        for r_idx, row in enumerate(data_rows):
            for c_idx in range(min(len(row), max_cols)):
                self._csv_table.setItem(r_idx, c_idx, QTableWidgetItem(row[c_idx][:_MAX_CSV_CELL_CHARS]))
        return True

    def _toggle_word_wrap(self, checked: bool) -> None:
        mode = (
            QPlainTextEdit.LineWrapMode.WidgetWidth
            if checked
            else QPlainTextEdit.LineWrapMode.NoWrap
        )
        self._text_edit.setLineWrapMode(mode)

    def _toggle_structured_view(self, checked: bool) -> None:
        self._text_stack.setCurrentIndex(1 if checked else 0)

    # ------------------------------------------------------------------
    # PDF Preview (in RAM via pypdfium2)
    # ------------------------------------------------------------------
    def _load_pdf_in_ram(self, raw_bytes: bytes) -> None:
        try:
            self._pdf_doc = pdfium.PdfDocument(raw_bytes)
        except Exception as exc:
            self._show_preview_error(tr("preview.pdf_open_err", err=_safe_preview_err(exc)))
            return
        if len(self._pdf_doc) == 0:
            self._show_preview_error(tr("preview.pdf_empty"))
            return
        self._pdf_page_index = 0
        self._pdf_zoom = 1.35
        self._stack.setCurrentIndex(self.PAGE_PDF)
        self._render_pdf_page()

    def _render_pdf_page(self) -> None:
        if self._pdf_doc is None:
            return
        total = len(self._pdf_doc)
        self._pdf_page_index = max(0, min(total - 1, self._pdf_page_index))
        self._pdf_page_lbl.setText(tr("preview.page", current=self._pdf_page_index + 1, total=total))
        self._pdf_prev_btn.setEnabled(self._pdf_page_index > 0)
        self._pdf_next_btn.setEnabled(self._pdf_page_index < total - 1)

        try:
            qimg = render_pdf_page_to_qimage(self._pdf_doc, self._pdf_page_index, scale=self._pdf_zoom)
            self._pdf_label.setPixmap(QPixmap.fromImage(qimg))
        except Exception as exc:
            self._show_preview_error(tr("preview.pdf_render_err", err=_safe_preview_err(exc)))

    def _pdf_step(self, delta: int) -> None:
        if self._pdf_doc is None:
            return
        self._pdf_page_index = max(0, min(len(self._pdf_doc) - 1, self._pdf_page_index + delta))
        self._render_pdf_page()

    def _pdf_zoom_step(self, factor: float) -> None:
        if self._pdf_doc is None:
            return
        self._pdf_zoom = max(0.5, min(3.5, self._pdf_zoom * factor))
        self._render_pdf_page()

    # ------------------------------------------------------------------
    # Video / Audio Preview (100% in RAM via QBuffer + QMediaPlayer)
    # ------------------------------------------------------------------
    def _load_media_in_ram(self, raw_bytes: bytes, filename: str, *, is_audio: bool) -> None:
        self._media_bytearray = QByteArray(raw_bytes)
        self._media_buffer = QBuffer(self._media_bytearray)
        self._media_buffer.open(QIODevice.OpenModeFlag.ReadOnly)

        self._media_visual_stack.setCurrentIndex(1 if is_audio else 0)
        self._audio_title_lbl.setText(filename)
        self._seek_slider.setRange(0, 0)
        self._time_pos_lbl.setText("00:00")
        self._time_dur_lbl.setText("00:00")
        self._play_btn.setText(tr("preview.play"))
        self._media_status_lbl.setText(tr("preview.media_ready"))

        ext_hint = Path(filename).suffix.lower()
        opaque_url = QUrl(f"safebox{ext_hint}" if ext_hint else "safebox.bin")
        self._player.setSourceDevice(self._media_buffer, opaque_url)
        self._stack.setCurrentIndex(self.PAGE_MEDIA)

        if not is_audio and self._video_autoplay:
            self._player.play()

    def _toggle_play_pause(self) -> None:
        if self._player.playbackState() == QMediaPlayer.PlaybackState.PlayingState:
            self._player.pause()
        else:
            self._player.play()

    def _stop_media(self) -> None:
        self._player.stop()

    def _toggle_mute(self, muted: bool) -> None:
        self._audio_output.setMuted(muted)
        if not muted and self._vol_slider.value() == 0:
            self._vol_slider.blockSignals(True)
            self._vol_slider.setValue(60)
            self._vol_slider.blockSignals(False)
            self._audio_output.setVolume(0.6)
        self._mute_btn.setText("🔇" if muted else "🔊")

    def _on_volume_changed(self, value: int) -> None:
        self._audio_output.setVolume(value / 100.0)
        if value > 0 and self._mute_btn.isChecked():
            self._mute_btn.blockSignals(True)
            self._mute_btn.setChecked(False)
            self._mute_btn.blockSignals(False)
            self._audio_output.setMuted(False)
            self._mute_btn.setText("🔊")
        elif value == 0 and not self._mute_btn.isChecked():
            self._mute_btn.blockSignals(True)
            self._mute_btn.setChecked(True)
            self._mute_btn.blockSignals(False)
            self._audio_output.setMuted(True)
            self._mute_btn.setText("🔇")

    def _on_seek_pressed(self) -> None:
        self._is_seeking = True

    def _on_seek_released(self) -> None:
        self._is_seeking = False
        self._player.setPosition(self._seek_slider.value())

    def _on_seek_moved(self, pos: int) -> None:
        self._time_pos_lbl.setText(_format_ms(pos))

    def _on_player_position(self, pos: int) -> None:
        if not self._is_seeking:
            self._seek_slider.setValue(pos)
            self._time_pos_lbl.setText(_format_ms(pos))

    def _on_player_duration(self, duration: int) -> None:
        self._seek_slider.setRange(0, max(0, duration))
        self._time_dur_lbl.setText(_format_ms(duration))

    def _on_player_state(self, state: QMediaPlayer.PlaybackState) -> None:
        if state == QMediaPlayer.PlaybackState.PlayingState:
            self._play_btn.setText(tr("preview.pause"))
            self._media_status_lbl.setText(tr("preview.media_playing"))
        elif state == QMediaPlayer.PlaybackState.PausedState:
            self._play_btn.setText(tr("preview.resume"))
            self._media_status_lbl.setText(tr("preview.media_paused"))
        else:
            self._play_btn.setText(tr("preview.play"))

    def _on_player_error(self, _error, error_string: str) -> None:
        if error_string:
            self._media_status_lbl.setText(tr("preview.media_error_generic"))

    # ------------------------------------------------------------------
    # Cleanup & Helpers
    # ------------------------------------------------------------------
    def _on_export_clicked(self) -> None:
        if self._current_entry is not None and self._export_callback is not None:
            self._export_callback(self._current_entry.entry_id)

    def _show_preview_error(self, message: str) -> None:
        self._empty_icon.setPixmap(render_svg_pixmap("file_generic", 56, 56))
        self._empty_text.setText(message)
        self._empty_export_btn.show()
        self._stack.setCurrentIndex(self.PAGE_EMPTY)

    def _release_resources(self) -> None:
        try:
            self._player.stop()
        except Exception:
            pass
        if self._media_buffer is not None:
            try:
                self._media_buffer.close()
            except Exception:
                pass
        try:
            self._player.setSource(QUrl())
        except Exception:
            pass
        self._media_buffer = None
        if self._media_bytearray is not None:
            self._media_bytearray.fill(0)
            self._media_bytearray.clear()
            self._media_bytearray = None

        if self._gif_movie is not None:
            self._gif_movie.stop()
            self._img_label.setMovie(None)
            self._gif_movie = None
        if self._gif_buffer is not None:
            try:
                self._gif_buffer.close()
            except Exception:
                pass
            self._gif_buffer = None
        if self._gif_bytearray is not None:
            self._gif_bytearray.fill(0)
            self._gif_bytearray.clear()
            self._gif_bytearray = None

        self._image_pixmap = None
        self._img_label.clear()

        self._raw_text = ""
        self._text_edit.clear()
        self._csv_table.clear()
        self._csv_table.setRowCount(0)
        self._csv_table.setColumnCount(0)

        if self._pdf_doc is not None:
            try:
                self._pdf_doc.close()
            except Exception:
                pass
            self._pdf_doc = None
        self._pdf_label.clear()
        QPixmapCache.clear()
