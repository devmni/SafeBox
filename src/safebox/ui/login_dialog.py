"""Localized multi-vault login, auto-discovery selector, and vault creation dialogs."""

from __future__ import annotations

import ctypes
import sys
from pathlib import Path

from PySide6.QtCore import QEvent, QObject, QPointF, QRect, QSize, Qt, QThread, QTimer, Signal
from PySide6.QtGui import QAction, QColor, QMouseEvent, QPainter, QPolygonF
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressDialog,
    QPushButton,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QVBoxLayout,
    QWidget,
)

from safebox.constants import (
    APP_DISPLAY_NAME,
    KDF_ARGON2ID,
    KDF_PBKDF2,
    MIN_PASSWORD_LENGTH,
    MIN_PASSWORD_UNIQUE_CHARS,
)
from safebox.crypto import CryptoError, InvalidPasswordError, KDFParams, OperationCancelledError
from safebox.i18n import ask_yes_no, get_language, get_supported_languages, set_language, tr
from safebox.ui.icons import get_app_icon, get_icon, render_svg_pixmap
from safebox.ui.progress import OperationProgressDialog, ProgressEtaTracker
from safebox.vault import (
    AppSettings,
    VaultError,
    VaultInfo,
    VaultManager,
    VaultRegistry,
    discover_vaults,
    get_default_new_vault_path,
    is_valid_vault_dir,
)

_CAN_REMOVE_ROLE = Qt.ItemDataRole.UserRole + 10
_TRASH_AREA_WIDTH = 30


def _is_caps_lock_on() -> bool:
    """Return True if Caps Lock is currently toggled ON (Windows API, safe fallback)."""
    if sys.platform == "win32":
        try:
            return bool(ctypes.windll.user32.GetKeyState(0x14) & 1)
        except Exception:
            return False
    return False


class _CapsLockWatcher(QObject):
    """Shows a trailing Caps Lock warning icon inside a password QLineEdit."""

    def __init__(self, line_edit: QLineEdit) -> None:
        super().__init__(line_edit)
        self._edit = line_edit
        self._action = QAction(get_icon("caps_lock", 18), "", line_edit)
        self._action.setToolTip(tr("login.caps_lock_tip"))
        self._action.setVisible(False)
        self._edit.addAction(self._action, QLineEdit.ActionPosition.TrailingPosition)
        self._edit.installEventFilter(self)
        app = QApplication.instance()
        if app is not None:
            app.installEventFilter(self)
        self.update_state()

    def retranslate(self) -> None:
        self._action.setToolTip(tr("login.caps_lock_tip"))

    def update_state(self) -> None:
        self._action.setVisible(_is_caps_lock_on())

    def eventFilter(self, watched, event) -> bool:
        etype = event.type()
        if watched is self._edit and etype in (
            QEvent.Type.FocusIn,
            QEvent.Type.KeyPress,
            QEvent.Type.KeyRelease,
            QEvent.Type.Show,
        ):
            self.update_state()
        elif etype in (QEvent.Type.KeyPress, QEvent.Type.KeyRelease, QEvent.Type.WindowActivate):
            if self._edit.hasFocus() or self._edit.isVisible():
                self.update_state()
        return super().eventFilter(watched, event)


class _VaultComboDelegate(QStyledItemDelegate):
    """Draws a trailing trash icon on history-registered vault entries inside the dropdown."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._trash_icon = get_icon("delete", 16)

    @staticmethod
    def trash_rect(item_rect: QRect) -> QRect:
        return QRect(
            item_rect.right() - _TRASH_AREA_WIDTH + 2,
            item_rect.top(),
            _TRASH_AREA_WIDTH - 2,
            item_rect.height(),
        )

    def sizeHint(self, option: QStyleOptionViewItem, index) -> QSize:
        sz = super().sizeHint(option, index)
        return QSize(sz.width() + _TRASH_AREA_WIDTH, max(sz.height(), 28))

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index) -> None:
        opt = QStyleOptionViewItem(option)
        self.initStyleOption(opt, index)
        can_remove = bool(index.data(_CAN_REMOVE_ROLE))
        if can_remove:
            # Leave room on the right for the trash button so text never overlaps it
            opt.rect = opt.rect.adjusted(0, 0, -_TRASH_AREA_WIDTH, 0)
        style = opt.widget.style() if opt.widget else QApplication.style()
        style.drawControl(QStyle.ControlElement.CE_ItemViewItem, opt, painter, opt.widget)

        if can_remove:
            t_rect = self.trash_rect(option.rect)
            if option.state & QStyle.StateFlag.State_MouseOver:
                painter.save()
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(QColor(199, 59, 59, 28))
                painter.drawRoundedRect(t_rect.adjusted(3, 3, -3, -3), 3, 3)
                painter.restore()
            icon_sz = 16
            ix = t_rect.left() + (t_rect.width() - icon_sz) // 2
            iy = t_rect.top() + (t_rect.height() - icon_sz) // 2
            self._trash_icon.paint(painter, QRect(ix, iy, icon_sz, icon_sz))


class _VaultPopupClickFilter(QObject):
    """Intercepts clicks on the trash icon inside the vault selector dropdown."""

    remove_requested = Signal(int)

    def __init__(self, combo: QComboBox) -> None:
        super().__init__(combo)
        self._combo = combo
        self._pressed_row: int = -1

    def eventFilter(self, watched, event) -> bool:
        etype = event.type()
        if etype in (QEvent.Type.MouseButtonPress, QEvent.Type.MouseButtonRelease):
            if isinstance(event, QMouseEvent) and event.button() == Qt.MouseButton.LeftButton:
                view = self._combo.view()
                pos = event.position().toPoint()
                idx = view.indexAt(pos)
                if idx.isValid() and bool(idx.data(_CAN_REMOVE_ROLE)):
                    rect = view.visualRect(idx)
                    if _VaultComboDelegate.trash_rect(rect).contains(pos):
                        if etype == QEvent.Type.MouseButtonPress:
                            self._pressed_row = idx.row()
                            return True
                        if etype == QEvent.Type.MouseButtonRelease and self._pressed_row == idx.row():
                            self._pressed_row = -1
                            row = idx.row()
                            self._combo.hidePopup()
                            QTimer.singleShot(0, lambda r=row: self.remove_requested.emit(r))
                            return True
                if etype == QEvent.Type.MouseButtonRelease:
                    self._pressed_row = -1
        return super().eventFilter(watched, event)


def _format_dialog_error(exc: Exception) -> str:
    if isinstance(exc, (VaultError, CryptoError)):
        return str(exc)
    if isinstance(exc, PermissionError):
        return tr("err.permission_denied")
    if isinstance(exc, FileNotFoundError):
        return tr("err.file_not_found")
    return tr("err.unexpected", kind=type(exc).__name__)


def _show_plain_message(
    parent: QWidget | None,
    icon: QMessageBox.Icon,
    title: str,
    text: str,
) -> None:
    """Display a QMessageBox strictly in PlainText mode to prevent Qt Rich-Text/HTML injection."""
    box = QMessageBox(parent)
    box.setIcon(icon)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setWindowTitle(title)
    box.setText(text)
    msg_lbl = box.findChild(QLabel, "qt_msgbox_label")
    if msg_lbl is not None:
        msg_lbl.setWordWrap(True)
    box.exec()


def _password_strength_score(text: str) -> int:
    score = 0
    if len(text) >= MIN_PASSWORD_LENGTH:
        score += 1
    if len(text) >= 16:
        score += 1
    if any(c.islower() for c in text) and any(c.isupper() for c in text):
        score += 1
    if any(c.isdigit() for c in text):
        score += 1
    if any(not c.isalnum() for c in text):
        score += 1
    return score


class _BrandHeader(QFrame):
    """Dark slate header with angled silver brand ribbon."""

    def __init__(self, subtitle: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("HeaderBanner")
        self.setFixedHeight(58)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(16, 8, 16, 8)
        layout.setSpacing(12)

        icon_lbl = QLabel()
        icon_lbl.setPixmap(render_svg_pixmap("padlock_gold", 36, 36))
        layout.addWidget(icon_lbl)

        title_box = QVBoxLayout()
        title_box.setSpacing(1)
        t1 = QLabel(APP_DISPLAY_NAME)
        t1.setTextFormat(Qt.TextFormat.PlainText)
        t1.setStyleSheet("color: #FFFFFF; font-size: 14pt; font-weight: 700; background: transparent;")
        title_box.addWidget(t1)
        if subtitle:
            t2 = QLabel(subtitle)
            t2.setTextFormat(Qt.TextFormat.PlainText)
            t2.setStyleSheet("color: #CFD9E3; font-size: 8.5pt; background: transparent;")
            title_box.addWidget(t2)
        layout.addLayout(title_box)
        layout.addStretch()

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        w = self.width()
        h = self.height()
        poly = QPolygonF([
            QPointF(w - 155, 0),
            QPointF(w, 0),
            QPointF(w, h),
            QPointF(w - 135, h),
        ])
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(210, 218, 226, 55))
        painter.drawPolygon(poly)
        painter.end()


class CreateVaultDialog(QDialog):
    """Dialog to initialize a new AES-256-XTS encrypted vault folder."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("create.title"))
        self.setWindowIcon(get_app_icon())
        self.setMinimumWidth(580)
        self.created_vault: VaultManager | None = None

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        root_layout.addWidget(_BrandHeader(tr("create.subtitle")))

        body = QWidget()
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(22, 18, 22, 18)
        body_layout.setSpacing(12)

        form = QFormLayout()
        form.setSpacing(12)

        default_path = get_default_new_vault_path()
        self._path_manually_edited = False
        self._name_edit = QLineEdit(default_path.name)
        self._name_edit.setPlaceholderText(tr("create.name_placeholder"))
        self._name_edit.textChanged.connect(self._sync_default_path_name)
        form.addRow(tr("create.name"), self._name_edit)

        path_row = QHBoxLayout()
        self._path_edit = QLineEdit(str(default_path))
        self._path_edit.textEdited.connect(lambda _t: setattr(self, "_path_manually_edited", True))
        browse_btn = QPushButton(tr("common.browse"))
        browse_btn.setObjectName("SecondaryButton")
        browse_btn.setAutoDefault(False)
        browse_btn.clicked.connect(self._browse_folder)
        path_row.addWidget(self._path_edit, 1)
        path_row.addWidget(browse_btn)
        form.addRow(tr("create.path"), path_row)

        self._kdf_combo = QComboBox()
        self._kdf_combo.addItem(tr("create.kdf_argon2"), KDF_ARGON2ID)
        self._kdf_combo.addItem(tr("create.kdf_pbkdf2"), KDF_PBKDF2)
        form.addRow(tr("create.kdf"), self._kdf_combo)

        self._pw_edit = QLineEdit()
        self._pw_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._pw_edit.setPlaceholderText(tr("create.password_placeholder"))
        self._pw_edit.textChanged.connect(self._update_strength)
        self._caps_pw = _CapsLockWatcher(self._pw_edit)
        form.addRow(tr("create.password"), self._pw_edit)

        self._pw_confirm = QLineEdit()
        self._pw_confirm.setEchoMode(QLineEdit.EchoMode.Password)
        self._pw_confirm.setPlaceholderText(tr("create.password_confirm_placeholder"))
        self._caps_confirm = _CapsLockWatcher(self._pw_confirm)
        form.addRow(tr("create.password_confirm"), self._pw_confirm)

        self._show_pw_cb = QCheckBox(tr("login.show_password"))
        self._show_pw_cb.toggled.connect(self._toggle_pw_visibility)
        form.addRow("", self._show_pw_cb)

        self._strength_lbl = QLabel(tr("create.strength_none"))
        self._strength_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._strength_lbl.setObjectName("PreviewMeta")
        form.addRow("", self._strength_lbl)

        body_layout.addLayout(form)

        hint = QLabel(tr("create.hint"))
        hint.setTextFormat(Qt.TextFormat.PlainText)
        hint.setWordWrap(True)
        hint.setObjectName("PreviewMeta")
        body_layout.addWidget(hint)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)
        btn_row.addStretch()
        create_btn = QPushButton(tr("create.submit"))
        create_btn.setObjectName("PrimaryButton")
        create_btn.setDefault(True)
        create_btn.clicked.connect(self._create)
        cancel_btn = QPushButton(tr("common.cancel"))
        cancel_btn.setObjectName("SecondaryButton")
        cancel_btn.setAutoDefault(False)
        cancel_btn.clicked.connect(self.reject)
        btn_row.addWidget(create_btn)
        btn_row.addWidget(cancel_btn)
        body_layout.addLayout(btn_row)

        root_layout.addWidget(body)

    def _clear_password_fields(self) -> None:
        self._pw_edit.clear()
        self._pw_confirm.clear()

    def done(self, result: int) -> None:
        self._clear_password_fields()
        super().done(result)

    def _sync_default_path_name(self, new_name: str) -> None:
        if self._path_manually_edited:
            return
        clean = "".join(ch for ch in new_name.strip() if ch not in '/\\:\x00<>"|?*').strip() or "MyVault"
        current_text = self._path_edit.text().strip()
        parent = Path(current_text).parent if current_text else get_default_new_vault_path().parent
        self._path_edit.setText(str(parent / clean))

    def _browse_folder(self) -> None:
        base = QFileDialog.getExistingDirectory(
            self,
            tr("create.browse_title"),
            str(Path(self._path_edit.text()).parent),
        )
        if base:
            raw_name = self._name_edit.text().strip()
            clean = "".join(ch for ch in raw_name if ch not in '/\\:\x00<>"|?*').strip().rstrip(". ")
            if not clean or clean in {".", ".."}:
                clean = "MyVault"
            self._path_edit.setText(str(Path(base) / clean))
            self._path_manually_edited = False

    def _toggle_pw_visibility(self, checked: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        self._pw_edit.setEchoMode(mode)
        self._pw_confirm.setEchoMode(mode)

    def _update_strength(self, text: str) -> None:
        if not text:
            self._strength_lbl.setText(tr("create.strength_none"))
            self._strength_lbl.setStyleSheet("")
            return
        score = _password_strength_score(text)
        if len(text) < MIN_PASSWORD_LENGTH or score <= 2:
            self._strength_lbl.setText(tr("create.strength_weak"))
            self._strength_lbl.setStyleSheet("color: #C0392B; font-weight: 600; font-size: 8.5pt;")
        elif score <= 3:
            self._strength_lbl.setText(tr("create.strength_medium"))
            self._strength_lbl.setStyleSheet("color: #C77C11; font-weight: 600; font-size: 8.5pt;")
        else:
            self._strength_lbl.setText(tr("create.strength_strong"))
            self._strength_lbl.setStyleSheet("color: #1E7E46; font-weight: 600; font-size: 8.5pt;")

    def _create(self) -> None:
        name = self._name_edit.text().strip()
        raw_path = self._path_edit.text().strip()
        pw = self._pw_edit.text()
        pw2 = self._pw_confirm.text()

        if not raw_path:
            _show_plain_message(self, QMessageBox.Icon.Warning, tr("create.err_no_path_title"), tr("create.err_no_path"))
            return
        if not pw:
            _show_plain_message(self, QMessageBox.Icon.Warning, tr("create.err_no_pw_title"), tr("create.err_no_pw"))
            return
        if len(pw) < MIN_PASSWORD_LENGTH or len(set(pw)) < MIN_PASSWORD_UNIQUE_CHARS:
            _show_plain_message(
                self,
                QMessageBox.Icon.Warning,
                tr("create.err_weak_pw_title"),
                tr("create.err_weak_pw", min_len=MIN_PASSWORD_LENGTH, min_unique=MIN_PASSWORD_UNIQUE_CHARS),
            )
            return
        if pw != pw2:
            _show_plain_message(self, QMessageBox.Icon.Warning, tr("create.err_mismatch_title"), tr("create.err_mismatch"))
            return

        target_path = Path(raw_path)
        kdf_algo = str(self._kdf_combo.currentData())
        kdf_params = KDFParams(algorithm=kdf_algo)

        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            vault = VaultManager.create_vault(
                target_path,
                pw,
                name=name or target_path.name,
                kdf_params=kdf_params,
            )
        except (VaultError, CryptoError, OSError) as exc:
            QApplication.restoreOverrideCursor()
            _show_plain_message(
                self, QMessageBox.Icon.Critical, tr("create.err_create_title"), _format_dialog_error(exc)
            )
            return
        QApplication.restoreOverrideCursor()

        self._clear_password_fields()
        self.created_vault = vault
        self.accept()


class _ChangePasswordWorker(QThread):
    """Background worker for password changes with master-key rotation, ETA, and safe rollback."""

    progress_changed = Signal(str, int, int)
    finished_result = Signal(bool, bool, object)  # (ok, cancelled, error_or_None)

    def __init__(
        self,
        vault: VaultManager,
        old_pw: str,
        new_pw: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._vault = vault
        self._old_pw = old_pw
        self._new_pw = new_pw
        self._cancelled = False

    def cancel(self) -> None:
        self._cancelled = True

    def run(self) -> None:
        tracker = ProgressEtaTracker()
        current_name = [""]
        last_bytes = [0]
        try:
            stats = self._vault.get_subtree_stats("root")
            tracker.set_totals(stats.file_count, stats.total_bytes)

            def _on_file(fname: str, done_files: int, total_files: int) -> None:
                current_name[0] = fname
                if tracker.should_emit(force=(done_files == total_files)):
                    headline = tr("dlg.rotate_item", name=fname)
                    self.progress_changed.emit(
                        tracker.format_label(
                            headline, done_files, max(1, total_files), last_bytes[0], max(1, stats.total_bytes)
                        ),
                        done_files,
                        max(1, total_files),
                    )

            def _on_progress(done_files: int, total_files: int, done_bytes: int, total_bytes: int) -> None:
                last_bytes[0] = done_bytes
                tracker.set_totals(total_files, total_bytes)
                is_done = done_files >= total_files and done_bytes >= total_bytes
                if tracker.should_emit(force=is_done):
                    headline = tr("dlg.rotate_item", name=current_name[0] or "...")
                    if total_bytes > 0:
                        pct_max = 1000
                        pct_val = int(round((done_bytes / total_bytes) * pct_max))
                    else:
                        pct_max = max(1, total_files)
                        pct_val = done_files
                    self.progress_changed.emit(
                        tracker.format_label(headline, done_files, total_files, done_bytes, total_bytes),
                        min(pct_val, pct_max),
                        pct_max,
                    )

            self._vault.change_password(
                self._old_pw,
                self._new_pw,
                rotate_master_key=True,
                progress_cb=_on_progress,
                file_cb=_on_file,
                cancel_check=lambda: self._cancelled,
            )
            self.finished_result.emit(True, False, None)
        except OperationCancelledError:
            self.finished_result.emit(False, True, None)
        except Exception as exc:
            self.finished_result.emit(False, False, exc)
        finally:
            self._old_pw = ""
            self._new_pw = ""


class ChangePasswordDialog(QDialog):
    """Dialog to change the password (and optionally rotate the master key) of the unlocked vault."""

    busy_changed = Signal(bool)

    def __init__(self, vault: VaultManager, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("changepw.title"))
        self.setWindowIcon(get_app_icon())
        self.setMinimumWidth(520)
        self._vault = vault
        self._failed_attempts: int = 0
        self._rotate_worker: _ChangePasswordWorker | None = None
        self._rate_limit_timer = QTimer(self)
        self._rate_limit_timer.setSingleShot(True)
        self._rate_limit_timer.timeout.connect(self._on_rate_limit_expired)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 18, 22, 18)
        layout.setSpacing(12)

        info = QLabel(tr("changepw.info", name=vault.name))
        info.setTextFormat(Qt.TextFormat.PlainText)
        info.setWordWrap(True)
        layout.addWidget(info)

        form = QFormLayout()
        form.setSpacing(12)
        self._old_pw = QLineEdit()
        self._old_pw.setEchoMode(QLineEdit.EchoMode.Password)
        self._caps_old = _CapsLockWatcher(self._old_pw)
        self._new_pw = QLineEdit()
        self._new_pw.setEchoMode(QLineEdit.EchoMode.Password)
        self._new_pw.setPlaceholderText(tr("create.password_placeholder"))
        self._new_pw.textChanged.connect(self._update_strength)
        self._caps_new = _CapsLockWatcher(self._new_pw)
        self._confirm_pw = QLineEdit()
        self._confirm_pw.setEchoMode(QLineEdit.EchoMode.Password)
        self._caps_confirm = _CapsLockWatcher(self._confirm_pw)

        form.addRow(tr("changepw.old"), self._old_pw)
        form.addRow(tr("changepw.new"), self._new_pw)
        form.addRow(tr("changepw.confirm"), self._confirm_pw)

        self._strength_lbl = QLabel(tr("create.strength_none"))
        self._strength_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._strength_lbl.setObjectName("PreviewMeta")
        form.addRow("", self._strength_lbl)

        self._rotate_cb = QCheckBox(tr("changepw.rotate_key"))
        self._rotate_cb.setToolTip(tr("changepw.rotate_hint"))
        form.addRow("", self._rotate_cb)

        layout.addLayout(form)

        self._rate_lbl = QLabel("")
        self._rate_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._rate_lbl.setStyleSheet("color: #C0392B; font-weight: 600;")
        self._rate_lbl.setWordWrap(True)
        self._rate_lbl.hide()
        layout.addWidget(self._rate_lbl)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)
        btn_row.addStretch()
        self._ok_btn = QPushButton(tr("changepw.submit"))
        self._ok_btn.setObjectName("PrimaryButton")
        self._ok_btn.setDefault(True)
        self._ok_btn.clicked.connect(self._apply)
        cancel_btn = QPushButton(tr("common.cancel"))
        cancel_btn.setObjectName("SecondaryButton")
        cancel_btn.setAutoDefault(False)
        cancel_btn.clicked.connect(self.reject)
        btn_row.addWidget(self._ok_btn)
        btn_row.addWidget(cancel_btn)
        layout.addLayout(btn_row)

    def _clear_password_fields(self) -> None:
        self._old_pw.clear()
        self._new_pw.clear()
        self._confirm_pw.clear()

    def done(self, result: int) -> None:
        self._rate_limit_timer.stop()
        if self._rotate_worker is not None and self._rotate_worker.isRunning():
            self._rotate_worker.cancel()
            self._rotate_worker.wait(5000)
            self.busy_changed.emit(False)
        self._clear_password_fields()
        super().done(result)

    def _on_rate_limit_expired(self) -> None:
        self._ok_btn.setEnabled(True)
        self._old_pw.setEnabled(True)
        self._rate_lbl.hide()
        self._old_pw.setFocus()

    def _apply_failed_attempt_backoff(self) -> None:
        self._failed_attempts += 1
        if self._failed_attempts >= 3:
            delay_sec = min(30, 2 ** (self._failed_attempts - 3))
            self._ok_btn.setEnabled(False)
            self._old_pw.setEnabled(False)
            self._rate_lbl.setText(tr("login.err_rate_limited", seconds=delay_sec))
            self._rate_lbl.show()
            self._rate_limit_timer.start(delay_sec * 1000)

    def _update_strength(self, text: str) -> None:
        if not text:
            self._strength_lbl.setText(tr("create.strength_none"))
            self._strength_lbl.setStyleSheet("")
            return
        score = _password_strength_score(text)
        if len(text) < MIN_PASSWORD_LENGTH or score <= 2:
            self._strength_lbl.setText(tr("create.strength_weak"))
            self._strength_lbl.setStyleSheet("color: #C0392B; font-weight: 600; font-size: 8.5pt;")
        elif score <= 3:
            self._strength_lbl.setText(tr("create.strength_medium"))
            self._strength_lbl.setStyleSheet("color: #C77C11; font-weight: 600; font-size: 8.5pt;")
        else:
            self._strength_lbl.setText(tr("create.strength_strong"))
            self._strength_lbl.setStyleSheet("color: #1E7E46; font-weight: 600; font-size: 8.5pt;")

    def _apply(self) -> None:
        if self._rate_limit_timer.isActive():
            return
        old_pw = self._old_pw.text()
        new_pw = self._new_pw.text()
        confirm = self._confirm_pw.text()

        if not old_pw or not new_pw:
            _show_plain_message(self, QMessageBox.Icon.Warning, tr("changepw.err_missing_title"), tr("changepw.err_missing"))
            return
        if len(new_pw) < MIN_PASSWORD_LENGTH or len(set(new_pw)) < MIN_PASSWORD_UNIQUE_CHARS:
            _show_plain_message(
                self,
                QMessageBox.Icon.Warning,
                tr("create.err_weak_pw_title"),
                tr("create.err_weak_pw", min_len=MIN_PASSWORD_LENGTH, min_unique=MIN_PASSWORD_UNIQUE_CHARS),
            )
            return
        if new_pw != confirm:
            _show_plain_message(self, QMessageBox.Icon.Warning, tr("create.err_mismatch_title"), tr("changepw.err_mismatch"))
            return

        if self._rotate_worker is not None and self._rotate_worker.isRunning():
            return
        rotate = self._rotate_cb.isChecked()
        if rotate:
            progress = OperationProgressDialog(
                tr("dlg.rotate_title"),
                tr("dlg.rotate_init"),
                1000,
                self,
                kind="rotate",
            )
            progress.show()

            self._ok_btn.setEnabled(False)
            self.busy_changed.emit(True)
            worker = _ChangePasswordWorker(self._vault, old_pw, new_pw, self)
            self._rotate_worker = worker

            def _on_progress(text: str, cur: int, maximum: int) -> None:
                progress.setMaximum(max(1, maximum))
                progress.setValue(min(cur, max(1, maximum)))
                progress.setLabelText(text)

            def _on_finished(ok: bool, cancelled: bool, exc: object) -> None:
                progress.close()
                progress.deleteLater()
                self._rotate_worker = None
                worker.deleteLater()
                self._ok_btn.setEnabled(True)
                self.busy_changed.emit(False)
                if cancelled:
                    _show_plain_message(
                        self, QMessageBox.Icon.Information, tr("dlg.rotate_title"), tr("dlg.rotate_cancelled")
                    )
                    return
                if not ok and exc is not None:
                    if isinstance(exc, InvalidPasswordError):
                        self._old_pw.clear()
                        self._apply_failed_attempt_backoff()
                        _show_plain_message(self, QMessageBox.Icon.Critical, tr("common.error"), str(exc))
                    elif isinstance(exc, Exception):
                        _show_plain_message(
                            self, QMessageBox.Icon.Critical, tr("common.error"), _format_dialog_error(exc)
                        )
                    return
                self._failed_attempts = 0
                self._clear_password_fields()
                _show_plain_message(self, QMessageBox.Icon.Information, tr("common.success"), tr("changepw.success"))
                self.accept()

            progress.canceled.connect(worker.cancel)
            worker.progress_changed.connect(_on_progress)
            worker.finished_result.connect(_on_finished)
            worker.start()
            return

        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            self._vault.change_password(old_pw, new_pw, rotate_master_key=False)
        except InvalidPasswordError as exc:
            QApplication.restoreOverrideCursor()
            self._old_pw.clear()
            self._apply_failed_attempt_backoff()
            _show_plain_message(self, QMessageBox.Icon.Critical, tr("common.error"), str(exc))
            return
        except (VaultError, CryptoError, OSError) as exc:
            QApplication.restoreOverrideCursor()
            _show_plain_message(self, QMessageBox.Icon.Critical, tr("common.error"), _format_dialog_error(exc))
            return
        QApplication.restoreOverrideCursor()

        self._failed_attempts = 0
        self._clear_password_fields()
        _show_plain_message(self, QMessageBox.Icon.Information, tr("common.success"), tr("changepw.success"))
        self.accept()


class LoginDialog(QDialog):
    """Startup & vault-switcher dialog with Win2003-inspired button layout, dynamic i18n, and rate-limiting."""

    def __init__(
        self,
        registry: VaultRegistry | None = None,
        settings: AppSettings | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("login.title"))
        self.setWindowIcon(get_app_icon())
        self.setMinimumWidth(600)

        self._registry = registry or VaultRegistry()
        self._settings = settings
        self._discovered: list[VaultInfo] = []
        self._registered_keys: set[str] = set()
        self.unlocked_vault: VaultManager | None = None
        self._failed_attempts: int = 0
        self._unlocking: bool = False
        self._rate_limit_remaining: int = 0

        self._rate_limit_timer = QTimer(self)
        self._rate_limit_timer.setSingleShot(True)
        self._rate_limit_timer.timeout.connect(self._on_rate_limit_expired)

        self._countdown_timer = QTimer(self)
        self._countdown_timer.setInterval(1000)
        self._countdown_timer.timeout.connect(self._on_rate_limit_tick)

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        root_layout.addWidget(_BrandHeader())

        body = QWidget()
        body_layout = QVBoxLayout(body)
        body_layout.setContentsMargins(22, 18, 22, 18)
        body_layout.setSpacing(12)

        self._discovery_banner = QLabel()
        self._discovery_banner.setTextFormat(Qt.TextFormat.PlainText)
        self._discovery_banner.setWordWrap(True)
        self._discovery_banner.hide()
        body_layout.addWidget(self._discovery_banner)

        form = QFormLayout()
        form.setSpacing(12)

        vault_row = QHBoxLayout()
        vault_row.setSpacing(8)
        self._vault_combo = QComboBox()
        self._vault_combo.setMinimumWidth(300)
        self._vault_combo.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self._vault_combo.setMinimumContentsLength(26)
        self._vault_combo.setItemDelegate(_VaultComboDelegate(self._vault_combo))
        self._vault_combo.view().setMouseTracking(True)
        self._vault_popup_filter = _VaultPopupClickFilter(self._vault_combo)
        self._vault_popup_filter.remove_requested.connect(self._remove_vault_entry_at)
        self._vault_combo.view().viewport().installEventFilter(self._vault_popup_filter)
        self._vault_combo.currentIndexChanged.connect(self._on_vault_changed)

        self._browse_btn = QPushButton(tr("login.open_folder"))
        self._browse_btn.setObjectName("SecondaryButton")
        self._browse_btn.setAutoDefault(False)
        self._browse_btn.setMinimumWidth(124)
        self._browse_btn.clicked.connect(self._browse_existing_vault)

        vault_row.addWidget(self._vault_combo, 1)
        vault_row.addWidget(self._browse_btn)
        self._lbl_select_vault = QLabel(tr("login.select_vault"))
        self._lbl_select_vault.setTextFormat(Qt.TextFormat.PlainText)
        form.addRow(self._lbl_select_vault, vault_row)

        self._vault_meta_lbl = QLabel("")
        self._vault_meta_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._vault_meta_lbl.setObjectName("PreviewMeta")
        self._vault_meta_lbl.setWordWrap(True)
        self._lbl_location = QLabel(tr("login.location"))
        self._lbl_location.setTextFormat(Qt.TextFormat.PlainText)
        form.addRow(self._lbl_location, self._vault_meta_lbl)

        self._pw_edit = QLineEdit()
        self._pw_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self._pw_edit.setPlaceholderText(tr("login.password_placeholder"))
        self._caps_watcher = _CapsLockWatcher(self._pw_edit)
        self._lbl_password = QLabel(tr("login.password"))
        self._lbl_password.setTextFormat(Qt.TextFormat.PlainText)
        form.addRow(self._lbl_password, self._pw_edit)

        self._show_pw_cb = QCheckBox(tr("login.show_password"))
        self._show_pw_cb.toggled.connect(
            lambda checked: self._pw_edit.setEchoMode(
                QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
            )
        )
        form.addRow("", self._show_pw_cb)

        body_layout.addLayout(form)

        # Bottom bar: compact language code on left | Unlock | New | Exit on right
        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)

        self._lang_combo = QComboBox()
        self._lang_combo.setMinimumWidth(78)
        self._lang_combo.setMaximumWidth(104)
        self._lang_combo.setToolTip(tr("login.language").rstrip(":"))
        self._populate_language_combo()
        self._lang_combo.currentIndexChanged.connect(self._on_language_changed)
        btn_row.addWidget(self._lang_combo)

        btn_row.addStretch()

        self._unlock_btn = QPushButton(tr("login.unlock"))
        self._unlock_btn.setObjectName("PrimaryButton")
        self._unlock_btn.setDefault(True)
        self._unlock_btn.setAutoDefault(True)
        self._unlock_btn.clicked.connect(self._unlock_selected)

        self._new_vault_btn = QPushButton(tr("login.new_vault"))
        self._new_vault_btn.setObjectName("SecondaryButton")
        self._new_vault_btn.setAutoDefault(False)
        self._new_vault_btn.setIcon(get_icon("new_folder", 18))
        self._new_vault_btn.clicked.connect(self._create_new_vault)

        self._cancel_btn = QPushButton(tr("login.exit"))
        self._cancel_btn.setObjectName("SecondaryButton")
        self._cancel_btn.setAutoDefault(False)
        self._cancel_btn.clicked.connect(self.reject)

        btn_row.addWidget(self._unlock_btn)
        btn_row.addWidget(self._new_vault_btn)
        btn_row.addWidget(self._cancel_btn)
        body_layout.addLayout(btn_row)

        root_layout.addWidget(body)

        self._refresh_discovered_vaults()

    def _populate_language_combo(self) -> None:
        cur_lang = get_language()
        self._lang_combo.blockSignals(True)
        self._lang_combo.clear()
        for code, display_name in get_supported_languages().items():
            idx = self._lang_combo.count()
            self._lang_combo.addItem(code.upper(), code)
            self._lang_combo.setItemData(idx, display_name, Qt.ItemDataRole.ToolTipRole)
        lang_idx = self._lang_combo.findData(cur_lang)
        if lang_idx >= 0:
            self._lang_combo.setCurrentIndex(lang_idx)
        self._lang_combo.blockSignals(False)

    def _on_language_changed(self, index: int) -> None:
        code = str(self._lang_combo.itemData(index) or "en")
        actual = set_language(code)
        if self._settings is not None:
            self._settings.set("language", actual)
        self._retranslate_ui()

    def _retranslate_ui(self) -> None:
        self.setWindowTitle(tr("login.title"))
        self._lang_combo.setToolTip(tr("login.language").rstrip(":"))
        self._lbl_select_vault.setText(tr("login.select_vault"))
        self._browse_btn.setText(tr("login.open_folder"))
        self._lbl_location.setText(tr("login.location"))
        self._lbl_password.setText(tr("login.password"))
        self._pw_edit.setPlaceholderText(tr("login.password_placeholder"))
        self._show_pw_cb.setText(tr("login.show_password"))
        self._caps_watcher.retranslate()
        self._new_vault_btn.setText(tr("login.new_vault"))
        self._cancel_btn.setText(tr("login.exit"))
        self._update_unlock_btn_label()
        current_info: VaultInfo | None = self._vault_combo.currentData()
        self._refresh_discovered_vaults(
            select_path=current_info.path if current_info is not None else None
        )

    def _update_unlock_btn_label(self) -> None:
        if self._rate_limit_remaining > 0:
            self._unlock_btn.setText(tr("login.unlock_rate_limited", seconds=self._rate_limit_remaining))
        else:
            self._unlock_btn.setText(tr("login.unlock"))

    def done(self, result: int) -> None:
        self._rate_limit_timer.stop()
        self._countdown_timer.stop()
        self._pw_edit.clear()
        super().done(result)

    def _on_rate_limit_tick(self) -> None:
        if self._rate_limit_remaining > 1:
            self._rate_limit_remaining -= 1
            self._update_unlock_btn_label()
        else:
            self._countdown_timer.stop()

    def _on_rate_limit_expired(self) -> None:
        self._countdown_timer.stop()
        self._rate_limit_remaining = 0
        self._update_unlock_btn_label()
        if self._discovered:
            self._unlock_btn.setEnabled(True)
            self._pw_edit.setEnabled(True)
            self._pw_edit.setFocus()

    def _refresh_discovered_vaults(self, select_path: Path | None = None) -> None:
        self._registered_keys = {str(p.resolve()).lower() for p in self._registry.load_paths()}
        self._discovered = discover_vaults(registry=self._registry)
        self._vault_combo.blockSignals(True)
        self._vault_combo.clear()

        for idx, info in enumerate(self._discovered):
            tag = " [Default]" if info.is_default_discovered else ""
            label = f"{info.name}{tag} ({info.path})"
            self._vault_combo.addItem(label, info)
            key = str(info.path.resolve()).lower()
            can_remove = key in self._registered_keys
            self._vault_combo.setItemData(idx, can_remove, _CAN_REMOVE_ROLE)

        self._vault_combo.blockSignals(False)

        if self._discovered:
            target_idx = 0
            if select_path is not None:
                norm = str(select_path.resolve()).lower()
                for idx, info in enumerate(self._discovered):
                    if str(info.path.resolve()).lower() == norm:
                        target_idx = idx
                        break
            self._vault_combo.setCurrentIndex(target_idx)
            self._on_vault_changed(target_idx)
            if not self._rate_limit_timer.isActive():
                self._unlock_btn.setEnabled(True)
                self._pw_edit.setEnabled(True)
                self._pw_edit.setFocus()
            self._discovery_banner.hide()
        else:
            self._vault_meta_lbl.setText(tr("login.no_vault"))
            self._unlock_btn.setEnabled(False)
            self._pw_edit.setEnabled(False)
            self._discovery_banner.setText(tr("login.banner_empty"))
            self._discovery_banner.setObjectName("PreviewMeta")
            self._discovery_banner.setStyleSheet("")
            self._discovery_banner.show()

    def _remove_vault_entry_at(self, row: int) -> None:
        info: VaultInfo | None = self._vault_combo.itemData(row)
        if info is None:
            return
        if not ask_yes_no(
            self,
            tr("login.remove_vault_title"),
            tr("login.remove_vault_confirm", name=info.name),
        ):
            return
        current_info: VaultInfo | None = self._vault_combo.currentData()
        keep_path = (
            current_info.path
            if current_info is not None and current_info.path.resolve() != info.path.resolve()
            else None
        )
        self._registry.unregister(info.path)
        self._refresh_discovered_vaults(select_path=keep_path)

    def _on_vault_changed(self, index: int) -> None:
        info: VaultInfo | None = self._vault_combo.itemData(index)
        if info is None:
            self._vault_meta_lbl.setText("")
            return
        self._vault_meta_lbl.setText(
            tr("login.meta", path=info.path, cipher=info.cipher, kdf=info.kdf_algorithm.upper())
        )

    def _browse_existing_vault(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, tr("login.browse_title"))
        if not folder:
            return
        path = Path(folder)
        if not is_valid_vault_dir(path):
            _show_plain_message(
                self,
                QMessageBox.Icon.Warning,
                tr("login.invalid_vault_title"),
                tr("login.invalid_vault_msg", path=path),
            )
            return
        self._registry.register(path)
        self._refresh_discovered_vaults(select_path=path)

    def _create_new_vault(self) -> None:
        dlg = CreateVaultDialog(self)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.created_vault is not None:
            self._registry.register(dlg.created_vault.vault_dir)
            self.unlocked_vault = dlg.created_vault
            self.accept()

    def _apply_failed_attempt_backoff(self) -> None:
        self._failed_attempts += 1
        if self._failed_attempts >= 3:
            delay_sec = min(30, 2 ** (self._failed_attempts - 3))
            self._rate_limit_remaining = delay_sec
            self._unlock_btn.setEnabled(False)
            self._pw_edit.setEnabled(False)
            self._update_unlock_btn_label()
            self._countdown_timer.start()
            self._rate_limit_timer.start(delay_sec * 1000)

    def _unlock_selected(self) -> None:
        if self._unlocking or self._rate_limit_timer.isActive():
            return
        info: VaultInfo | None = self._vault_combo.currentData()
        if info is None:
            return
        password = self._pw_edit.text()
        if not password:
            _show_plain_message(
                self,
                QMessageBox.Icon.Warning,
                tr("login.title"),
                tr("login.err_empty_pw"),
            )
            if self._pw_edit.isEnabled():
                self._pw_edit.setFocus()
            return

        self._unlocking = True
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            vault = VaultManager.open_vault(info.path, password)
        except (InvalidPasswordError, CryptoError):
            QApplication.restoreOverrideCursor()
            self._unlocking = False
            self._pw_edit.clear()
            self._apply_failed_attempt_backoff()
            _show_plain_message(
                self,
                QMessageBox.Icon.Critical,
                tr("login.title"),
                tr("login.err_wrong_pw"),
            )
            if self._pw_edit.isEnabled():
                self._pw_edit.setFocus()
            return
        except (VaultError, OSError):
            QApplication.restoreOverrideCursor()
            self._unlocking = False
            self._pw_edit.clear()
            _show_plain_message(
                self,
                QMessageBox.Icon.Critical,
                tr("login.title"),
                tr("login.err_open_generic"),
            )
            if self._pw_edit.isEnabled():
                self._pw_edit.setFocus()
            return
        QApplication.restoreOverrideCursor()
        self._unlocking = False

        self._failed_attempts = 0
        self._pw_edit.clear()
        self._registry.register(vault.vault_dir)
        self.unlocked_vault = vault
        self.accept()
