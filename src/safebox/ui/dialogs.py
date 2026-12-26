"""Reusable PlainText-safe dialogs for deletion, conflict resolution, and entry properties."""

from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from safebox.i18n import tr
from safebox.ui.icons import get_icon
from safebox.ui.preview_panel import format_size, format_timestamp
from safebox.vault.manager import _sanitize_entry_name
from safebox.vault.models import SubtreeStats, VaultEntry


def _format_bytes_exact(num_bytes: int) -> str:
    return f"{max(0, int(num_bytes)):,}".replace(",", ".")


class DeleteConfirmDialog(QDialog):
    """Confirmation dialog with an opt-in (default OFF) checkbox for zero-overwriting freed blobs."""

    def __init__(
        self,
        message: str,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("dlg.delete_title"))
        self.setWindowIcon(get_icon("delete", 28))
        self.setMinimumWidth(540)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(14)

        msg_lbl = QLabel(message)
        msg_lbl.setTextFormat(Qt.TextFormat.PlainText)
        msg_lbl.setWordWrap(True)
        msg_lbl.setStyleSheet("font-weight: 600;")
        layout.addWidget(msg_lbl)

        self._wipe_cb = QCheckBox(tr("dlg.delete_wipe_checkbox"))
        self._wipe_cb.setChecked(False)  # Always OFF by default
        layout.addWidget(self._wipe_cb)

        hint_lbl = QLabel(tr("dlg.delete_wipe_hint"))
        hint_lbl.setTextFormat(Qt.TextFormat.PlainText)
        hint_lbl.setObjectName("PreviewMeta")
        hint_lbl.setWordWrap(True)
        layout.addWidget(hint_lbl)

        btn_row = QHBoxLayout()
        btn_row.addStretch()

        self._delete_btn = QPushButton(tr("dlg.delete_btn"))
        self._delete_btn.setObjectName("SecondaryButton")
        self._delete_btn.clicked.connect(self.accept)

        self._cancel_btn = QPushButton(tr("common.cancel"))
        self._cancel_btn.setObjectName("PrimaryButton")
        self._cancel_btn.setDefault(True)
        self._cancel_btn.clicked.connect(self.reject)

        btn_row.addWidget(self._delete_btn)
        btn_row.addWidget(self._cancel_btn)
        layout.addLayout(btn_row)

        self._cancel_btn.setFocus()

    @property
    def secure_wipe(self) -> bool:
        return self._wipe_cb.isChecked()


@dataclass(frozen=True)
class ConflictInfo:
    """Details describing a name collision when inserting/moving/pasting an item into a folder."""

    name: str
    target_path: str
    incoming_is_dir: bool
    existing_is_dir: bool
    existing_size: int
    existing_modified: float
    new_size: int | None
    new_modified: float | None
    suggested_name: str
    existing_names_lower: frozenset[str]
    is_self_copy: bool = False


class ConflictDialog(QDialog):
    """PlainText-safe dialog asking whether to Overwrite/Merge, Rename, Skip, or Cancel on conflict."""

    ACTION_CANCEL = "cancel"
    ACTION_SKIP = "skip"
    ACTION_RENAME = "rename"
    ACTION_OVERWRITE = "overwrite"

    def __init__(self, info: ConflictInfo, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("dlg.conflict_title"))
        self.setWindowIcon(get_icon("folder" if info.incoming_is_dir else "file_generic", 28))
        self.setMinimumWidth(620)

        self._info = info
        self.action: str = self.ACTION_CANCEL
        self.chosen_name: str = info.suggested_name

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(14)

        type_mismatch = info.incoming_is_dir != info.existing_is_dir
        is_folder_merge = info.incoming_is_dir and info.existing_is_dir
        can_overwrite = (not type_mismatch) and (not info.is_self_copy)

        if is_folder_merge:
            headline = tr("dlg.conflict_folder_msg", target=info.target_path, name=info.name)
        else:
            headline = tr("dlg.conflict_file_msg", target=info.target_path, name=info.name)

        msg_lbl = QLabel(headline)
        msg_lbl.setTextFormat(Qt.TextFormat.PlainText)
        msg_lbl.setWordWrap(True)
        msg_lbl.setStyleSheet("font-weight: 600;")
        layout.addWidget(msg_lbl)

        if type_mismatch:
            warn_lbl = QLabel(tr("dlg.conflict_type_mismatch"))
            warn_lbl.setTextFormat(Qt.TextFormat.PlainText)
            warn_lbl.setWordWrap(True)
            warn_lbl.setStyleSheet("color: #C0392B; font-weight: 600;")
            layout.addWidget(warn_lbl)
        elif info.is_self_copy:
            warn_lbl = QLabel(tr("dlg.conflict_self_copy"))
            warn_lbl.setTextFormat(Qt.TextFormat.PlainText)
            warn_lbl.setWordWrap(True)
            warn_lbl.setStyleSheet("color: #C77C11; font-weight: 600;")
            layout.addWidget(warn_lbl)

        if not info.existing_is_dir or not info.incoming_is_dir:
            ex_size_str = tr("common.folder") if info.existing_is_dir else format_size(info.existing_size)
            ex_meta = tr(
                "dlg.conflict_existing_meta",
                size=ex_size_str,
                modified=format_timestamp(info.existing_modified),
            )
            ex_lbl = QLabel(ex_meta)
            ex_lbl.setTextFormat(Qt.TextFormat.PlainText)
            ex_lbl.setObjectName("PreviewMeta")
            ex_lbl.setWordWrap(True)
            layout.addWidget(ex_lbl)

            if not info.incoming_is_dir and info.new_size is not None:
                nw_meta = tr(
                    "dlg.conflict_new_meta",
                    size=format_size(info.new_size),
                    modified=format_timestamp(info.new_modified or 0.0),
                )
                nw_lbl = QLabel(nw_meta)
                nw_lbl.setTextFormat(Qt.TextFormat.PlainText)
                nw_lbl.setObjectName("PreviewMeta")
                nw_lbl.setWordWrap(True)
                layout.addWidget(nw_lbl)

        rename_lbl = QLabel(tr("dlg.conflict_rename_label"))
        rename_lbl.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(rename_lbl)

        self._name_edit = QLineEdit(info.suggested_name)
        layout.addWidget(self._name_edit)

        self._error_lbl = QLabel("")
        self._error_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._error_lbl.setWordWrap(True)
        self._error_lbl.setStyleSheet("color: #C0392B; font-weight: 600;")
        self._error_lbl.hide()
        layout.addWidget(self._error_lbl)

        self._apply_all_cb = QCheckBox(tr("dlg.conflict_apply_all"))
        self._apply_all_cb.setChecked(False)
        layout.addWidget(self._apply_all_cb)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(10)

        overwrite_text = tr("dlg.conflict_merge") if is_folder_merge else tr("dlg.conflict_overwrite")
        self._overwrite_btn = QPushButton(overwrite_text)
        self._overwrite_btn.setObjectName("SecondaryButton")
        self._overwrite_btn.setEnabled(can_overwrite)
        self._overwrite_btn.clicked.connect(self._choose_overwrite)

        self._rename_btn = QPushButton(tr("dlg.conflict_rename"))
        self._rename_btn.setObjectName("PrimaryButton")
        self._rename_btn.setDefault(True)
        self._rename_btn.clicked.connect(self._choose_rename)

        self._skip_btn = QPushButton(tr("dlg.conflict_skip"))
        self._skip_btn.setObjectName("SecondaryButton")
        self._skip_btn.clicked.connect(self._choose_skip)

        self._cancel_btn = QPushButton(tr("common.cancel"))
        self._cancel_btn.setObjectName("SecondaryButton")
        self._cancel_btn.clicked.connect(self._choose_cancel)

        btn_row.addWidget(self._overwrite_btn)
        btn_row.addWidget(self._rename_btn)
        btn_row.addWidget(self._skip_btn)
        btn_row.addStretch()
        btn_row.addWidget(self._cancel_btn)
        layout.addLayout(btn_row)

        self._rename_btn.setFocus()

    @property
    def apply_to_all(self) -> bool:
        return self._apply_all_cb.isChecked()

    def _choose_overwrite(self) -> None:
        self.action = self.ACTION_OVERWRITE
        self.chosen_name = self._info.name
        self.accept()

    def _choose_rename(self) -> None:
        raw = self._name_edit.text()
        try:
            clean = _sanitize_entry_name(raw)
        except Exception as exc:
            self._error_lbl.setText(str(exc))
            self._error_lbl.show()
            return
        if clean.lower() in self._info.existing_names_lower:
            self._error_lbl.setText(tr("dlg.conflict_rename_exists", name=clean))
            self._error_lbl.show()
            return
        self._error_lbl.hide()
        self.action = self.ACTION_RENAME
        self.chosen_name = clean
        self.accept()

    def _choose_skip(self) -> None:
        self.action = self.ACTION_SKIP
        self.chosen_name = self._info.name
        self.accept()

    def _choose_cancel(self) -> None:
        self.action = self.ACTION_CANCEL
        self.reject()


class EntryPropertiesDialog(QDialog):
    """PlainText-safe properties dialog showing recursive item counts and storage size for folders/files."""

    def __init__(
        self,
        entry: VaultEntry,
        virtual_path: str,
        stats: SubtreeStats,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(tr("dlg.entry_props_title"))
        self.setWindowIcon(get_icon("folder" if entry.is_dir else "file_generic", 28))
        self.setMinimumSize(540, 280)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(14)

        if entry.is_dir:
            body_text = tr(
                "dlg.entry_props_folder",
                name=entry.name,
                path=virtual_path,
                total=stats.total_items,
                files=stats.file_count,
                dirs=stats.dir_count,
                size=format_size(stats.total_bytes),
                bytes=_format_bytes_exact(stats.total_bytes),
                created=format_timestamp(entry.created_at),
                modified=format_timestamp(entry.modified_at),
            )
        else:
            ftype = (
                tr("common.file_ext", ext=entry.extension.lstrip(".").upper())
                if entry.extension
                else tr("common.file")
            )
            body_text = tr(
                "dlg.entry_props_file",
                name=entry.name,
                ftype=ftype,
                path=virtual_path,
                size=format_size(entry.size),
                bytes=_format_bytes_exact(entry.size),
                created=format_timestamp(entry.created_at),
                modified=format_timestamp(entry.modified_at),
            )

        body_lbl = QLabel(body_text)
        body_lbl.setTextFormat(Qt.TextFormat.PlainText)
        body_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        body_lbl.setWordWrap(True)
        layout.addWidget(body_lbl)

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        close_btn = QPushButton(tr("common.close"))
        close_btn.setObjectName("PrimaryButton")
        close_btn.setDefault(True)
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)
