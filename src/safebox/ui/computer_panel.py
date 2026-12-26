"""Collapsible host filesystem panel ('Mein Computer') for drag-and-drop import."""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import QDir, QModelIndex, QStandardPaths, Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFileSystemModel,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QSplitter,
    QToolButton,
    QTreeView,
    QVBoxLayout,
    QWidget,
)

from safebox.i18n import tr
from safebox.ui.icons import get_icon


class ComputerPanel(QFrame):
    """Collapsible local computer browser allowing drag and drop or button import into the vault."""

    import_requested = Signal(list)       # list[Path]
    collapsed_changed = Signal(bool)      # True when collapsed
    column_widths_changed = Signal(list)  # list[int] for columns (0, 1, 3)

    HEADER_HEIGHT = 34
    _VISIBLE_COLS = (0, 1, 3)
    _DEFAULT_COL_WIDTHS = (320, 100, 140)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ComputerContainer")
        self._collapsed = False
        self._quick_buttons: list[tuple[QToolButton, str]] = []
        self._col_save_timer = QTimer(self)
        self._col_save_timer.setSingleShot(True)
        self._col_save_timer.setInterval(300)
        self._col_save_timer.timeout.connect(self._emit_column_widths)
        self._build_ui()
        self.retranslate_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        header = QFrame()
        header.setObjectName("SectionHeader")
        header.setFixedHeight(self.HEADER_HEIGHT)
        h_layout = QHBoxLayout(header)
        h_layout.setContentsMargins(8, 2, 10, 2)
        h_layout.setSpacing(8)

        self._toggle_btn = QPushButton("▼")
        self._toggle_btn.setObjectName("SecondaryButton")
        self._toggle_btn.setFixedSize(34, 24)
        self._toggle_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self._toggle_btn.setStyleSheet("font-weight: 700; font-size: 10pt; padding: 0px;")
        self._toggle_btn.clicked.connect(self.toggle_collapsed)
        h_layout.addWidget(self._toggle_btn)

        self._title_lbl = QLabel()
        self._title_lbl.setObjectName("SectionTitle")
        h_layout.addWidget(self._title_lbl)

        self._quick_bar = QWidget()
        qb_layout = QHBoxLayout(self._quick_bar)
        qb_layout.setContentsMargins(6, 0, 0, 0)
        qb_layout.setSpacing(4)

        for key, std_loc in (
            ("computer.desktop", QStandardPaths.StandardLocation.DesktopLocation),
            ("computer.documents", QStandardPaths.StandardLocation.DocumentsLocation),
            ("computer.downloads", QStandardPaths.StandardLocation.DownloadLocation),
        ):
            loc_str = QStandardPaths.writableLocation(std_loc)
            if loc_str and Path(loc_str).is_dir():
                btn = QToolButton()
                btn.clicked.connect(lambda _c=False, p=loc_str: self.navigate_to(Path(p)))
                qb_layout.addWidget(btn)
                self._quick_buttons.append((btn, key))
        h_layout.addWidget(self._quick_bar)

        h_layout.addStretch()

        self._path_lbl = QLabel("")
        self._path_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self._path_lbl.setObjectName("PreviewMeta")
        h_layout.addWidget(self._path_lbl)

        self._import_btn = QPushButton()
        self._import_btn.setObjectName("SecondaryButton")
        self._import_btn.setIcon(get_icon("add_files", 16))
        self._import_btn.setFixedHeight(26)
        self._import_btn.clicked.connect(self._emit_selected_for_import)
        h_layout.addWidget(self._import_btn)

        layout.addWidget(header)

        self._dir_model = QFileSystemModel(self)
        self._dir_model.setFilter(QDir.Filter.NoDotAndDotDot | QDir.Filter.AllDirs | QDir.Filter.Drives)
        self._dir_model.setRootPath("")

        self._file_model = QFileSystemModel(self)
        self._file_model.setFilter(QDir.Filter.NoDotAndDotDot | QDir.Filter.AllEntries)
        self._file_model.setRootPath("")

        self._body = QSplitter(Qt.Orientation.Horizontal)

        self._dir_tree = QTreeView()
        self._dir_tree.setModel(self._dir_model)
        self._dir_tree.setRootIndex(self._dir_model.index(""))
        self._dir_tree.setHeaderHidden(True)
        for col in (1, 2, 3):
            self._dir_tree.hideColumn(col)
        self._dir_tree.setAnimated(False)
        self._dir_tree.setIndentation(16)
        self._dir_tree.setDragEnabled(True)
        self._dir_tree.clicked.connect(self._on_dir_clicked)
        self._body.addWidget(self._dir_tree)

        self._file_view = QTreeView()
        self._file_view.setModel(self._file_model)
        self._file_view.setRootIsDecorated(False)
        self._file_view.setItemsExpandable(False)
        self._file_view.setAlternatingRowColors(True)
        self._file_view.setSortingEnabled(True)
        self._file_view.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self._file_view.setDragEnabled(True)
        self._file_view.setDragDropMode(QAbstractItemView.DragDropMode.DragOnly)
        self._file_view.doubleClicked.connect(self._on_file_double_clicked)

        self._file_view.hideColumn(2)
        hdr = self._file_view.header()
        hdr.setStretchLastSection(False)
        hdr.setMinimumSectionSize(60)
        hdr.setSectionsMovable(True)
        for col, width in zip(self._VISIBLE_COLS, self._DEFAULT_COL_WIDTHS):
            hdr.setSectionResizeMode(col, QHeaderView.ResizeMode.Interactive)
            self._file_view.setColumnWidth(col, width)
        hdr.sectionResized.connect(lambda _idx, _old, _new: self._col_save_timer.start())

        self._body.addWidget(self._file_view)
        self._body.setSizes([250, 750])
        layout.addWidget(self._body, 1)

        desktop = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DesktopLocation)
        start_dir = Path(desktop) if desktop and Path(desktop).is_dir() else Path.home()
        self.navigate_to(start_dir)

    def set_column_widths(self, widths: list[int]) -> None:
        """Apply validated interactive column widths for visible columns (0, 1, 3)."""
        if not isinstance(widths, (list, tuple)) or len(widths) != len(self._VISIBLE_COLS):
            return
        hdr = self._file_view.header()
        hdr.blockSignals(True)
        try:
            for col, w in zip(self._VISIBLE_COLS, widths):
                if isinstance(w, int) and not isinstance(w, bool):
                    self._file_view.setColumnWidth(col, max(60, min(2000, w)))
        finally:
            hdr.blockSignals(False)

    def _emit_column_widths(self) -> None:
        widths = [max(60, min(2000, self._file_view.columnWidth(c))) for c in self._VISIBLE_COLS]
        self.column_widths_changed.emit(widths)

    def retranslate_ui(self) -> None:
        self._title_lbl.setText(tr("computer.title"))
        self._toggle_btn.setToolTip(
            tr("computer.expand_tip") if self._collapsed else tr("computer.collapse_tip")
        )
        self._import_btn.setText(tr("computer.import_btn"))
        for btn, key in self._quick_buttons:
            btn.setText(tr(key))

    @property
    def is_collapsed(self) -> bool:
        return self._collapsed

    def toggle_collapsed(self) -> None:
        self.set_collapsed(not self._collapsed)

    def set_collapsed(self, collapsed: bool) -> None:
        if self._collapsed == collapsed:
            return
        self._collapsed = collapsed
        self._body.setVisible(not collapsed)
        self._quick_bar.setVisible(not collapsed)
        self._path_lbl.setVisible(not collapsed)
        self._import_btn.setVisible(not collapsed)
        self._toggle_btn.setText("▲" if collapsed else "▼")
        self._toggle_btn.setToolTip(
            tr("computer.expand_tip") if collapsed else tr("computer.collapse_tip")
        )
        if collapsed:
            self.setMinimumHeight(self.HEADER_HEIGHT + 2)
            self.setMaximumHeight(self.HEADER_HEIGHT + 2)
        else:
            self.setMinimumHeight(110)
            self.setMaximumHeight(16777215)
        self.collapsed_changed.emit(collapsed)

    def navigate_to(self, directory: Path) -> None:
        if not directory.is_dir():
            return
        path_str = str(directory.resolve())
        file_idx = self._file_model.setRootPath(path_str)
        self._file_view.setRootIndex(file_idx)

        dir_idx = self._dir_model.index(path_str)
        if dir_idx.isValid():
            self._dir_tree.setCurrentIndex(dir_idx)
            self._dir_tree.scrollTo(dir_idx)
        self._path_lbl.setText(path_str)

    def _on_dir_clicked(self, index: QModelIndex) -> None:
        path_str = self._dir_model.filePath(index)
        if path_str and Path(path_str).is_dir():
            file_idx = self._file_model.setRootPath(path_str)
            self._file_view.setRootIndex(file_idx)
            self._path_lbl.setText(path_str)

    def _on_file_double_clicked(self, index: QModelIndex) -> None:
        path = Path(self._file_model.filePath(index))
        if path.is_dir():
            self.navigate_to(path)

    def _emit_selected_for_import(self) -> None:
        indexes = self._file_view.selectionModel().selectedRows(0)
        paths: list[Path] = []
        for idx in indexes:
            p = Path(self._file_model.filePath(idx))
            if p.exists():
                paths.append(p)
        if paths:
            self.import_requested.emit(paths)
