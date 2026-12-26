"""Qt Light and Dark themes with explicit high-contrast palettes and stylesheets."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication


def apply_theme(app: QApplication, mode: str = "light") -> None:
    """Apply either 'light' or 'dark' theme cleanly across the entire application."""
    if mode == "dark":
        apply_dark_theme(app)
    else:
        apply_light_theme(app)


def apply_light_theme(app: QApplication) -> None:
    """Force a consistent high-contrast light palette regardless of OS Dark Mode."""
    try:
        app.styleHints().setColorScheme(Qt.ColorScheme.Light)
    except Exception:
        pass

    palette = QPalette()
    text = QColor("#1F262E")
    muted = QColor("#536170")
    palette.setColor(QPalette.ColorRole.Window, QColor("#EDF0F4"))
    palette.setColor(QPalette.ColorRole.WindowText, text)
    palette.setColor(QPalette.ColorRole.Base, QColor("#FFFFFF"))
    palette.setColor(QPalette.ColorRole.AlternateBase, QColor("#F5F7FA"))
    palette.setColor(QPalette.ColorRole.ToolTipBase, QColor("#FFFFFF"))
    palette.setColor(QPalette.ColorRole.ToolTipText, text)
    palette.setColor(QPalette.ColorRole.Text, text)
    palette.setColor(QPalette.ColorRole.Button, QColor("#F3F6FA"))
    palette.setColor(QPalette.ColorRole.ButtonText, text)
    palette.setColor(QPalette.ColorRole.BrightText, QColor("#C0392B"))
    palette.setColor(QPalette.ColorRole.Link, QColor("#2460A7"))
    palette.setColor(QPalette.ColorRole.Highlight, QColor("#2B6CB0"))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor("#FFFFFF"))
    palette.setColor(QPalette.ColorGroup.Inactive, QPalette.ColorRole.Highlight, QColor("#B8D9FA"))
    palette.setColor(QPalette.ColorGroup.Inactive, QPalette.ColorRole.HighlightedText, QColor("#0C1A2B"))
    palette.setColor(QPalette.ColorRole.PlaceholderText, QColor("#7A8794"))
    palette.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.WindowText, muted)
    palette.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text, muted)
    palette.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText, muted)

    app.setPalette(palette)
    app.setStyleSheet(LIGHT_STYLESHEET)


def apply_dark_theme(app: QApplication) -> None:
    """Apply a consistent high-contrast dark palette and stylesheet."""
    try:
        app.styleHints().setColorScheme(Qt.ColorScheme.Dark)
    except Exception:
        pass

    palette = QPalette()
    text = QColor("#E6EDF5")
    muted = QColor("#8B98A8")
    palette.setColor(QPalette.ColorRole.Window, QColor("#181D24"))
    palette.setColor(QPalette.ColorRole.WindowText, text)
    palette.setColor(QPalette.ColorRole.Base, QColor("#1F2630"))
    palette.setColor(QPalette.ColorRole.AlternateBase, QColor("#252D38"))
    palette.setColor(QPalette.ColorRole.ToolTipBase, QColor("#252D38"))
    palette.setColor(QPalette.ColorRole.ToolTipText, text)
    palette.setColor(QPalette.ColorRole.Text, text)
    palette.setColor(QPalette.ColorRole.Button, QColor("#28313D"))
    palette.setColor(QPalette.ColorRole.ButtonText, text)
    palette.setColor(QPalette.ColorRole.BrightText, QColor("#F27970"))
    palette.setColor(QPalette.ColorRole.Link, QColor("#67A9F0"))
    palette.setColor(QPalette.ColorRole.Highlight, QColor("#2E78C7"))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor("#FFFFFF"))
    palette.setColor(QPalette.ColorGroup.Inactive, QPalette.ColorRole.Highlight, QColor("#244C7A"))
    palette.setColor(QPalette.ColorGroup.Inactive, QPalette.ColorRole.HighlightedText, QColor("#EEF5FC"))
    palette.setColor(QPalette.ColorRole.PlaceholderText, QColor("#7E8C9C"))
    palette.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.WindowText, muted)
    palette.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text, muted)
    palette.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText, muted)

    app.setPalette(palette)
    app.setStyleSheet(DARK_STYLESHEET)


LIGHT_STYLESHEET = """
QWidget {
    color: #1F262E;
    font-family: "Segoe UI", Arial, sans-serif;
    font-size: 9.5pt;
}
QMainWindow, QDialog, QMessageBox, QProgressDialog, QInputDialog {
    background-color: #EDF0F4;
    color: #1F262E;
}
QMessageBox QLabel#qt_msgbox_label {
    padding: 6px 10px 8px 2px;
}
QLabel {
    color: #1F262E;
    background-color: transparent;
}
QLineEdit, QComboBox, QSpinBox {
    background-color: #FFFFFF;
    color: #1F262E;
    border: 1px solid #B6C1CD;
    border-radius: 3px;
    padding: 4px 8px;
    selection-background-color: #2E6DB4;
    selection-color: #FFFFFF;
}
QLineEdit:focus, QComboBox:focus {
    border: 1px solid #3C7EC7;
}
QLineEdit:disabled, QComboBox:disabled {
    background-color: #E7ECF2;
    color: #6B7785;
}
QComboBox QAbstractItemView {
    background-color: #FFFFFF;
    color: #1F262E;
    border: 1px solid #B6C1CD;
    selection-background-color: #2B6CB0;
    selection-color: #FFFFFF;
}
QCheckBox {
    color: #1F262E;
    spacing: 6px;
}
QPushButton {
    background-color: #F4F6F9;
    color: #1F262E;
    border: 1px solid #B8C3CF;
    border-radius: 4px;
    padding: 5px 12px;
}
QPushButton:hover {
    background-color: #E5EDF6;
    border: 1px solid #8CB2DC;
}
QPushButton:disabled {
    background-color: #E6EBF0;
    color: #84909D;
}
QProgressBar {
    background-color: #DFE6EE;
    color: #1F262E;
    border: 1px solid #BCC6D2;
    border-radius: 3px;
    text-align: center;
    min-height: 16px;
}
QProgressBar::chunk {
    background-color: #2E6DB4;
    border-radius: 2px;
}
QMenuBar {
    background-color: #F7F9FB;
    color: #1F262E;
    border-bottom: 1px solid #D3DAE2;
    padding: 2px 4px;
}
QMenuBar::item {
    color: #1F262E;
    padding: 4px 10px;
    background: transparent;
    border-radius: 3px;
}
QMenuBar::item:selected {
    background: #DCE8F6;
    color: #111820;
}
QMenu {
    background-color: #FFFFFF;
    color: #1F262E;
    border: 1px solid #C2CBD5;
    padding: 4px;
}
QMenu::item {
    color: #1F262E;
    padding: 5px 24px 5px 12px;
    border-radius: 3px;
}
QMenu::item:selected {
    background-color: #DCE8F6;
    color: #111820;
}
QFrame#HeaderBanner {
    background: qlineargradient(
        x1:0, y1:0, x2:0, y2:1,
        stop:0 #5E6A77,
        stop:0.5 #4B5662,
        stop:1 #3D4752
    );
    border-bottom: 1px solid #2C343D;
}
QPushButton#HeaderLockButton, QPushButton#HeaderVaultButton {
    background-color: transparent;
    color: #F4F7FA;
    border: 1px solid transparent;
    border-radius: 4px;
    padding: 5px 12px;
    font-size: 10pt;
    font-weight: 600;
}
QPushButton#HeaderLockButton:hover, QPushButton#HeaderVaultButton:hover {
    background-color: rgba(255, 255, 255, 0.14);
    border: 1px solid rgba(255, 255, 255, 0.24);
}
QPushButton#HeaderLockButton:pressed, QPushButton#HeaderVaultButton:pressed {
    background-color: rgba(0, 0, 0, 0.22);
}
QLabel#HeaderVaultPath {
    color: #D5DEE8;
    font-size: 8.5pt;
}
QFrame#VaultContainer, QFrame#ComputerContainer {
    background-color: #FFFFFF;
    border: 1px solid #BEC7D2;
    border-radius: 2px;
}
QFrame#SectionHeader {
    background: qlineargradient(
        x1:0, y1:0, x2:0, y2:1,
        stop:0 #F9FAFC,
        stop:1 #E8EDF2
    );
    border-bottom: 1px solid #C7D0DA;
}
QLabel#SectionTitle {
    color: #1A2129;
    font-size: 10.5pt;
    font-weight: 700;
}
QPushButton#BreadcrumbSegment {
    background: transparent;
    color: #1A2129;
    border: 1px solid transparent;
    border-radius: 3px;
    padding: 2px 5px;
    font-size: 10pt;
    font-weight: 600;
}
QPushButton#BreadcrumbSegment:hover {
    background-color: #DCE8F6;
    border: 1px solid #A4C3E6;
}
QPushButton#BreadcrumbSegment[current="true"] {
    font-weight: 700;
}
QLabel#BreadcrumbSep {
    color: #6B7785;
    font-size: 10pt;
    padding: 0px 1px;
}
QToolButton {
    background: transparent;
    color: #1F262E;
    border: 1px solid transparent;
    border-radius: 3px;
    padding: 3px 5px;
}
QToolButton:hover {
    background-color: #DCE8F6;
    border: 1px solid #A4C3E6;
}
QToolButton:checked {
    background-color: #CCE0F5;
    border: 1px solid #7BA7D9;
}
QToolButton:disabled {
    color: #8C97A4;
}
QLineEdit#SearchBox {
    background-color: #FFFFFF;
    color: #1F262E;
    border: 1px solid #B8C2CE;
    border-radius: 3px;
    padding: 3px 8px;
    min-width: 150px;
    max-width: 220px;
}
QLineEdit#SearchBox:focus {
    border: 1px solid #4A87CA;
}
QTreeWidget, QTreeView, QListWidget, QTableWidget {
    background-color: #FFFFFF;
    color: #1F262E;
    border: none;
    alternate-background-color: #F7F9FB;
    selection-background-color: #2B6CB0;
    selection-color: #FFFFFF;
    outline: none;
}
QListWidget::item {
    border: 1px solid transparent;
    border-radius: 5px;
    color: #1F262E;
}
QListWidget::item:hover {
    background-color: #E6F0FC;
    border: 1px solid #9EC3EE;
    color: #0F1D2E;
}
QListWidget::item:selected, QListWidget::item:selected:active {
    background-color: #B8D9FA;
    border: 1px solid #2B6CB0;
    color: #0C1A2B;
}
QListWidget::item:selected:!active {
    background-color: #CBE2FA;
    border: 1px solid #5B93CF;
    color: #0F1D2E;
}
QListWidget::item:selected:hover {
    background-color: #A8D0F9;
    border: 1px solid #1E5A9C;
    color: #0C1A2B;
}
QTreeWidget::item:hover, QTreeView::item:hover, QTableWidget::item:hover {
    background-color: #E8F1FC;
    color: #0F1D2E;
}
QTreeWidget::item:selected, QTreeWidget::item:selected:active,
QTreeView::item:selected, QTreeView::item:selected:active,
QTableWidget::item:selected, QTableWidget::item:selected:active {
    background-color: #2B6CB0;
    color: #FFFFFF;
}
QTreeWidget::item:selected:!active,
QTreeView::item:selected:!active,
QTableWidget::item:selected:!active {
    background-color: #B8D9FA;
    color: #0C1A2B;
}
QTreeWidget::item:selected:hover,
QTreeView::item:selected:hover,
QTableWidget::item:selected:hover {
    background-color: #235E9E;
    color: #FFFFFF;
}
QHeaderView::section {
    background-color: #F4F6F9;
    color: #36414D;
    border: none;
    border-right: 1px solid #DDE3EA;
    border-bottom: 1px solid #CFD7E0;
    padding: 4px 8px;
    font-weight: 600;
}
QFrame#PreviewPanel {
    background-color: #F8FAFC;
    border-left: 1px solid #D3DBE4;
}
QLabel#PreviewHeaderTitle {
    font-weight: 700;
    font-size: 10pt;
    color: #1B242E;
}
QLabel#PreviewMeta {
    color: #536170;
    font-size: 8.5pt;
}
QScrollArea#PreviewScrollArea {
    background-color: #EEF1F5;
    border: 1px solid #D3DBE4;
}
QPlainTextEdit#PreviewTextEdit {
    background-color: #FFFFFF;
    border: 1px solid #D3DBE4;
    border-radius: 3px;
    font-family: "Cascadia Code", "Consolas", "Courier New", monospace;
    font-size: 9pt;
    color: #1D252E;
}
QFrame#CustomStatusBar {
    background: qlineargradient(
        x1:0, y1:0, x2:0, y2:1,
        stop:0 #F4F6F8,
        stop:1 #E5E9EE
    );
    border-top: 1px solid #C6CFD9;
}
QLabel#StatusPrimary {
    color: #202831;
    font-size: 8.8pt;
    font-weight: 600;
}
QLabel#StatusSecondary {
    color: #4A5664;
    font-size: 8.5pt;
}
QSplitter::handle {
    background-color: #DCE2EA;
}
QSplitter::handle:horizontal {
    width: 4px;
}
QSplitter::handle:vertical {
    height: 5px;
}
QSplitter::handle:hover {
    background-color: #9BBBE0;
}
QPushButton#PrimaryButton {
    background-color: #2E6DB4;
    color: #FFFFFF;
    border: 1px solid #22548E;
    border-radius: 4px;
    padding: 6px 16px;
    font-weight: 600;
}
QPushButton#PrimaryButton:hover {
    background-color: #387BC6;
}
QPushButton#PrimaryButton:pressed {
    background-color: #235792;
}
QPushButton#SecondaryButton {
    background-color: #F4F6F9;
    color: #1F262E;
    border: 1px solid #BCC6D2;
    border-radius: 4px;
    padding: 6px 14px;
}
QPushButton#SecondaryButton:hover {
    background-color: #E8EEF5;
}
"""


DARK_STYLESHEET = """
QWidget {
    color: #E6EDF5;
    font-family: "Segoe UI", Arial, sans-serif;
    font-size: 9.5pt;
}
QMainWindow, QDialog, QMessageBox, QProgressDialog, QInputDialog {
    background-color: #181D24;
    color: #E6EDF5;
}
QMessageBox QLabel#qt_msgbox_label {
    padding: 6px 10px 8px 2px;
}
QLabel {
    color: #E6EDF5;
    background-color: transparent;
}
QLineEdit, QComboBox, QSpinBox {
    background-color: #232B36;
    color: #E6EDF5;
    border: 1px solid #3C4858;
    border-radius: 3px;
    padding: 4px 8px;
    selection-background-color: #3578C6;
    selection-color: #FFFFFF;
}
QLineEdit:focus, QComboBox:focus {
    border: 1px solid #599CEB;
}
QLineEdit:disabled, QComboBox:disabled {
    background-color: #1D232C;
    color: #798799;
}
QComboBox QAbstractItemView {
    background-color: #232B36;
    color: #E6EDF5;
    border: 1px solid #3C4858;
    selection-background-color: #3578C6;
    selection-color: #FFFFFF;
}
QCheckBox {
    color: #E6EDF5;
    spacing: 6px;
}
QPushButton {
    background-color: #28313D;
    color: #E6EDF5;
    border: 1px solid #3E4B5C;
    border-radius: 4px;
    padding: 5px 12px;
}
QPushButton:hover {
    background-color: #334050;
    border: 1px solid #5882B3;
}
QPushButton:disabled {
    background-color: #202730;
    color: #6B7888;
}
QProgressBar {
    background-color: #232B36;
    color: #E6EDF5;
    border: 1px solid #3C4858;
    border-radius: 3px;
    text-align: center;
    min-height: 16px;
}
QProgressBar::chunk {
    background-color: #3A82D6;
    border-radius: 2px;
}
QMenuBar {
    background-color: #1E242D;
    color: #E6EDF5;
    border-bottom: 1px solid #303946;
    padding: 2px 4px;
}
QMenuBar::item {
    color: #E6EDF5;
    padding: 4px 10px;
    background: transparent;
    border-radius: 3px;
}
QMenuBar::item:selected {
    background: #2E3D4F;
    color: #FFFFFF;
}
QMenu {
    background-color: #232B36;
    color: #E6EDF5;
    border: 1px solid #3B4656;
    padding: 4px;
}
QMenu::item {
    color: #E6EDF5;
    padding: 5px 24px 5px 12px;
    border-radius: 3px;
}
QMenu::item:selected {
    background-color: #3578C6;
    color: #FFFFFF;
}
QFrame#HeaderBanner {
    background: qlineargradient(
        x1:0, y1:0, x2:0, y2:1,
        stop:0 #2B3440,
        stop:0.5 #232B36,
        stop:1 #1B212A
    );
    border-bottom: 1px solid #10141A;
}
QPushButton#HeaderLockButton, QPushButton#HeaderVaultButton {
    background-color: transparent;
    color: #F0F4F8;
    border: 1px solid transparent;
    border-radius: 4px;
    padding: 5px 12px;
    font-size: 10pt;
    font-weight: 600;
}
QPushButton#HeaderLockButton:hover, QPushButton#HeaderVaultButton:hover {
    background-color: rgba(255, 255, 255, 0.12);
    border: 1px solid rgba(255, 255, 255, 0.22);
}
QPushButton#HeaderLockButton:pressed, QPushButton#HeaderVaultButton:pressed {
    background-color: rgba(0, 0, 0, 0.28);
}
QLabel#HeaderVaultPath {
    color: #A6B4C4;
    font-size: 8.5pt;
}
QFrame#VaultContainer, QFrame#ComputerContainer {
    background-color: #1F2630;
    border: 1px solid #323C4A;
    border-radius: 2px;
}
QFrame#SectionHeader {
    background: qlineargradient(
        x1:0, y1:0, x2:0, y2:1,
        stop:0 #28313D,
        stop:1 #222A34
    );
    border-bottom: 1px solid #323C4A;
}
QLabel#SectionTitle {
    color: #EEF3F8;
    font-size: 10.5pt;
    font-weight: 700;
}
QPushButton#BreadcrumbSegment {
    background: transparent;
    color: #EEF3F8;
    border: 1px solid transparent;
    border-radius: 3px;
    padding: 2px 5px;
    font-size: 10pt;
    font-weight: 600;
}
QPushButton#BreadcrumbSegment:hover {
    background-color: #303E4F;
    border: 1px solid #4A698C;
}
QPushButton#BreadcrumbSegment[current="true"] {
    font-weight: 700;
}
QLabel#BreadcrumbSep {
    color: #8B98A8;
    font-size: 10pt;
    padding: 0px 1px;
}
QToolButton {
    background: transparent;
    color: #DCE5F0;
    border: 1px solid transparent;
    border-radius: 3px;
    padding: 3px 5px;
}
QToolButton:hover {
    background-color: #303E4F;
    border: 1px solid #4A698C;
}
QToolButton:checked {
    background-color: #2B4C73;
    border: 1px solid #598DC7;
}
QToolButton:disabled {
    color: #5E6B7A;
}
QLineEdit#SearchBox {
    background-color: #1A2029;
    color: #E6EDF5;
    border: 1px solid #3C4858;
    border-radius: 3px;
    padding: 3px 8px;
    min-width: 150px;
    max-width: 220px;
}
QLineEdit#SearchBox:focus {
    border: 1px solid #599CEB;
}
QTreeWidget, QTreeView, QListWidget, QTableWidget {
    background-color: #1F2630;
    color: #E6EDF5;
    border: none;
    alternate-background-color: #242C37;
    selection-background-color: #2E78C7;
    selection-color: #FFFFFF;
    outline: none;
}
QListWidget::item {
    border: 1px solid transparent;
    border-radius: 5px;
    color: #E6EDF5;
}
QListWidget::item:hover {
    background-color: #263A52;
    border: 1px solid #4A78AD;
    color: #F0F6FC;
}
QListWidget::item:selected, QListWidget::item:selected:active {
    background-color: #2B63A3;
    border: 1px solid #6BB0FA;
    color: #FFFFFF;
}
QListWidget::item:selected:!active {
    background-color: #234975;
    border: 1px solid #4D88C9;
    color: #EEF5FC;
}
QListWidget::item:selected:hover {
    background-color: #3272BA;
    border: 1px solid #82BEFC;
    color: #FFFFFF;
}
QTreeWidget::item:hover, QTreeView::item:hover, QTableWidget::item:hover {
    background-color: #263A52;
    color: #F0F6FC;
}
QTreeWidget::item:selected, QTreeWidget::item:selected:active,
QTreeView::item:selected, QTreeView::item:selected:active,
QTableWidget::item:selected, QTableWidget::item:selected:active {
    background-color: #2E78C7;
    color: #FFFFFF;
}
QTreeWidget::item:selected:!active,
QTreeView::item:selected:!active,
QTableWidget::item:selected:!active {
    background-color: #244C7A;
    color: #EEF5FC;
}
QTreeWidget::item:selected:hover,
QTreeView::item:selected:hover,
QTableWidget::item:selected:hover {
    background-color: #3684D6;
    color: #FFFFFF;
}
QHeaderView::section {
    background-color: #252D38;
    color: #C9D4E0;
    border: none;
    border-right: 1px solid #323C4A;
    border-bottom: 1px solid #323C4A;
    padding: 4px 8px;
    font-weight: 600;
}
QFrame#PreviewPanel {
    background-color: #1B212A;
    border-left: 1px solid #323C4A;
}
QLabel#PreviewHeaderTitle {
    font-weight: 700;
    font-size: 10pt;
    color: #EEF3F8;
}
QLabel#PreviewMeta {
    color: #9AA8B8;
    font-size: 8.5pt;
}
QScrollArea#PreviewScrollArea {
    background-color: #161B22;
    border: 1px solid #323C4A;
}
QPlainTextEdit#PreviewTextEdit {
    background-color: #161B22;
    border: 1px solid #323C4A;
    border-radius: 3px;
    font-family: "Cascadia Code", "Consolas", "Courier New", monospace;
    font-size: 9pt;
    color: #E6EDF5;
}
QFrame#CustomStatusBar {
    background: qlineargradient(
        x1:0, y1:0, x2:0, y2:1,
        stop:0 #232A34,
        stop:1 #1B2129
    );
    border-top: 1px solid #323C4A;
}
QLabel#StatusPrimary {
    color: #E6EDF5;
    font-size: 8.8pt;
    font-weight: 600;
}
QLabel#StatusSecondary {
    color: #9AA8B8;
    font-size: 8.5pt;
}
QSplitter::handle {
    background-color: #2C3542;
}
QSplitter::handle:horizontal {
    width: 4px;
}
QSplitter::handle:vertical {
    height: 5px;
}
QSplitter::handle:hover {
    background-color: #4D80B8;
}
QPushButton#PrimaryButton {
    background-color: #2E6DB4;
    color: #FFFFFF;
    border: 1px solid #4085D4;
    border-radius: 4px;
    padding: 6px 16px;
    font-weight: 600;
}
QPushButton#PrimaryButton:hover {
    background-color: #397EC9;
}
QPushButton#PrimaryButton:pressed {
    background-color: #245994;
}
QPushButton#SecondaryButton {
    background-color: #28313D;
    color: #E6EDF5;
    border: 1px solid #3F4C5E;
    border-radius: 4px;
    padding: 6px 14px;
}
QPushButton#SecondaryButton:hover {
    background-color: #323E4D;
}
"""

APP_STYLESHEET = LIGHT_STYLESHEET
