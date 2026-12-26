"""Fixed built-in JSON-based internationalization (i18n) for SafeBox."""

from __future__ import annotations

import json
import os
import sys
import re
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QMessageBox, QWidget

DEFAULT_LANGUAGE = "en"
_MAX_LOCALE_FILE_BYTES = 512 * 1024  # 512 KiB ceiling against malformed JSON files

# Strict built-in allowlist of bundled languages (arbitrary drop-in files in locales/ are ignored).
SUPPORTED_LANGUAGES: dict[str, str] = {
    "en": "English",
    "de": "Deutsch",
    "bs": "Bosanski",
    "cs": "Čeština",
    "da": "Dansk",
    "es": "Español",
    "fr": "Français",
    "hr": "Hrvatski",
    "hu": "Magyar",
    "it": "Italiano",
    "ja": "日本語",
    "ko": "한국어",
    "pl": "Polski",
    "pt-br": "Português (Brasil)",
    "pt-pt": "Português (Portugal)",
    "ro": "Română",
    "ru": "Русский",
    "sk": "Slovenčina",
    "sr": "Српски",
    "sv": "Svenska",
    "tr": "Türkçe",
    "zh-cn": "简体中文",
    "zh-tw": "繁體中文",
}

# Only allow flat identifier keys and simple numeric format specifiers (no attribute/index traversal)
_PLACEHOLDER_RE = re.compile(r"\{([a-zA-Z0-9_]+)(?::([0-9.a-zA-Z]+))?\}")

_current_lang: str = DEFAULT_LANGUAGE
_translations: dict[str, str] = {}
_fallback_translations: dict[str, str] = {}


def _is_reparse_point(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(os, "isjunction", None)
    if is_junction is not None:
        try:
            if is_junction(path):
                return True
        except OSError:
            pass
    return False


def _locales_dir() -> Path:
    if getattr(sys, "frozen", False):
        exe_locales = Path(sys.executable).resolve().parent / "locales"
        if exe_locales.is_dir():
            return exe_locales
    return Path(__file__).resolve().parent / "locales"


def _load_json(lang_code: str) -> dict[str, str]:
    code = lang_code.lower().strip()
    if code not in SUPPORTED_LANGUAGES:
        return {}
    loc_dir = _locales_dir()
    path = loc_dir / f"{code}.json"
    try:
        if _is_reparse_point(path) or not path.is_file():
            return {}
        resolved_dir = loc_dir.resolve()
        resolved_file = path.resolve()
        if resolved_file.parent != resolved_dir:
            return {}
        if path.stat().st_size > _MAX_LOCALE_FILE_BYTES:
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return {
                str(k): str(v)
                for k, v in data.items()
                if isinstance(k, str) and isinstance(v, (str, int, float, bool))
            }
    except (OSError, ValueError):
        pass
    return {}


def get_supported_languages() -> dict[str, str]:
    """Return the fixed built-in allowlist of bundled languages."""
    return dict(SUPPORTED_LANGUAGES)


def set_language(lang_code: str) -> str:
    """Switch active UI language to a built-in language (fallback 'en')."""
    global _current_lang, _translations, _fallback_translations
    code = str(lang_code or DEFAULT_LANGUAGE).strip().lower()
    if code not in SUPPORTED_LANGUAGES:
        code = DEFAULT_LANGUAGE
    _fallback_translations = _load_json(DEFAULT_LANGUAGE)
    _current_lang = code
    _translations = _fallback_translations if code == DEFAULT_LANGUAGE else _load_json(code)
    return _current_lang


def get_language() -> str:
    return _current_lang


def tr(key: str, **kwargs: Any) -> str:
    """Look up a localized string by key and safely substitute placeholders without str.format() traversal."""
    if not _translations and not _fallback_translations:
        set_language(_current_lang)
    template = _translations.get(key) or _fallback_translations.get(key) or key
    if not kwargs:
        return template

    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        fmt = match.group(2)
        if name not in kwargs:
            return match.group(0)
        val = kwargs[name]
        if fmt and isinstance(val, (int, float)):
            try:
                return format(val, fmt)
            except (ValueError, TypeError):
                return str(val)
        return str(val)

    return _PLACEHOLDER_RE.sub(_replace, template)


def ask_yes_no(parent: QWidget | None, title: str, text: str) -> bool:
    """Show a confirmation dialog with properly localized Yes/No buttons and PlainText rendering."""
    box = QMessageBox(parent)
    box.setIcon(QMessageBox.Icon.Question)
    box.setTextFormat(Qt.TextFormat.PlainText)
    box.setWindowTitle(title)
    box.setText(text)
    msg_lbl = box.findChild(QLabel, "qt_msgbox_label")
    if msg_lbl is not None:
        msg_lbl.setWordWrap(True)
    yes_btn = box.addButton(tr("common.yes"), QMessageBox.ButtonRole.YesRole)
    no_btn = box.addButton(tr("common.no"), QMessageBox.ButtonRole.NoRole)
    box.setDefaultButton(no_btn)
    box.exec()
    return box.clickedButton() is yes_btn
