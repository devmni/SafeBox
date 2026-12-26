"""Portable UI settings persistence (theme, view mode, panel states, auto-lock)."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from safebox.constants import DEFAULT_AUTO_LOCK_MINUTES
from safebox.vault.discovery import get_app_base_dir

SETTINGS_FILE = "settings.json"


class AppSettings:
    """Stores lightweight UI settings portably next to the app (trace-free in-RAM fallback if read-only)."""

    DEFAULTS: dict[str, Any] = {
        "theme": "light",
        "view_mode": "icons",
        "computer_collapsed": False,
        "computer_visible": True,
        "preview_visible": True,
        "title_bar_visible": True,
        "status_bar_visible": True,
        "video_autoplay": True,
        "language": "en",
        "auto_lock_minutes": DEFAULT_AUTO_LOCK_MINUTES,
        "tree_column_widths": [380, 120, 110, 150],
        "computer_column_widths": [320, 100, 140],
        "sort_by": "name",
        "sort_order": "asc",
    }

    def __init__(
        self,
        settings_path: Path | None = None,
        *,
        allow_host_fallback: bool = False,
    ) -> None:
        self._path: Path | None = (
            settings_path if settings_path is not None else self._resolve_path(allow_host_fallback)
        )
        self._data: dict[str, Any] = dict(self.DEFAULTS)
        self._load()

    @staticmethod
    def _resolve_path(allow_host_fallback: bool) -> Path | None:
        portable = get_app_base_dir() / SETTINGS_FILE
        try:
            if portable.exists():
                if os.access(portable, os.W_OK):
                    return portable
            elif portable.parent.is_dir() and os.access(portable.parent, os.W_OK):
                return portable
        except OSError:
            pass
        if not allow_host_fallback:
            return None
        fallback = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "SafeBox"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback / SETTINGS_FILE

    def _load(self) -> None:
        if self._path is None or not self._path.is_file():
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._data.update(raw)
        except (OSError, ValueError):
            pass

    def save(self) -> None:
        if self._path is None:
            return
        tmp_path: Path | None = None
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".sbx_set_", suffix=".tmp", dir=str(self._path.parent))
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(json.dumps(self._data, indent=2, ensure_ascii=False))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self._path)
        except OSError:
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, self.DEFAULTS.get(key, default))

    def set(self, key: str, value: Any) -> None:
        self._data[key] = value
        self.save()
