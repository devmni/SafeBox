"""Multi-vault registry and automatic drive/root vault discovery."""

from __future__ import annotations

import ctypes
import json
import os
import sys
import tempfile
import uuid
from pathlib import Path

from safebox.constants import (
    DEFAULT_VAULT_NAME,
    KDF_ARGON2ID,
    VAULT_CONFIG_FILE,
    VAULT_REGISTRY_FILE,
)
from safebox.vault.models import VaultInfo

_IGNORED_ROOT_DIRS = frozenset({
    "$recycle.bin",
    "system volume information",
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "recovery",
    "perflogs",
    "msocache",
})


def get_app_base_dir() -> Path:
    """Return directory containing the executable (when frozen) or project root."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[3]


def get_drive_root(base_dir: Path | None = None) -> Path:
    """Return the root path of the drive holding base_dir (e.g., E:\\ on Windows)."""
    target = (base_dir or get_app_base_dir()).resolve()
    if target.drive:
        return Path(f"{target.drive}\\")
    return Path(target.anchor or "/")


_FORBIDDEN_DISPLAY_CHARS = frozenset('/\\:\x00<>"|?*') | frozenset(chr(c) for c in range(1, 32)) | frozenset({
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069", "\u200e", "\u200f",
})


def is_safe_local_path(raw: str | Path) -> bool:
    """Reject UNC network paths (\\\\server\\share, \\\\?\\UNC\\...) and Windows drive-relative paths."""
    s = str(raw).strip()
    if not s or "\x00" in s:
        return False
    if sys.platform == "win32":
        if s.startswith("\\\\?\\"):
            rest = s[4:]
            return len(rest) >= 3 and rest[0].isalpha() and rest[1] == ":" and rest[2] in ("\\", "/")
        if s.startswith(("\\\\", "//")):
            return False
        if len(s) >= 2 and s[1] == ":":
            return s[0].isalpha() and len(s) >= 3 and s[2] in ("\\", "/")
        return not s.startswith(("\\", "/"))
    return not s.startswith("//")


def _sanitize_display_text(value: str, fallback: str, max_len: int = 100) -> str:
    cleaned = "".join(ch for ch in value.strip() if ch not in _FORBIDDEN_DISPLAY_CHARS).strip()
    return (cleaned or fallback)[:max_len]


def _get_user_documents_dir() -> Path:
    """Resolve the current user's Documents directory (honoring Windows Known Folder redirection)."""
    if sys.platform == "win32":
        try:
            class _GUID(ctypes.Structure):
                _fields_ = [
                    ("Data1", ctypes.c_uint32),
                    ("Data2", ctypes.c_uint16),
                    ("Data3", ctypes.c_uint16),
                    ("Data4", ctypes.c_ubyte * 8),
                ]

            folder_id = uuid.UUID("{FDD39AD0-238F-46F9-ADB4-6C85480369C7}")
            guid = _GUID.from_buffer_copy(folder_id.bytes_le)
            path_ptr = ctypes.c_wchar_p()
            shell32 = ctypes.windll.shell32
            ole32 = ctypes.windll.ole32
            shell32.SHGetKnownFolderPath.argtypes = [
                ctypes.POINTER(_GUID), ctypes.c_uint32, ctypes.c_void_p, ctypes.POINTER(ctypes.c_wchar_p),
            ]
            shell32.SHGetKnownFolderPath.restype = ctypes.c_long
            ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
            if shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(path_ptr)) == 0:
                try:
                    if path_ptr.value:
                        candidate = Path(path_ptr.value)
                        if candidate.is_dir():
                            return candidate
                finally:
                    ole32.CoTaskMemFree(path_ptr)
        except Exception:
            pass
    docs = Path.home() / "Documents"
    return docs if docs.is_dir() else Path.home()


def get_default_new_vault_path(base_dir: Path | None = None) -> Path:
    """Suggest drive root (e.g. E:\\MyVault), or user's Documents folder when running on C:\\ or POSIX."""
    drive_root = get_drive_root(base_dir)
    if sys.platform != "win32" or not drive_root.drive or drive_root.drive.upper() == "C:":
        return _get_user_documents_dir() / DEFAULT_VAULT_NAME
    return drive_root / DEFAULT_VAULT_NAME


_MAX_CONFIG_FILE_BYTES = 1024 * 1024  # 1 MiB ceiling for vault.sbx / vaults.json metadata


def _is_reparse_point(path: Path) -> bool:
    """Detect symlinks and Windows NTFS junctions before calling resolve()/is_dir()."""
    if path.is_symlink():
        return True
    is_junction = getattr(os.path, "isjunction", None)
    if is_junction is not None:
        try:
            if is_junction(path):
                return True
        except OSError:
            pass
    return False


def _read_text_limited(path: Path, max_bytes: int = _MAX_CONFIG_FILE_BYTES) -> str | None:
    """Read a UTF-8 metadata file only if it is a regular non-link file within max_bytes."""
    try:
        if _is_reparse_point(path) or not path.is_file():
            return None
        if path.stat().st_size > max_bytes:
            return None
        return path.read_text(encoding="utf-8")
    except OSError:
        return None


def is_valid_vault_dir(path: Path) -> bool:
    """Return True if path is a safe local directory containing a readable SafeBox vault configuration."""
    if not is_safe_local_path(path):
        return False
    try:
        cfg_path = path / VAULT_CONFIG_FILE
        return (
            not _is_reparse_point(path)
            and path.is_dir()
            and not _is_reparse_point(cfg_path)
            and cfg_path.is_file()
        )
    except OSError:
        return False


def read_vault_info(path: Path, *, is_default_discovered: bool = False) -> VaultInfo | None:
    """Read non-sensitive metadata from vault.sbx without unlocking the vault."""
    if not is_safe_local_path(path):
        return None
    try:
        if _is_reparse_point(path) or not path.is_dir():
            return None
    except OSError:
        return None
    cfg_path = path / VAULT_CONFIG_FILE
    raw_text = _read_text_limited(cfg_path)
    if raw_text is None:
        return None
    try:
        data = json.loads(raw_text)
        if not isinstance(data, dict):
            return None
        kdf = data.get("kdf", {})
        if not isinstance(kdf, dict):
            kdf = {}
        return VaultInfo(
            path=path.resolve(),
            name=_sanitize_display_text(str(data.get("name") or path.name), path.name),
            vault_id=_sanitize_display_text(str(data.get("vault_id") or ""), "", max_len=64),
            cipher=_sanitize_display_text(str(data.get("cipher") or "AES-256-XTS"), "AES-256-XTS", max_len=32),
            kdf_algorithm=_sanitize_display_text(str(kdf.get("algorithm") or KDF_ARGON2ID), KDF_ARGON2ID, max_len=32),
            is_default_discovered=is_default_discovered,
        )
    except (OSError, ValueError, TypeError):
        return None


class VaultRegistry:
    """Stores recently opened/created vault paths portably next to the app (no silent host-disk leaks)."""

    def __init__(
        self,
        registry_path: Path | None = None,
        *,
        allow_host_fallback: bool = False,
    ) -> None:
        self._path: Path | None = (
            registry_path if registry_path is not None else self._resolve_registry_path(allow_host_fallback)
        )
        self._memory_paths: list[Path] = []

    @staticmethod
    def _resolve_registry_path(allow_host_fallback: bool) -> Path | None:
        portable_path = get_app_base_dir() / VAULT_REGISTRY_FILE
        try:
            if portable_path.exists():
                if os.access(portable_path, os.W_OK):
                    return portable_path
            elif portable_path.parent.is_dir() and os.access(portable_path.parent, os.W_OK):
                return portable_path
        except OSError:
            pass
        if not allow_host_fallback:
            return None
        fallback_dir = Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "SafeBox"
        fallback_dir.mkdir(parents=True, exist_ok=True)
        return fallback_dir / VAULT_REGISTRY_FILE

    @property
    def path(self) -> Path | None:
        return self._path

    def load_paths(self) -> list[Path]:
        if self._path is None:
            return [p for p in self._memory_paths if is_valid_vault_dir(p)]
        raw_text = _read_text_limited(self._path)
        if raw_text is None:
            return []
        try:
            raw = json.loads(raw_text)
            if not isinstance(raw, dict):
                return []
            paths = raw.get("vaults", [])
            if not isinstance(paths, list):
                return []
            base_dir = self._path.parent.resolve()
            result: list[Path] = []
            for item in paths:
                raw_str = str(item).strip()
                if not raw_str or "\x00" in raw_str or not is_safe_local_path(raw_str):
                    continue
                p = Path(raw_str)
                if not p.is_absolute():
                    cur = base_dir
                    has_reparse = False
                    for part in p.parts:
                        if part in ("", "."):
                            continue
                        cur = cur / part
                        if part != ".." and _is_reparse_point(cur):
                            has_reparse = True
                            break
                    if has_reparse:
                        continue
                    p = (base_dir / p).resolve()
                if is_valid_vault_dir(p):
                    result.append(p.resolve())
            return result
        except (OSError, ValueError, TypeError):
            return []

    def save_paths(self, paths: list[Path]) -> None:
        unique_paths: list[Path] = []
        unique: list[str] = []
        seen: set[str] = set()
        base_dir = self._path.parent.resolve() if self._path is not None else None
        for p in paths:
            if not is_safe_local_path(p):
                continue
            resolved = p.resolve()
            norm = str(resolved)
            key = norm.lower()
            if key not in seen:
                seen.add(key)
                stored = norm
                if base_dir is not None:
                    try:
                        if sys.platform == "win32":
                            if resolved.drive and resolved.drive.lower() == base_dir.drive.lower():
                                stored = os.path.relpath(resolved, base_dir)
                        else:
                            stored = str(resolved.relative_to(base_dir))
                    except ValueError:
                        stored = norm
                unique.append(stored)
                unique_paths.append(resolved)
        self._memory_paths = unique_paths
        if self._path is None:
            return
        payload = {"vaults": unique}
        tmp_path: Path | None = None
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".sbx_reg_", suffix=".tmp", dir=str(self._path.parent))
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(json.dumps(payload, indent=2, ensure_ascii=False))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self._path)
        except OSError:
            if tmp_path is not None and tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    def register(self, vault_dir: Path) -> None:
        resolved = vault_dir.resolve()
        current = self.load_paths()
        updated = [resolved] + [p for p in current if str(p).lower() != str(resolved).lower()]
        self.save_paths(updated)

    def unregister(self, vault_dir: Path) -> None:
        resolved = str(vault_dir.resolve()).lower()
        current = self.load_paths()
        self.save_paths([p for p in current if str(p).lower() != resolved])

    def clear(self) -> None:
        """Remove all saved recent vault paths from vaults.json."""
        self.save_paths([])


def discover_vaults(
    base_dir: Path | None = None,
    registry: VaultRegistry | None = None,
) -> list[VaultInfo]:
    """Discover vaults prioritizing default MyVault parallel to exe and in drive root."""
    app_dir = (base_dir or get_app_base_dir()).resolve()
    drive_root = get_drive_root(app_dir)

    discovered: list[VaultInfo] = []
    seen: set[str] = set()

    def _add_if_valid(candidate: Path, *, is_default: bool = False) -> None:
        try:
            if _is_reparse_point(candidate):
                return
            resolved = candidate.resolve()
        except OSError:
            return
        key = str(resolved).lower()
        if key in seen:
            return
        info = read_vault_info(resolved, is_default_discovered=is_default)
        if info is not None:
            seen.add(key)
            discovered.append(info)

    # 1 & 2: Default MyVault parallel to exe or in drive root
    _add_if_valid(app_dir / DEFAULT_VAULT_NAME, is_default=True)
    if drive_root != app_dir:
        _add_if_valid(drive_root / DEFAULT_VAULT_NAME, is_default=True)

    # 3: Any other vault folder directly inside app_dir
    try:
        for child in sorted(app_dir.iterdir(), key=lambda p: p.name.lower()):
            if not _is_reparse_point(child) and child.is_dir():
                _add_if_valid(child, is_default=False)
    except OSError:
        pass

    # 4: Any other vault folder directly in drive_root (skip system folders)
    if drive_root != app_dir:
        try:
            for child in sorted(drive_root.iterdir(), key=lambda p: p.name.lower()):
                if (
                    not _is_reparse_point(child)
                    and child.is_dir()
                    and child.name.lower() not in _IGNORED_ROOT_DIRS
                ):
                    _add_if_valid(child, is_default=False)
        except OSError:
            pass

    # 5: Registered vaults from previous sessions
    reg = registry or VaultRegistry()
    for reg_path in reg.load_paths():
        _add_if_valid(reg_path, is_default=False)

    return discovered
