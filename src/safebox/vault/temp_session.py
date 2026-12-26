"""Managed temporary directory for externally opened files with guaranteed cleanup and ACL/symlink protection."""

from __future__ import annotations

import atexit
import ctypes
import logging
import os
import secrets
import shutil
import stat
import sys
import tempfile
import weakref
from pathlib import Path
from typing import IO, TYPE_CHECKING

if TYPE_CHECKING:
    from safebox.vault.manager import VaultManager

TEMP_SESSION_PREFIX = "safebox_open_"
_LOCK_FILENAME = ".session.lock"
_temp_logger = logging.getLogger("safebox.security")


def _is_reparse_point(path: Path) -> bool:
    """Detect symlinks and Windows NTFS junctions to prevent traversal/wiping attacks."""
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


def _restrict_dir_acl_windows(path: Path) -> bool:
    """Restrict directory DACL on Windows NTFS to current user + SYSTEM (0o700 on POSIX). Returns True on success."""
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o700)
            return True
        except OSError:
            return False

    try:
        import ctypes.wintypes as wt

        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        kernel32.GetCurrentProcess.argtypes = []
        kernel32.GetCurrentProcess.restype = wt.HANDLE
        kernel32.CloseHandle.argtypes = [wt.HANDLE]
        kernel32.CloseHandle.restype = wt.BOOL
        kernel32.LocalFree.argtypes = [wt.HLOCAL]
        kernel32.LocalFree.restype = wt.HLOCAL

        advapi32.OpenProcessToken.argtypes = [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)]
        advapi32.OpenProcessToken.restype = wt.BOOL
        advapi32.GetTokenInformation.argtypes = [
            wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD),
        ]
        advapi32.GetTokenInformation.restype = wt.BOOL
        advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wt.LPWSTR)]
        advapi32.ConvertSidToStringSidW.restype = wt.BOOL
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wt.LPCWSTR, wt.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wt.ULONG),
        ]
        advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wt.BOOL
        advapi32.GetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(wt.BOOL), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wt.BOOL),
        ]
        advapi32.GetSecurityDescriptorDacl.restype = wt.BOOL
        advapi32.SetNamedSecurityInfoW.argtypes = [
            wt.LPWSTR, ctypes.c_int, wt.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
        ]
        advapi32.SetNamedSecurityInfoW.restype = wt.DWORD

        TOKEN_QUERY = 0x0008
        TokenUser = 1
        SE_FILE_OBJECT = 1
        DACL_SECURITY_INFORMATION = 0x00000004
        PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
        SDDL_REVISION_1 = 1

        token = wt.HANDLE()
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token)):
            return False
        try:
            needed = wt.DWORD(0)
            advapi32.GetTokenInformation(token, TokenUser, None, 0, ctypes.byref(needed))
            if needed.value == 0:
                return False
            buf = ctypes.create_string_buffer(needed.value)
            if not advapi32.GetTokenInformation(token, TokenUser, buf, needed.value, ctypes.byref(needed)):
                return False
            sid_ptr = ctypes.c_void_p.from_buffer(buf).value
            if not sid_ptr:
                return False
            sid_str_ptr = wt.LPWSTR()
            if not advapi32.ConvertSidToStringSidW(ctypes.c_void_p(sid_ptr), ctypes.byref(sid_str_ptr)):
                return False
            try:
                sid_str = sid_str_ptr.value
            finally:
                kernel32.LocalFree(sid_str_ptr)
        finally:
            kernel32.CloseHandle(token)

        if not sid_str:
            return False

        sddl = f"D:P(A;OICI;FA;;;{sid_str})(A;OICI;FA;;;SY)"
        sd_ptr = ctypes.c_void_p()
        if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, ctypes.byref(sd_ptr), None
        ):
            return False
        try:
            dacl_present = wt.BOOL()
            dacl_ptr = ctypes.c_void_p()
            dacl_defaulted = wt.BOOL()
            if advapi32.GetSecurityDescriptorDacl(
                sd_ptr, ctypes.byref(dacl_present), ctypes.byref(dacl_ptr), ctypes.byref(dacl_defaulted)
            ) and dacl_present.value:
                res = advapi32.SetNamedSecurityInfoW(
                    str(path),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    None,
                    None,
                    dacl_ptr,
                    None,
                )
                return res == 0
            return False
        finally:
            kernel32.LocalFree(sd_ptr)
    except Exception:
        return False


def _apply_motw_windows(path: Path) -> None:
    """Attach Windows Mark-of-the-Web (ZoneId=3) ADS so Office/Explorer enforce Protected View."""
    if sys.platform == "win32":
        try:
            with open(f"{path}:Zone.Identifier", "w", encoding="ascii") as ads:
                ads.write("[ZoneTransfer]\nZoneId=3\n")
        except OSError:
            pass


def _lock_file_nonblocking(fh: IO[bytes]) -> bool:
    """Acquire an exclusive non-blocking lock on an open file handle."""
    try:
        if sys.platform == "win32":
            import msvcrt

            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            return True
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
    except OSError:
        return False


def _unlock_file_handle(fh: IO[bytes]) -> None:
    try:
        if sys.platform == "win32":
            import msvcrt

            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


def _is_pid_running(pid: int) -> bool:
    """Best-effort check whether a process ID is currently alive."""
    if pid <= 0:
        return False
    if sys.platform == "win32":
        try:
            import ctypes.wintypes as wt

            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            kernel32 = ctypes.windll.kernel32
            kernel32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
            kernel32.OpenProcess.restype = wt.HANDLE
            kernel32.GetExitCodeProcess.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
            kernel32.GetExitCodeProcess.restype = wt.BOOL
            kernel32.CloseHandle.argtypes = [wt.HANDLE]
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                return False
            try:
                exit_code = wt.DWORD(0)
                if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return exit_code.value == STILL_ACTIVE
                return False
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return True
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except OSError:
        return True


def _is_session_dir_active(session_dir: Path) -> bool:
    """Return True if another SafeBox process currently holds the session lock."""
    lock_path = session_dir / _LOCK_FILENAME
    if not lock_path.is_file() or _is_reparse_point(lock_path):
        return False
    try:
        with lock_path.open("r+b") as fh:
            if not _lock_file_nonblocking(fh):
                return True
            _unlock_file_handle(fh)
            return False
    except PermissionError:
        # Handle leftover read-only lock files from crashed runs by checking recorded PID
        try:
            raw_pid = lock_path.read_text(encoding="ascii", errors="ignore").strip()
            if raw_pid.isdigit() and not _is_pid_running(int(raw_pid)):
                os.chmod(lock_path, stat.S_IWRITE | stat.S_IREAD)
                return False
        except OSError:
            pass
        return True
    except OSError:
        return True


def _secure_unlink(path: Path) -> bool:
    """Overwrite a regular file with zero bytes + fsync (TOCTOU/symlink-safe) before deleting it."""
    try:
        if _is_reparse_point(path):
            # Never follow symlinks/junctions; unlink only the link itself
            path.unlink(missing_ok=True)
            return not path.exists()
        lst = os.lstat(path)
        if not stat.S_ISREG(lst.st_mode):
            return not path.exists()
        flags = os.O_RDWR | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(path), flags)
        try:
            fst = os.fstat(fd)
            # Verify opened file matches lstat identity to defeat symlink-swap TOCTOU
            if stat.S_ISREG(fst.st_mode) and fst.st_dev == lst.st_dev and fst.st_ino == lst.st_ino:
                size = fst.st_size
                if size > 0:
                    chunk = b"\x00" * min(size, 1024 * 1024)
                    os.lseek(fd, 0, os.SEEK_SET)
                    remaining = size
                    while remaining > 0:
                        to_write = min(remaining, len(chunk))
                        os.write(fd, chunk[:to_write])
                        remaining -= to_write
                    os.fsync(fd)
        finally:
            os.close(fd)
        path.unlink(missing_ok=True)
        return not path.exists()
    except FileNotFoundError:
        return True
    except OSError:
        try:
            path.unlink(missing_ok=True)
            return not path.exists()
        except OSError:
            return False


class TempSessionManager:
    """Tracks decrypted files opened with external default apps and wipes them on close."""

    def __init__(self, base_temp_dir: Path | None = None) -> None:
        self._base_temp_dir = base_temp_dir
        self._session_dir: Path | None = None
        self._lock_fh: IO[bytes] | None = None
        self._tracked_files: list[Path] = []
        self_ref = weakref.ref(self)

        def _cleanup_on_exit() -> None:
            inst = self_ref()
            if inst is not None:
                inst.cleanup()

        self._atexit_cb = _cleanup_on_exit
        atexit.register(self._atexit_cb)

    @property
    def session_dir(self) -> Path | None:
        return self._session_dir

    def _ensure_session_dir(self) -> Path:
        if self._session_dir is None or not self._session_dir.exists() or _is_reparse_point(self._session_dir):
            self._release_session_lock()
            parent = str(self._base_temp_dir) if self._base_temp_dir is not None else None
            session_dir = Path(tempfile.mkdtemp(prefix=TEMP_SESSION_PREFIX, dir=parent))
            if not _restrict_dir_acl_windows(session_dir):
                shutil.rmtree(session_dir, ignore_errors=True)
                raise PermissionError(
                    "Sichere Zugriffsrechte (ACL) für das temporäre Sitzungsverzeichnis konnten nicht gesetzt werden."
                )
            self._session_dir = session_dir
            self._acquire_session_lock(session_dir)
        elif self._lock_fh is None:
            if not self._acquire_session_lock(self._session_dir):
                # Existing dir could not be locked (e.g. another process claimed it); start a fresh one
                parent = str(self._base_temp_dir) if self._base_temp_dir is not None else None
                session_dir = Path(tempfile.mkdtemp(prefix=TEMP_SESSION_PREFIX, dir=parent))
                if not _restrict_dir_acl_windows(session_dir):
                    shutil.rmtree(session_dir, ignore_errors=True)
                    raise PermissionError(
                        "Sichere Zugriffsrechte (ACL) für das temporäre Sitzungsverzeichnis konnten nicht gesetzt werden."
                    )
                self._session_dir = session_dir
                self._acquire_session_lock(session_dir)
        return self._session_dir

    def _acquire_session_lock(self, session_dir: Path) -> bool:
        self._release_session_lock()
        lock_path = session_dir / _LOCK_FILENAME
        try:
            fh = lock_path.open("w+b")
            fh.write(f"{os.getpid()}\n".encode("ascii"))
            fh.flush()
            if _lock_file_nonblocking(fh):
                self._lock_fh = fh
                return True
            fh.close()
            _temp_logger.warning("event=temp_session_lock_failed reason=already_locked")
            return False
        except OSError:
            _temp_logger.warning("event=temp_session_lock_failed reason=os_error")
            return False

    def _release_session_lock(self) -> None:
        if self._lock_fh is not None:
            try:
                _unlock_file_handle(self._lock_fh)
                self._lock_fh.close()
            except OSError:
                pass
            self._lock_fh = None

    def extract_for_external_open(self, vault: VaultManager, entry_id: str) -> Path:
        """Decrypt a vault file into the tracked session temp folder under an opaque filename."""
        session_dir = self._ensure_session_dir()
        entry = vault.get_entry(entry_id)
        ext = entry.extension if entry.extension.startswith(".") and len(entry.extension) <= 16 else ""
        opaque_name = f"sbx_{secrets.token_hex(8)}{ext}"
        dst_path = session_dir / opaque_name
        exported_path = vault.export_entry_to_path(entry_id, dst_path)
        _apply_motw_windows(exported_path)
        self._tracked_files.append(exported_path)
        return exported_path

    def cleanup(self) -> list[Path]:
        """Wipe and remove all temporary files and the session folder. Returns any still-locked files."""
        locked_files: list[Path] = []
        for fpath in list(self._tracked_files):
            if not _secure_unlink(fpath):
                locked_files.append(fpath)
        self._tracked_files = list(locked_files)

        if self._session_dir is not None and self._session_dir.exists() and not _is_reparse_point(self._session_dir):
            for dirpath, dirnames, filenames in os.walk(self._session_dir, topdown=False, followlinks=False):
                for fname in filenames:
                    if fname == _LOCK_FILENAME:
                        continue
                    child = Path(dirpath) / fname
                    if not _secure_unlink(child):
                        if child not in locked_files:
                            locked_files.append(child)
                for dname in dirnames:
                    dpath = Path(dirpath) / dname
                    try:
                        if _is_reparse_point(dpath):
                            dpath.unlink(missing_ok=True)
                        else:
                            dpath.rmdir()
                    except OSError:
                        pass
            if not locked_files:
                self._release_session_lock()
                _secure_unlink(self._session_dir / _LOCK_FILENAME)
                shutil.rmtree(self._session_dir, ignore_errors=True)
                self._session_dir = None
        else:
            self._release_session_lock()
            self._session_dir = None

        return locked_files

    @staticmethod
    def cleanup_stale_sessions(base_temp_dir: Path | None = None) -> int:
        """Remove leftover safebox_open_* temp folders from crashed runs without following links/junctions."""
        root = base_temp_dir or Path(tempfile.gettempdir())
        removed = 0
        try:
            for item in root.iterdir():
                if not item.name.startswith(TEMP_SESSION_PREFIX):
                    continue
                if _is_reparse_point(item) or not item.is_dir():
                    continue
                if _is_session_dir_active(item):
                    continue
                try:
                    all_removed = True
                    for dirpath, dirnames, filenames in os.walk(item, topdown=False, followlinks=False):
                        for fname in filenames:
                            fpath = Path(dirpath) / fname
                            if not _secure_unlink(fpath):
                                all_removed = False
                        for dname in dirnames:
                            dpath = Path(dirpath) / dname
                            try:
                                if _is_reparse_point(dpath):
                                    dpath.unlink(missing_ok=True)
                                else:
                                    dpath.rmdir()
                            except OSError:
                                all_removed = False
                    if all_removed:
                        item.rmdir()
                        removed += 1
                except OSError:
                    continue
        except OSError:
            pass
        return removed
