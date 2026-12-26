"""Encrypted Vault Folder Manager (per-file AES-256-XTS + encrypted metadata index)."""

from __future__ import annotations

import base64
import json
import logging
import os
import queue
import re
import shutil
import stat
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Callable

from safebox.constants import (
    INDEX_MAGIC,
    IO_BUFFER_SIZE,
    KDF_ARGON2ID,
    KDF_PBKDF2,
    MASTER_SECRET_SIZE,
    MIN_PASSWORD_LENGTH,
    MIN_PASSWORD_UNIQUE_CHARS,
    SALT_SIZE,
    SMALL_FILE_SINGLE_READ_LIMIT,
    VAULT_CONFIG_FILE,
    VAULT_DATA_DIR,
    VAULT_FORMAT_VERSION,
    VAULT_INDEX_FILE,
)
from safebox.crypto import (
    CancelCheck,
    CryptoError,
    IntegrityError,
    InvalidFormatError,
    KDFParams,
    OperationCancelledError,
    ProgressCallback,
    SecureBuffer,
    decrypt_bytes,
    decrypt_file_to_bytes,
    decrypt_stream,
    derive_kek_secure,
    encrypt_bytes,
    encrypt_file_from_path,
    reencrypt_file_stream,
    unwrap_master_secret_secure,
    verify_file_integrity,
    wrap_master_secret,
)
from safebox.crypto.xts import HEADER_SIZE, HMAC_SIZE, decrypt_verified_single_read
from safebox.vault.models import (
    ROOT_ENTRY_ID,
    IntegrityIssue,
    IntegrityReport,
    SubtreeStats,
    VaultEntry,
    VaultStats,
)

_INDEX_PURPOSE = b"safebox-index-v1"
_LEGACY_FILE_PURPOSE = b"safebox-file-v1"
_BLOB_BINDING_VERSION = 3
_INDEX_BINDING_VERSION = 3
_MAX_CONFIG_FILE_BYTES = 1024 * 1024      # 1 MiB ceiling for vault.sbx
_MAX_INDEX_FILE_BYTES = 64 * 1024 * 1024  # 64 MiB ceiling for index.sbm

_BLOB_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_MAX_ENTRY_NAME_LEN = 255
_MAX_VAULT_NAME_LEN = 100
_WIN_RESERVED_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
})
_FORBIDDEN_NAME_CHARS = frozenset('/\\:\x00<>"|?*') | frozenset(chr(c) for c in range(1, 32))
_BIDI_CONTROL_CHARS = frozenset({
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069", "\u200e", "\u200f",
})

security_logger = logging.getLogger("safebox.security")
if not security_logger.handlers:
    security_logger.addHandler(logging.NullHandler())
security_logger.propagate = False


class VaultError(Exception):
    """Raised on vault operational or structural errors."""


class _BoundedCommitFinisher:
    """Single background thread running flush() + os.fsync() + close() + os.replace() sequentially.

    Overlaps slow USB fsync/metadata flushes of file N with reading/crypto of file N+1 while
    preserving strict crash durability and bounded queue depth.
    """

    def __init__(self, max_pending: int = 2) -> None:
        self._q: queue.Queue[Callable[[], None] | None] = queue.Queue(maxsize=max(1, max_pending))
        self._err_lock = threading.Lock()
        self._err: BaseException | None = None
        self._thread = threading.Thread(target=self._run, name="safebox-fsync-finisher", daemon=True)
        self._closed = False
        self._thread.start()

    def _run(self) -> None:
        while True:
            job = self._q.get()
            if job is None:
                return
            try:
                job()
            except BaseException as exc:
                with self._err_lock:
                    if self._err is None:
                        self._err = exc

    def submit(self, job: Callable[[], None]) -> None:
        self.raise_if_failed()
        self._q.put(job)

    def raise_if_failed(self) -> None:
        with self._err_lock:
            if self._err is not None:
                raise self._err

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._q.put(None)
            self._thread.join()
        self.raise_if_failed()


def _is_reparse_point(path: str | Path) -> bool:
    """Detect symlinks and Windows NTFS directory junctions safely."""
    if os.path.islink(path):
        return True
    is_junction = getattr(os.path, "isjunction", None)
    if is_junction is not None:
        try:
            if is_junction(path):
                return True
        except OSError:
            pass
    return False


def _secure_wipe_file(path: Path) -> None:
    """Best-effort zero-overwrite with fsync before unlinking a temporary plaintext file."""
    try:
        if path.is_file() and not _is_reparse_point(path):
            size = path.stat().st_size
            if size > 0:
                chunk = b"\x00" * min(size, 1024 * 1024)
                with path.open("r+b", buffering=0) as f:
                    remaining = size
                    while remaining > 0:
                        to_write = min(remaining, len(chunk))
                        f.write(chunk[:to_write])
                        remaining -= to_write
                    f.flush()
                    os.fsync(f.fileno())
            path.unlink(missing_ok=True)
    except OSError:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def _secure_wipe_and_unlink_blob(
    path: Path,
    data_root: Path,
    *,
    progress_cb: Callable[[int], None] | None = None,
    cancel_check: CancelCheck | None = None,
) -> tuple[bool, bool]:
    """TOCTOU/symlink-safe zero-overwrite + fsync + unlink for an encrypted vault blob.

    Returns (removed_ok, was_cancelled). If cancelled mid-overwrite, the partially zeroed
    blob is still unlinked because its index entry has already been committed away.
    """
    was_cancelled = False
    try:
        if _is_reparse_point(path):
            # Never follow symlinks or NTFS junctions; unlink only if strictly inside data_root
            if data_root.resolve() in path.parent.resolve().parents or path.parent.resolve() == data_root.resolve():
                path.unlink(missing_ok=True)
                return not path.exists(), False
            return False, False

        data_resolved = data_root.resolve()
        blob_resolved = path.resolve()
        if data_resolved not in blob_resolved.parents:
            return False, False

        lst = os.lstat(blob_resolved)
        if not stat.S_ISREG(lst.st_mode):
            return False, False

        flags = os.O_RDWR | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(blob_resolved), flags)
        try:
            fst = os.fstat(fd)
            if stat.S_ISREG(fst.st_mode) and fst.st_dev == lst.st_dev and fst.st_ino == lst.st_ino:
                size = fst.st_size
                if size > 0:
                    chunk = b"\x00" * min(size, 262144)
                    os.lseek(fd, 0, os.SEEK_SET)
                    remaining = size
                    while remaining > 0:
                        if cancel_check and cancel_check():
                            was_cancelled = True
                            break
                        to_write = min(remaining, len(chunk))
                        os.write(fd, chunk[:to_write])
                        remaining -= to_write
                        if progress_cb:
                            progress_cb(to_write)
                    os.fsync(fd)
        finally:
            os.close(fd)

        blob_resolved.unlink(missing_ok=True)
        return not blob_resolved.exists(), was_cancelled
    except FileNotFoundError:
        return True, False
    except OSError:
        try:
            if not _is_reparse_point(path) and data_root.resolve() in path.resolve().parents:
                path.unlink(missing_ok=True)
                return not path.exists(), was_cancelled
        except OSError:
            pass
        return False, was_cancelled


def _sanitize_entry_name(name: str) -> str:
    """Validate and normalize a virtual file/folder name against path traversal and OS hazards."""
    if not isinstance(name, str):
        raise VaultError("Ungültiger Datei- oder Ordnername.")
    cleaned = name.strip().rstrip(". ")
    if not cleaned or cleaned in {".", ".."}:
        raise VaultError("Ungültiger Datei- oder Ordnername.")
    if len(cleaned) > _MAX_ENTRY_NAME_LEN:
        raise VaultError(f"Name überschreitet die maximale Länge von {_MAX_ENTRY_NAME_LEN} Zeichen.")
    if any(ch in _FORBIDDEN_NAME_CHARS or ch in _BIDI_CONTROL_CHARS for ch in cleaned):
        raise VaultError("Name darf keine Pfadtrennzeichen oder unzulässigen Steuerzeichen enthalten.")
    stem = cleaned.split(".", 1)[0].upper()
    if stem in _WIN_RESERVED_NAMES:
        raise VaultError(f"Reservierter Windows-Dateiname nicht zulässig: '{cleaned}'.")
    return cleaned


def _sanitize_vault_name(name: str) -> str:
    """Validate and sanitize a vault display name against control chars, BiDi spoofing, and HTML injection."""
    if not isinstance(name, str):
        raise VaultError("Ungültiger Tresor-Name.")
    cleaned = "".join(
        ch for ch in name.strip() if ch not in _FORBIDDEN_NAME_CHARS and ch not in _BIDI_CONTROL_CHARS
    ).strip()
    if not cleaned:
        raise VaultError("Ungültiger Tresor-Name.")
    return cleaned[:_MAX_VAULT_NAME_LEN]


def _validate_blob_id(blob_id: str) -> str:
    """Ensure blob_id is a strict 32-char lowercase hex UUID to prevent path traversal."""
    if not isinstance(blob_id, str) or not _BLOB_ID_RE.fullmatch(blob_id):
        raise VaultError("Ungültige Blob-ID im Tresor-Index.")
    return blob_id


def _validate_new_password(password: str) -> None:
    """Enforce minimum password length and character diversity for newly set vault passwords."""
    if not password:
        raise VaultError("Das Passwort darf nicht leer sein.")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise VaultError(
            f"Das Passwort muss mindestens {MIN_PASSWORD_LENGTH} Zeichen lang sein."
        )
    if len(set(password)) < MIN_PASSWORD_UNIQUE_CHARS:
        raise VaultError(
            f"Das Passwort muss mindestens {MIN_PASSWORD_UNIQUE_CHARS} verschiedene Zeichen enthalten."
        )


def _config_aad(config: dict) -> bytes:
    """Build canonical Associated Data (AAD) over non-wrapped vault.sbx metadata."""
    aad_dict = {k: v for k, v in config.items() if k != "wrapped_master_key"}
    return json.dumps(aad_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _safe_child_path(base_dir: Path, name: str) -> Path:
    """Join a sanitized entry name under base_dir and strictly verify containment."""
    safe_name = _sanitize_entry_name(name)
    base_resolved = base_dir.resolve()
    candidate = (base_resolved / safe_name).resolve()
    if candidate.parent != base_resolved:
        raise VaultError(f"Pfadausbruch beim Export verhindert: '{name}'.")
    return candidate


class VaultManager:
    """Manages an unlocked AES-256-XTS encrypted folder vault (thread-safe)."""

    def __init__(
        self,
        vault_dir: Path,
        config: dict,
        master_secret: SecureBuffer,
        entries: dict[str, VaultEntry],
        *,
        index_generation: int = 0,
    ) -> None:
        self._lock = threading.RLock()
        self._vault_dir = vault_dir.resolve()
        self._config = config
        self._master_secret: SecureBuffer | None = master_secret
        self._entries: dict[str, VaultEntry] = entries
        self._index_generation: int = index_generation
        self._locked = False

    # ------------------------------------------------------------------
    # Lifecycle: Create, Open, Lock, Change Password
    # ------------------------------------------------------------------
    @classmethod
    def create_vault(
        cls,
        vault_dir: Path,
        password: str,
        *,
        name: str | None = None,
        kdf_params: KDFParams | None = None,
    ) -> VaultManager:
        """Initialize a brand-new encrypted vault folder on disk."""
        _validate_new_password(password)

        target_dir = vault_dir.resolve()
        cfg_path = target_dir / VAULT_CONFIG_FILE
        if cfg_path.exists():
            raise VaultError(f"In '{target_dir}' existiert bereits ein Tresor.")

        target_dir.mkdir(parents=True, exist_ok=True)
        (target_dir / VAULT_DATA_DIR).mkdir(parents=True, exist_ok=True)

        params = kdf_params or KDFParams()
        salt = os.urandom(SALT_SIZE)
        master_secret_buf = SecureBuffer(os.urandom(MASTER_SECRET_SIZE))

        now = time.time()
        vault_id = uuid.uuid4().hex
        safe_name = _sanitize_vault_name(name or target_dir.name)
        config: dict = {
            "format_version": VAULT_FORMAT_VERSION,
            "vault_id": vault_id,
            "name": safe_name,
            "cipher": "AES-256-XTS",
            "mac": "HMAC-SHA256",
            "created_at": now,
            "kdf": params.to_dict(),
            "salt": base64.b64encode(salt).decode("ascii"),
            "aad_authenticated": True,
            "blob_binding": _BLOB_BINDING_VERSION,
        }

        try:
            kek_xts_buf, kek_mac_buf = derive_kek_secure(password, salt, params)
            with kek_xts_buf, kek_mac_buf:
                wrapped = wrap_master_secret(
                    kek_xts_buf.as_memoryview(),
                    kek_mac_buf.as_memoryview(),
                    master_secret_buf.as_memoryview(),
                    aad=_config_aad(config),
                )
            config["wrapped_master_key"] = base64.b64encode(wrapped).decode("ascii")

            root_entry = VaultEntry(
                entry_id=ROOT_ENTRY_ID,
                parent_id=None,
                name="/",
                is_dir=True,
                size=0,
                created_at=now,
                modified_at=now,
                blob_id=None,
            )

            manager = cls(
                vault_dir=target_dir,
                config=config,
                master_secret=master_secret_buf,
                entries={ROOT_ENTRY_ID: root_entry},
            )
            manager._save_index_atomic()
            try:
                manager._write_config_atomic()
            except Exception:
                (target_dir / VAULT_INDEX_FILE).unlink(missing_ok=True)
                raise
            security_logger.info("event=vault_created vault_id=%s", vault_id[:8])
            return manager
        except Exception:
            master_secret_buf.close()
            raise

    @classmethod
    def open_vault(cls, vault_dir: Path, password: str) -> VaultManager:
        """Unlock an existing encrypted vault folder using the master password."""
        target_dir = vault_dir.resolve()
        cfg_path = target_dir / VAULT_CONFIG_FILE
        if _is_reparse_point(cfg_path) or not cfg_path.is_file():
            raise VaultError("Kein gültiger SafeBox-Tresor im gewählten Verzeichnis gefunden.")

        try:
            if cfg_path.stat().st_size > _MAX_CONFIG_FILE_BYTES:
                raise VaultError("Tresor-Konfiguration überschreitet die maximale Dateigröße.")
            config = json.loads(cfg_path.read_text(encoding="utf-8"))
        except VaultError:
            raise
        except (OSError, ValueError) as exc:
            raise VaultError("Tresor-Konfiguration konnte nicht gelesen werden.") from exc

        if not isinstance(config, dict):
            raise VaultError("Tresor-Konfiguration ist beschädigt.")

        try:
            fmt_ver = int(config.get("format_version", 0))
        except (TypeError, ValueError) as exc:
            raise VaultError("Tresor-Konfiguration enthält eine ungültige Formatversion.") from exc
        if fmt_ver != VAULT_FORMAT_VERSION:
            raise VaultError("Nicht unterstützte Tresor-Formatversion.")

        vault_id = str(config.get("vault_id") or "")
        try:
            params = KDFParams.from_dict(config.get("kdf", {}))
            salt = base64.b64decode(config["salt"], validate=True)
            wrapped = base64.b64decode(config["wrapped_master_key"], validate=True)
            binding_ver = int(config.get("blob_binding", 1))
        except (KeyError, ValueError, TypeError) as exc:
            raise VaultError("Tresor-Konfiguration enthält ungültige Parameter.") from exc

        if len(salt) < 16:
            raise VaultError("Tresor-Konfiguration enthält ein ungültiges Salt.")
        if binding_ver >= _INDEX_BINDING_VERSION:
            try:
                vault_id.encode("ascii")
            except UnicodeEncodeError as exc:
                raise VaultError("Tresor-Konfiguration enthält eine ungültige Tresor-ID.") from exc

        aad = _config_aad(config) if config.get("aad_authenticated") else b""

        kek_xts_buf, kek_mac_buf = derive_kek_secure(password, salt, params)
        secure_secret: SecureBuffer | None = None
        try:
            with kek_xts_buf, kek_mac_buf:
                secure_secret = unwrap_master_secret_secure(
                    kek_xts_buf.as_memoryview(),
                    kek_mac_buf.as_memoryview(),
                    wrapped,
                    aad=aad,
                )
            index_purpose = cls._index_purpose_for_config(config)
            entries, generation = cls._load_index(
                target_dir, secure_secret.as_memoryview(), purpose=index_purpose
            )
            security_logger.info("event=vault_unlocked vault_id=%s success=True", vault_id[:8])
            return cls(
                vault_dir=target_dir,
                config=config,
                master_secret=secure_secret,
                entries=entries,
                index_generation=generation,
            )
        except Exception:
            if secure_secret is not None:
                secure_secret.close()
            security_logger.warning("event=vault_unlock_failed vault_id=%s", vault_id[:8])
            raise

    def lock(self) -> None:
        """Wipe key material from RAM and mark vault as locked."""
        with self._lock:
            vid = self.vault_id[:8]
            if self._master_secret is not None:
                self._master_secret.close()
                self._master_secret = None
            self._entries.clear()
            self._locked = True
            security_logger.info("event=vault_locked vault_id=%s", vid)

    def change_password(
        self,
        old_password: str,
        new_password: str,
        *,
        kdf_params: KDFParams | None = None,
        rotate_master_key: bool = False,
        progress_cb: Callable[[int, int, int, int], None] | None = None,
        file_cb: Callable[[str, int, int], None] | None = None,
        cancel_check: CancelCheck | None = None,
    ) -> None:
        """Change vault password; optionally rotate the master secret and stream-re-encrypt all blobs."""
        with self._lock:
            self._ensure_unlocked()
            _validate_new_password(new_password)

            # Verify current password first
            old_params = KDFParams.from_dict(self._config.get("kdf", {}))
            old_salt = base64.b64decode(self._config["salt"], validate=True)
            old_wrapped = base64.b64decode(self._config["wrapped_master_key"], validate=True)
            old_aad = _config_aad(self._config) if self._config.get("aad_authenticated") else b""

            old_xts_buf, old_mac_buf = derive_kek_secure(old_password, old_salt, old_params)
            with old_xts_buf, old_mac_buf:
                with unwrap_master_secret_secure(
                    old_xts_buf.as_memoryview(),
                    old_mac_buf.as_memoryview(),
                    old_wrapped,
                    aad=old_aad,
                ):
                    pass

            if kdf_params is not None:
                new_params = kdf_params
            else:
                default_params = KDFParams(algorithm=old_params.algorithm)
                if old_params.algorithm == KDF_ARGON2ID:
                    new_params = KDFParams(
                        algorithm=KDF_ARGON2ID,
                        time_cost=max(old_params.time_cost, default_params.time_cost),
                        memory_cost=max(old_params.memory_cost, default_params.memory_cost),
                        parallelism=max(old_params.parallelism, default_params.parallelism),
                    )
                else:
                    new_params = KDFParams(
                        algorithm=KDF_PBKDF2,
                        iterations=max(old_params.iterations, default_params.iterations),
                    )
            new_salt = os.urandom(SALT_SIZE)

            if rotate_master_key:
                self._rotate_master_key_locked(
                    new_password,
                    new_salt,
                    new_params,
                    progress_cb=progress_cb,
                    file_cb=file_cb,
                    cancel_check=cancel_check,
                )
                security_logger.info(
                    "event=password_changed vault_id=%s rotated_master_key=True",
                    self.vault_id[:8],
                )
                return

            new_config = dict(self._config)
            new_config["kdf"] = new_params.to_dict()
            new_config["salt"] = base64.b64encode(new_salt).decode("ascii")
            new_config["aad_authenticated"] = True
            new_config.pop("wrapped_master_key", None)

            new_xts_buf, new_mac_buf = derive_kek_secure(new_password, new_salt, new_params)
            with new_xts_buf, new_mac_buf:
                new_wrapped = wrap_master_secret(
                    new_xts_buf.as_memoryview(),
                    new_mac_buf.as_memoryview(),
                    self._key_view(),
                    aad=_config_aad(new_config),
                )
            new_config["wrapped_master_key"] = base64.b64encode(new_wrapped).decode("ascii")
            old_config = self._config
            self._config = new_config
            try:
                self._write_config_atomic()
            except Exception:
                self._config = old_config
                raise
            security_logger.info(
                "event=password_changed vault_id=%s rotated_master_key=False",
                self.vault_id[:8],
            )

    def _rotate_master_key_locked(
        self,
        new_password: str,
        new_salt: bytes,
        new_params: KDFParams,
        *,
        progress_cb: Callable[[int, int, int, int], None] | None = None,
        file_cb: Callable[[str, int, int], None] | None = None,
        cancel_check: CancelCheck | None = None,
    ) -> None:
        """Generate a fresh 256-bit master secret and stream-re-encrypt every blob and index atomically."""
        def _effective_cancel() -> bool:
            return self.is_locked or bool(cancel_check and cancel_check())

        new_secret = SecureBuffer(os.urandom(MASTER_SECRET_SIZE))
        created_blobs: list[Path] = []
        old_blobs: list[Path] = []
        new_blob_ids: dict[str, str] = {}
        idx_path = self._vault_dir / VAULT_INDEX_FILE
        idx_backup: bytes | None = None
        old_blob_map: dict[str, str | None] = {}
        old_secret = self._master_secret
        old_config = self._config
        old_generation = self._index_generation
        index_mutated = False
        try:
            file_entries = [e for e in self._entries.values() if not e.is_dir and e.blob_id]
            total_files = len(file_entries)
            total_bytes = sum(max(0, e.size) for e in file_entries)
            done_bytes = 0
            for idx, entry in enumerate(file_entries):
                if _effective_cancel():
                    raise OperationCancelledError("Neuverschlüsselung wurde abgebrochen.")
                if not entry.blob_id:
                    continue
                if file_cb:
                    file_cb(entry.name, idx, total_files)
                old_blob_path = self._blob_path(entry.blob_id)
                if not old_blob_path.is_file():
                    raise VaultError(f"Verschlüsselte Datendatei fehlt für '{entry.name}'.")
                new_blob_id = uuid.uuid4().hex
                new_blob_path = self._blob_path(new_blob_id)

                def _byte_cb(cur: int, _tot: int, base: int = done_bytes, f_idx: int = idx) -> None:
                    if progress_cb:
                        progress_cb(f_idx, total_files, base + cur, total_bytes)

                reencrypt_file_stream(
                    self._key_view(),
                    new_secret.as_memoryview(),
                    old_blob_path,
                    new_blob_path,
                    src_purpose=self._file_purpose(entry.blob_id),
                    dst_purpose=self._file_purpose_v2(new_blob_id),
                    progress_cb=_byte_cb if progress_cb else None,
                    cancel_check=_effective_cancel,
                )
                done_bytes += max(0, entry.size)
                if progress_cb:
                    progress_cb(idx + 1, total_files, done_bytes, total_bytes)
                if file_cb:
                    file_cb(entry.name, idx + 1, total_files)
                created_blobs.append(new_blob_path)
                old_blobs.append(old_blob_path)
                new_blob_ids[entry.entry_id] = new_blob_id
                old_blob_map[entry.entry_id] = entry.blob_id

            new_config = dict(self._config)
            new_config["kdf"] = new_params.to_dict()
            new_config["salt"] = base64.b64encode(new_salt).decode("ascii")
            new_config["aad_authenticated"] = True
            new_config["blob_binding"] = _BLOB_BINDING_VERSION
            new_config.pop("wrapped_master_key", None)

            new_xts_buf, new_mac_buf = derive_kek_secure(new_password, new_salt, new_params)
            with new_xts_buf, new_mac_buf:
                new_wrapped = wrap_master_secret(
                    new_xts_buf.as_memoryview(),
                    new_mac_buf.as_memoryview(),
                    new_secret.as_memoryview(),
                    aad=_config_aad(new_config),
                )
            new_config["wrapped_master_key"] = base64.b64encode(new_wrapped).decode("ascii")

            if idx_path.is_file():
                idx_backup = idx_path.read_bytes()

            index_mutated = True
            for eid, new_bid in new_blob_ids.items():
                self._entries[eid].blob_id = new_bid
            self._master_secret = new_secret
            self._config = new_config

            self._save_index_atomic()
            self._write_config_atomic()
        except Exception:
            if index_mutated:
                self._master_secret = old_secret
                self._config = old_config
                self._index_generation = old_generation
                for eid, old_bid in old_blob_map.items():
                    if eid in self._entries:
                        self._entries[eid].blob_id = old_bid
                if idx_backup is not None:
                    tmp_rb: Path | None = None
                    try:
                        fd, tmp_name = tempfile.mkstemp(
                            prefix=".sbx_rb_", suffix=".tmp", dir=str(self._vault_dir)
                        )
                        tmp_rb = Path(tmp_name)
                        with os.fdopen(fd, "wb") as f:
                            f.write(idx_backup)
                            f.flush()
                            os.fsync(f.fileno())
                        os.replace(tmp_rb, idx_path)
                    except OSError:
                        if tmp_rb is not None and tmp_rb.exists():
                            try:
                                tmp_rb.unlink()
                            except OSError:
                                pass
            new_secret.close()
            for p in created_blobs:
                try:
                    if p.exists():
                        p.unlink()
                except OSError:
                    pass
            raise

        if old_secret is not None:
            old_secret.close()

        for old_path in old_blobs:
            try:
                if old_path.exists():
                    old_path.unlink()
            except OSError:
                pass

    # ------------------------------------------------------------------
    # Properties & Metadata
    # ------------------------------------------------------------------
    @property
    def is_locked(self) -> bool:
        return self._locked or self._master_secret is None

    @property
    def vault_dir(self) -> Path:
        return self._vault_dir

    @property
    def name(self) -> str:
        return str(self._config.get("name") or self._vault_dir.name)

    @property
    def vault_id(self) -> str:
        return str(self._config.get("vault_id") or "")

    @property
    def cipher_name(self) -> str:
        return str(self._config.get("cipher") or "AES-256-XTS")

    @property
    def kdf_name(self) -> str:
        return str(self._config.get("kdf", {}).get("algorithm") or "argon2id")

    @property
    def is_legacy_unauthenticated_config(self) -> bool:
        """Return True if vault.sbx predates AAD protection or v3 per-blob/index binding."""
        return (
            not bool(self._config.get("aad_authenticated"))
            or int(self._config.get("blob_binding", 1)) < _BLOB_BINDING_VERSION
        )

    @property
    def index_generation(self) -> int:
        return self._index_generation

    # ------------------------------------------------------------------
    # Query & Navigation
    # ------------------------------------------------------------------
    def get_entry(self, entry_id: str) -> VaultEntry:
        with self._lock:
            self._ensure_unlocked()
            if entry_id not in self._entries:
                raise VaultError(f"Eintrag nicht gefunden: {entry_id}")
            return self._entries[entry_id]

    def get_ancestor_chain(self, entry_id: str) -> list[str]:
        """Return ordered ancestor IDs from top-level folder down to entry_id (excluding ROOT)."""
        with self._lock:
            self._ensure_unlocked()
            entry = self.get_entry(entry_id)
            if entry.entry_id == ROOT_ENTRY_ID:
                return []
            chain: list[str] = []
            visited: set[str] = set()
            current: VaultEntry | None = entry
            while current is not None and current.entry_id != ROOT_ENTRY_ID:
                if current.entry_id in visited:
                    break
                visited.add(current.entry_id)
                chain.append(current.entry_id)
                current = self._entries.get(current.parent_id) if current.parent_id else None
            chain.reverse()
            return chain

    def get_virtual_path(self, entry_id: str) -> str:
        with self._lock:
            self._ensure_unlocked()
            entry = self.get_entry(entry_id)
            if entry.entry_id == ROOT_ENTRY_ID:
                return "/"
            parts: list[str] = []
            visited: set[str] = set()
            current: VaultEntry | None = entry
            while current is not None and current.entry_id != ROOT_ENTRY_ID:
                if current.entry_id in visited:
                    break
                visited.add(current.entry_id)
                parts.append(current.name)
                current = self._entries.get(current.parent_id) if current.parent_id else None
            return "/" + "/".join(reversed(parts))

    def has_children(self, folder_id: str) -> bool:
        """Fast check whether a folder contains at least one child entry."""
        with self._lock:
            self._ensure_unlocked()
            for e in self._entries.values():
                if e.parent_id == folder_id:
                    return True
            return False

    def list_children(self, parent_id: str = ROOT_ENTRY_ID) -> list[VaultEntry]:
        with self._lock:
            self._ensure_unlocked()
            parent = self.get_entry(parent_id)
            if not parent.is_dir:
                raise VaultError("Eintrag ist kein Ordner.")
            children = [
                e for e in self._entries.values()
                if e.parent_id == parent_id
            ]
            children.sort(key=lambda e: (not e.is_dir, e.name.lower()))
            return children

    def list_all_folders(self) -> list[VaultEntry]:
        with self._lock:
            self._ensure_unlocked()
            return [e for e in self._entries.values() if e.is_dir]

    def search(self, query: str, folder_id: str | None = None) -> list[VaultEntry]:
        """Search entries by filename/foldername (optionally scoped to a subtree)."""
        with self._lock:
            self._ensure_unlocked()
            needle = query.strip().lower()
            if not needle:
                return self.list_children(folder_id or ROOT_ENTRY_ID)

            allowed_ids: set[str] | None = None
            if folder_id and folder_id != ROOT_ENTRY_ID:
                allowed_ids = set(self._collect_subtree_ids(folder_id))
                allowed_ids.discard(folder_id)

            matches: list[VaultEntry] = []
            for entry in self._entries.values():
                if entry.entry_id == ROOT_ENTRY_ID:
                    continue
                if allowed_ids is not None and entry.entry_id not in allowed_ids:
                    continue
                if needle in entry.name.lower():
                    matches.append(entry)

            matches.sort(key=lambda e: (not e.is_dir, e.name.lower()))
            return matches

    def get_subtree_stats(self, entry_id: str) -> SubtreeStats:
        """Return recursive file count, subfolder count, and plaintext byte sum in O(N)."""
        with self._lock:
            self._ensure_unlocked()
            root = self.get_entry(entry_id)
            if not root.is_dir:
                return SubtreeStats(file_count=1, dir_count=0, total_bytes=max(0, root.size))
            children_map = self._build_children_map_locked()
            file_count = 0
            dir_count = 0
            total_bytes = 0
            seen: set[str] = {entry_id}
            stack: list[str] = [entry_id]
            while stack:
                current = stack.pop()
                for child in children_map.get(current, ()):
                    if child.entry_id in seen:
                        continue
                    seen.add(child.entry_id)
                    if child.is_dir:
                        dir_count += 1
                        stack.append(child.entry_id)
                    else:
                        file_count += 1
                        total_bytes += max(0, child.size)
            return SubtreeStats(file_count=file_count, dir_count=dir_count, total_bytes=total_bytes)

    def get_multi_stats(self, entry_ids: list[str]) -> SubtreeStats:
        """Return deduplicated recursive stats across multiple selected entries in O(N)."""
        with self._lock:
            self._ensure_unlocked()
            children_map = self._build_children_map_locked()
            file_count = 0
            dir_count = 0
            total_bytes = 0
            seen: set[str] = set()
            stack: list[str] = []
            for eid in entry_ids:
                if eid == ROOT_ENTRY_ID or eid in seen or eid not in self._entries:
                    continue
                entry = self._entries[eid]
                seen.add(eid)
                if entry.is_dir:
                    dir_count += 1
                    stack.append(eid)
                else:
                    file_count += 1
                    total_bytes += max(0, entry.size)
            while stack:
                current = stack.pop()
                for child in children_map.get(current, ()):
                    if child.entry_id in seen:
                        continue
                    seen.add(child.entry_id)
                    if child.is_dir:
                        dir_count += 1
                        stack.append(child.entry_id)
                    else:
                        file_count += 1
                        total_bytes += max(0, child.size)
            return SubtreeStats(file_count=file_count, dir_count=dir_count, total_bytes=total_bytes)

    def find_child_by_name(
        self,
        parent_id: str,
        name: str,
        *,
        exclude_id: str | None = None,
    ) -> VaultEntry | None:
        """Case-insensitively find a direct child matching name under parent_id."""
        with self._lock:
            self._ensure_unlocked()
            target = name.strip().rstrip(". ").lower()
            for entry in self._entries.values():
                if entry.parent_id == parent_id and entry.entry_id != exclude_id:
                    if entry.name.lower() == target:
                        return entry
            return None

    def list_child_names_lower(
        self,
        parent_id: str,
        *,
        exclude_id: str | None = None,
    ) -> set[str]:
        """Return lowercase names of all direct children in parent_id."""
        with self._lock:
            self._ensure_unlocked()
            return {
                entry.name.lower()
                for entry in self._entries.values()
                if entry.parent_id == parent_id and entry.entry_id != exclude_id
            }

    @staticmethod
    def find_unique_name(existing_names_lower: set[str], name: str) -> str:
        """Generate a collision-free name respecting existing names and Windows/length limits."""
        clean = _sanitize_entry_name(name)
        if clean.lower() not in existing_names_lower:
            return clean
        stem = Path(clean).stem
        suffix = Path(clean).suffix
        counter = 2
        while True:
            tag = f" ({counter})"
            max_stem_len = max(1, _MAX_ENTRY_NAME_LEN - len(tag) - len(suffix))
            trimmed_stem = stem[:max_stem_len].rstrip(". ") or "file"
            candidate = f"{trimmed_stem}{tag}{suffix}"
            if len(candidate) > _MAX_ENTRY_NAME_LEN:
                candidate = candidate[:_MAX_ENTRY_NAME_LEN].rstrip(". ")
            if candidate.lower() not in existing_names_lower:
                return candidate
            counter += 1

    def get_stats(self) -> VaultStats:
        with self._lock:
            self._ensure_unlocked()
            file_count = 0
            dir_count = 0
            total_pt = 0
            for entry in self._entries.values():
                if entry.entry_id == ROOT_ENTRY_ID:
                    continue
                if entry.is_dir:
                    dir_count += 1
                else:
                    file_count += 1
                    total_pt += entry.size

            usage = shutil.disk_usage(self._vault_dir)
            used_pct = ((usage.total - usage.free) / usage.total * 100.0) if usage.total > 0 else 0.0
            return VaultStats(
                file_count=file_count,
                dir_count=dir_count,
                total_plaintext_bytes=total_pt,
                disk_total_bytes=usage.total,
                disk_free_bytes=usage.free,
                disk_used_percent=used_pct,
            )

    # ------------------------------------------------------------------
    # CRUD: Folders, Import, Export, In-RAM Decryption, Rename, Move, Copy, Delete
    # ------------------------------------------------------------------
    def create_folder(self, parent_id: str, name: str) -> VaultEntry:
        with self._lock:
            self._ensure_unlocked()
            parent = self.get_entry(parent_id)
            if not parent.is_dir:
                raise VaultError("Ziel ist kein Ordner.")
            clean_name = _sanitize_entry_name(name)
            if self._has_child_named(parent_id, clean_name):
                raise VaultError(f"Ein Element mit dem Namen '{clean_name}' existiert bereits.")

            now = time.time()
            entry = VaultEntry(
                entry_id=uuid.uuid4().hex,
                parent_id=parent_id,
                name=clean_name,
                is_dir=True,
                size=0,
                created_at=now,
                modified_at=now,
                blob_id=None,
            )
            self._entries[entry.entry_id] = entry
            try:
                self._save_index_atomic()
            except Exception:
                self._entries.pop(entry.entry_id, None)
                raise
            return entry

    def import_file(
        self,
        src_path: Path,
        parent_id: str = ROOT_ENTRY_ID,
        *,
        name: str | None = None,
        overwrite_entry_id: str | None = None,
        progress_cb: ProgressCallback | None = None,
        cancel_check: CancelCheck | None = None,
    ) -> VaultEntry:
        """Encrypt a single file from the host filesystem into the vault without holding _lock during I/O.

        When overwrite_entry_id is given, performs atomic Copy-on-Write replacement:
        the new blob is written under a fresh blob_id, the index is swapped atomically,
        and the old encrypted blob is unlinked only after the index save succeeds.
        """
        if _is_reparse_point(src_path) or not src_path.is_file():
            raise VaultError(f"Quelldatei existiert nicht oder ist ein Symlink: {src_path.name}")
        desired_name = _sanitize_entry_name(name or src_path.name)

        with self._lock:
            self._ensure_unlocked()
            parent = self.get_entry(parent_id)
            if not parent.is_dir:
                raise VaultError("Ziel ist kein Ordner.")
            if overwrite_entry_id is not None:
                target_entry = self.get_entry(overwrite_entry_id)
                if target_entry.is_dir:
                    raise VaultError("Ein Ordner kann nicht durch eine Datei überschrieben werden.")
                if target_entry.parent_id != parent_id:
                    raise VaultError("Zu überschreibender Eintrag befindet sich nicht im Zielordner.")
            blob_id = uuid.uuid4().hex
            blob_path = self._blob_path(blob_id)
            purpose = self._file_purpose(blob_id)
            key_copy = self._snapshot_key_secure()

        def _effective_cancel() -> bool:
            return self.is_locked or bool(cancel_check and cancel_check())

        try:
            with key_copy:
                size = encrypt_file_from_path(
                    key_copy.as_memoryview(),
                    src_path,
                    blob_path,
                    purpose=purpose,
                    progress_cb=progress_cb,
                    cancel_check=_effective_cancel,
                )
        except Exception:
            blob_path.unlink(missing_ok=True)
            raise

        now = time.time()
        try:
            mtime = src_path.stat().st_mtime or now
        except OSError:
            mtime = now

        old_blob_path: Path | None = None
        with self._lock:
            if self.is_locked or parent_id not in self._entries:
                blob_path.unlink(missing_ok=True)
                raise VaultError("Der Tresor ist gesperrt oder der Zielordner existiert nicht mehr.")

            if overwrite_entry_id is not None and overwrite_entry_id in self._entries:
                existing = self._entries[overwrite_entry_id]
                if existing.is_dir or existing.parent_id != parent_id:
                    blob_path.unlink(missing_ok=True)
                    raise VaultError("Zu überschreibende Datei existiert nicht mehr am erwarteten Ort.")
                prev_blob_id = existing.blob_id
                prev_size = existing.size
                prev_mtime = existing.modified_at
                existing.blob_id = blob_id
                existing.size = size
                existing.modified_at = mtime
                try:
                    self._save_index_atomic()
                except Exception:
                    existing.blob_id = prev_blob_id
                    existing.size = prev_size
                    existing.modified_at = prev_mtime
                    blob_path.unlink(missing_ok=True)
                    raise
                if prev_blob_id:
                    try:
                        old_blob_path = self._blob_path(prev_blob_id)
                    except VaultError:
                        old_blob_path = None
                result_entry = existing
            else:
                unique_name = self._make_unique_name(parent_id, desired_name)
                entry = VaultEntry(
                    entry_id=uuid.uuid4().hex,
                    parent_id=parent_id,
                    name=unique_name,
                    is_dir=False,
                    size=size,
                    created_at=now,
                    modified_at=mtime,
                    blob_id=blob_id,
                )
                self._entries[entry.entry_id] = entry
                try:
                    self._save_index_atomic()
                except Exception:
                    self._entries.pop(entry.entry_id, None)
                    blob_path.unlink(missing_ok=True)
                    raise
                result_entry = entry

        if old_blob_path is not None:
            try:
                old_blob_path.unlink(missing_ok=True)
            except OSError:
                pass
        return result_entry

    def import_bytes(
        self,
        data: bytes,
        name: str,
        parent_id: str = ROOT_ENTRY_ID,
    ) -> VaultEntry:
        """Encrypt raw bytes directly into a new vault file."""
        with self._lock:
            self._ensure_unlocked()
            parent = self.get_entry(parent_id)
            if not parent.is_dir:
                raise VaultError("Ziel ist kein Ordner.")

            desired_name = _sanitize_entry_name(name)
            unique_name = self._make_unique_name(parent_id, desired_name)

            blob_id = uuid.uuid4().hex
            blob_path = self._blob_path(blob_id)
            blob_path.parent.mkdir(parents=True, exist_ok=True)
            encrypted = encrypt_bytes(
                self._key_view(),
                data,
                purpose=self._file_purpose(blob_id),
            )
            fd, tmp_name = tempfile.mkstemp(prefix=".sbx_imp_", suffix=".tmp", dir=str(blob_path.parent))
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(encrypted)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_path, blob_path)
            except Exception:
                if tmp_path.exists():
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass
                raise

            now = time.time()
            entry = VaultEntry(
                entry_id=uuid.uuid4().hex,
                parent_id=parent_id,
                name=unique_name,
                is_dir=False,
                size=len(data),
                created_at=now,
                modified_at=now,
                blob_id=blob_id,
            )
            self._entries[entry.entry_id] = entry
            try:
                self._save_index_atomic()
            except Exception:
                self._entries.pop(entry.entry_id, None)
                blob_path.unlink(missing_ok=True)
                raise
            return entry

    def import_folder(
        self,
        src_dir: Path,
        parent_id: str = ROOT_ENTRY_ID,
        *,
        root_name_override: str | None = None,
        merge_into_folder_id: str | None = None,
        conflict_decisions: dict[str, tuple[str, str | None]] | None = None,
        default_conflict: str = "rename",
        progress_cb: ProgressCallback | None = None,
        file_cb: Callable[[str, int, int], None] | None = None,
        cancel_check: Callable[[], bool] | None = None,
        errors: list[str] | None = None,
        precomputed_totals: tuple[int, int] | None = None,
        stats_out: list[int] | None = None,
    ) -> VaultEntry:
        """Recursively encrypt a host folder safely without blocking the UI lock during file I/O.

        Supports renaming the root folder (root_name_override) or safely merging into an
        existing folder (merge_into_folder_id). Unrelated files in merged folders are preserved;
        overwritten files use Copy-on-Write (new blob_id committed atomically before unlinking old).
        """
        if _is_reparse_point(src_dir) or not src_dir.is_dir():
            raise VaultError(f"Quellordner existiert nicht oder ist ein Symlink: {src_dir.name}")

        def _effective_cancel() -> bool:
            return self.is_locked or bool(cancel_check and cancel_check())

        src_root_str = os.path.normpath(str(src_dir))
        decisions = conflict_decisions or {}

        # Pre-scan safely outside _lock with followlinks=False (skipped if caller already scanned)
        if precomputed_totals is not None:
            total_files, total_bytes = precomputed_totals
        else:
            total_files = 0
            total_bytes = 0
            for root_str, dirs, files in os.walk(src_root_str, topdown=True, followlinks=False):
                if _effective_cancel():
                    break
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

        staged_entry_ids: list[str] = []
        created_blobs: list[Path] = []
        old_blobs_to_unlink: list[Path] = []
        overwritten_backups: list[tuple[VaultEntry, str | None, int, float]] = []

        with self._lock:
            self._ensure_unlocked()
            parent = self.get_entry(parent_id)
            if not parent.is_dir:
                raise VaultError("Ziel ist kein Ordner.")
            if merge_into_folder_id is not None:
                root_folder = self.get_entry(merge_into_folder_id)
                if not root_folder.is_dir:
                    raise VaultError("Ziel zum Zusammenführen ist kein Ordner.")
            else:
                desired_root = _sanitize_entry_name(root_name_override or src_dir.name)
                folder_name = self._make_unique_name(parent_id, desired_root)
                now = time.time()
                root_folder = VaultEntry(
                    entry_id=uuid.uuid4().hex,
                    parent_id=parent_id,
                    name=folder_name,
                    is_dir=True,
                    size=0,
                    created_at=now,
                    modified_at=now,
                    blob_id=None,
                )
                self._entries[root_folder.entry_id] = root_folder
                staged_entry_ids.append(root_folder.entry_id)
            key_copy = self._snapshot_key_secure()

        dir_map: dict[str, str] = {src_root_str: root_folder.entry_id}
        done_files = 0
        done_bytes = 0
        saved_ok = False
        try:
            finisher = _BoundedCommitFinisher(max_pending=2)
            try:
                with key_copy:
                    for root_str, dirs, files in os.walk(src_root_str, topdown=True, followlinks=False):
                        if _effective_cancel():
                            break
                        norm_root = os.path.normpath(root_str)
                        parent_entry_id = dir_map.get(norm_root)
                        if parent_entry_id is None:
                            continue
                        rel_dir = os.path.relpath(norm_root, src_root_str)
                        rel_dir_posix = "" if rel_dir == "." else rel_dir.replace("\\", "/")

                        safe_dirs: list[str] = []
                        for dname in sorted(dirs, key=str.lower):
                            dpath = os.path.normpath(os.path.join(norm_root, dname))
                            if _is_reparse_point(dpath):
                                continue
                            try:
                                sanitized_dname = _sanitize_entry_name(dname)
                                rel_sub = f"{rel_dir_posix}/{sanitized_dname}".lstrip("/").lower()
                                action, custom_name = decisions.get(rel_sub, (default_conflict, None))
                                with self._lock:
                                    self._ensure_unlocked()
                                    existing_sub = self._find_child_locked(parent_entry_id, sanitized_dname)
                                    if existing_sub is not None:
                                        if action == "skip":
                                            continue
                                        if action == "overwrite" and existing_sub.is_dir:
                                            sub_entry = existing_sub
                                        else:
                                            cand = _sanitize_entry_name(custom_name) if custom_name else sanitized_dname
                                            clean_dname = self._make_unique_name(parent_entry_id, cand)
                                            sub_now = time.time()
                                            sub_entry = VaultEntry(
                                                entry_id=uuid.uuid4().hex,
                                                parent_id=parent_entry_id,
                                                name=clean_dname,
                                                is_dir=True,
                                                size=0,
                                                created_at=sub_now,
                                                modified_at=sub_now,
                                                blob_id=None,
                                            )
                                            self._entries[sub_entry.entry_id] = sub_entry
                                            staged_entry_ids.append(sub_entry.entry_id)
                                    else:
                                        sub_now = time.time()
                                        sub_entry = VaultEntry(
                                            entry_id=uuid.uuid4().hex,
                                            parent_id=parent_entry_id,
                                            name=sanitized_dname,
                                            is_dir=True,
                                            size=0,
                                            created_at=sub_now,
                                            modified_at=sub_now,
                                            blob_id=None,
                                        )
                                        self._entries[sub_entry.entry_id] = sub_entry
                                        staged_entry_ids.append(sub_entry.entry_id)
                            except VaultError as exc:
                                if errors is not None:
                                    errors.append(f"{dname}: {exc}")
                                continue
                            dir_map[dpath] = sub_entry.entry_id
                            safe_dirs.append(dname)
                        dirs[:] = safe_dirs

                        for fname in sorted(files, key=str.lower):
                            if _effective_cancel():
                                break
                            fpath = Path(norm_root) / fname
                            if _is_reparse_point(fpath):
                                continue
                            if file_cb:
                                file_cb(fname, done_files, max(1, total_files))
                            blob_path: Path | None = None
                            try:
                                sanitized_fname = _sanitize_entry_name(fname)
                                rel_file = f"{rel_dir_posix}/{sanitized_fname}".lstrip("/").lower()
                                action, custom_name = decisions.get(rel_file, (default_conflict, None))
                                existing_file: VaultEntry | None = None
                                with self._lock:
                                    self._ensure_unlocked()
                                    existing_file = self._find_child_locked(parent_entry_id, sanitized_fname)
                                    if existing_file is not None and action == "skip":
                                        try:
                                            done_bytes += os.path.getsize(fpath)
                                        except OSError:
                                            pass
                                        done_files += 1
                                        if file_cb:
                                            file_cb(fname, done_files, max(1, total_files))
                                        continue
                                    overwrite_target = (
                                        existing_file
                                        if (
                                            existing_file is not None
                                            and action == "overwrite"
                                            and not existing_file.is_dir
                                        )
                                        else None
                                    )
                                    blob_id = uuid.uuid4().hex
                                    blob_path = self._blob_path(blob_id)
                                    purpose = self._file_purpose(blob_id)

                                def _file_cb(cur: int, _tot: int, base: int = done_bytes) -> None:
                                    if progress_cb:
                                        progress_cb(base + cur, total_bytes)

                                size = encrypt_file_from_path(
                                    key_copy.as_memoryview(),
                                    fpath,
                                    blob_path,
                                    purpose=purpose,
                                    progress_cb=_file_cb if progress_cb else None,
                                    cancel_check=_effective_cancel,
                                    commit_submit=finisher.submit,
                                )
                                done_bytes += size
                                done_files += 1
                                f_now = time.time()
                                try:
                                    f_mtime = fpath.stat().st_mtime or f_now
                                except OSError:
                                    f_mtime = f_now
                                with self._lock:
                                    if self.is_locked:
                                        blob_path.unlink(missing_ok=True)
                                        break
                                    if overwrite_target is not None and overwrite_target.entry_id in self._entries:
                                        target = self._entries[overwrite_target.entry_id]
                                        overwritten_backups.append(
                                            (target, target.blob_id, target.size, target.modified_at)
                                        )
                                        if target.blob_id:
                                            try:
                                                old_blobs_to_unlink.append(self._blob_path(target.blob_id))
                                            except VaultError:
                                                pass
                                        target.blob_id = blob_id
                                        target.size = size
                                        target.modified_at = f_mtime
                                        created_blobs.append(blob_path)
                                    else:
                                        cand = _sanitize_entry_name(custom_name) if custom_name else sanitized_fname
                                        clean_fname = self._make_unique_name(parent_entry_id, cand)
                                        file_entry = VaultEntry(
                                            entry_id=uuid.uuid4().hex,
                                            parent_id=parent_entry_id,
                                            name=clean_fname,
                                            is_dir=False,
                                            size=size,
                                            created_at=f_now,
                                            modified_at=f_mtime,
                                            blob_id=blob_id,
                                        )
                                        self._entries[file_entry.entry_id] = file_entry
                                        staged_entry_ids.append(file_entry.entry_id)
                                        created_blobs.append(blob_path)
                            except OperationCancelledError:
                                if blob_path is not None:
                                    blob_path.unlink(missing_ok=True)
                                break
                            except (OSError, VaultError) as exc:
                                if blob_path is not None:
                                    blob_path.unlink(missing_ok=True)
                                done_files += 1
                                if errors is not None:
                                    errors.append(f"{fname}: {exc}")
                            if file_cb:
                                file_cb(fname, done_files, max(1, total_files))
            finally:
                # Guarantee all fsync() + os.replace() commits finish BEFORE saving index.sbm!
                finisher.close()
        finally:
            with self._lock:
                if not self.is_locked:
                    try:
                        self._save_index_atomic()
                        saved_ok = True
                    except Exception:
                        for eid in staged_entry_ids:
                            self._entries.pop(eid, None)
                        for target, prev_bid, prev_size, prev_mtime in reversed(overwritten_backups):
                            target.blob_id = prev_bid
                            target.size = prev_size
                            target.modified_at = prev_mtime
                        for bpath in created_blobs:
                            try:
                                bpath.unlink(missing_ok=True)
                            except OSError:
                                pass
                        raise
            if not saved_ok:
                for bpath in created_blobs:
                    try:
                        bpath.unlink(missing_ok=True)
                    except OSError:
                        pass
            else:
                for old_path in old_blobs_to_unlink:
                    try:
                        old_path.unlink(missing_ok=True)
                    except OSError:
                        pass

        if stats_out is not None:
            stats_out.clear()
            stats_out.extend([done_files, done_bytes])

        return root_folder

    def decrypt_to_ram(
        self,
        entry_id: str,
        *,
        max_bytes: int | None = None,
        progress_cb: ProgressCallback | None = None,
    ) -> bytes:
        """Decrypt a vault file strictly in RAM without holding _lock during streaming I/O."""
        with self._lock:
            self._ensure_unlocked()
            entry = self.get_entry(entry_id)
            if entry.is_dir or not entry.blob_id:
                raise VaultError("Ordner können nicht direkt als Datei entschlüsselt werden.")
            blob_path = self._blob_path(entry.blob_id)
            if not blob_path.is_file():
                raise VaultError(f"Verschlüsselte Datendatei fehlt für '{entry.name}'.")
            purpose = self._file_purpose(entry.blob_id)
            expected_size = entry.size
            key_copy = self._snapshot_key_secure()

        with key_copy:
            data = decrypt_file_to_bytes(
                key_copy.as_memoryview(),
                blob_path,
                max_bytes=max_bytes,
                purpose=purpose,
                progress_cb=progress_cb,
            )
        if self.is_locked:
            raise VaultError("Der Tresor ist gesperrt.")
        if len(data) != expected_size:
            raise IntegrityError(
                "Integritätsprüfung fehlgeschlagen: Dateigröße weicht vom verschlüsselten Index ab."
            )
        return data

    def export_entry_to_path(
        self,
        entry_id: str,
        dst_path: Path,
        *,
        progress_cb: ProgressCallback | None = None,
    ) -> Path:
        """Decrypt a single vault file directly to an explicit caller-controlled path (e.g. opaque temp file)."""
        with self._lock:
            self._ensure_unlocked()
            entry = self.get_entry(entry_id)
            if entry.is_dir:
                raise VaultError("Ordner können nicht in eine einzelne Zieldatei exportiert werden.")
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            self._export_single_file(entry, dst_path, progress_cb=progress_cb)
            return dst_path

    def export_entry(
        self,
        entry_id: str,
        target_dir: Path,
        *,
        progress_cb: ProgressCallback | None = None,
        file_cb: Callable[[str, int, int], None] | None = None,
        cancel_check: CancelCheck | None = None,
    ) -> Path:
        """Decrypt a file or folder recursively to the host filesystem without holding _lock during I/O."""
        def _effective_cancel() -> bool:
            return self.is_locked or bool(cancel_check and cancel_check())

        with self._lock:
            self._ensure_unlocked()
            entry = self.get_entry(entry_id)
            target_dir.mkdir(parents=True, exist_ok=True)
            target_resolved = target_dir.resolve()
            key_copy = self._snapshot_key_secure()

            if not entry.is_dir:
                safe_base = _safe_child_path(target_resolved, entry.name)
                dst_path = self._unique_host_path(safe_base)
                if not entry.blob_id:
                    raise VaultError(f"Eintrag '{entry.name}' besitzt keine gültige Blob-ID.")
                export_jobs: list[tuple[VaultEntry, Path, Path, bytes]] = [
                    (entry, self._blob_path(entry.blob_id), dst_path, self._file_purpose(entry.blob_id))
                ]
                dirs_to_create: list[Path] = []
                out_root = dst_path
                total_bytes = entry.size
            else:
                safe_root = _safe_child_path(target_resolved, entry.name)
                out_root = self._unique_host_path(safe_root)
                dirs_to_create = [out_root]
                export_jobs = []
                total_bytes = 0

                def _plan(folder_id: str, dest_folder: Path) -> None:
                    nonlocal total_bytes
                    for child in self.list_children(folder_id):
                        if child.is_dir:
                            sub_dir = _safe_child_path(dest_folder, child.name)
                            dirs_to_create.append(sub_dir)
                            _plan(child.entry_id, sub_dir)
                        else:
                            if not child.blob_id:
                                raise VaultError(f"Eintrag '{child.name}' besitzt keine gültige Blob-ID.")
                            dest_file = _safe_child_path(dest_folder, child.name)
                            export_jobs.append(
                                (child, self._blob_path(child.blob_id), dest_file, self._file_purpose(child.blob_id))
                            )
                            total_bytes += child.size

                _plan(entry_id, out_root)

        with key_copy:
            for d in dirs_to_create:
                d.mkdir(parents=True, exist_ok=True)
            done_bytes = 0
            total_jobs = len(export_jobs)
            finisher = _BoundedCommitFinisher(max_pending=2) if total_jobs > 1 else None
            try:
                for idx, (job_entry, blob_path, dest_file, purpose) in enumerate(export_jobs):
                    if _effective_cancel():
                        raise OperationCancelledError("Export wurde abgebrochen.")
                    if file_cb:
                        file_cb(job_entry.name, idx, total_jobs)

                    def _cb(cur: int, _tot: int, base: int = done_bytes) -> None:
                        if progress_cb:
                            progress_cb(base + cur, total_bytes)

                    self._export_blob_with_key(
                        key_copy.as_memoryview(),
                        job_entry,
                        blob_path,
                        dest_file,
                        purpose,
                        progress_cb=_cb if progress_cb else None,
                        cancel_check=_effective_cancel,
                        commit_submit=finisher.submit if finisher is not None else None,
                    )
                    done_bytes += job_entry.size
                    if file_cb:
                        file_cb(job_entry.name, idx + 1, total_jobs)
            finally:
                if finisher is not None:
                    finisher.close()

        return out_root

    def rename_entry(self, entry_id: str, new_name: str) -> VaultEntry:
        with self._lock:
            self._ensure_unlocked()
            if entry_id == ROOT_ENTRY_ID:
                raise VaultError("Das Stammverzeichnis kann nicht umbenannt werden.")
            entry = self.get_entry(entry_id)
            clean_name = _sanitize_entry_name(new_name)
            if clean_name == entry.name:
                return entry
            if entry.parent_id is None:
                raise VaultError("Eintrag besitzt keinen gültigen Elternordner.")
            if self._has_child_named(entry.parent_id, clean_name, exclude_id=entry_id):
                raise VaultError(f"Ein Element mit dem Namen '{clean_name}' existiert bereits.")
            old_name = entry.name
            old_mod = entry.modified_at
            entry.name = clean_name
            entry.modified_at = time.time()
            try:
                self._save_index_atomic()
            except Exception:
                entry.name = old_name
                entry.modified_at = old_mod
                raise
            return entry

    def move_entry(
        self,
        entry_id: str,
        new_parent_id: str,
        *,
        conflict_action: str = "rename",
        target_name: str | None = None,
    ) -> VaultEntry:
        """Move an entry into new_parent_id with safe conflict handling (rename/overwrite/skip).

        For folders with conflict_action='overwrite', merges contents into the existing folder
        without deleting unrelated files. Cross-type overwrite (file <-> folder) is rejected.
        """
        with self._lock:
            self._ensure_unlocked()
            if entry_id == ROOT_ENTRY_ID:
                raise VaultError("Das Stammverzeichnis kann nicht verschoben werden.")
            entry = self.get_entry(entry_id)
            target_parent = self.get_entry(new_parent_id)
            if not target_parent.is_dir:
                raise VaultError("Ziel ist kein Ordner.")
            if entry.parent_id == new_parent_id and not target_name:
                return entry
            if entry.is_dir:
                subtree = set(self._collect_subtree_ids(entry_id))
                if new_parent_id in subtree:
                    raise VaultError("Ein Ordner kann nicht in sich selbst verschoben werden.")

            desired_name = _sanitize_entry_name(target_name) if target_name else entry.name
            existing = self._find_child_locked(new_parent_id, desired_name, exclude_id=entry_id)

            if existing is not None:
                if conflict_action == "skip":
                    return existing
                if conflict_action == "overwrite":
                    if existing.is_dir != entry.is_dir:
                        raise VaultError(
                            f"Typkonflikt: '{existing.name}' kann nicht durch einen anderen Typ überschrieben werden."
                        )
                    if not entry.is_dir:
                        # Atomic replacement: point existing entry to moved file's blob, remove moved entry
                        old_blob_id = existing.blob_id
                        prev_size = existing.size
                        prev_mtime = existing.modified_at
                        existing.blob_id = entry.blob_id
                        existing.size = entry.size
                        existing.modified_at = entry.modified_at
                        self._entries.pop(entry_id, None)
                        try:
                            self._save_index_atomic()
                        except Exception:
                            self._entries[entry_id] = entry
                            existing.blob_id = old_blob_id
                            existing.size = prev_size
                            existing.modified_at = prev_mtime
                            raise
                        if old_blob_id:
                            try:
                                self._blob_path(old_blob_id).unlink(missing_ok=True)
                            except (VaultError, OSError):
                                pass
                        return existing
                    # Safe folder merge: recursively move children into existing folder, then remove empty shell
                    for child in list(self.list_children(entry_id)):
                        self.move_entry(child.entry_id, existing.entry_id, conflict_action="rename")
                    if not self.has_children(entry_id):
                        self._entries.pop(entry_id, None)
                        self._save_index_atomic()
                    return existing

            old_name = entry.name
            old_parent = entry.parent_id
            old_mod = entry.modified_at
            entry.name = self._make_unique_name(new_parent_id, desired_name, exclude_id=entry_id)
            entry.parent_id = new_parent_id
            entry.modified_at = time.time()
            try:
                self._save_index_atomic()
            except Exception:
                entry.name = old_name
                entry.parent_id = old_parent
                entry.modified_at = old_mod
                raise
            return entry

    def copy_entry(
        self,
        entry_id: str,
        target_parent_id: str,
        *,
        conflict_action: str = "rename",
        target_name: str | None = None,
    ) -> VaultEntry:
        """Duplicate a file or folder subtree atomically with O(1) RAM streaming re-encryption.

        Supports conflict_action='rename' (default), 'overwrite' (Copy-on-Write blob swap for files,
        safe merge for folders; refuses cross-type overwrite and self-overwrite), and 'skip'.
        """
        with self._lock:
            self._ensure_unlocked()
            if entry_id == ROOT_ENTRY_ID:
                raise VaultError("Das Stammverzeichnis kann nicht kopiert werden.")
            src_entry = self.get_entry(entry_id)
            target_parent = self.get_entry(target_parent_id)
            if not target_parent.is_dir:
                raise VaultError("Ziel ist kein Ordner.")
            if src_entry.is_dir:
                subtree = set(self._collect_subtree_ids(entry_id))
                if target_parent_id in subtree:
                    raise VaultError("Ein Ordner kann nicht in sich selbst kopiert werden.")

            desired_root_name = _sanitize_entry_name(target_name) if target_name else src_entry.name
            existing_root = self._find_child_locked(target_parent_id, desired_root_name)

            if existing_root is not None:
                if conflict_action == "skip":
                    return existing_root
                if conflict_action == "overwrite":
                    if existing_root.entry_id == src_entry.entry_id:
                        raise VaultError("Ein Element kann nicht mit sich selbst überschrieben werden.")
                    if existing_root.is_dir != src_entry.is_dir:
                        raise VaultError(
                            f"Typkonflikt: '{existing_root.name}' kann nicht durch einen anderen Typ überschrieben werden."
                        )

            staged_entries: dict[str, VaultEntry] = {}
            created_blobs: list[Path] = []
            old_blobs_to_unlink: list[Path] = []
            overwritten_backups: list[tuple[VaultEntry, str | None, int, float]] = []

            def _has_staged_or_existing(parent_id: str, candidate: str) -> bool:
                target = candidate.lower()
                if self._has_child_named(parent_id, candidate):
                    return True
                for e in staged_entries.values():
                    if e.parent_id == parent_id and e.name.lower() == target:
                        return True
                return False

            def _unique_staged_name(parent_id: str, name: str) -> str:
                names = self.list_child_names_lower(parent_id)
                for e in staged_entries.values():
                    if e.parent_id == parent_id:
                        names.add(e.name.lower())
                return self.find_unique_name(names, name)

            def _clone(
                item: VaultEntry,
                dst_parent_id: str,
                *,
                override_name: str | None = None,
                is_root: bool = False,
            ) -> VaultEntry:
                now = time.time()
                req_name = override_name or item.name
                existing_here = self._find_child_locked(dst_parent_id, req_name)

                if item.is_dir:
                    if (
                        is_root
                        and conflict_action == "overwrite"
                        and existing_here is not None
                        and existing_here.is_dir
                    ):
                        target_folder = existing_here
                    else:
                        new_name = _unique_staged_name(dst_parent_id, req_name)
                        target_folder = VaultEntry(
                            entry_id=uuid.uuid4().hex,
                            parent_id=dst_parent_id,
                            name=new_name,
                            is_dir=True,
                            size=0,
                            created_at=now,
                            modified_at=now,
                            blob_id=None,
                        )
                        staged_entries[target_folder.entry_id] = target_folder
                    for child in list(self.list_children(item.entry_id)):
                        _clone(child, target_folder.entry_id)
                    return target_folder

                if not item.blob_id:
                    raise VaultError(f"Eintrag '{item.name}' besitzt keine gültige Blob-ID.")
                src_blob_path = self._blob_path(item.blob_id)
                if not src_blob_path.is_file():
                    raise VaultError(f"Verschlüsselte Datendatei fehlt für '{item.name}'.")

                new_blob_id = uuid.uuid4().hex
                dst_blob_path = self._blob_path(new_blob_id)
                reencrypt_file_stream(
                    self._key_view(),
                    self._key_view(),
                    src_blob_path,
                    dst_blob_path,
                    src_purpose=self._file_purpose(item.blob_id),
                    dst_purpose=self._file_purpose(new_blob_id),
                )
                created_blobs.append(dst_blob_path)

                if (
                    is_root
                    and conflict_action == "overwrite"
                    and existing_here is not None
                    and not existing_here.is_dir
                    and existing_here.entry_id != item.entry_id
                ):
                    overwritten_backups.append(
                        (existing_here, existing_here.blob_id, existing_here.size, existing_here.modified_at)
                    )
                    if existing_here.blob_id:
                        try:
                            old_blobs_to_unlink.append(self._blob_path(existing_here.blob_id))
                        except VaultError:
                            pass
                    existing_here.blob_id = new_blob_id
                    existing_here.size = item.size
                    existing_here.modified_at = now
                    return existing_here

                new_name = _unique_staged_name(dst_parent_id, req_name)
                new_file = VaultEntry(
                    entry_id=uuid.uuid4().hex,
                    parent_id=dst_parent_id,
                    name=new_name,
                    is_dir=False,
                    size=item.size,
                    created_at=now,
                    modified_at=now,
                    blob_id=new_blob_id,
                )
                staged_entries[new_file.entry_id] = new_file
                return new_file

            try:
                copied = _clone(src_entry, target_parent_id, override_name=desired_root_name, is_root=True)
                self._entries.update(staged_entries)
                self._save_index_atomic()
            except Exception:
                for eid in staged_entries:
                    self._entries.pop(eid, None)
                for target, prev_bid, prev_size, prev_mtime in reversed(overwritten_backups):
                    target.blob_id = prev_bid
                    target.size = prev_size
                    target.modified_at = prev_mtime
                for blob in created_blobs:
                    try:
                        if blob.exists():
                            blob.unlink()
                    except OSError:
                        pass
                raise

            for old_path in old_blobs_to_unlink:
                try:
                    old_path.unlink(missing_ok=True)
                except OSError:
                    pass
            return copied

    def delete_entry(self, entry_id: str, *, secure_wipe: bool = False) -> int:
        """Delete an entry (and all descendants if a folder) plus their encrypted blobs."""
        with self._lock:
            self._ensure_unlocked()
            if entry_id == ROOT_ENTRY_ID:
                raise VaultError("Das Stammverzeichnis kann nicht gelöscht werden.")
            self.get_entry(entry_id)

            to_delete = self._collect_subtree_ids(entry_id)
            blobs_to_remove: list[Path] = []
            removed_entries: list[tuple[str, VaultEntry]] = []
            data_root = (self._vault_dir / VAULT_DATA_DIR).resolve()
            for eid in to_delete:
                item = self._entries.pop(eid)
                removed_entries.append((eid, item))
                if item.blob_id:
                    blobs_to_remove.append(self._blob_path(item.blob_id))

            try:
                self._save_index_atomic()
            except Exception:
                for eid, item in removed_entries:
                    self._entries[eid] = item
                raise

        failed_blobs: list[Path] = []
        for blob_path in blobs_to_remove:
            if secure_wipe:
                ok, _ = _secure_wipe_and_unlink_blob(blob_path, data_root)
                if not ok:
                    failed_blobs.append(blob_path)
            else:
                try:
                    if blob_path.exists():
                        blob_path.unlink()
                except OSError:
                    failed_blobs.append(blob_path)

        if failed_blobs:
            security_logger.warning(
                "event=blob_delete_failed vault_id=%s count=%d",
                self.vault_id[:8],
                len(failed_blobs),
            )
            raise VaultError(
                f"{len(failed_blobs)} verschlüsselte Datendatei(en) konnten auf dem Datenträger "
                "nicht gelöscht werden. Bitte führen Sie die Integritätsprüfung zur Bereinigung aus."
            )
        return len(to_delete)

    def delete_entries(
        self,
        entry_ids: list[str],
        *,
        secure_wipe: bool = False,
        item_cb: Callable[[str, int, int], None] | None = None,
        progress_cb: Callable[[int, int, int, int], None] | None = None,
        cancel_check: CancelCheck | None = None,
    ) -> tuple[int, list[str], bool]:
        """SSD-friendly, lock-free batch deletion with optional TOCTOU-safe zero overwrite.

        - secure_wipe=False: removes ALL selected entries from the index and saves index.sbm
          EXACTLY ONCE (1 write instead of N writes!), then unlinks all blobs outside _lock.
        - secure_wipe=True: commits index in moderate batches (<= 25 entries or ~16 MiB)
          before wiping each batch outside _lock so cancellation preserves unstarted files.

        Returns (deleted_count, error_messages, was_cancelled).
        """
        def _effective_cancel() -> bool:
            return self.is_locked or bool(cancel_check and cancel_check())

        with self._lock:
            self._ensure_unlocked()
            children_map = self._build_children_map_locked()
            data_root = (self._vault_dir / VAULT_DATA_DIR).resolve()

            # Collect unique entries bottom-up (files/subfolders first) so batching stays tidy
            seen: set[str] = set()
            ordered_ids: list[str] = []
            for raw_eid in entry_ids:
                if raw_eid == ROOT_ENTRY_ID or raw_eid in seen or raw_eid not in self._entries:
                    continue
                subtree: list[str] = []
                stack: list[tuple[str, bool]] = [(raw_eid, False)]
                while stack:
                    cur, visited = stack.pop()
                    if visited:
                        subtree.append(cur)
                        continue
                    if cur in seen or cur not in self._entries:
                        continue
                    seen.add(cur)
                    stack.append((cur, True))
                    entry = self._entries[cur]
                    if entry.is_dir:
                        for child in children_map.get(cur, ()):
                            if child.entry_id not in seen:
                                stack.append((child.entry_id, False))
                ordered_ids.extend(subtree)

            # Build metadata plan (name, entry_id, blob_path, metric_bytes)
            plan: list[tuple[str, str, Path | None, int]] = []
            total_bytes = 0
            for eid in ordered_ids:
                item = self._entries[eid]
                bpath: Path | None = None
                metric_size = max(0, item.size)
                if item.blob_id:
                    try:
                        bpath = self._blob_path(item.blob_id)
                        if secure_wipe and bpath.is_file() and not _is_reparse_point(bpath):
                            metric_size = bpath.stat().st_size
                    except (VaultError, OSError):
                        bpath = None
                total_bytes += metric_size
                plan.append((eid, item.name, bpath, metric_size))

        total_items = len(plan)
        if total_items == 0:
            return 0, [], False

        deleted_count = 0
        done_bytes = 0
        errors: list[str] = []
        failed_blobs = 0
        cancelled = False

        if not secure_wipe:
            # SSD-friendly fast path: EXACTLY ONE atomic index write for the entire deletion!
            with self._lock:
                if self.is_locked:
                    return 0, ["Der Tresor ist gesperrt."], True
                removed_backup: list[tuple[str, VaultEntry]] = []
                for eid, _name, _bpath, _sz in plan:
                    removed = self._entries.pop(eid, None)
                    if removed is not None:
                        removed_backup.append((eid, removed))
                try:
                    self._save_index_atomic()
                except Exception:
                    for eid, item in removed_backup:
                        self._entries[eid] = item
                    raise
                deleted_count = len(removed_backup)

            for idx, (_eid, name, bpath, sz) in enumerate(plan):
                if item_cb:
                    item_cb(name, idx, total_items)
                if bpath is not None:
                    try:
                        if not _is_reparse_point(bpath) and data_root in bpath.resolve().parents:
                            bpath.unlink(missing_ok=True)
                        elif _is_reparse_point(bpath):
                            if data_root in bpath.parent.resolve().parents or bpath.parent.resolve() == data_root:
                                bpath.unlink(missing_ok=True)
                    except OSError:
                        failed_blobs += 1
                done_bytes += sz
                if progress_cb:
                    progress_cb(idx + 1, total_items, done_bytes, total_bytes)
                if item_cb:
                    item_cb(name, idx + 1, total_items)
                if _effective_cancel():
                    cancelled = True
                    break
        else:
            # Secure wipe path: commit index in moderate batches so cancel preserves remaining items
            batch_max_items = 25
            batch_max_bytes = 16 * 1024 * 1024
            cursor = 0
            while cursor < total_items:
                if _effective_cancel():
                    cancelled = True
                    break
                batch: list[tuple[str, str, Path | None, int]] = []
                batch_bytes = 0
                while cursor < total_items:
                    item_tuple = plan[cursor]
                    if batch and (len(batch) >= batch_max_items or batch_bytes + item_tuple[3] > batch_max_bytes):
                        break
                    batch.append(item_tuple)
                    batch_bytes += item_tuple[3]
                    cursor += 1

                with self._lock:
                    if self.is_locked:
                        cancelled = True
                        break
                    removed_backup = []
                    for eid, _name, _bpath, _sz in batch:
                        removed = self._entries.pop(eid, None)
                        if removed is not None:
                            removed_backup.append((eid, removed))
                    try:
                        self._save_index_atomic()
                    except Exception:
                        for eid, item in removed_backup:
                            self._entries[eid] = item
                        raise
                    deleted_count += len(removed_backup)

                batch_start_idx = cursor - len(batch)
                for offset, (_eid, name, bpath, sz) in enumerate(batch):
                    cur_idx = batch_start_idx + offset
                    if item_cb:
                        item_cb(name, cur_idx, total_items)
                    if bpath is not None:
                        wiped_so_far = 0

                        def _on_wipe_bytes(delta: int, base: int = done_bytes, ci: int = cur_idx) -> None:
                            nonlocal wiped_so_far
                            wiped_so_far += delta
                            if progress_cb:
                                progress_cb(ci, total_items, base + wiped_so_far, total_bytes)

                        ok, wipe_cancelled = _secure_wipe_and_unlink_blob(
                            bpath,
                            data_root,
                            progress_cb=_on_wipe_bytes if progress_cb else None,
                            cancel_check=_effective_cancel,
                        )
                        if not ok:
                            failed_blobs += 1
                        if wipe_cancelled:
                            cancelled = True
                    done_bytes += sz
                    if progress_cb:
                        progress_cb(cur_idx + 1, total_items, done_bytes, total_bytes)
                    if item_cb:
                        item_cb(name, cur_idx + 1, total_items)

        if failed_blobs:
            security_logger.warning(
                "event=blob_delete_failed vault_id=%s count=%d",
                self.vault_id[:8],
                failed_blobs,
            )
            errors.append(
                f"{failed_blobs} verschlüsselte Datendatei(en) konnten auf dem Datenträger "
                "nicht gelöscht werden. Bitte führen Sie die Integritätsprüfung zur Bereinigung aus."
            )
        return deleted_count, errors, cancelled

    def verify_integrity(
        self,
        *,
        file_cb: Callable[[str, int, int], None] | None = None,
        progress_cb: Callable[[str, int, int, int, int], None] | None = None,
        cancel_check: Callable[[], bool] | None = None,
    ) -> IntegrityReport:
        """Verify HMAC-SHA256 and header integrity of all vault files without holding _lock during I/O."""
        def _effective_cancel() -> bool:
            return self.is_locked or bool(cancel_check and cancel_check())

        with self._lock:
            self._ensure_unlocked()
            key_copy = self._snapshot_key_secure()
            data_root = self._vault_dir / VAULT_DATA_DIR
            vid = self.vault_id[:8]
            plan: list[tuple[VaultEntry, str, Path | None, bytes | None, str | None]] = []
            for entry in self._entries.values():
                if entry.is_dir:
                    continue
                vpath = self.get_virtual_path(entry.entry_id)
                if not entry.blob_id:
                    plan.append((entry, vpath, None, None, "Keine Blob-ID im Index vorhanden."))
                    continue
                try:
                    blob_path = self._blob_path(entry.blob_id)
                    purpose = self._file_purpose(entry.blob_id)
                    plan.append((entry, vpath, blob_path, purpose, None))
                except VaultError as exc:
                    plan.append((entry, vpath, None, None, str(exc)))

        total = len(plan)
        total_bytes = sum(max(0, entry.size) for entry, _vp, _bp, _p, _pe in plan)
        done_bytes = 0
        checked = 0
        ok_count = 0
        issues: list[IntegrityIssue] = []
        referenced_paths: set[str] = set()
        cancelled = False

        with key_copy:
            for idx, (entry, vpath, blob_path, purpose, pre_err) in enumerate(plan):
                if _effective_cancel():
                    cancelled = True
                    break
                if file_cb:
                    file_cb(vpath, idx, max(1, total))
                if progress_cb:
                    progress_cb(vpath, idx, max(1, total), done_bytes, total_bytes)

                checked += 1
                if pre_err is not None or blob_path is None or purpose is None:
                    issues.append(IntegrityIssue(entry.entry_id, vpath, pre_err or "Ungültiger Eintrag."))
                    done_bytes += max(0, entry.size)
                    continue

                referenced_paths.add(str(blob_path.resolve()).lower())

                if not blob_path.is_file():
                    issues.append(
                        IntegrityIssue(entry.entry_id, vpath, "Verschlüsselte Datendatei fehlt auf dem Laufwerk.")
                    )
                    done_bytes += max(0, entry.size)
                    continue

                try:
                    verified_size = verify_file_integrity(
                        key_copy.as_memoryview(),
                        blob_path,
                        purpose=purpose,
                        cancel_check=_effective_cancel,
                    )
                    if verified_size != entry.size:
                        issues.append(
                            IntegrityIssue(
                                entry.entry_id,
                                vpath,
                                f"Größenabweichung (Index: {entry.size} B, Datei: {verified_size} B).",
                            )
                        )
                    else:
                        ok_count += 1
                except OperationCancelledError:
                    cancelled = True
                    break
                except CryptoError as exc:
                    issues.append(IntegrityIssue(entry.entry_id, vpath, str(exc)))
                except OSError:
                    issues.append(
                        IntegrityIssue(
                            entry.entry_id,
                            vpath,
                            "Datei konnte nicht gelesen werden (Zugriffs- oder Datenträgerfehler).",
                        )
                    )
                except Exception as exc:
                    issues.append(
                        IntegrityIssue(entry.entry_id, vpath, f"Prüffehler ({type(exc).__name__}).")
                    )

                done_bytes += max(0, entry.size)
                if file_cb:
                    file_cb(vpath, idx + 1, max(1, total))
                if progress_cb:
                    progress_cb(vpath, idx + 1, max(1, total), done_bytes, total_bytes)

        orphaned_blobs: list[Path] = []
        if not cancelled and data_root.is_dir():
            for disk_file in sorted(data_root.rglob("*")):
                if _is_reparse_point(disk_file) or not disk_file.is_file():
                    continue
                norm = str(disk_file.resolve()).lower()
                if norm not in referenced_paths:
                    orphaned_blobs.append(disk_file)

        if issues:
            security_logger.warning(
                "event=integrity_issues vault_id=%s issues=%d orphans=%d",
                vid,
                len(issues),
                len(orphaned_blobs),
            )

        return IntegrityReport(
            checked_files=checked,
            ok_files=ok_count,
            issues=issues,
            orphaned_blobs=orphaned_blobs,
            cancelled=cancelled,
        )

    def cleanup_orphaned_blobs(self, orphan_paths: list[Path]) -> int:
        """Delete unreferenced leftover blob/tmp files inside the vault's data directory."""
        with self._lock:
            self._ensure_unlocked()
            data_root = (self._vault_dir / VAULT_DATA_DIR).resolve()
            removed = 0
            for p in orphan_paths:
                try:
                    if _is_reparse_point(p):
                        continue
                    rp = p.resolve()
                    if data_root in rp.parents and rp.is_file():
                        rp.unlink()
                        removed += 1
                except OSError:
                    continue
            return removed

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------
    def _ensure_unlocked(self) -> None:
        if self.is_locked:
            raise VaultError("Der Tresor ist gesperrt.")

    def _key_view(self) -> bytearray:
        if self._master_secret is None or self.is_locked:
            raise VaultError("Der Tresor ist gesperrt.")
        return self._master_secret.data

    def _snapshot_key_secure(self) -> SecureBuffer:
        """Create a short-lived wipeable copy of the master secret for lock-free streaming I/O."""
        if self._master_secret is None or self.is_locked:
            raise VaultError("Der Tresor ist gesperrt.")
        return SecureBuffer(self._master_secret.as_memoryview())

    @staticmethod
    def _index_purpose_for_config(config: dict) -> bytes:
        if int(config.get("blob_binding", 1)) >= _INDEX_BINDING_VERSION:
            vid = str(config.get("vault_id") or "")
            return f"safebox-index-v2:{vid}".encode("ascii")
        return _INDEX_PURPOSE

    def _index_purpose(self) -> bytes:
        return self._index_purpose_for_config(self._config)

    def _file_purpose_v2(self, blob_id: str) -> bytes:
        _validate_blob_id(blob_id)
        return f"safebox-file-v2:{self.vault_id}:{blob_id}".encode("ascii")

    def _file_purpose(self, blob_id: str) -> bytes:
        """Bind per-file encryption keys to vault_id + blob_id (v2+) or legacy purpose for old vaults."""
        if int(self._config.get("blob_binding", 1)) >= 2:
            return self._file_purpose_v2(blob_id)
        return _LEGACY_FILE_PURPOSE

    def _blob_path(self, blob_id: str) -> Path:
        valid_id = _validate_blob_id(blob_id)
        data_root = (self._vault_dir / VAULT_DATA_DIR).resolve()
        candidate = (data_root / valid_id[:2] / f"{valid_id}.sbf").resolve()
        if data_root not in candidate.parents:
            raise VaultError("Ungültiger Blob-Pfad (Path Traversal erkannt).")
        return candidate

    def _export_single_file(
        self,
        entry: VaultEntry,
        dst_path: Path,
        *,
        progress_cb: ProgressCallback | None = None,
        cancel_check: CancelCheck | None = None,
    ) -> None:
        if not entry.blob_id:
            raise VaultError(f"Eintrag '{entry.name}' besitzt keine gültige Blob-ID.")
        blob_path = self._blob_path(entry.blob_id)
        self._export_blob_with_key(
            self._key_view(),
            entry,
            blob_path,
            dst_path,
            self._file_purpose(entry.blob_id),
            progress_cb=progress_cb,
            cancel_check=cancel_check,
        )

    @staticmethod
    def _export_blob_with_key(
        key_like: bytes | bytearray | memoryview,
        entry: VaultEntry,
        blob_path: Path,
        dst_path: Path,
        purpose: bytes,
        *,
        progress_cb: ProgressCallback | None = None,
        cancel_check: CancelCheck | None = None,
        commit_submit: Callable[[Callable[[], None]], None] | None = None,
    ) -> None:
        if not blob_path.is_file():
            raise VaultError(f"Verschlüsselte Datendatei fehlt für '{entry.name}'.")

        tmp_path: Path | None = None
        dst_handle = None
        handed_off = False

        def _submit_or_commit(fh, tp: Path) -> None:
            nonlocal handed_off
            dp = dst_path
            mtime = entry.modified_at

            def _commit_job() -> None:
                try:
                    try:
                        fh.flush()
                        os.fsync(fh.fileno())
                    finally:
                        fh.close()
                    os.replace(tp, dp)
                    try:
                        os.utime(dp, (mtime, mtime))
                    except OSError:
                        pass
                except Exception:
                    if tp.exists():
                        _secure_wipe_file(tp)
                    raise

            if commit_submit is not None:
                handed_off = True
                commit_submit(_commit_job)
            else:
                _commit_job()

        try:
            with blob_path.open("rb", buffering=IO_BUFFER_SIZE) as src:
                blob_disk_size = os.fstat(src.fileno()).st_size
                if blob_disk_size <= SMALL_FILE_SINGLE_READ_LIMIT + HEADER_SIZE + HMAC_SIZE + 16:
                    # Single-read fast path: authenticate completely in RAM BEFORE creating temp file
                    # (eliminates Pass-2 disk re-read and prevents disk TOCTOU by construction).
                    def _open_dst_after_verify(_pt_size: int) -> None:
                        nonlocal tmp_path, dst_handle
                        fd, tmp_name = tempfile.mkstemp(
                            prefix=".sbx_exp_", suffix=".tmp", dir=str(dst_path.parent)
                        )
                        tmp_path = Path(tmp_name)
                        dst_handle = os.fdopen(fd, "wb", buffering=IO_BUFFER_SIZE)

                    def _write_verified(pt_view: memoryview, _total: int) -> None:
                        assert dst_handle is not None
                        dst_handle.write(pt_view)

                    written = decrypt_verified_single_read(
                        key_like,
                        src,
                        purpose=purpose,
                        on_verified=_open_dst_after_verify,
                        write_fn=_write_verified,
                        progress_cb=progress_cb,
                        cancel_check=cancel_check,
                    )
                    assert isinstance(written, int)
                    if written != entry.size:
                        raise IntegrityError(
                            "Integritätsprüfung fehlgeschlagen: Dateigröße weicht vom verschlüsselten Index ab."
                        )
                    assert dst_handle is not None and tmp_path is not None
                    fh_to_commit = dst_handle
                    tp_to_commit = tmp_path
                    dst_handle = None
                    _submit_or_commit(fh_to_commit, tp_to_commit)
                else:
                    fd, tmp_name = tempfile.mkstemp(
                        prefix=".sbx_exp_", suffix=".tmp", dir=str(dst_path.parent)
                    )
                    tmp_path = Path(tmp_name)
                    dst_handle = os.fdopen(fd, "wb", buffering=IO_BUFFER_SIZE)
                    written = decrypt_stream(
                        key_like,
                        src,
                        dst_handle,
                        purpose=purpose,
                        progress_cb=progress_cb,
                        cancel_check=cancel_check,
                    )
                    if written != entry.size:
                        raise IntegrityError(
                            "Integritätsprüfung fehlgeschlagen: Dateigröße weicht vom verschlüsselten Index ab."
                        )
                    fh_to_commit = dst_handle
                    tp_to_commit = tmp_path
                    dst_handle = None
                    _submit_or_commit(fh_to_commit, tp_to_commit)
        except Exception:
            if dst_handle is not None:
                try:
                    dst_handle.close()
                except OSError:
                    pass
            if not handed_off and tmp_path is not None and tmp_path.exists():
                _secure_wipe_file(tmp_path)
            raise

    def _build_children_map_locked(self) -> dict[str, list[VaultEntry]]:
        """Build an O(N) parent_id -> children lookup table (caller must hold _lock)."""
        children_map: dict[str, list[VaultEntry]] = {}
        for entry in self._entries.values():
            if entry.parent_id is not None:
                children_map.setdefault(entry.parent_id, []).append(entry)
        return children_map

    def _collect_subtree_ids(self, root_id: str) -> list[str]:
        children_map = self._build_children_map_locked()
        result: list[str] = [root_id]
        seen: set[str] = {root_id}
        stack: list[str] = [root_id]
        while stack:
            current = stack.pop()
            for entry in children_map.get(current, ()):
                if entry.entry_id not in seen:
                    seen.add(entry.entry_id)
                    result.append(entry.entry_id)
                    if entry.is_dir:
                        stack.append(entry.entry_id)
        return result

    def _find_child_locked(
        self,
        parent_id: str,
        name: str,
        *,
        exclude_id: str | None = None,
    ) -> VaultEntry | None:
        target = name.lower()
        for entry in self._entries.values():
            if entry.parent_id == parent_id and entry.entry_id != exclude_id:
                if entry.name.lower() == target:
                    return entry
        return None

    def _has_child_named(
        self,
        parent_id: str,
        name: str,
        *,
        exclude_id: str | None = None,
    ) -> bool:
        return self._find_child_locked(parent_id, name, exclude_id=exclude_id) is not None

    def _make_unique_name(
        self,
        parent_id: str,
        name: str,
        *,
        exclude_id: str | None = None,
    ) -> str:
        existing_lower = {
            entry.name.lower()
            for entry in self._entries.values()
            if entry.parent_id == parent_id and entry.entry_id != exclude_id
        }
        return self.find_unique_name(existing_lower, name)

    @staticmethod
    def _unique_host_path(path: Path) -> Path:
        if not path.exists():
            return path
        stem = path.stem
        suffix = path.suffix
        parent = path.parent
        counter = 2
        while True:
            tag = f" ({counter})"
            max_stem_len = max(1, _MAX_ENTRY_NAME_LEN - len(tag) - len(suffix))
            trimmed = stem[:max_stem_len].rstrip(". ") or "file"
            name = f"{trimmed}{tag}{suffix}"
            if len(name) > _MAX_ENTRY_NAME_LEN:
                name = name[:_MAX_ENTRY_NAME_LEN].rstrip(". ")
            candidate = parent / name
            if not candidate.exists():
                return candidate
            counter += 1

    def _write_config_atomic(self) -> None:
        cfg_path = self._vault_dir / VAULT_CONFIG_FILE
        fd, tmp_name = tempfile.mkstemp(prefix=".sbx_cfg_", suffix=".tmp", dir=str(self._vault_dir))
        tmp_path = Path(tmp_name)
        content = json.dumps(self._config, indent=2, ensure_ascii=False).encode("utf-8")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, cfg_path)
        except Exception:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            raise

    def _save_index_atomic(self) -> None:
        next_generation = self._index_generation + 1
        payload = {
            "version": VAULT_FORMAT_VERSION,
            "generation": next_generation,
            "updated_at": time.time(),
            "entries": [e.to_dict() for e in self._entries.values()],
        }
        raw_json = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        encrypted_index = encrypt_bytes(
            self._key_view(),
            raw_json,
            magic=INDEX_MAGIC,
            purpose=self._index_purpose(),
        )
        idx_path = self._vault_dir / VAULT_INDEX_FILE
        fd, tmp_name = tempfile.mkstemp(prefix=".sbx_idx_", suffix=".tmp", dir=str(self._vault_dir))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(encrypted_index)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, idx_path)
            self._index_generation = next_generation
        except Exception:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass
            raise

    @staticmethod
    def _load_index(
        vault_dir: Path,
        master_secret: bytes | bytearray | memoryview,
        *,
        purpose: bytes = _INDEX_PURPOSE,
    ) -> tuple[dict[str, VaultEntry], int]:
        idx_path = vault_dir / VAULT_INDEX_FILE
        if _is_reparse_point(idx_path) or not idx_path.is_file():
            raise InvalidFormatError("Verschlüsselter Tresor-Index (index.sbm) fehlt.")
        if idx_path.stat().st_size > _MAX_INDEX_FILE_BYTES:
            raise InvalidFormatError("Tresor-Index überschreitet die maximale Dateigröße.")
        blob = idx_path.read_bytes()
        raw_json = decrypt_bytes(
            master_secret,
            blob,
            expected_magic=INDEX_MAGIC,
            purpose=purpose,
        )
        try:
            payload = json.loads(raw_json.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise InvalidFormatError("Tresor-Index enthält ungültige JSON-Daten.") from exc

        if not isinstance(payload, dict) or not isinstance(payload.get("entries"), list):
            raise InvalidFormatError("Tresor-Index hat eine ungültige Struktur.")

        try:
            generation = max(0, int(payload.get("generation", 0)))
        except (TypeError, ValueError):
            generation = 0

        entries: dict[str, VaultEntry] = {}
        for item in payload["entries"]:
            entry = VaultEntry.from_dict(item)
            if entry.entry_id != ROOT_ENTRY_ID:
                try:
                    entry.name = _sanitize_entry_name(entry.name)
                except VaultError as exc:
                    raise InvalidFormatError(f"Ungültiger Eintragsname im Tresor-Index: {exc}") from exc
                if not entry.is_dir and entry.blob_id is not None:
                    try:
                        _validate_blob_id(entry.blob_id)
                    except VaultError as exc:
                        raise InvalidFormatError(f"Ungültige Blob-ID im Tresor-Index: {exc}") from exc
            entries[entry.entry_id] = entry

        if ROOT_ENTRY_ID not in entries:
            raise InvalidFormatError("Tresor-Index enthält kein Stammverzeichnis.")

        # Detect parent cycles
        for eid in entries:
            if eid == ROOT_ENTRY_ID:
                continue
            seen: set[str] = {eid}
            cur = entries[eid].parent_id
            while cur is not None and cur != ROOT_ENTRY_ID:
                if cur in seen:
                    raise InvalidFormatError("Zyklische Ordnerstruktur im Tresor-Index erkannt.")
                seen.add(cur)
                parent_entry = entries.get(cur)
                if parent_entry is None:
                    break
                cur = parent_entry.parent_id

        return entries, generation
