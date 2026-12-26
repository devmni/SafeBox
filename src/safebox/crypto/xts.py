"""AES-256-XTS sector-based authenticated encryption (Encrypt-then-MAC)."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import os
import queue
import struct
import tempfile
import threading
import time
from pathlib import Path
from typing import BinaryIO, Callable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.hmac import HMAC

from safebox.constants import (
    AES_BLOCK_SIZE,
    FILE_MAGIC,
    HMAC_SIZE,
    IO_BATCH_TARGET_BYTES,
    IO_BUFFER_SIZE,
    IO_PIPELINE_QUEUE_DEPTH,
    MAC_KEY_SIZE,
    MASTER_SECRET_SIZE,
    MAX_XTS_SECTOR_SIZE,
    PROGRESS_MIN_BYTE_STEP,
    PROGRESS_MIN_INTERVAL_SEC,
    SALT_SIZE,
    TWEAK_PREFIX_SIZE,
    TWEAK_SIZE,
    XTS_KEY_SIZE,
    XTS_SECTOR_SIZE,
)
from safebox.crypto.kdf import KeyLike, derive_subkeys_secure
from safebox.crypto.secure_mem import SecureBuffer, _try_mem_lock, _try_mem_unlock, zero_bytearray

# Header layout:
#   magic (8s) | flags (I) | sector_size (I) | plaintext_size (Q) | salt (32s) | tweak_prefix (8s)
HEADER_STRUCT = struct.Struct("<8sIIQ32s8s")
HEADER_SIZE = HEADER_STRUCT.size  # 64 bytes
_U64_STRUCT = struct.Struct("<Q")
# Per-chunk HMAC associated data (V1 chunked Encrypt-then-MAC): header_hash (32s) | chunk_index (Q) | is_final (B) | ct_len (Q)
_CHUNK_AD_STRUCT = struct.Struct("<32sQBQ")

# Wrapped master secret layout:
#   magic (8s) | tweak (16s) | ciphertext (32s) | hmac (32s)
WRAP_MAGIC = b"SBXK\x01\x00\x00\x00"
WRAP_AAD_DOMAIN = b"SBXAADv1"
WRAP_STRUCT = struct.Struct("<8s16s32s32s")

_QUEUE_POLL_SEC = 0.05
_PIPELINE_MIN_BYTES = IO_BATCH_TARGET_BYTES  # Use threads only when overhead pays off

ProgressCallback = Callable[[int, int], None]
CancelCheck = Callable[[], bool]


class CryptoError(Exception):
    """Base exception for cryptographic errors."""


class OperationCancelledError(CryptoError):
    """Raised when a streaming crypto operation is cancelled via cancel_check."""


class InvalidFormatError(CryptoError):
    """Raised when encrypted data does not match the SafeBox binary format."""


class IntegrityError(CryptoError):
    """Raised when HMAC verification fails (tampering, corruption, or wrong key)."""


class InvalidPasswordError(IntegrityError):
    """Raised when unwrapping the vault master key fails due to wrong password."""


class PreviewLimitError(ValueError):
    """Raised when a file exceeds the in-RAM preview byte limit."""

    def __init__(self, message: str, *, file_size: int, max_bytes: int) -> None:
        super().__init__(message)
        self.file_size = file_size
        self.max_bytes = max_bytes


# ----------------------------------------------------------------------
# Low-level AES-256-XTS sector helpers (with zero-copy *_into variants)
# ----------------------------------------------------------------------
def xts_encrypt_sector(xts_key: KeyLike, tweak: bytes, plaintext: bytes) -> bytes:
    """Encrypt one sector (>= 16 bytes) using AES-256-XTS (512-bit key)."""
    if len(xts_key) != XTS_KEY_SIZE:
        raise ValueError(f"AES-256-XTS requires a {XTS_KEY_SIZE}-byte (512-bit) key.")
    if len(tweak) != TWEAK_SIZE:
        raise ValueError(f"AES-XTS requires a {TWEAK_SIZE}-byte tweak.")
    if len(plaintext) < AES_BLOCK_SIZE:
        raise ValueError("AES-XTS sector input must be at least 16 bytes.")

    encryptor = Cipher(algorithms.AES(xts_key), modes.XTS(tweak)).encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def xts_decrypt_sector(xts_key: KeyLike, tweak: bytes, ciphertext: bytes) -> bytes:
    """Decrypt one sector (>= 16 bytes) using AES-256-XTS (512-bit key)."""
    if len(xts_key) != XTS_KEY_SIZE:
        raise ValueError(f"AES-256-XTS requires a {XTS_KEY_SIZE}-byte (512-bit) key.")
    if len(tweak) != TWEAK_SIZE:
        raise ValueError(f"AES-XTS requires a {TWEAK_SIZE}-byte tweak.")
    if len(ciphertext) < AES_BLOCK_SIZE:
        raise ValueError("AES-XTS sector input must be at least 16 bytes.")

    decryptor = Cipher(algorithms.AES(xts_key), modes.XTS(tweak)).decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()


def _xts_encrypt_into_fast(
    aes_alg: algorithms.AES,
    tweak: bytes,
    src_view: KeyLike,
    dst_view: bytearray | memoryview,
) -> int:
    """Encrypt one validated sector (>= 16 bytes) directly into dst_view without bytes allocation."""
    encryptor = Cipher(aes_alg, modes.XTS(tweak)).encryptor()
    written = encryptor.update_into(src_view, dst_view)
    tail = encryptor.finalize()
    if tail:
        tlen = len(tail)
        dst_view[written : written + tlen] = tail
        written += tlen
    return written


def _xts_decrypt_into_fast(
    aes_alg: algorithms.AES,
    tweak: bytes,
    src_view: KeyLike,
    dst_view: bytearray | memoryview,
) -> int:
    """Decrypt one validated sector (>= 16 bytes) directly into dst_view without bytes allocation."""
    decryptor = Cipher(aes_alg, modes.XTS(tweak)).decryptor()
    written = decryptor.update_into(src_view, dst_view)
    tail = decryptor.finalize()
    if tail:
        tlen = len(tail)
        dst_view[written : written + tlen] = tail
        written += tlen
    return written


def xts_encrypt_sector_into(
    xts_key: KeyLike,
    tweak: bytes,
    src: KeyLike,
    dst: bytearray | memoryview,
) -> int:
    """Encrypt one sector (>= 16 bytes) directly into mutable dst buffer."""
    if len(xts_key) != XTS_KEY_SIZE:
        raise ValueError(f"AES-256-XTS requires a {XTS_KEY_SIZE}-byte (512-bit) key.")
    if len(tweak) != TWEAK_SIZE:
        raise ValueError(f"AES-XTS requires a {TWEAK_SIZE}-byte tweak.")
    if len(src) < AES_BLOCK_SIZE:
        raise ValueError("AES-XTS sector input must be at least 16 bytes.")
    if len(dst) < len(src):
        raise ValueError("Destination buffer is smaller than input sector.")
    return _xts_encrypt_into_fast(algorithms.AES(xts_key), tweak, src, dst)


def xts_decrypt_sector_into(
    xts_key: KeyLike,
    tweak: bytes,
    src: KeyLike,
    dst: bytearray | memoryview,
) -> int:
    """Decrypt one sector (>= 16 bytes) directly into mutable dst buffer."""
    if len(xts_key) != XTS_KEY_SIZE:
        raise ValueError(f"AES-256-XTS requires a {XTS_KEY_SIZE}-byte (512-bit) key.")
    if len(tweak) != TWEAK_SIZE:
        raise ValueError(f"AES-XTS requires a {TWEAK_SIZE}-byte tweak.")
    if len(src) < AES_BLOCK_SIZE:
        raise ValueError("AES-XTS sector input must be at least 16 bytes.")
    if len(dst) < len(src):
        raise ValueError("Destination buffer is smaller than input sector.")
    return _xts_decrypt_into_fast(algorithms.AES(xts_key), tweak, src, dst)


def _make_tweak(tweak_prefix: bytes, sector_index: int) -> bytes:
    return tweak_prefix + _U64_STRUCT.pack(sector_index)


def _validate_sector_size(sector_size: int) -> None:
    if (
        sector_size < AES_BLOCK_SIZE
        or sector_size > MAX_XTS_SECTOR_SIZE
        or sector_size % AES_BLOCK_SIZE != 0
    ):
        raise InvalidFormatError(
            f"Invalid sector size in header: {sector_size} (allowed: {AES_BLOCK_SIZE}..{MAX_XTS_SECTOR_SIZE})."
        )


def _compute_expected_ciphertext_size(plaintext_size: int, sector_size: int) -> int:
    if plaintext_size == 0:
        return AES_BLOCK_SIZE
    full_sectors, rem = divmod(plaintext_size, sector_size)
    if rem == 0:
        return plaintext_size
    if rem < AES_BLOCK_SIZE:
        return full_sectors * sector_size + AES_BLOCK_SIZE
    return plaintext_size


def _compute_batch_layout(sector_size: int, target_bytes: int = IO_BATCH_TARGET_BYTES) -> tuple[int, int]:
    """Return (batch_sectors, batch_bytes) aligned to sector_size."""
    batch_sectors = max(1, target_bytes // sector_size)
    return batch_sectors, batch_sectors * sector_size


def _is_accepted_magic(actual: bytes, expected: bytes) -> bool:
    """Strictly verify the 8-byte container magic (4-byte type + 4-byte LE format version)."""
    return actual == expected


def _v2_total_chunks(plaintext_size: int, sector_size: int) -> int:
    if plaintext_size == 0:
        return 1
    return (plaintext_size + sector_size - 1) // sector_size


def _v2_chunk_lengths(plaintext_size: int, sector_size: int, chunk_idx: int) -> tuple[int, int]:
    """Return (pt_len, ct_len) for a single V1 chunked Encrypt-then-MAC chunk."""
    if plaintext_size == 0:
        return 0, AES_BLOCK_SIZE
    pt_len = min(sector_size, plaintext_size - chunk_idx * sector_size)
    ct_len = AES_BLOCK_SIZE if pt_len < AES_BLOCK_SIZE else pt_len
    return pt_len, ct_len


def _v2_expected_stream_bytes(plaintext_size: int, sector_size: int) -> int:
    """Total ciphertext + per-chunk HMAC bytes following the 64-byte container header."""
    total_chunks = _v2_total_chunks(plaintext_size, sector_size)
    return _compute_expected_ciphertext_size(plaintext_size, sector_size) + total_chunks * HMAC_SIZE


def _compute_v2_chunk_tag(
    mac_key: KeyLike,
    header_hash: bytes,
    chunk_idx: int,
    is_final: int,
    ct_view: KeyLike,
    ct_len: int,
) -> bytes:
    mac = HMAC(mac_key, hashes.SHA256())
    mac.update(_CHUNK_AD_STRUCT.pack(header_hash, chunk_idx, is_final, ct_len))
    mac.update(ct_view)
    return mac.finalize()


# ----------------------------------------------------------------------
# Bounded wipeable buffer pool & thread-safe pipeline helpers
# ----------------------------------------------------------------------
def _read_exact_into(src: BinaryIO, mv: memoryview, expected: int) -> int:
    """Read up to expected bytes into mv using readinto() (with fallback for custom streams)."""
    if expected <= 0:
        return 0
    total = 0
    readinto = getattr(src, "readinto", None)
    if readinto is not None:
        while total < expected:
            n = readinto(mv[total:expected])
            if not n:
                break
            total += n
        return total
    while total < expected:
        chunk = src.read(expected - total)
        if not chunk:
            break
        n = len(chunk)
        mv[total : total + n] = chunk
        total += n
    return total


class _WipeableSlot:
    """Fixed-size mutable bytearray with best-effort OS memory locking and guaranteed zero-wipe."""

    __slots__ = ("buf", "_pin", "_locked_addr", "_locked_len", "_closed")

    def __init__(self, size: int, *, lock_memory: bool = True) -> None:
        self.buf = bytearray(size)
        self._pin: memoryview | None = memoryview(self.buf) if size > 0 else None
        self._locked_addr = 0
        self._locked_len = 0
        self._closed = False
        if lock_memory and size > 0:
            try:
                c_buf = (ctypes.c_char * size).from_buffer(self.buf)
                addr = ctypes.addressof(c_buf)
                if _try_mem_lock(addr, size):
                    self._locked_addr = addr
                    self._locked_len = size
            except Exception:
                pass

    def wipe(self) -> None:
        if not self._closed:
            zero_bytearray(self.buf)

    def close(self) -> None:
        if not self._closed:
            zero_bytearray(self.buf)
            if self._pin is not None:
                try:
                    self._pin.release()
                except Exception:
                    pass
                self._pin = None
            if self._locked_addr and self._locked_len:
                _try_mem_unlock(self._locked_addr, self._locked_len)
                self._locked_addr = 0
                self._locked_len = 0
            self._closed = True


class _BoundedBufferPool:
    """Thread-safe pool of fixed-size wipeable bytearray slots to enforce O(1) RAM & zero leftovers."""

    def __init__(self, slot_size: int, count: int, *, lock_memory: bool = True) -> None:
        self._all_slots: list[_WipeableSlot] = [
            _WipeableSlot(slot_size, lock_memory=lock_memory) for _ in range(max(1, count))
        ]
        self._free: queue.Queue[_WipeableSlot] = queue.Queue()
        for slot in self._all_slots:
            self._free.put(slot)

    def acquire(self, abort_event: threading.Event) -> _WipeableSlot | None:
        while not abort_event.is_set():
            try:
                return self._free.get(timeout=_QUEUE_POLL_SEC)
            except queue.Empty:
                continue
        return None

    def release(self, slot: _WipeableSlot, *, wipe: bool = True) -> None:
        if wipe:
            slot.wipe()
        self._free.put(slot)

    def close(self) -> None:
        for slot in self._all_slots:
            slot.close()
        self._all_slots.clear()


class _ProgressThrottle:
    """Rate-limit crypto-loop progress callbacks while always emitting the final byte count."""

    __slots__ = ("_cb", "_total", "_last_bytes", "_last_time")

    def __init__(self, cb: ProgressCallback | None, total: int) -> None:
        self._cb = cb
        self._total = total
        self._last_bytes = -1
        self._last_time = 0.0

    def report(self, processed: int, *, force: bool = False) -> None:
        if self._cb is None:
            return
        if force or processed >= self._total or self._last_bytes < 0:
            self._last_bytes = processed
            self._last_time = time.monotonic()
            self._cb(processed, self._total)
            return
        if (processed - self._last_bytes) >= PROGRESS_MIN_BYTE_STEP:
            self._last_bytes = processed
            self._last_time = time.monotonic()
            self._cb(processed, self._total)
            return
        now = time.monotonic()
        if (now - self._last_time) >= PROGRESS_MIN_INTERVAL_SEC:
            self._last_bytes = processed
            self._last_time = now
            self._cb(processed, self._total)


def _q_put(q: queue.Queue, item: object, abort_event: threading.Event) -> bool:
    while not abort_event.is_set():
        try:
            q.put(item, timeout=_QUEUE_POLL_SEC)
            return True
        except queue.Full:
            continue
    return False


def _q_get(q: queue.Queue, abort_event: threading.Event) -> tuple[bool, object]:
    while not abort_event.is_set():
        try:
            return True, q.get(timeout=_QUEUE_POLL_SEC)
        except queue.Empty:
            continue
    return False, None


def _drain_and_wipe_queue(q: queue.Queue, *pools: _BoundedBufferPool) -> None:
    while True:
        try:
            item = q.get_nowait()
        except queue.Empty:
            break
        if isinstance(item, tuple):
            for part in item:
                if isinstance(part, _WipeableSlot):
                    part.wipe()
        elif isinstance(item, _WipeableSlot):
            item.wipe()
    del pools


def _record_error(
    err_lock: threading.Lock,
    err_holder: list[BaseException],
    abort_event: threading.Event,
    exc: BaseException,
) -> None:
    with err_lock:
        if not err_holder:
            err_holder.append(exc)
    abort_event.set()


# ----------------------------------------------------------------------
# Master secret wrapping
# ----------------------------------------------------------------------
def wrap_master_secret(
    kek_xts: KeyLike,
    kek_mac: KeyLike,
    master_secret: KeyLike,
    *,
    aad: bytes = b"",
) -> bytes:
    """Encrypt and authenticate a 32-byte vault master secret with AES-256-XTS + HMAC."""
    if len(master_secret) != MASTER_SECRET_SIZE:
        raise ValueError(f"Master secret must be {MASTER_SECRET_SIZE} bytes.")
    if len(kek_xts) != XTS_KEY_SIZE or len(kek_mac) != MAC_KEY_SIZE:
        raise ValueError("Invalid KEK lengths.")

    tweak = os.urandom(TWEAK_SIZE)
    encryptor = Cipher(algorithms.AES(kek_xts), modes.XTS(tweak)).encryptor()
    ct_buf = bytearray(MASTER_SECRET_SIZE)
    written = encryptor.update_into(master_secret, ct_buf)
    tail = encryptor.finalize()
    if tail:
        ct_buf[written : written + len(tail)] = tail
    ciphertext = bytes(ct_buf)

    mac = HMAC(kek_mac, hashes.SHA256())
    mac.update(WRAP_MAGIC)
    mac.update(tweak)
    mac.update(ciphertext)
    if aad:
        mac.update(WRAP_AAD_DOMAIN)
        mac.update(_U64_STRUCT.pack(len(aad)))
        mac.update(aad)
    tag = mac.finalize()

    return WRAP_STRUCT.pack(WRAP_MAGIC, tweak, ciphertext, tag)


def unwrap_master_secret_secure(
    kek_xts: KeyLike,
    kek_mac: KeyLike,
    wrapped: bytes,
    *,
    aad: bytes = b"",
) -> SecureBuffer:
    """Verify and decrypt a wrapped 32-byte vault master secret into a wipeable SecureBuffer."""
    if len(wrapped) != WRAP_STRUCT.size:
        raise InvalidFormatError("Wrapped master secret has invalid length.")
    magic, tweak, ciphertext, tag = WRAP_STRUCT.unpack(wrapped)
    if magic != WRAP_MAGIC:
        raise InvalidFormatError("Wrapped master secret has invalid magic header.")

    mac = HMAC(kek_mac, hashes.SHA256())
    mac.update(magic)
    mac.update(tweak)
    mac.update(ciphertext)
    if aad:
        mac.update(WRAP_AAD_DOMAIN)
        mac.update(_U64_STRUCT.pack(len(aad)))
        mac.update(aad)
    expected_tag = mac.finalize()
    if not hmac.compare_digest(tag, expected_tag):
        raise InvalidPasswordError("Ungültiges Passwort oder beschädigte Tresor-Konfiguration.")

    decryptor = Cipher(algorithms.AES(kek_xts), modes.XTS(tweak)).decryptor()
    out_buf = bytearray(MASTER_SECRET_SIZE)
    try:
        written = decryptor.update_into(ciphertext, out_buf)
        tail = decryptor.finalize()
        if tail:
            out_buf[written : written + len(tail)] = tail
        return SecureBuffer(out_buf)
    finally:
        zero_bytearray(out_buf)


def unwrap_master_secret(
    kek_xts: KeyLike,
    kek_mac: KeyLike,
    wrapped: bytes,
    *,
    aad: bytes = b"",
) -> bytes:
    """Verify and decrypt a wrapped 32-byte vault master secret."""
    with unwrap_master_secret_secure(kek_xts, kek_mac, wrapped, aad=aad) as sb:
        return sb.to_bytes()


# ----------------------------------------------------------------------
# Streaming encryption / decryption / re-encryption / integrity
# ----------------------------------------------------------------------
def _encrypt_batch_sectors(
    aes_alg: algorithms.AES,
    tweak_prefix: bytes,
    sector_size: int,
    base_sector_index: int,
    pt_buf: bytearray,
    pt_len: int,
    ct_buf: bytearray,
) -> tuple[int, int]:
    """Encrypt pt_len bytes (aligned to sector_size except final sector) from pt_buf into ct_buf.

    Returns (ct_len, next_sector_index).
    """
    pt_mv = memoryview(pt_buf)
    ct_mv = memoryview(ct_buf)
    offset = 0
    ct_offset = 0
    sector_idx = base_sector_index

    while offset < pt_len:
        seg_len = min(sector_size, pt_len - offset)
        tweak = _make_tweak(tweak_prefix, sector_idx)
        if seg_len < AES_BLOCK_SIZE:
            pad_block = bytearray(AES_BLOCK_SIZE)
            try:
                pad_block[:seg_len] = pt_mv[offset : offset + seg_len]
                pad_block[seg_len:] = os.urandom(AES_BLOCK_SIZE - seg_len)
                _xts_encrypt_into_fast(aes_alg, tweak, pad_block, ct_mv[ct_offset : ct_offset + AES_BLOCK_SIZE])
            finally:
                zero_bytearray(pad_block)
            ct_offset += AES_BLOCK_SIZE
        else:
            _xts_encrypt_into_fast(
                aes_alg,
                tweak,
                pt_mv[offset : offset + seg_len],
                ct_mv[ct_offset : ct_offset + seg_len],
            )
            ct_offset += seg_len
        offset += seg_len
        sector_idx += 1

    return ct_offset, sector_idx


def _decrypt_batch_sectors(
    aes_alg: algorithms.AES,
    tweak_prefix: bytes,
    sector_size: int,
    base_sector_index: int,
    ct_view: memoryview,
    ct_len: int,
    pt_target: bytearray | memoryview,
    expected_pt_len: int,
) -> int:
    """Decrypt ct_len ciphertext bytes representing expected_pt_len plaintext bytes into pt_target.

    Returns next_sector_index.
    """
    pt_mv = memoryview(pt_target) if not isinstance(pt_target, memoryview) else pt_target
    ct_offset = 0
    pt_offset = 0
    sector_idx = base_sector_index

    while pt_offset < expected_pt_len:
        seg_pt_len = min(sector_size, expected_pt_len - pt_offset)
        seg_ct_len = AES_BLOCK_SIZE if seg_pt_len < AES_BLOCK_SIZE else seg_pt_len
        tweak = _make_tweak(tweak_prefix, sector_idx)
        if seg_pt_len < AES_BLOCK_SIZE:
            tmp_block = bytearray(AES_BLOCK_SIZE)
            try:
                _xts_decrypt_into_fast(
                    aes_alg, tweak, ct_view[ct_offset : ct_offset + AES_BLOCK_SIZE], tmp_block
                )
                pt_mv[pt_offset : pt_offset + seg_pt_len] = tmp_block[:seg_pt_len]
            finally:
                zero_bytearray(tmp_block)
        else:
            _xts_decrypt_into_fast(
                aes_alg,
                tweak,
                ct_view[ct_offset : ct_offset + seg_ct_len],
                pt_mv[pt_offset : pt_offset + seg_pt_len],
            )
        ct_offset += seg_ct_len
        pt_offset += seg_pt_len
        sector_idx += 1

    return sector_idx


def _encrypt_stream_v2(
    aes_alg: algorithms.AES,
    mac_key: memoryview,
    header: bytes,
    tweak_prefix: bytes,
    sector_size: int,
    plaintext_size: int,
    src: BinaryIO,
    dst: BinaryIO,
    progress: _ProgressThrottle,
    cancel_check: CancelCheck | None,
) -> None:
    """Write V1 chunked Encrypt-then-MAC stream with bounded full-duplex pipelining."""
    header_hash = hashlib.sha256(header).digest()
    dst.write(header)

    total_chunks = _v2_total_chunks(plaintext_size, sector_size)
    if plaintext_size == 0:
        pad_block = bytearray(os.urandom(AES_BLOCK_SIZE))
        out_chunk = bytearray(AES_BLOCK_SIZE + HMAC_SIZE)
        try:
            _xts_encrypt_into_fast(aes_alg, _make_tweak(tweak_prefix, 0), pad_block, out_chunk)
            tag = _compute_v2_chunk_tag(
                mac_key, header_hash, 0, 1, memoryview(out_chunk)[:AES_BLOCK_SIZE], AES_BLOCK_SIZE
            )
            out_chunk[AES_BLOCK_SIZE:] = tag
            dst.write(out_chunk)
        finally:
            zero_bytearray(pad_block)
            zero_bytearray(out_chunk)
        progress.report(0, force=True)
        return

    slot_pt_size = min(sector_size, plaintext_size)
    slot_ct_size = max(AES_BLOCK_SIZE, slot_pt_size) + HMAC_SIZE

    if total_chunks == 1:
        pt_buf = bytearray(slot_pt_size)
        out_buf = bytearray(slot_ct_size)
        pt_mv = memoryview(pt_buf)
        out_mv = memoryview(out_buf)
        try:
            if cancel_check and cancel_check():
                raise OperationCancelledError("Verschlüsselung wurde abgebrochen.")
            n = _read_exact_into(src, pt_mv, plaintext_size)
            if n != plaintext_size:
                raise IOError(
                    f"Unexpected EOF while encrypting stream: expected {plaintext_size} bytes, got {n}."
                )
            ct_len, _ = _encrypt_batch_sectors(
                aes_alg, tweak_prefix, sector_size, 0, pt_buf, n, out_buf
            )
            tag = _compute_v2_chunk_tag(mac_key, header_hash, 0, 1, out_mv[:ct_len], ct_len)
            out_mv[ct_len : ct_len + HMAC_SIZE] = tag
            dst.write(out_mv[: ct_len + HMAC_SIZE])
            progress.report(plaintext_size, force=True)
        finally:
            zero_bytearray(pt_buf)
            zero_bytearray(out_buf)
        return

    # Full-duplex 3-stage pipeline: Reader (src) -> XTS + per-chunk HMAC (main) -> Writer (dst)
    abort_event = threading.Event()
    err_lock = threading.Lock()
    err_holder: list[BaseException] = []
    pool_slots = IO_PIPELINE_QUEUE_DEPTH + 1
    pt_pool = _BoundedBufferPool(slot_pt_size, pool_slots, lock_memory=True)
    ct_pool = _BoundedBufferPool(slot_ct_size, pool_slots, lock_memory=False)
    read_q: queue.Queue[object] = queue.Queue(maxsize=IO_PIPELINE_QUEUE_DEPTH)
    write_q: queue.Queue[object] = queue.Queue(maxsize=IO_PIPELINE_QUEUE_DEPTH)

    def _reader() -> None:
        try:
            for c_idx in range(total_chunks):
                if abort_event.is_set():
                    return
                if cancel_check and cancel_check():
                    _record_error(
                        err_lock,
                        err_holder,
                        abort_event,
                        OperationCancelledError("Verschlüsselung wurde abgebrochen."),
                    )
                    return
                slot = pt_pool.acquire(abort_event)
                if slot is None:
                    return
                pt_len, _ct_len = _v2_chunk_lengths(plaintext_size, sector_size, c_idx)
                n = _read_exact_into(src, memoryview(slot.buf), pt_len)
                if n != pt_len:
                    pt_pool.release(slot, wipe=True)
                    _record_error(
                        err_lock,
                        err_holder,
                        abort_event,
                        IOError(
                            f"Unexpected EOF while encrypting stream: expected {pt_len} bytes, got {n}."
                        ),
                    )
                    return
                if not _q_put(read_q, (slot, c_idx, pt_len), abort_event):
                    pt_pool.release(slot, wipe=True)
                    return
            _q_put(read_q, None, abort_event)
        except BaseException as exc:
            _record_error(err_lock, err_holder, abort_event, exc)

    def _writer() -> None:
        try:
            while not abort_event.is_set():
                ok, item = _q_get(write_q, abort_event)
                if not ok or item is None:
                    return
                ct_slot, frame_len = item  # type: ignore[misc]
                try:
                    dst.write(memoryview(ct_slot.buf)[:frame_len])
                finally:
                    ct_pool.release(ct_slot, wipe=False)
        except BaseException as exc:
            _record_error(err_lock, err_holder, abort_event, exc)

    reader = threading.Thread(target=_reader, name="safebox-enc2-reader", daemon=True)
    writer = threading.Thread(target=_writer, name="safebox-enc2-writer", daemon=True)
    reader.start()
    writer.start()

    processed = 0
    try:
        while not abort_event.is_set():
            if cancel_check and cancel_check():
                _record_error(
                    err_lock,
                    err_holder,
                    abort_event,
                    OperationCancelledError("Verschlüsselung wurde abgebrochen."),
                )
                break
            ok, item = _q_get(read_q, abort_event)
            if not ok or item is None:
                break
            pt_slot, c_idx, pt_len = item  # type: ignore[misc]
            ct_slot = ct_pool.acquire(abort_event)
            if ct_slot is None:
                pt_pool.release(pt_slot, wipe=True)
                break
            try:
                ct_len, _ = _encrypt_batch_sectors(
                    aes_alg, tweak_prefix, sector_size, c_idx, pt_slot.buf, pt_len, ct_slot.buf
                )
                is_final = 1 if c_idx == total_chunks - 1 else 0
                ct_mv = memoryview(ct_slot.buf)
                tag = _compute_v2_chunk_tag(mac_key, header_hash, c_idx, is_final, ct_mv[:ct_len], ct_len)
                ct_mv[ct_len : ct_len + HMAC_SIZE] = tag
                frame_len = ct_len + HMAC_SIZE
            except BaseException:
                ct_pool.release(ct_slot, wipe=False)
                pt_pool.release(pt_slot, wipe=True)
                raise
            pt_pool.release(pt_slot, wipe=True)
            if not _q_put(write_q, (ct_slot, frame_len), abort_event):
                ct_pool.release(ct_slot, wipe=False)
                break
            processed += pt_len
            progress.report(processed)
        _q_put(write_q, None, abort_event)
    except BaseException as exc:
        _record_error(err_lock, err_holder, abort_event, exc)
    finally:
        if err_holder:
            abort_event.set()
        reader.join()
        writer.join()
        _drain_and_wipe_queue(read_q)
        _drain_and_wipe_queue(write_q)
        pt_pool.close()
        ct_pool.close()

    if err_holder:
        raise err_holder[0]
    progress.report(plaintext_size, force=True)


def encrypt_stream(
    master_secret: KeyLike,
    src: BinaryIO,
    dst: BinaryIO,
    plaintext_size: int,
    *,
    magic: bytes = FILE_MAGIC,
    purpose: bytes = b"safebox-file-v1",
    sector_size: int = XTS_SECTOR_SIZE,
    progress_cb: ProgressCallback | None = None,
    cancel_check: CancelCheck | None = None,
) -> None:
    """Encrypt a stream in sectors with AES-256-XTS using V1 chunked Encrypt-then-MAC."""
    if len(magic) != 8:
        raise ValueError("Magic header must be exactly 8 bytes.")
    if (
        sector_size < AES_BLOCK_SIZE
        or sector_size > MAX_XTS_SECTOR_SIZE
        or sector_size % AES_BLOCK_SIZE != 0
    ):
        raise ValueError(
            f"Sector size must be a positive multiple of 16 bytes (<= {MAX_XTS_SECTOR_SIZE})."
        )
    if plaintext_size < 0:
        raise ValueError("Plaintext size must be non-negative.")

    salt = os.urandom(SALT_SIZE)
    tweak_prefix = os.urandom(TWEAK_PREFIX_SIZE)
    xts_buf, mac_buf = derive_subkeys_secure(master_secret, salt, purpose)
    progress = _ProgressThrottle(progress_cb, plaintext_size)

    with xts_buf, mac_buf:
        xts_key = xts_buf.as_memoryview()
        mac_key = mac_buf.as_memoryview()
        aes_alg = algorithms.AES(xts_key)
        header = HEADER_STRUCT.pack(magic, 0, sector_size, plaintext_size, salt, tweak_prefix)
        _encrypt_stream_v2(
            aes_alg,
            mac_key,
            header,
            tweak_prefix,
            sector_size,
            plaintext_size,
            src,
            dst,
            progress,
            cancel_check,
        )


def _decrypt_stream_v2(
    aes_alg: algorithms.AES,
    mac_key: memoryview,
    header: bytes,
    tweak_prefix: bytes,
    sector_size: int,
    plaintext_size: int,
    src: BinaryIO,
    dst: BinaryIO,
    progress: _ProgressThrottle,
    cancel_check: CancelCheck | None,
) -> int:
    """Single-pass full-duplex V1 chunked decryption: every chunk HMAC-verified BEFORE decrypt/write."""
    header_hash = hashlib.sha256(header).digest()
    total_chunks = _v2_total_chunks(plaintext_size, sector_size)

    if plaintext_size == 0:
        frame = bytearray(AES_BLOCK_SIZE + HMAC_SIZE)
        try:
            n = _read_exact_into(src, memoryview(frame), AES_BLOCK_SIZE + HMAC_SIZE)
            if n != AES_BLOCK_SIZE + HMAC_SIZE:
                raise InvalidFormatError("Encrypted file is truncated (incomplete chunk).")
            if src.read(1):
                raise InvalidFormatError("Encrypted file contains unexpected trailing bytes.")
            ct_view = memoryview(frame)[:AES_BLOCK_SIZE]
            stored_tag = bytes(memoryview(frame)[AES_BLOCK_SIZE:])
            expected_tag = _compute_v2_chunk_tag(
                mac_key, header_hash, 0, 1, ct_view, AES_BLOCK_SIZE
            )
            if not hmac.compare_digest(stored_tag, expected_tag):
                raise IntegrityError(
                    "Integritätsprüfung fehlgeschlagen: Datei wurde manipuliert oder Schlüssel ist falsch."
                )
        finally:
            zero_bytearray(frame)
        progress.report(0, force=True)
        return 0

    slot_pt_size = min(sector_size, plaintext_size)
    slot_ct_size = max(AES_BLOCK_SIZE, slot_pt_size) + HMAC_SIZE

    if total_chunks == 1:
        frame = bytearray(slot_ct_size)
        pt_buf = bytearray(slot_pt_size)
        frame_mv = memoryview(frame)
        pt_mv = memoryview(pt_buf)
        try:
            if cancel_check and cancel_check():
                raise OperationCancelledError("Entschlüsselung wurde abgebrochen.")
            pt_len, ct_len = _v2_chunk_lengths(plaintext_size, sector_size, 0)
            frame_len = ct_len + HMAC_SIZE
            n = _read_exact_into(src, frame_mv, frame_len)
            if n != frame_len:
                raise InvalidFormatError("Encrypted file is truncated (incomplete chunk).")
            if src.read(1):
                raise InvalidFormatError("Encrypted file contains unexpected trailing bytes.")
            ct_view = frame_mv[:ct_len]
            stored_tag = bytes(frame_mv[ct_len:frame_len])
            expected_tag = _compute_v2_chunk_tag(mac_key, header_hash, 0, 1, ct_view, ct_len)
            if not hmac.compare_digest(stored_tag, expected_tag):
                raise IntegrityError(
                    "Integritätsprüfung fehlgeschlagen: Datei wurde manipuliert oder Schlüssel ist falsch."
                )
            _decrypt_batch_sectors(aes_alg, tweak_prefix, sector_size, 0, ct_view, ct_len, pt_mv, pt_len)
            dst.write(pt_mv[:pt_len])
            progress.report(plaintext_size, force=True)
            return plaintext_size
        finally:
            zero_bytearray(frame)
            zero_bytearray(pt_buf)

    # Full-duplex 3-stage pipeline: Reader (src) -> per-chunk HMAC + XTS Decrypt (main) -> Writer (dst)
    abort_event = threading.Event()
    err_lock = threading.Lock()
    err_holder: list[BaseException] = []
    pool_slots = IO_PIPELINE_QUEUE_DEPTH + 1
    ct_pool = _BoundedBufferPool(slot_ct_size, pool_slots, lock_memory=False)
    pt_pool = _BoundedBufferPool(slot_pt_size, pool_slots, lock_memory=True)
    read_q: queue.Queue[object] = queue.Queue(maxsize=IO_PIPELINE_QUEUE_DEPTH)
    write_q: queue.Queue[object] = queue.Queue(maxsize=IO_PIPELINE_QUEUE_DEPTH)

    def _reader() -> None:
        try:
            for c_idx in range(total_chunks):
                if abort_event.is_set():
                    return
                if cancel_check and cancel_check():
                    _record_error(
                        err_lock,
                        err_holder,
                        abort_event,
                        OperationCancelledError("Entschlüsselung wurde abgebrochen."),
                    )
                    return
                slot = ct_pool.acquire(abort_event)
                if slot is None:
                    return
                pt_len, ct_len = _v2_chunk_lengths(plaintext_size, sector_size, c_idx)
                frame_len = ct_len + HMAC_SIZE
                n = _read_exact_into(src, memoryview(slot.buf), frame_len)
                if n != frame_len:
                    ct_pool.release(slot, wipe=False)
                    _record_error(
                        err_lock,
                        err_holder,
                        abort_event,
                        InvalidFormatError("Encrypted file is truncated (incomplete chunk)."),
                    )
                    return
                if c_idx == total_chunks - 1 and src.read(1):
                    ct_pool.release(slot, wipe=False)
                    _record_error(
                        err_lock,
                        err_holder,
                        abort_event,
                        InvalidFormatError("Encrypted file contains unexpected trailing bytes."),
                    )
                    return
                if not _q_put(read_q, (slot, c_idx, ct_len, pt_len), abort_event):
                    ct_pool.release(slot, wipe=False)
                    return
            _q_put(read_q, None, abort_event)
        except BaseException as exc:
            _record_error(err_lock, err_holder, abort_event, exc)

    def _writer() -> None:
        try:
            while not abort_event.is_set():
                ok, item = _q_get(write_q, abort_event)
                if not ok or item is None:
                    return
                pt_slot, pt_len = item  # type: ignore[misc]
                try:
                    dst.write(memoryview(pt_slot.buf)[:pt_len])
                finally:
                    pt_pool.release(pt_slot, wipe=True)
        except BaseException as exc:
            _record_error(err_lock, err_holder, abort_event, exc)

    reader = threading.Thread(target=_reader, name="safebox-dec2-reader", daemon=True)
    writer = threading.Thread(target=_writer, name="safebox-dec2-writer", daemon=True)
    reader.start()
    writer.start()

    processed = 0
    try:
        while not abort_event.is_set():
            if cancel_check and cancel_check():
                _record_error(
                    err_lock,
                    err_holder,
                    abort_event,
                    OperationCancelledError("Entschlüsselung wurde abgebrochen."),
                )
                break
            ok, item = _q_get(read_q, abort_event)
            if not ok or item is None:
                break
            ct_slot, c_idx, ct_len, pt_len = item  # type: ignore[misc]
            pt_slot = pt_pool.acquire(abort_event)
            if pt_slot is None:
                ct_pool.release(ct_slot, wipe=False)
                break
            try:
                frame_mv = memoryview(ct_slot.buf)
                ct_view = frame_mv[:ct_len]
                stored_tag = bytes(frame_mv[ct_len : ct_len + HMAC_SIZE])
                is_final = 1 if c_idx == total_chunks - 1 else 0
                expected_tag = _compute_v2_chunk_tag(
                    mac_key, header_hash, c_idx, is_final, ct_view, ct_len
                )
                if not hmac.compare_digest(stored_tag, expected_tag):
                    raise IntegrityError(
                        "Integritätsprüfung fehlgeschlagen: Datei wurde manipuliert oder Schlüssel ist falsch."
                    )
                _decrypt_batch_sectors(
                    aes_alg, tweak_prefix, sector_size, c_idx, ct_view, ct_len, pt_slot.buf, pt_len
                )
            except BaseException:
                pt_pool.release(pt_slot, wipe=True)
                ct_pool.release(ct_slot, wipe=False)
                raise
            ct_pool.release(ct_slot, wipe=False)

            if not _q_put(write_q, (pt_slot, pt_len), abort_event):
                pt_pool.release(pt_slot, wipe=True)
                break
            processed += pt_len
            progress.report(processed)
        _q_put(write_q, None, abort_event)
    except BaseException as exc:
        _record_error(err_lock, err_holder, abort_event, exc)
    finally:
        if err_holder:
            abort_event.set()
        reader.join()
        writer.join()
        _drain_and_wipe_queue(read_q)
        _drain_and_wipe_queue(write_q)
        ct_pool.close()
        pt_pool.close()

    if err_holder:
        raise err_holder[0]

    progress.report(plaintext_size, force=True)
    return plaintext_size


def decrypt_stream(
    master_secret: KeyLike,
    src: BinaryIO,
    dst: BinaryIO,
    *,
    expected_magic: bytes = FILE_MAGIC,
    purpose: bytes = b"safebox-file-v1",
    max_bytes: int | None = None,
    progress_cb: ProgressCallback | None = None,
    cancel_check: CancelCheck | None = None,
) -> int:
    """Authenticate and decrypt a SafeBox V1 chunked Encrypt-then-MAC stream."""
    header = src.read(HEADER_SIZE)
    if len(header) != HEADER_SIZE:
        raise InvalidFormatError("Encrypted file is truncated (missing header).")

    magic, flags, sector_size, plaintext_size, salt, tweak_prefix = HEADER_STRUCT.unpack(header)
    if not _is_accepted_magic(magic, expected_magic):
        raise InvalidFormatError("Encrypted file magic header mismatch.")
    if flags != 0:
        raise InvalidFormatError(f"Unsupported SafeBox file flags: {flags}.")
    _validate_sector_size(sector_size)
    if max_bytes is not None and plaintext_size > max_bytes:
        size_mb = plaintext_size / (1024 * 1024)
        limit_mb = max_bytes / (1024 * 1024)
        limit_str = f"{limit_mb:.0f} MB" if max_bytes % (1024 * 1024) == 0 else f"{limit_mb:.2f} MB"
        raise PreviewLimitError(
            f"Datei ({size_mb:.2f} MB) überschreitet das In-RAM-Vorschaulimit ({limit_str}).",
            file_size=plaintext_size,
            max_bytes=max_bytes,
        )

    xts_buf, mac_buf = derive_subkeys_secure(master_secret, salt, purpose)
    progress = _ProgressThrottle(progress_cb, plaintext_size)

    with xts_buf, mac_buf:
        return _decrypt_stream_v2(
            algorithms.AES(xts_buf.as_memoryview()),
            mac_buf.as_memoryview(),
            header,
            tweak_prefix,
            sector_size,
            plaintext_size,
            src,
            dst,
            progress,
            cancel_check,
        )


def decrypt_verified_single_read(
    master_secret: KeyLike,
    src: BinaryIO,
    *,
    expected_magic: bytes = FILE_MAGIC,
    purpose: bytes = b"safebox-file-v1",
    max_bytes: int | None = None,
    write_fn: Callable[[memoryview, int], None] | None = None,
    on_verified: Callable[[int], None] | None = None,
    progress_cb: ProgressCallback | None = None,
    cancel_check: CancelCheck | None = None,
) -> bytes | int:
    """Authenticate an entire V1 chunked Encrypt-then-MAC vault file in a single read (TOCTOU-free).

    - When write_fn is None: decrypts directly into a single pre-allocated bytearray and returns bytes.
    - When write_fn is provided: calls on_verified(plaintext_size) only AFTER all HMAC checks succeed,
      then streams decrypted chunks via write_fn(pt_view, total_written) and returns plaintext_size.
    """
    header = src.read(HEADER_SIZE)
    if len(header) != HEADER_SIZE:
        raise InvalidFormatError("Encrypted file is truncated (missing header).")

    magic, flags, sector_size, plaintext_size, salt, tweak_prefix = HEADER_STRUCT.unpack(header)
    if not _is_accepted_magic(magic, expected_magic):
        raise InvalidFormatError("Encrypted file magic header mismatch.")
    if flags != 0:
        raise InvalidFormatError(f"Unsupported SafeBox file flags: {flags}.")
    _validate_sector_size(sector_size)
    if max_bytes is not None and plaintext_size > max_bytes:
        size_mb = plaintext_size / (1024 * 1024)
        limit_mb = max_bytes / (1024 * 1024)
        limit_str = f"{limit_mb:.0f} MB" if max_bytes % (1024 * 1024) == 0 else f"{limit_mb:.2f} MB"
        raise PreviewLimitError(
            f"Datei ({size_mb:.2f} MB) überschreitet das In-RAM-Vorschaulimit ({limit_str}).",
            file_size=plaintext_size,
            max_bytes=max_bytes,
        )

    payload_size = _v2_expected_stream_bytes(plaintext_size, sector_size)
    xts_buf, mac_buf = derive_subkeys_secure(master_secret, salt, purpose)
    progress = _ProgressThrottle(progress_cb, plaintext_size)

    ct_buf = bytearray(payload_size)
    ct_mv = memoryview(ct_buf)
    try:
        with xts_buf, mac_buf:
            xts_key = xts_buf.as_memoryview()
            mac_key = mac_buf.as_memoryview()

            # Single read of complete ciphertext and per-chunk HMAC tags
            read_so_far = 0
            while read_so_far < payload_size:
                if cancel_check and cancel_check():
                    raise OperationCancelledError("Entschlüsselung wurde abgebrochen.")
                to_read = min(IO_BUFFER_SIZE, payload_size - read_so_far)
                n = _read_exact_into(src, ct_mv[read_so_far : read_so_far + to_read], to_read)
                if n == 0:
                    raise InvalidFormatError("Encrypted file is truncated (incomplete ciphertext).")
                read_so_far += n

            if src.read(1):
                raise InvalidFormatError("Encrypted file contains unexpected trailing bytes.")

            header_hash = hashlib.sha256(header).digest()
            total_chunks = _v2_total_chunks(plaintext_size, sector_size)
            # Verify EVERY chunk's HMAC BEFORE calling on_verified() or decrypting any plaintext
            off = 0
            for c_idx in range(total_chunks):
                if cancel_check and cancel_check():
                    raise OperationCancelledError("Entschlüsselung wurde abgebrochen.")
                _pt_len, ct_len = _v2_chunk_lengths(plaintext_size, sector_size, c_idx)
                is_final = 1 if c_idx == total_chunks - 1 else 0
                ct_view = ct_mv[off : off + ct_len]
                stored_tag = bytes(ct_mv[off + ct_len : off + ct_len + HMAC_SIZE])
                expected_tag = _compute_v2_chunk_tag(
                    mac_key, header_hash, c_idx, is_final, ct_view, ct_len
                )
                if not hmac.compare_digest(stored_tag, expected_tag):
                    raise IntegrityError(
                        "Integritätsprüfung fehlgeschlagen: Datei wurde manipuliert oder Schlüssel ist falsch."
                    )
                off += ct_len + HMAC_SIZE

            if on_verified is not None:
                on_verified(plaintext_size)

            if plaintext_size == 0:
                progress.report(0, force=True)
                return 0 if write_fn is not None else b""

            aes_alg = algorithms.AES(xts_key)
            _batch_sectors, batch_bytes = _compute_batch_layout(sector_size)

            if write_fn is None:
                out_buf = bytearray(plaintext_size)
                out_mv = memoryview(out_buf)
                ct_offset = 0
                pt_offset = 0
                sector_idx = 0
                while pt_offset < plaintext_size:
                    if cancel_check and cancel_check():
                        zero_bytearray(out_buf)
                        raise OperationCancelledError("Entschlüsselung wurde abgebrochen.")
                    pt_len, ct_len = _v2_chunk_lengths(plaintext_size, sector_size, sector_idx)
                    sector_idx = _decrypt_batch_sectors(
                        aes_alg,
                        tweak_prefix,
                        sector_size,
                        sector_idx,
                        ct_mv[ct_offset : ct_offset + ct_len],
                        ct_len,
                        out_mv[pt_offset : pt_offset + pt_len],
                        pt_len,
                    )
                    ct_offset += ct_len + HMAC_SIZE
                    pt_offset += pt_len
                    progress.report(pt_offset, force=(pt_offset == plaintext_size))
                return bytes(out_buf)

            # Streaming into caller-provided write_fn using a single wipeable batch buffer
            pt_buf = bytearray(min(batch_bytes, plaintext_size))
            pt_mv = memoryview(pt_buf)
            try:
                ct_offset = 0
                pt_offset = 0
                sector_idx = 0
                while pt_offset < plaintext_size:
                    if cancel_check and cancel_check():
                        raise OperationCancelledError("Entschlüsselung wurde abgebrochen.")
                    pt_len, ct_len = _v2_chunk_lengths(plaintext_size, sector_size, sector_idx)
                    sector_idx = _decrypt_batch_sectors(
                        aes_alg,
                        tweak_prefix,
                        sector_size,
                        sector_idx,
                        ct_mv[ct_offset : ct_offset + ct_len],
                        ct_len,
                        pt_mv,
                        pt_len,
                    )
                    write_fn(pt_mv[:pt_len], pt_offset + pt_len)
                    ct_offset += ct_len + HMAC_SIZE
                    pt_offset += pt_len
                    progress.report(pt_offset, force=(pt_offset == plaintext_size))
                return plaintext_size
            finally:
                zero_bytearray(pt_buf)
    finally:
        ct_mv.release()
        zero_bytearray(ct_buf)


def reencrypt_file_stream(
    src_master_secret: KeyLike,
    dst_master_secret: KeyLike,
    src_path: Path,
    dst_path: Path,
    *,
    src_purpose: bytes = b"safebox-file-v1",
    dst_purpose: bytes = b"safebox-file-v1",
    expected_magic: bytes = FILE_MAGIC,
    sector_size: int | None = None,
    progress_cb: ProgressCallback | None = None,
    cancel_check: CancelCheck | None = None,
) -> int:
    """Stream-re-encrypt an existing V1 chunked Encrypt-then-MAC container under fresh salt/tweak using O(1) RAM."""
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with src_path.open("rb", buffering=IO_BUFFER_SIZE) as src:
            header = src.read(HEADER_SIZE)
            if len(header) != HEADER_SIZE:
                raise InvalidFormatError("Encrypted file is truncated (missing header).")

            magic, flags, src_sector_size, plaintext_size, src_salt, src_tweak_prefix = (
                HEADER_STRUCT.unpack(header)
            )
            if not _is_accepted_magic(magic, expected_magic):
                raise InvalidFormatError("Encrypted file magic header mismatch.")
            if flags != 0:
                raise InvalidFormatError(f"Unsupported SafeBox file flags: {flags}.")
            _validate_sector_size(src_sector_size)
            target_sector_size = src_sector_size if sector_size is None else sector_size
            _validate_sector_size(target_sector_size)

            dst_magic = expected_magic

            src_xts_buf, src_mac_buf = derive_subkeys_secure(src_master_secret, src_salt, src_purpose)
            dst_salt = os.urandom(SALT_SIZE)
            dst_tweak_prefix = os.urandom(TWEAK_PREFIX_SIZE)
            dst_xts_buf, dst_mac_buf = derive_subkeys_secure(dst_master_secret, dst_salt, dst_purpose)
            progress = _ProgressThrottle(progress_cb, plaintext_size)

            with src_xts_buf, src_mac_buf, dst_xts_buf, dst_mac_buf:
                src_xts = src_xts_buf.as_memoryview()
                src_mac_key = src_mac_buf.as_memoryview()
                dst_xts = dst_xts_buf.as_memoryview()
                dst_mac_key = dst_mac_buf.as_memoryview()
                src_alg = algorithms.AES(src_xts)
                dst_alg = algorithms.AES(dst_xts)

                # Single-pass authenticated re-encryption for V1 chunked Encrypt-then-MAC (also supports resizing)
                fd, tmp_name = tempfile.mkstemp(prefix=".sbx_reenc_", suffix=".tmp", dir=str(dst_path.parent))
                tmp_path = Path(tmp_name)
                with os.fdopen(fd, "wb", buffering=IO_BUFFER_SIZE) as dst:
                    dst_header = HEADER_STRUCT.pack(
                        dst_magic, 0, target_sector_size, plaintext_size, dst_salt, dst_tweak_prefix
                    )
                    src_header_hash = hashlib.sha256(header).digest()
                    dst_header_hash = hashlib.sha256(dst_header).digest()
                    total_src_chunks = _v2_total_chunks(plaintext_size, src_sector_size)
                    total_dst_chunks = _v2_total_chunks(plaintext_size, target_sector_size)
                    dst.write(dst_header)

                    if plaintext_size == 0:
                        in_frame = bytearray(AES_BLOCK_SIZE + HMAC_SIZE)
                        out_frame = bytearray(AES_BLOCK_SIZE + HMAC_SIZE)
                        try:
                            if _read_exact_into(src, memoryview(in_frame), len(in_frame)) != len(in_frame):
                                raise InvalidFormatError("Encrypted file is truncated (incomplete chunk).")
                            if src.read(1):
                                raise InvalidFormatError("Encrypted file contains unexpected trailing bytes.")
                            exp = _compute_v2_chunk_tag(
                                src_mac_key, src_header_hash, 0, 1, memoryview(in_frame)[:AES_BLOCK_SIZE], AES_BLOCK_SIZE
                            )
                            if not hmac.compare_digest(bytes(memoryview(in_frame)[AES_BLOCK_SIZE:]), exp):
                                raise IntegrityError(
                                    "Integritätsprüfung fehlgeschlagen: Datei wurde manipuliert oder Schlüssel ist falsch."
                                )
                            pad_block = bytearray(os.urandom(AES_BLOCK_SIZE))
                            try:
                                _xts_encrypt_into_fast(dst_alg, _make_tweak(dst_tweak_prefix, 0), pad_block, out_frame)
                            finally:
                                zero_bytearray(pad_block)
                            tag = _compute_v2_chunk_tag(
                                dst_mac_key, dst_header_hash, 0, 1, memoryview(out_frame)[:AES_BLOCK_SIZE], AES_BLOCK_SIZE
                            )
                            out_frame[AES_BLOCK_SIZE:] = tag
                            dst.write(out_frame)
                        finally:
                            zero_bytearray(in_frame)
                            zero_bytearray(out_frame)
                        progress.report(0, force=True)
                    elif target_sector_size == src_sector_size and total_src_chunks > 1:
                        # Full-duplex single-pass chunked pipeline
                        slot_pt_size = min(src_sector_size, plaintext_size)
                        slot_frame_size = max(AES_BLOCK_SIZE, slot_pt_size) + HMAC_SIZE
                        abort_event = threading.Event()
                        err_lock = threading.Lock()
                        err_holder: list[BaseException] = []
                        pool_slots = IO_PIPELINE_QUEUE_DEPTH + 1
                        in_pool = _BoundedBufferPool(slot_frame_size, pool_slots, lock_memory=False)
                        out_pool = _BoundedBufferPool(slot_frame_size, pool_slots, lock_memory=False)
                        read_q: queue.Queue[object] = queue.Queue(maxsize=IO_PIPELINE_QUEUE_DEPTH)
                        write_q: queue.Queue[object] = queue.Queue(maxsize=IO_PIPELINE_QUEUE_DEPTH)
                        pt_scratch = bytearray(slot_pt_size)

                        def _reader_v2() -> None:
                            try:
                                for c_idx in range(total_src_chunks):
                                    if abort_event.is_set():
                                        return
                                    if cancel_check and cancel_check():
                                        _record_error(err_lock, err_holder, abort_event, OperationCancelledError("Neuverschlüsselung wurde abgebrochen."))
                                        return
                                    slot = in_pool.acquire(abort_event)
                                    if slot is None:
                                        return
                                    pt_len, ct_len = _v2_chunk_lengths(plaintext_size, src_sector_size, c_idx)
                                    flen = ct_len + HMAC_SIZE
                                    if _read_exact_into(src, memoryview(slot.buf), flen) != flen:
                                        in_pool.release(slot, wipe=False)
                                        _record_error(err_lock, err_holder, abort_event, InvalidFormatError("Encrypted file is truncated (incomplete chunk)."))
                                        return
                                    if c_idx == total_src_chunks - 1 and src.read(1):
                                        in_pool.release(slot, wipe=False)
                                        _record_error(err_lock, err_holder, abort_event, InvalidFormatError("Encrypted file contains unexpected trailing bytes."))
                                        return
                                    if not _q_put(read_q, (slot, c_idx, ct_len, pt_len), abort_event):
                                        in_pool.release(slot, wipe=False)
                                        return
                                _q_put(read_q, None, abort_event)
                            except BaseException as exc:
                                _record_error(err_lock, err_holder, abort_event, exc)

                        def _writer_v2() -> None:
                            try:
                                while not abort_event.is_set():
                                    ok, item = _q_get(write_q, abort_event)
                                    if not ok or item is None:
                                        return
                                    out_slot, flen = item  # type: ignore[misc]
                                    try:
                                        dst.write(memoryview(out_slot.buf)[:flen])
                                    finally:
                                        out_pool.release(out_slot, wipe=False)
                            except BaseException as exc:
                                _record_error(err_lock, err_holder, abort_event, exc)

                        reader = threading.Thread(target=_reader_v2, name="safebox-reenc2-reader", daemon=True)
                        writer = threading.Thread(target=_writer_v2, name="safebox-reenc2-writer", daemon=True)
                        reader.start()
                        writer.start()

                        processed = 0
                        try:
                            while not abort_event.is_set():
                                if cancel_check and cancel_check():
                                    _record_error(err_lock, err_holder, abort_event, OperationCancelledError("Neuverschlüsselung wurde abgebrochen."))
                                    break
                                ok, item = _q_get(read_q, abort_event)
                                if not ok or item is None:
                                    break
                                in_slot, c_idx, ct_len, pt_len = item  # type: ignore[misc]
                                out_slot = out_pool.acquire(abort_event)
                                if out_slot is None:
                                    in_pool.release(in_slot, wipe=False)
                                    break
                                try:
                                    in_mv = memoryview(in_slot.buf)
                                    ct_view = in_mv[:ct_len]
                                    stored = bytes(in_mv[ct_len : ct_len + HMAC_SIZE])
                                    is_final = 1 if c_idx == total_src_chunks - 1 else 0
                                    exp = _compute_v2_chunk_tag(src_mac_key, src_header_hash, c_idx, is_final, ct_view, ct_len)
                                    if not hmac.compare_digest(stored, exp):
                                        raise IntegrityError(
                                            "Integritätsprüfung fehlgeschlagen: Datei wurde manipuliert oder Schlüssel ist falsch."
                                        )
                                    _decrypt_batch_sectors(src_alg, src_tweak_prefix, src_sector_size, c_idx, ct_view, ct_len, pt_scratch, pt_len)
                                    new_ct_len, _ = _encrypt_batch_sectors(dst_alg, dst_tweak_prefix, target_sector_size, c_idx, pt_scratch, pt_len, out_slot.buf)
                                    out_mv = memoryview(out_slot.buf)
                                    tag = _compute_v2_chunk_tag(dst_mac_key, dst_header_hash, c_idx, is_final, out_mv[:new_ct_len], new_ct_len)
                                    out_mv[new_ct_len : new_ct_len + HMAC_SIZE] = tag
                                    flen = new_ct_len + HMAC_SIZE
                                except BaseException:
                                    out_pool.release(out_slot, wipe=False)
                                    in_pool.release(in_slot, wipe=False)
                                    raise
                                finally:
                                    zero_bytearray(pt_scratch)
                                in_pool.release(in_slot, wipe=False)
                                if not _q_put(write_q, (out_slot, flen), abort_event):
                                    out_pool.release(out_slot, wipe=False)
                                    break
                                processed += pt_len
                                progress.report(processed)
                            _q_put(write_q, None, abort_event)
                        except BaseException as exc:
                            _record_error(err_lock, err_holder, abort_event, exc)
                        finally:
                            if err_holder:
                                abort_event.set()
                            reader.join()
                            writer.join()
                            _drain_and_wipe_queue(read_q)
                            _drain_and_wipe_queue(write_q)
                            in_pool.close()
                            out_pool.close()
                            zero_bytearray(pt_scratch)

                        if err_holder:
                            raise err_holder[0]
                        progress.report(plaintext_size, force=True)
                    else:
                        # Single-chunk or sector-resizing path
                        pending = bytearray()
                        in_frame = bytearray(src_sector_size + AES_BLOCK_SIZE + HMAC_SIZE)
                        pt_buf = bytearray(src_sector_size)
                        out_frame = bytearray(target_sector_size + AES_BLOCK_SIZE + HMAC_SIZE)
                        in_mv = memoryview(in_frame)
                        pt_mv = memoryview(pt_buf)
                        out_mv = memoryview(out_frame)
                        dst_idx = 0

                        def _flush_chunk(raw_mv: memoryview | bytearray, raw_len: int) -> None:
                            nonlocal dst_idx
                            t_bytes = _make_tweak(dst_tweak_prefix, dst_idx)
                            if raw_len < AES_BLOCK_SIZE:
                                pad = bytearray(AES_BLOCK_SIZE)
                                try:
                                    pad[:raw_len] = raw_mv[:raw_len]
                                    pad[raw_len:] = os.urandom(AES_BLOCK_SIZE - raw_len)
                                    _xts_encrypt_into_fast(dst_alg, t_bytes, pad, out_mv[:AES_BLOCK_SIZE])
                                finally:
                                    zero_bytearray(pad)
                                c_len = AES_BLOCK_SIZE
                            else:
                                _xts_encrypt_into_fast(dst_alg, t_bytes, raw_mv[:raw_len], out_mv[:raw_len])
                                c_len = raw_len
                            is_f = 1 if dst_idx == total_dst_chunks - 1 else 0
                            tag = _compute_v2_chunk_tag(dst_mac_key, dst_header_hash, dst_idx, is_f, out_mv[:c_len], c_len)
                            out_mv[c_len : c_len + HMAC_SIZE] = tag
                            dst.write(out_mv[: c_len + HMAC_SIZE])
                            dst_idx += 1

                        processed = 0
                        try:
                            for c_idx in range(total_src_chunks):
                                if cancel_check and cancel_check():
                                    raise OperationCancelledError("Neuverschlüsselung wurde abgebrochen.")
                                pt_len, ct_len = _v2_chunk_lengths(plaintext_size, src_sector_size, c_idx)
                                flen = ct_len + HMAC_SIZE
                                if _read_exact_into(src, in_mv, flen) != flen:
                                    raise InvalidFormatError("Encrypted file is truncated (incomplete chunk).")
                                if c_idx == total_src_chunks - 1 and src.read(1):
                                    raise InvalidFormatError("Encrypted file contains unexpected trailing bytes.")
                                is_f = 1 if c_idx == total_src_chunks - 1 else 0
                                exp = _compute_v2_chunk_tag(src_mac_key, src_header_hash, c_idx, is_f, in_mv[:ct_len], ct_len)
                                if not hmac.compare_digest(bytes(in_mv[ct_len:flen]), exp):
                                    raise IntegrityError(
                                        "Integritätsprüfung fehlgeschlagen: Datei wurde manipuliert oder Schlüssel ist falsch."
                                    )
                                _decrypt_batch_sectors(src_alg, src_tweak_prefix, src_sector_size, c_idx, in_mv[:ct_len], ct_len, pt_mv, pt_len)
                                if target_sector_size == src_sector_size:
                                    _flush_chunk(pt_mv, pt_len)
                                else:
                                    pending.extend(pt_mv[:pt_len])
                                    while len(pending) >= target_sector_size:
                                        _flush_chunk(memoryview(pending), target_sector_size)
                                        del pending[:target_sector_size]
                                processed += pt_len
                                progress.report(processed, force=(c_idx == total_src_chunks - 1))
                            if pending:
                                _flush_chunk(memoryview(pending), len(pending))
                        finally:
                            zero_bytearray(pending)
                            pending.clear()
                            zero_bytearray(in_frame)
                            zero_bytearray(pt_buf)
                            zero_bytearray(out_frame)

                    dst.flush()
                    os.fsync(dst.fileno())

        os.replace(tmp_path, dst_path)
        return plaintext_size
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def encrypt_bytes(
    master_secret: KeyLike,
    plaintext: bytes,
    *,
    magic: bytes = FILE_MAGIC,
    purpose: bytes = b"safebox-file-v1",
    sector_size: int = XTS_SECTOR_SIZE,
) -> bytes:
    """Encrypt bytes in RAM using AES-256-XTS + HMAC-SHA256 (V1 chunked)."""
    import io

    src = io.BytesIO(plaintext)
    dst = io.BytesIO()
    encrypt_stream(
        master_secret,
        src,
        dst,
        len(plaintext),
        magic=magic,
        purpose=purpose,
        sector_size=sector_size,
    )
    return dst.getvalue()


def decrypt_bytes(
    master_secret: KeyLike,
    blob: bytes,
    *,
    expected_magic: bytes = FILE_MAGIC,
    purpose: bytes = b"safebox-file-v1",
) -> bytes:
    """Verify and decrypt bytes in RAM using AES-256-XTS + HMAC-SHA256 (V1 chunked)."""
    import io

    src = io.BytesIO(blob)
    dst = io.BytesIO()
    decrypt_stream(
        master_secret,
        src,
        dst,
        expected_magic=expected_magic,
        purpose=purpose,
    )
    return dst.getvalue()


def encrypt_file_from_path(
    master_secret: KeyLike,
    src_path: Path,
    dst_path: Path,
    *,
    purpose: bytes = b"safebox-file-v1",
    progress_cb: ProgressCallback | None = None,
    cancel_check: CancelCheck | None = None,
    commit_submit: Callable[[Callable[[], None]], None] | None = None,
) -> int:
    """Stream-encrypt a host file into an encrypted vault file (atomic, fd-leak-free, detects growing files).

    When commit_submit is provided, delegates flush() + os.fsync() + close() + os.replace() to the
    caller's bounded finisher queue so multi-file imports overlap USB fsync with reading the next file.
    """
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    dst_handle = None
    handed_off = False
    try:
        with src_path.open("rb", buffering=IO_BUFFER_SIZE) as src:
            plaintext_size = os.fstat(src.fileno()).st_size
            fd, tmp_name = tempfile.mkstemp(prefix=".sbx_enc_", suffix=".tmp", dir=str(dst_path.parent))
            tmp_path = Path(tmp_name)
            dst_handle = os.fdopen(fd, "wb", buffering=IO_BUFFER_SIZE)
            encrypt_stream(
                master_secret,
                src,
                dst_handle,
                plaintext_size,
                purpose=purpose,
                progress_cb=progress_cb,
                cancel_check=cancel_check,
            )
            if src.read(1):
                raise IOError(
                    "Quelldatei wurde während der Verschlüsselung verändert (Dateigröße gewachsen)."
                )
            if commit_submit is not None:
                fh = dst_handle
                tp = tmp_path
                dp = dst_path
                dst_handle = None
                handed_off = True

                def _commit_job() -> None:
                    try:
                        try:
                            fh.flush()
                            os.fsync(fh.fileno())
                        finally:
                            fh.close()
                        os.replace(tp, dp)
                    except Exception:
                        if tp.exists():
                            try:
                                tp.unlink()
                            except OSError:
                                pass
                        raise

                commit_submit(_commit_job)
                return plaintext_size

            dst_handle.flush()
            os.fsync(dst_handle.fileno())
            dst_handle.close()
            dst_handle = None
        os.replace(tmp_path, dst_path)
    except Exception:
        if dst_handle is not None:
            try:
                dst_handle.close()
            except OSError:
                pass
        if not handed_off and tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise
    return plaintext_size


def decrypt_file_to_bytes(
    master_secret: KeyLike,
    src_path: Path,
    *,
    max_bytes: int | None = None,
    purpose: bytes = b"safebox-file-v1",
    progress_cb: ProgressCallback | None = None,
) -> bytes:
    """Decrypt a vault file strictly into RAM in a single authenticated read (no temp files, no BytesIO copies)."""
    with src_path.open("rb", buffering=IO_BUFFER_SIZE) as src:
        result = decrypt_verified_single_read(
            master_secret,
            src,
            purpose=purpose,
            max_bytes=max_bytes,
            progress_cb=progress_cb,
        )
        assert isinstance(result, bytes)
        return result


def verify_file_integrity(
    master_secret: KeyLike,
    src_path: Path,
    *,
    expected_magic: bytes = FILE_MAGIC,
    purpose: bytes = b"safebox-file-v1",
    cancel_check: CancelCheck | None = None,
) -> int:
    """Stream-verify header structure and per-chunk HMAC-SHA256 of a V1 encrypted vault container."""
    with src_path.open("rb", buffering=IO_BUFFER_SIZE) as src:
        header = src.read(HEADER_SIZE)
        if len(header) != HEADER_SIZE:
            raise InvalidFormatError("Header abgeschnitten oder unvollständig.")

        magic, flags, sector_size, plaintext_size, salt, _tweak_prefix = HEADER_STRUCT.unpack(header)
        if not _is_accepted_magic(magic, expected_magic):
            raise InvalidFormatError("Ungültige Dateikennung (Magic Header).")
        if flags != 0:
            raise InvalidFormatError(f"Nicht unterstützte Datei-Flags: {flags}.")
        _validate_sector_size(sector_size)

        xts_buf, mac_buf = derive_subkeys_secure(master_secret, salt, purpose)

        with xts_buf, mac_buf:
            mac_key = mac_buf.as_memoryview()
            header_hash = hashlib.sha256(header).digest()
            total_chunks = _v2_total_chunks(plaintext_size, sector_size)
            slot_frame_size = max(AES_BLOCK_SIZE, min(sector_size, plaintext_size or AES_BLOCK_SIZE)) + HMAC_SIZE

            if total_chunks == 1:
                frame = bytearray(slot_frame_size)
                try:
                    if cancel_check and cancel_check():
                        raise OperationCancelledError("Integritätsprüfung wurde abgebrochen.")
                    _pt_len, ct_len = _v2_chunk_lengths(plaintext_size, sector_size, 0)
                    flen = ct_len + HMAC_SIZE
                    if _read_exact_into(src, memoryview(frame), flen) != flen:
                        raise InvalidFormatError("Datei unvollständig (Chunk abgeschnitten).")
                    if src.read(1):
                        raise InvalidFormatError("Unerwartete zusätzliche Bytes am Dateiende.")
                    exp = _compute_v2_chunk_tag(
                        mac_key, header_hash, 0, 1, memoryview(frame)[:ct_len], ct_len
                    )
                    if not hmac.compare_digest(bytes(memoryview(frame)[ct_len:flen]), exp):
                        raise IntegrityError(
                            "HMAC-Prüfsumme stimmt nicht überein (Datei beschädigt oder manipuliert)."
                        )
                finally:
                    zero_bytearray(frame)
                return plaintext_size

            abort_event = threading.Event()
            err_lock = threading.Lock()
            err_holder: list[BaseException] = []
            pool = _BoundedBufferPool(slot_frame_size, IO_PIPELINE_QUEUE_DEPTH + 1, lock_memory=False)
            data_q: queue.Queue[object] = queue.Queue(maxsize=IO_PIPELINE_QUEUE_DEPTH)

            def _reader_v() -> None:
                try:
                    for c_idx in range(total_chunks):
                        if abort_event.is_set():
                            return
                        if cancel_check and cancel_check():
                            _record_error(
                                err_lock,
                                err_holder,
                                abort_event,
                                OperationCancelledError("Integritätsprüfung wurde abgebrochen."),
                            )
                            return
                        slot = pool.acquire(abort_event)
                        if slot is None:
                            return
                        _pt_len, ct_len = _v2_chunk_lengths(plaintext_size, sector_size, c_idx)
                        flen = ct_len + HMAC_SIZE
                        if _read_exact_into(src, memoryview(slot.buf), flen) != flen:
                            pool.release(slot, wipe=False)
                            _record_error(
                                err_lock,
                                err_holder,
                                abort_event,
                                InvalidFormatError("Datei unvollständig (Chunk abgeschnitten)."),
                            )
                            return
                        if c_idx == total_chunks - 1 and src.read(1):
                            pool.release(slot, wipe=False)
                            _record_error(
                                err_lock,
                                err_holder,
                                abort_event,
                                InvalidFormatError("Unerwartete zusätzliche Bytes am Dateiende."),
                            )
                            return
                        if not _q_put(data_q, (slot, c_idx, ct_len), abort_event):
                            pool.release(slot, wipe=False)
                            return
                    _q_put(data_q, None, abort_event)
                except BaseException as exc:
                    _record_error(err_lock, err_holder, abort_event, exc)

            reader = threading.Thread(target=_reader_v, name="safebox-ver2-reader", daemon=True)
            reader.start()
            try:
                while not abort_event.is_set():
                    if cancel_check and cancel_check():
                        _record_error(
                            err_lock,
                            err_holder,
                            abort_event,
                            OperationCancelledError("Integritätsprüfung wurde abgebrochen."),
                        )
                        break
                    ok, item = _q_get(data_q, abort_event)
                    if not ok or item is None:
                        break
                    slot, c_idx, ct_len = item  # type: ignore[misc]
                    try:
                        fmv = memoryview(slot.buf)
                        is_f = 1 if c_idx == total_chunks - 1 else 0
                        exp = _compute_v2_chunk_tag(mac_key, header_hash, c_idx, is_f, fmv[:ct_len], ct_len)
                        if not hmac.compare_digest(bytes(fmv[ct_len : ct_len + HMAC_SIZE]), exp):
                            raise IntegrityError(
                                "HMAC-Prüfsumme stimmt nicht überein (Datei beschädigt oder manipuliert)."
                            )
                    finally:
                        pool.release(slot, wipe=False)
            except BaseException as exc:
                _record_error(err_lock, err_holder, abort_event, exc)
            finally:
                abort_event.set()
                reader.join()
                _drain_and_wipe_queue(data_q)
                pool.close()

            if err_holder:
                raise err_holder[0]
            return plaintext_size
