"""Helpers for best-effort wiping and locking of sensitive key/plaintext buffers in RAM."""

from __future__ import annotations

import ctypes
import sys


def _try_mem_lock(addr: int, length: int) -> bool:
    """Best-effort OS memory lock (VirtualLock on Windows, mlock on POSIX) to discourage paging."""
    if length <= 0:
        return False
    try:
        if sys.platform == "win32":
            kernel32 = ctypes.windll.kernel32
            kernel32.VirtualLock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            kernel32.VirtualLock.restype = ctypes.c_int
            return bool(kernel32.VirtualLock(ctypes.c_void_p(addr), ctypes.c_size_t(length)))
        libc = ctypes.CDLL(None)
        libc.mlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        libc.mlock.restype = ctypes.c_int
        return libc.mlock(ctypes.c_void_p(addr), ctypes.c_size_t(length)) == 0
    except Exception:
        return False


def _try_mem_unlock(addr: int, length: int) -> None:
    if length <= 0:
        return
    try:
        if sys.platform == "win32":
            kernel32 = ctypes.windll.kernel32
            kernel32.VirtualUnlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            kernel32.VirtualUnlock.restype = ctypes.c_int
            kernel32.VirtualUnlock(ctypes.c_void_p(addr), ctypes.c_size_t(length))
        else:
            libc = ctypes.CDLL(None)
            libc.munlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            libc.munlock.restype = ctypes.c_int
            libc.munlock(ctypes.c_void_p(addr), ctypes.c_size_t(length))
    except Exception:
        pass


def zero_bytearray(buf: bytearray) -> None:
    """Overwrite a mutable bytearray in-place with zeros."""
    length = len(buf)
    if length == 0:
        return
    c_buf = (ctypes.c_char * length).from_buffer(buf)
    addr = ctypes.addressof(c_buf)
    ctypes.memset(addr, 0, length)


class SecureBuffer:
    """Context-managed fixed-address mutable buffer that locks (best-effort) and wipes itself on close."""

    def __init__(self, data: bytes | bytearray | memoryview) -> None:
        self._buf = bytearray(data)
        self._closed = False
        self._views: list[memoryview] = []
        # Pin internal buffer so it cannot be resized/reallocated while memory-locked
        self._pin_view: memoryview | None = memoryview(self._buf) if len(self._buf) > 0 else None
        self._locked_addr: int = 0
        self._locked_len: int = 0
        if len(self._buf) > 0:
            try:
                c_buf = (ctypes.c_char * len(self._buf)).from_buffer(self._buf)
                addr = ctypes.addressof(c_buf)
                if _try_mem_lock(addr, len(self._buf)):
                    self._locked_addr = addr
                    self._locked_len = len(self._buf)
            except Exception:
                pass

    @property
    def data(self) -> bytearray:
        if self._closed:
            raise ValueError("SecureBuffer is already closed and wiped.")
        return self._buf

    def as_memoryview(self) -> memoryview:
        """Return a read-only memoryview directly over the buffer without copying to bytes."""
        mv = memoryview(self.data).toreadonly()
        self._views.append(mv)
        return mv

    def to_bytes(self) -> bytes:
        return bytes(self.data)

    def close(self) -> None:
        if not self._closed:
            zero_bytearray(self._buf)
            for mv in self._views:
                try:
                    mv.release()
                except Exception:
                    pass
            self._views.clear()
            if self._pin_view is not None:
                try:
                    self._pin_view.release()
                except Exception:
                    pass
                self._pin_view = None
            if self._locked_addr and self._locked_len:
                _try_mem_unlock(self._locked_addr, self._locked_len)
                self._locked_addr = 0
                self._locked_len = 0
            try:
                self._buf.clear()
            except BufferError:
                self._buf = bytearray()
            self._closed = True

    def __len__(self) -> int:
        return 0 if self._closed else len(self._buf)

    def __enter__(self) -> SecureBuffer:
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass
