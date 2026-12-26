"""Unit tests for AES-256-XTS, KDF (Argon2id & PBKDF2), HMAC integrity, and SecureBuffer."""

from __future__ import annotations

import io
import os
from pathlib import Path

import pytest

from safebox.constants import KDF_ARGON2ID, KDF_PBKDF2, MASTER_SECRET_SIZE, SALT_SIZE
from safebox.crypto import (
    IntegrityError,
    InvalidFormatError,
    InvalidPasswordError,
    KDFParams,
    SecureBuffer,
    decrypt_bytes,
    decrypt_file_to_bytes,
    decrypt_stream,
    derive_kek,
    derive_subkeys,
    encrypt_bytes,
    encrypt_file_from_path,
    encrypt_stream,
    unwrap_master_secret,
    wrap_master_secret,
    xts_decrypt_sector,
    xts_encrypt_sector,
    zero_bytearray,
)


class TestSecureMemory:
    def test_zero_bytearray(self) -> None:
        buf = bytearray(b"top-secret-key-material-1234567890")
        zero_bytearray(buf)
        assert buf == bytearray(len(buf))

    def test_secure_buffer_context_wipes(self) -> None:
        with SecureBuffer(b"secret-bytes") as sb:
            assert sb.to_bytes() == b"secret-bytes"
            assert len(sb) == 12
        assert len(sb) == 0
        with pytest.raises(ValueError):
            _ = sb.to_bytes()


class TestKDF:
    def test_argon2id_deterministic_and_unique_salt(self) -> None:
        params = KDFParams(algorithm=KDF_ARGON2ID, time_cost=2, memory_cost=19456, parallelism=1)
        salt1 = os.urandom(SALT_SIZE)
        salt2 = os.urandom(SALT_SIZE)

        k1_xts, k1_mac = derive_kek("SicheresPasswort!42", salt1, params)
        k1_xts_b, k1_mac_b = derive_kek("SicheresPasswort!42", salt1, params)
        k2_xts, k2_mac = derive_kek("SicheresPasswort!42", salt2, params)

        assert len(k1_xts) == 64  # 512-bit AES-256-XTS key
        assert len(k1_mac) == 32  # 256-bit HMAC key
        assert k1_xts == k1_xts_b
        assert k1_mac == k1_mac_b
        assert k1_xts != k2_xts
        assert k1_mac != k2_mac

    def test_pbkdf2_derivation(self) -> None:
        params = KDFParams(algorithm=KDF_PBKDF2, iterations=600_000)
        salt = os.urandom(SALT_SIZE)
        xts_key, mac_key = derive_kek("MeinTresorPasswort", salt, params)
        assert len(xts_key) == 64
        assert len(mac_key) == 32
        assert xts_key[:32] != mac_key

    def test_subkeys_domain_separation(self) -> None:
        master = os.urandom(MASTER_SECRET_SIZE)
        salt = os.urandom(SALT_SIZE)
        file_xts, file_mac = derive_subkeys(master, salt, b"safebox-file-v1")
        idx_xts, idx_mac = derive_subkeys(master, salt, b"safebox-index-v1")
        assert file_xts != idx_xts
        assert file_mac != idx_mac


class TestAES256XTS:
    def test_raw_xts_sector_roundtrip(self) -> None:
        xts_key = os.urandom(64)
        tweak1 = os.urandom(16)
        tweak2 = os.urandom(16)
        # Non-block-aligned length >= 16 exercises IEEE P1619 ciphertext stealing
        plaintext = b"AES-256-XTS supports ciphertext stealing for lengths >= 16 bytes!"
        ct1 = xts_encrypt_sector(xts_key, tweak1, plaintext)
        ct2 = xts_encrypt_sector(xts_key, tweak2, plaintext)
        assert ct1 != plaintext
        assert ct1 != ct2  # different tweak => different ciphertext
        assert xts_decrypt_sector(xts_key, tweak1, ct1) == plaintext
        assert xts_decrypt_sector(xts_key, tweak2, ct2) == plaintext

    @pytest.mark.parametrize(
        "length",
        [0, 1, 7, 15, 16, 17, 31, 32, 1000, 65535, 65536, 65537, 65551, 65552, 200_000],
    )
    def test_encrypt_decrypt_bytes_all_boundary_sizes(self, length: int) -> None:
        master = os.urandom(MASTER_SECRET_SIZE)
        plaintext = os.urandom(length)
        blob = encrypt_bytes(master, plaintext)
        assert blob != plaintext
        recovered = decrypt_bytes(master, blob)
        assert recovered == plaintext

    def test_randomized_encryption_for_identical_plaintext(self) -> None:
        master = os.urandom(MASTER_SECRET_SIZE)
        data = b"Identischer Klartext darf nie identischen Geheimtext ergeben."
        blob1 = encrypt_bytes(master, data)
        blob2 = encrypt_bytes(master, data)
        assert blob1 != blob2
        assert decrypt_bytes(master, blob1) == data
        assert decrypt_bytes(master, blob2) == data

    def test_tampering_detected_anywhere(self) -> None:
        master = os.urandom(MASTER_SECRET_SIZE)
        blob = bytearray(encrypt_bytes(master, b"Vertrauliche Daten" * 500))

        # Tamper with header byte (salt)
        tampered_header = bytearray(blob)
        tampered_header[30] ^= 0x01
        with pytest.raises(IntegrityError):
            decrypt_bytes(master, bytes(tampered_header))

        # Tamper with ciphertext byte
        tampered_ct = bytearray(blob)
        tampered_ct[80] ^= 0x80
        with pytest.raises(IntegrityError):
            decrypt_bytes(master, bytes(tampered_ct))

        # Tamper with HMAC tag byte
        tampered_tag = bytearray(blob)
        tampered_tag[-1] ^= 0xFF
        with pytest.raises(IntegrityError):
            decrypt_bytes(master, bytes(tampered_tag))

    def test_wrong_master_key_raises_integrity_error(self) -> None:
        master1 = os.urandom(MASTER_SECRET_SIZE)
        master2 = os.urandom(MASTER_SECRET_SIZE)
        blob = encrypt_bytes(master1, b"Geheimnis")
        with pytest.raises(IntegrityError):
            decrypt_bytes(master2, blob)

    def test_truncated_or_trailing_data_raises_format_error(self) -> None:
        master = os.urandom(MASTER_SECRET_SIZE)
        blob = encrypt_bytes(master, b"Some test payload for truncation check.")
        with pytest.raises(InvalidFormatError):
            decrypt_bytes(master, blob[:-5])
        with pytest.raises(InvalidFormatError):
            decrypt_bytes(master, blob + b"\x00")

    def test_wrap_unwrap_master_secret(self) -> None:
        params = KDFParams(algorithm=KDF_ARGON2ID, time_cost=2, memory_cost=19456, parallelism=1)
        salt = os.urandom(SALT_SIZE)
        kek_xts, kek_mac = derive_kek("CorrectHorseBatteryStaple", salt, params)
        wrong_xts, wrong_mac = derive_kek("WrongPassword", salt, params)

        secret = os.urandom(MASTER_SECRET_SIZE)
        wrapped = wrap_master_secret(kek_xts, kek_mac, secret)
        assert unwrap_master_secret(kek_xts, kek_mac, wrapped) == secret

        with pytest.raises(InvalidPasswordError):
            unwrap_master_secret(wrong_xts, wrong_mac, wrapped)

    def test_stream_and_file_encryption_with_progress(self, tmp_path: Path) -> None:
        master = os.urandom(MASTER_SECRET_SIZE)
        src_file = tmp_path / "sample.bin"
        enc_file = tmp_path / "sample.sbf"
        payload = os.urandom(150_000)
        src_file.write_bytes(payload)

        enc_progress: list[tuple[int, int]] = []
        size = encrypt_file_from_path(
            master,
            src_file,
            enc_file,
            progress_cb=lambda cur, tot: enc_progress.append((cur, tot)),
        )
        assert size == len(payload)
        assert enc_progress[-1] == (len(payload), len(payload))

        dec_progress: list[tuple[int, int]] = []
        recovered = decrypt_file_to_bytes(
            master,
            enc_file,
            progress_cb=lambda cur, tot: dec_progress.append((cur, tot)),
        )
        assert recovered == payload
        assert dec_progress[-1] == (len(payload), len(payload))

    def test_decrypt_stream_writes_nothing_on_tampered_input(self) -> None:
        master = os.urandom(MASTER_SECRET_SIZE)
        blob = bytearray(encrypt_bytes(master, b"A" * 100_000))
        blob[120] ^= 0x04

        out = io.BytesIO()
        with pytest.raises(IntegrityError):
            decrypt_stream(master, io.BytesIO(bytes(blob)), out)
        assert out.getvalue() == b""

    @pytest.mark.parametrize(
        "length",
        [
            1024 * 1024 - 1,
            1024 * 1024,
            1024 * 1024 + 1,
            1024 * 1024 + 7,
            3 * 1024 * 1024 + 13,
        ],
    )
    def test_pipelined_stream_roundtrip_and_legacy_64k_compat(self, tmp_path: Path, length: int) -> None:
        from safebox.crypto import OperationCancelledError, reencrypt_file_stream, verify_file_integrity

        master = os.urandom(MASTER_SECRET_SIZE)
        payload = os.urandom(length)
        src_file = tmp_path / f"pipe_{length}.bin"
        enc_new = tmp_path / f"pipe_{length}_new.sbf"
        enc_legacy = tmp_path / f"pipe_{length}_64k.sbf"
        reenc_file = tmp_path / f"pipe_{length}_reenc.sbf"
        src_file.write_bytes(payload)

        # Encrypt with new default sector size (pipelined path)
        enc_events: list[tuple[int, int]] = []
        encrypt_file_from_path(
            master,
            src_file,
            enc_new,
            progress_cb=lambda cur, tot: enc_events.append((cur, tot)),
        )
        assert enc_events[-1] == (length, length)
        assert verify_file_integrity(master, enc_new) == length
        assert decrypt_file_to_bytes(master, enc_new) == payload

        # Encrypt with 64 KiB sector size (V1 chunked) and verify pipelined decrypt & re-encrypt
        from safebox.constants import FILE_MAGIC
        with src_file.open("rb") as sf, enc_legacy.open("wb") as df:
            encrypt_stream(master, sf, df, length, magic=FILE_MAGIC, sector_size=65536)

        dec_out = io.BytesIO()
        dec_events: list[tuple[int, int]] = []
        with enc_legacy.open("rb") as sf:
            written = decrypt_stream(
                master,
                sf,
                dec_out,
                progress_cb=lambda cur, tot: dec_events.append((cur, tot)),
            )
        assert written == length
        assert dec_out.getvalue() == payload
        assert dec_events[-1] == (length, length)
        assert verify_file_integrity(master, enc_legacy) == length

        # Pipelined re-encryption (same sector size)
        reencrypt_file_stream(master, master, enc_new, reenc_file)
        assert decrypt_file_to_bytes(master, reenc_file) == payload

        # Verify tampering mid-file is detected in pipelined verify/decrypt
        corrupted = bytearray(enc_new.read_bytes())
        corrupted[len(corrupted) // 2] ^= 0x55
        corrupt_path = tmp_path / f"pipe_{length}_corrupt.sbf"
        corrupt_path.write_bytes(corrupted)
        with pytest.raises(IntegrityError):
            verify_file_integrity(master, corrupt_path)
        bad_out = io.BytesIO()
        with corrupt_path.open("rb") as sf, pytest.raises(IntegrityError):
            decrypt_stream(master, sf, bad_out)
        # V1 chunked: any bytes written before the failing chunk must be strictly authenticated prefix chunks
        emitted = bad_out.getvalue()
        assert emitted == payload[: len(emitted)]
        assert len(emitted) < length

        # 64 KiB chunked container: tampering mid-file also rejects unauthenticated chunks
        corrupted_64k = bytearray(enc_legacy.read_bytes())
        corrupted_64k[len(corrupted_64k) // 2] ^= 0x55
        corrupt_64k_path = tmp_path / f"pipe_{length}_corrupt_64k.sbf"
        corrupt_64k_path.write_bytes(corrupted_64k)
        bad_64k_out = io.BytesIO()
        with corrupt_64k_path.open("rb") as sf, pytest.raises(IntegrityError):
            decrypt_stream(master, sf, bad_64k_out)
        emitted_64k = bad_64k_out.getvalue()
        assert emitted_64k == payload[: len(emitted_64k)]
        assert len(emitted_64k) < length

        # Verify cancellation leaves no temp files and raises cleanly
        cancel_calls = 0
        trigger_after = 2 if length > 1024 * 1024 else 0

        def _cancel_midway() -> bool:
            nonlocal cancel_calls
            cancel_calls += 1
            return cancel_calls > trigger_after

        cancel_out = tmp_path / f"pipe_{length}_cancel.sbf"
        with pytest.raises(OperationCancelledError):
            encrypt_file_from_path(master, src_file, cancel_out, cancel_check=_cancel_midway)
        assert not cancel_out.exists()
        assert list(tmp_path.glob(".sbx_enc_*.tmp")) == []

    def test_pipeline_error_propagation_no_deadlock(self) -> None:
        master = os.urandom(MASTER_SECRET_SIZE)
        payload = os.urandom(3 * 1024 * 1024 + 5)

        class _FailingWriter(io.BytesIO):
            def __init__(self) -> None:
                super().__init__()
                self._writes = 0

            def write(self, b):  # type: ignore[override]
                self._writes += 1
                if self._writes >= 3:
                    raise OSError("Simulated disk full")
                return super().write(b)

        with pytest.raises(OSError, match="Simulated disk full"):
            encrypt_stream(master, io.BytesIO(payload), _FailingWriter(), len(payload))

        blob = encrypt_bytes(master, payload)
        with pytest.raises(OSError, match="Simulated disk full"):
            decrypt_stream(master, io.BytesIO(blob), _FailingWriter())

