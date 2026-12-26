"""Password-based Key Derivation (Argon2id & PBKDF2-HMAC-SHA256) and HKDF expansion."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from argon2.low_level import Type as Argon2Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from safebox.constants import (
    ARGON2_MEMORY_COST,
    ARGON2_PARALLELISM,
    ARGON2_TIME_COST,
    KDF_ARGON2ID,
    KDF_PBKDF2,
    MAC_KEY_SIZE,
    MASTER_SECRET_SIZE,
    MAX_ARGON2_MEMORY_COST,
    MAX_ARGON2_PARALLELISM,
    MAX_ARGON2_TIME_COST,
    MAX_PBKDF2_ITERATIONS,
    MIN_ARGON2_MEMORY_COST,
    MIN_ARGON2_PARALLELISM,
    MIN_ARGON2_TIME_COST,
    MIN_PBKDF2_ITERATIONS,
    PBKDF2_ITERATIONS,
    XTS_KEY_SIZE,
)
from safebox.crypto.secure_mem import SecureBuffer, zero_bytearray

KeyLike = bytes | bytearray | memoryview


@dataclass(frozen=True)
class KDFParams:
    """Serializable parameters for deriving a Key Encryption Key (KEK) from a password."""

    algorithm: str = KDF_ARGON2ID
    time_cost: int = ARGON2_TIME_COST
    memory_cost: int = ARGON2_MEMORY_COST
    parallelism: int = ARGON2_PARALLELISM
    iterations: int = PBKDF2_ITERATIONS

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> KDFParams:
        if not isinstance(data, dict):
            raise ValueError("KDF configuration must be a JSON object.")
        params = cls(
            algorithm=str(data.get("algorithm", KDF_ARGON2ID)),
            time_cost=int(data.get("time_cost", ARGON2_TIME_COST)),
            memory_cost=int(data.get("memory_cost", ARGON2_MEMORY_COST)),
            parallelism=int(data.get("parallelism", ARGON2_PARALLELISM)),
            iterations=int(data.get("iterations", PBKDF2_ITERATIONS)),
        )
        validate_kdf_params(params)
        return params


def validate_kdf_params(cfg: KDFParams) -> None:
    """Validate KDF parameters against strict lower and upper safety bounds."""
    if cfg.algorithm == KDF_ARGON2ID:
        if not (MIN_ARGON2_TIME_COST <= cfg.time_cost <= MAX_ARGON2_TIME_COST):
            raise ValueError(
                f"Argon2id time_cost must be between {MIN_ARGON2_TIME_COST} and {MAX_ARGON2_TIME_COST}."
            )
        if not (MIN_ARGON2_MEMORY_COST <= cfg.memory_cost <= MAX_ARGON2_MEMORY_COST):
            raise ValueError(
                f"Argon2id memory_cost must be between {MIN_ARGON2_MEMORY_COST} and {MAX_ARGON2_MEMORY_COST} KiB."
            )
        if not (MIN_ARGON2_PARALLELISM <= cfg.parallelism <= MAX_ARGON2_PARALLELISM):
            raise ValueError(
                f"Argon2id parallelism must be between {MIN_ARGON2_PARALLELISM} and {MAX_ARGON2_PARALLELISM}."
            )
    elif cfg.algorithm == KDF_PBKDF2:
        if not (MIN_PBKDF2_ITERATIONS <= cfg.iterations <= MAX_PBKDF2_ITERATIONS):
            raise ValueError(
                f"PBKDF2 iterations must be between {MIN_PBKDF2_ITERATIONS} and {MAX_PBKDF2_ITERATIONS}."
            )
    else:
        raise ValueError(f"Unsupported KDF algorithm: {cfg.algorithm}")


def derive_subkeys(
    master_secret: KeyLike,
    salt: bytes,
    purpose: bytes,
) -> tuple[bytes, bytes]:
    """Derive an independent (512-bit AES-256-XTS key, 256-bit HMAC key) via HKDF-SHA256."""
    if len(master_secret) < MASTER_SECRET_SIZE:
        raise ValueError("Master secret must be at least 32 bytes.")
    if len(salt) < 16:
        raise ValueError("Salt must be at least 16 bytes.")

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=XTS_KEY_SIZE + MAC_KEY_SIZE,
        salt=salt,
        info=purpose,
    )
    key_material = hkdf.derive(master_secret)
    return key_material[:XTS_KEY_SIZE], key_material[XTS_KEY_SIZE:]


def derive_subkeys_secure(
    master_secret: KeyLike,
    salt: bytes,
    purpose: bytes,
) -> tuple[SecureBuffer, SecureBuffer]:
    """Derive independent (512-bit XTS, 256-bit HMAC) keys wrapped in wipeable SecureBuffers."""
    if len(master_secret) < MASTER_SECRET_SIZE:
        raise ValueError("Master secret must be at least 32 bytes.")
    if len(salt) < 16:
        raise ValueError("Salt must be at least 16 bytes.")

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=XTS_KEY_SIZE + MAC_KEY_SIZE,
        salt=salt,
        info=purpose,
    )
    km_buf = bytearray(hkdf.derive(master_secret))
    try:
        return SecureBuffer(km_buf[:XTS_KEY_SIZE]), SecureBuffer(km_buf[XTS_KEY_SIZE:])
    finally:
        zero_bytearray(km_buf)


def _argon2id_raw_into_bytearray(
    pw_buf: bytearray,
    salt: bytes,
    *,
    time_cost: int,
    memory_cost: int,
    parallelism: int,
    hash_len: int,
) -> bytearray:
    """Run Argon2id directly from a wipeable bytearray without allocating immutable bytes copies."""
    try:
        from argon2.low_level import ARGON2_VERSION, error_to_str, ffi, lib

        out_buf = bytearray(hash_len)
        pw_ptr = ffi.from_buffer("uint8_t[]", pw_buf)
        salt_ptr = ffi.from_buffer("uint8_t[]", salt)
        out_ptr = ffi.from_buffer("uint8_t[]", out_buf)
        rv = lib.argon2_hash(
            time_cost,
            memory_cost,
            parallelism,
            pw_ptr,
            len(pw_buf),
            salt_ptr,
            len(salt),
            out_ptr,
            hash_len,
            ffi.NULL,
            0,
            Argon2Type.ID.value,
            ARGON2_VERSION,
        )
        if rv != lib.ARGON2_OK:
            zero_bytearray(out_buf)
            raise RuntimeError(f"Argon2id derivation failed (code {rv}: {error_to_str(rv)}).")
        return out_buf
    except ImportError:
        return bytearray(
            hash_secret_raw(
                secret=bytes(pw_buf),
                salt=salt,
                time_cost=time_cost,
                memory_cost=memory_cost,
                parallelism=parallelism,
                hash_len=hash_len,
                type=Argon2Type.ID,
            )
        )


def derive_kek_secure(
    password: str,
    salt: bytes,
    params: KDFParams | None = None,
) -> tuple[SecureBuffer, SecureBuffer]:
    """Derive (kek_xts_64, kek_mac_32) into wipeable SecureBuffers using Argon2id or PBKDF2."""
    if not password:
        raise ValueError("Password must not be empty.")
    if len(salt) < 16:
        raise ValueError("Salt must be at least 16 bytes.")

    cfg = params or KDFParams()
    validate_kdf_params(cfg)

    pw_buf = bytearray(password.encode("utf-8"))
    raw_buf = bytearray()
    try:
        if cfg.algorithm == KDF_ARGON2ID:
            raw_buf = _argon2id_raw_into_bytearray(
                pw_buf,
                salt,
                time_cost=cfg.time_cost,
                memory_cost=cfg.memory_cost,
                parallelism=cfg.parallelism,
                hash_len=MASTER_SECRET_SIZE,
            )
        elif cfg.algorithm == KDF_PBKDF2:
            kdf = PBKDF2HMAC(
                algorithm=hashes.SHA256(),
                length=MASTER_SECRET_SIZE,
                salt=salt,
                iterations=cfg.iterations,
            )
            raw_buf = bytearray(kdf.derive(memoryview(pw_buf)))
        else:
            raise ValueError(f"Unsupported KDF algorithm: {cfg.algorithm}")

        return derive_subkeys_secure(memoryview(raw_buf), salt, b"safebox-kek-v1")
    finally:
        zero_bytearray(pw_buf)
        zero_bytearray(raw_buf)


def derive_kek(
    password: str,
    salt: bytes,
    params: KDFParams | None = None,
) -> tuple[bytes, bytes]:
    """Derive (kek_xts_64, kek_mac_32) from a user password using Argon2id or PBKDF2."""
    kek_xts_buf, kek_mac_buf = derive_kek_secure(password, salt, params)
    with kek_xts_buf, kek_mac_buf:
        return kek_xts_buf.to_bytes(), kek_mac_buf.to_bytes()
