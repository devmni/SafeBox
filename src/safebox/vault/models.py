"""Data models for encrypted vault entries, metadata, and storage statistics."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


ROOT_ENTRY_ID = "root"


@dataclass
class VaultEntry:
    """Represents a file or folder stored in the encrypted vault index."""

    entry_id: str
    parent_id: str | None
    name: str
    is_dir: bool
    size: int
    created_at: float
    modified_at: float
    blob_id: str | None = None

    @property
    def extension(self) -> str:
        if self.is_dir:
            return ""
        return Path(self.name).suffix.lower()

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VaultEntry:
        return cls(
            entry_id=str(data["entry_id"]),
            parent_id=data.get("parent_id"),
            name=str(data["name"]),
            is_dir=bool(data["is_dir"]),
            size=int(data.get("size", 0)),
            created_at=float(data.get("created_at", 0.0)),
            modified_at=float(data.get("modified_at", 0.0)),
            blob_id=data.get("blob_id"),
        )


@dataclass(frozen=True)
class VaultInfo:
    """Public metadata for a discovered or registered vault."""

    path: Path
    name: str
    vault_id: str
    cipher: str
    kdf_algorithm: str
    is_default_discovered: bool = False


@dataclass(frozen=True)
class VaultStats:
    """Summary statistics for the vault and its backing drive."""

    file_count: int
    dir_count: int
    total_plaintext_bytes: int
    disk_total_bytes: int
    disk_free_bytes: int
    disk_used_percent: float

    @property
    def total_items(self) -> int:
        return self.file_count + self.dir_count


@dataclass(frozen=True)
class SubtreeStats:
    """Recursive item and plaintext size statistics for a folder or selection."""

    file_count: int
    dir_count: int
    total_bytes: int

    @property
    def total_items(self) -> int:
        return self.file_count + self.dir_count


@dataclass(frozen=True)
class IntegrityIssue:
    """Single corrupted, missing, or mismatched file discovered during integrity verification."""

    entry_id: str
    virtual_path: str
    reason: str


@dataclass(frozen=True)
class IntegrityReport:
    """Result summary of a full vault integrity check."""

    checked_files: int
    ok_files: int
    issues: list[IntegrityIssue]
    orphaned_blobs: list[Path]
    cancelled: bool = False

    @property
    def is_healthy(self) -> bool:
        return not self.issues and not self.orphaned_blobs and not self.cancelled
