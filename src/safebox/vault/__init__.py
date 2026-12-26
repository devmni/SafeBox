"""SafeBox encrypted folder vault management, multi-vault discovery, settings, and temp cleanup."""

from safebox.vault.discovery import (
    VaultRegistry,
    discover_vaults,
    get_app_base_dir,
    get_default_new_vault_path,
    get_drive_root,
    is_safe_local_path,
    is_valid_vault_dir,
)
from safebox.vault.manager import VaultError, VaultManager
from safebox.vault.models import (
    IntegrityIssue,
    IntegrityReport,
    SubtreeStats,
    VaultEntry,
    VaultInfo,
    VaultStats,
)
from safebox.vault.settings import AppSettings
from safebox.vault.temp_session import TempSessionManager

__all__ = [
    "AppSettings",
    "IntegrityIssue",
    "IntegrityReport",
    "SubtreeStats",
    "TempSessionManager",
    "VaultEntry",
    "VaultError",
    "VaultInfo",
    "VaultManager",
    "VaultRegistry",
    "VaultStats",
    "discover_vaults",
    "get_app_base_dir",
    "get_default_new_vault_path",
    "get_drive_root",
    "is_safe_local_path",
    "is_valid_vault_dir",
]
