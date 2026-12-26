"""Application-wide constants, crypto parameters, and file format definitions."""

from __future__ import annotations

APP_NAME = "SafeBox"
APP_DISPLAY_NAME = "SafeBox"
APP_SUBTITLE = ""
APP_VERSION = "1.0.2"
APP_LICENSE_NAME = "BSD 3-Clause License"

# Vault structure & naming
DEFAULT_VAULT_NAME = "MyVault"
VAULT_CONFIG_FILE = "vault.sbx"
VAULT_INDEX_FILE = "index.sbm"
VAULT_DATA_DIR = "data"
VAULT_REGISTRY_FILE = "vaults.json"
VAULT_FORMAT_VERSION = 1
CONTAINER_FORMAT_VERSION = 1

# Binary container magics (8 bytes each: 4-byte ASCII type + 4-byte LE format version)
# V1 layout (single source of truth for all files and indexes):
#   [64-byte Header] [Chunk 0 Ciphertext + 32-byte HMAC] [Chunk 1 Ciphertext + 32-byte HMAC] ...
FILE_MAGIC = b"SBXF\x01\x00\x00\x00"
INDEX_MAGIC = b"SBXI\x01\x00\x00\x00"

# Cryptographic sizes (bytes)
AES_BLOCK_SIZE = 16
XTS_KEY_SIZE = 64           # 512-bit key required by IEEE P1619 AES-256-XTS
MAC_KEY_SIZE = 32           # 256-bit HMAC-SHA256 key
MASTER_SECRET_SIZE = 32     # 256-bit vault root secret (expanded via HKDF-SHA256)
SALT_SIZE = 32              # 256-bit per-vault / per-file salt
TWEAK_SIZE = 16             # 128-bit XTS tweak
TWEAK_PREFIX_SIZE = 8       # 64-bit random prefix + 64-bit little-endian sector index
HMAC_SIZE = 32              # SHA-256 digest length
XTS_SECTOR_SIZE = 1024 * 1024       # 1 MiB per XTS sector (reduces OpenSSL ctx setups 16x; legacy 64 KiB stays readable)
MAX_XTS_SECTOR_SIZE = 1024 * 1024   # 1 MiB upper bound against header-based RAM DoS

# Streaming I/O buffering & bounded pipeline parameters
IO_BUFFER_SIZE = 4 * 1024 * 1024          # 4 MiB file buffering & contiguous Pass-1/verify reads
IO_BATCH_TARGET_BYTES = 1024 * 1024       # 1 MiB batch target per pipeline slot (keeps RAM bounded)
IO_PIPELINE_QUEUE_DEPTH = 3               # Bounded producer-consumer queue depth per stage
SMALL_FILE_SINGLE_READ_LIMIT = 16 * 1024 * 1024  # 16 MiB single-read authenticated fast path
PROGRESS_MIN_BYTE_STEP = 1024 * 1024      # Throttle crypto-loop progress callbacks (>= 1 MiB or >= 50 ms)
PROGRESS_MIN_INTERVAL_SEC = 0.05

# KDF defaults & safety bounds
KDF_ARGON2ID = "argon2id"
KDF_PBKDF2 = "pbkdf2-hmac-sha256"

ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST = 65536  # 64 MiB
ARGON2_PARALLELISM = 2

MIN_ARGON2_TIME_COST = 2
MAX_ARGON2_TIME_COST = 20
MIN_ARGON2_MEMORY_COST = 19456      # 19 MiB OWASP hard floor (t >= 2)
MAX_ARGON2_MEMORY_COST = 1_048_576  # 1 GiB hard ceiling against OOM DoS
MIN_ARGON2_PARALLELISM = 1
MAX_ARGON2_PARALLELISM = 16

PBKDF2_ITERATIONS = 600_000
MIN_PBKDF2_ITERATIONS = 600_000
MAX_PBKDF2_ITERATIONS = 5_000_000

# Password & session security policies
MIN_PASSWORD_LENGTH = 12
MIN_PASSWORD_UNIQUE_CHARS = 4
DEFAULT_AUTO_LOCK_MINUTES = 10

# Strict allowlist of non-executable document/media extensions safe for os.startfile()
SAFE_EXTERNAL_OPEN_EXTENSIONS = frozenset({
    ".txt", ".md", ".markdown", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml", ".log", ".rtf",
    ".pdf",
    ".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".ico", ".tif", ".tiff", ".heic", ".avif",
    ".mp4", ".avi", ".mkv", ".mov", ".wmv", ".webm", ".m4v", ".mpeg", ".mpg",
    ".mp3", ".wav", ".flac", ".ogg", ".m4a", ".aac", ".wma", ".opus",
    ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp",
})

# Executable / script / active-content extensions always blocked from direct os.startfile() execution
DANGEROUS_EXTERNAL_EXTENSIONS = frozenset({
    ".exe", ".com", ".bat", ".cmd", ".ps1", ".psm1", ".psd1", ".ps2", ".ps1xml", ".psc1",
    ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".msi", ".msp", ".mst",
    ".msix", ".appx", ".appxbundle", ".msixbundle", ".scr", ".pif", ".lnk", ".reg",
    ".cpl", ".msc", ".jar", ".jnlp", ".dll", ".ocx", ".drv", ".sys", ".inf", ".scf",
    ".url", ".website", ".appref-ms", ".gadget", ".sh", ".appimage", ".application",
    ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".xlam", ".ppam", ".xll", ".wll",
    ".slk", ".iqy", ".chm", ".iso", ".img", ".vhd", ".vhdx", ".py", ".pyw", ".pyc",
    ".rb", ".pl", ".sct", ".wsc", ".svg", ".html", ".htm", ".mht", ".mhtml", ".rdp",
    ".library-ms", ".search-ms", ".searchconnector-ms", ".settingcontent-ms", ".diagcab",
    ".ade", ".adp", ".mdb", ".accde", ".xbap", ".desktop", ".command", ".pkg", ".dmg",
})

# Preview limits (in bytes) to protect RAM on huge files while supporting large videos
MAX_TEXT_PREVIEW_BYTES = 10 * 1024 * 1024       # 10 MiB
MAX_IMAGE_PREVIEW_BYTES = 100 * 1024 * 1024     # 100 MiB
MAX_PDF_PREVIEW_BYTES = 150 * 1024 * 1024       # 150 MiB
MAX_MEDIA_PREVIEW_BYTES = 512 * 1024 * 1024     # 512 MiB

# Supported preview file extensions
IMAGE_EXTENSIONS = frozenset({
    ".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp", ".ico", ".tif", ".tiff",
})

TEXT_EXTENSIONS = frozenset({
    ".txt", ".md", ".markdown", ".json", ".py", ".csv", ".tsv", ".xml",
    ".yaml", ".yml", ".ini", ".cfg", ".conf", ".toml", ".log", ".html",
    ".htm", ".css", ".js", ".jsx", ".ts", ".tsx", ".c", ".cpp", ".h",
    ".hpp", ".java", ".cs", ".rs", ".go", ".rb", ".php", ".sh", ".ps1",
    ".bat", ".cmd", ".sql", ".env", ".gitignore", ".dockerfile",
})

PDF_EXTENSIONS = frozenset({".pdf"})

VIDEO_EXTENSIONS = frozenset({
    ".mp4", ".avi", ".mkv", ".mov", ".wmv", ".webm", ".m4v", ".mpeg", ".mpg",
})

AUDIO_EXTENSIONS = frozenset({
    ".mp3", ".wav", ".flac", ".ogg", ".m4a", ".aac", ".wma", ".opus",
})
