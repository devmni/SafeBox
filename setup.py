"""py2exe build configuration for creating a portable standalone Windows SafeBox.exe.

Usage:
    .\\venv\\Scripts\\python.exe setup.py py2exe
    (or simply: .\\venv\\Scripts\\python.exe setup.py)
"""

from __future__ import annotations

import hashlib
import shutil
import sys
import time
from pathlib import Path

import py2exe
import pypdfium2
import pypdfium2_cfg
import pypdfium2_raw
import PySide6
import shiboken6

PROJECT_ROOT = Path(__file__).resolve().parent
SRC_DIR = PROJECT_ROOT / "src"
DIST_DIR = PROJECT_ROOT / "dist"
BUILD_DIR = PROJECT_ROOT / "build"
ICON_PATH = PROJECT_ROOT / "assets" / "safebox.ico"
LICENSE_PATH = PROJECT_ROOT / "LICENSE"

if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from safebox.constants import APP_NAME, APP_VERSION

# Exact Qt6 + FFmpeg + MSVC DLLs required for Widgets, SVG icons, Images, and Multimedia
_QT_EXACT_DLLS = frozenset({
    "qt6core.dll",
    "qt6gui.dll",
    "qt6widgets.dll",
    "qt6svg.dll",
    "qt6network.dll",
    "qt6multimedia.dll",
    "qt6multimediawidgets.dll",
    "qt6opengl.dll",
    "qt6openglwidgets.dll",
    "pyside6.abi3.dll",
    "concrt140.dll",
})

_QT_PREFIX_DLLS = (
    "avcodec",
    "avformat",
    "avutil",
    "swresample",
    "swscale",
    "msvcp140",
    "vcruntime140",
    "shiboken6",
)

_QT_PLUGIN_SUBDIRS = (
    "platforms",
    "styles",
    "imageformats",
    "iconengines",
    "multimedia",
)

# Unused plugin DLLs (PDF is rendered via pypdfium2, not QtPdf)
_EXCLUDED_PLUGIN_DLLS = frozenset({
    "qpdf.dll",
})


def _collect_data_files() -> list[tuple[str, list[str]]]:
    data_files: list[tuple[str, list[str]]] = []

    pyside_dir = Path(PySide6.__file__).resolve().parent
    shiboken_dir = Path(shiboken6.__file__).resolve().parent
    pdfium_dir = Path(pypdfium2_raw.__file__).resolve().parent

    # 1. Core Qt6 + FFmpeg + shiboken DLLs placed in dist/bin/, MSVC runtime DLLs kept next to SafeBox.exe
    #    so the Windows loader resolves them even on clean machines without VC++ Redistributable.
    root_runtime_dlls: list[str] = []
    bin_dlls: list[str] = []
    seen_dlls: set[str] = set()
    for folder in (pyside_dir, shiboken_dir):
        for dll in sorted(folder.glob("*.dll")):
            lname = dll.name.lower()
            if lname in seen_dlls:
                continue
            if lname.startswith(("msvcp140", "vcruntime140")) or lname == "concrt140.dll":
                seen_dlls.add(lname)
                root_runtime_dlls.append(str(dll))
            elif lname in _QT_EXACT_DLLS or lname.startswith(_QT_PREFIX_DLLS):
                seen_dlls.add(lname)
                bin_dlls.append(str(dll))

    if root_runtime_dlls:
        data_files.append((".", root_runtime_dlls))
    if bin_dlls:
        data_files.append(("bin", bin_dlls))

    # 2. Qt6 plugins (platforms, styles, imageformats, iconengines, multimedia)
    plugins_root = pyside_dir / "plugins"
    for subdir in _QT_PLUGIN_SUBDIRS:
        src_sub = plugins_root / subdir
        if src_sub.is_dir():
            dlls = [
                str(p)
                for p in sorted(src_sub.glob("*.dll"))
                if p.name.lower() not in _EXCLUDED_PLUGIN_DLLS
            ]
            if dlls:
                data_files.append((f"plugins/{subdir}", dlls))

    # 3. pypdfium2, pypdfium2_cfg & pypdfium2_raw in dist/modules/ (version.json / pdfium.dll relative to __file__);
    #    every file's SHA-256 is embedded into lib/library.zip via safebox/_frozen_manifest.py and verified at startup.
    for pkg_name, pkg_mod in (
        ("pypdfium2_raw", pypdfium2_raw),
        ("pypdfium2_cfg", pypdfium2_cfg),
        ("pypdfium2", pypdfium2),
    ):
        pkg_root = Path(pkg_mod.__file__).resolve().parent
        for src_dir in [pkg_root] + [d for d in sorted(pkg_root.rglob("*")) if d.is_dir() and d.name != "__pycache__"]:
            rel = src_dir.relative_to(pkg_root)
            dst_rel = f"modules/{pkg_name}" if str(rel) == "." else f"modules/{pkg_name}/{rel.as_posix()}"
            files = [
                str(p)
                for p in sorted(src_dir.iterdir())
                if p.is_file() and p.suffix.lower() in {".py", ".dll", ".json"}
            ]
            if files:
                data_files.append((dst_rel, files))

    # 4. External JSON language files (de.json, en.json) in dist/locales/
    locales_dir = SRC_DIR / "safebox" / "locales"
    if locales_dir.is_dir():
        locale_files = [str(p) for p in sorted(locales_dir.glob("*.json"))]
        if locale_files:
            data_files.append(("locales", locale_files))

    # 5. Application icon for runtime window/dialog icons in dist/assets/
    if ICON_PATH.is_file():
        data_files.append(("assets", [str(ICON_PATH)]))

    # 6. License text bundled next to SafeBox.exe for the About dialog
    if LICENSE_PATH.is_file():
        data_files.append((".", [str(LICENSE_PATH)]))

    return data_files


def _write_qt_conf(dist_dir: Path) -> None:
    qt_conf = dist_dir / "qt.conf"
    qt_conf.write_text("[Paths]\nPlugins = plugins\n", encoding="utf-8")


def _write_frozen_manifest(data_files: list[tuple[str, list[str]]]) -> Path:
    """Compute SHA-256 hashes of external .py/.dll/.json runtime assets and embed into library.zip."""
    hashes: dict[str, str] = {}
    for dst_rel, src_list in data_files:
        if not (
            dst_rel == "."
            or dst_rel == "bin"
            or dst_rel.startswith(("modules/", "pypdfium2", "locales", "assets"))
            or dst_rel.startswith("plugins/")
        ):
            continue
        for src_file in src_list:
            p = Path(src_file)
            rel_key = p.name if dst_rel == "." else f"{dst_rel}/{p.name}".replace("\\", "/")
            hashes[rel_key] = hashlib.sha256(p.read_bytes()).hexdigest()

    manifest_path = SRC_DIR / "safebox" / "_frozen_manifest.py"
    lines = [
        '"""Auto-populated by setup.py during py2exe builds with SHA-256 hashes of external runtime files."""',
        "",
        "from __future__ import annotations",
        "",
        "FROZEN_FILE_HASHES: dict[str, str] = {",
    ]
    for key in sorted(hashes):
        lines.append(f"    {key!r}: {hashes[key]!r},")
    lines.append("}")
    lines.append("")
    manifest_path.write_text("\n".join(lines), encoding="utf-8")
    return manifest_path


def _reset_frozen_manifest(manifest_path: Path) -> None:
    manifest_path.write_text(
        '"""Auto-populated by setup.py during py2exe builds with SHA-256 hashes of external runtime files."""\n'
        "\n"
        "from __future__ import annotations\n"
        "\n"
        "FROZEN_FILE_HASHES: dict[str, str] = {}\n",
        encoding="utf-8",
    )


def build_exe() -> None:
    if DIST_DIR.exists():
        shutil.rmtree(DIST_DIR)
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR)

    target: dict = {
        "script": str(SRC_DIR / "main.py"),
        "dest_base": APP_NAME,
    }
    if ICON_PATH.is_file():
        target["icon_resources"] = [(1, str(ICON_PATH))]

    options = {
        "dist_dir": str(DIST_DIR),
        "bundle_files": 3,
        "compressed": 1,
        "optimize": 0,
        "packages": [
            "safebox",
            "safebox.crypto",
            "safebox.vault",
            "safebox.ui",
            "cryptography",
            "argon2",
            "_argon2_cffi_bindings",
            "cffi",
            "PIL",
            "shiboken6",
        ],
        "includes": [
            "PySide6",
            "PySide6.QtCore",
            "PySide6.QtGui",
            "PySide6.QtWidgets",
            "PySide6.QtSvg",
            "PySide6.QtMultimedia",
            "PySide6.QtMultimediaWidgets",
            "PySide6.QtNetwork",
            "cryptography.hazmat.backends.openssl",
            "cryptography.hazmat.bindings._rust",
            "_cffi_backend",
        ],
        "excludes": [
            "tkinter",
            "unittest",
            "pytest",
            "py2exe",
            "setuptools",
            "pip",
            "pypdfium2",
            "pypdfium2_cfg",
            "pypdfium2_raw",
            "PySide6.QtWebEngineCore",
            "PySide6.QtWebEngineWidgets",
            "PySide6.Qt3DCore",
            "PySide6.Qt3DRender",
            "PySide6.QtQml",
            "PySide6.QtQuick",
            "PySide6.QtDesigner",
            "PySide6.QtCharts",
        ],
        "dll_excludes": [
            "api-ms-win-core-path-l1-1-0.dll",
            "w9xpopen.exe",
        ],
    }

    version_info = {
        "version": APP_VERSION,
        "description": APP_NAME,
        "product_name": APP_NAME,
        "product_version": APP_VERSION,
        "company_name": APP_NAME,
        "internal_name": f"{APP_NAME}.exe",
    }

    collected_data = _collect_data_files()
    manifest_path = _write_frozen_manifest(collected_data)
    try:
        for attempt in range(1, 4):
            try:
                py2exe.freeze(
                    windows=[target],
                    data_files=collected_data,
                    zipfile="lib/library.zip",
                    options=options,
                    version_info=version_info,
                )
                break
            except OSError as exc:
                if getattr(exc, "winerror", None) in (5, 32, 110) and attempt < 3:
                    print(f"Hinweis: Datei kurzzeitig durch Windows/AV gesperrt (Versuch {attempt}/3), wiederhole...")
                    time.sleep(1.5)
                    if DIST_DIR.exists():
                        shutil.rmtree(DIST_DIR, ignore_errors=True)
                else:
                    raise
    finally:
        _reset_frozen_manifest(manifest_path)

    _write_qt_conf(DIST_DIR)
    # Remove optional unused AVIF C-extension if bundled (saves ~7.5 MB; PIL degrades gracefully)
    for avif_pyd in (DIST_DIR / "PIL._avif.pyd", DIST_DIR / "lib" / "PIL._avif.pyd"):
        if avif_pyd.exists():
            avif_pyd.unlink()
    print(f"\nBuild erfolgreich abgeschlossen: {DIST_DIR / (APP_NAME + '.exe')}")


if __name__ == "__main__":
    # Accept both `python setup.py py2exe` and `python setup.py`
    if len(sys.argv) > 1 and sys.argv[1] not in ("py2exe", "build"):
        print(f"Hinweis: Unbekannter Befehl '{sys.argv[1]}', starte py2exe-Build...")
    build_exe()
