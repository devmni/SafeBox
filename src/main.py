"""SafeBox application entrypoint."""

from __future__ import annotations

import sys

class _NullStream:
    """Drop stdout/stderr writes in frozen GUI builds so py2exe never writes to %APPDATA%."""

    def write(self, text: str) -> int:
        return len(text)

    def flush(self) -> None:
        pass

    def isatty(self) -> bool:
        return False


if getattr(sys, "frozen", None) == "windows_exe":
    # Override py2exe's boot_common Stderr wrapper immediately before any other import can write to it.
    sys.stderr = _NullStream()
    sys.stdout = _NullStream()

import ctypes
import hashlib
import hmac
import os
import secrets
import threading
from pathlib import Path


def _safe_excepthook(exc_type, _exc_value, _exc_tb) -> None:
    """Prevent unhandled tracebacks or logs from leaking to %APPDATA% or host log files."""
    if getattr(sys, "frozen", False):
        return
    if sys.stderr is not None:
        try:
            sys.stderr.write(f"SafeBox error: {exc_type.__name__}\n")
        except Exception:
            pass


def _safe_thread_excepthook(args: threading.ExceptHookArgs) -> None:
    _safe_excepthook(args.exc_type, args.exc_value, args.exc_traceback)


def _verify_frozen_external_assets(exe_dir: Path) -> None:
    """Verify SHA-256 integrity of external pypdfium2/plugin/locale files against bundled manifest."""
    try:
        from safebox._frozen_manifest import FROZEN_FILE_HASHES
    except Exception:
        return
    if not FROZEN_FILE_HASHES:
        return

    expected_keys = set(FROZEN_FILE_HASHES.keys())
    for rel_path, expected_hash in FROZEN_FILE_HASHES.items():
        target = (exe_dir / rel_path).resolve()
        if exe_dir not in target.parents or not target.is_file():
            raise RuntimeError(f"Runtime integrity check failed (missing): {rel_path}")
        actual_hash = hashlib.sha256(target.read_bytes()).hexdigest()
        if not hmac.compare_digest(actual_hash, expected_hash):
            raise RuntimeError(f"Runtime integrity check failed (tampered): {rel_path}")

    # Reject any unexpected injected plugin DLLs inside plugins/
    plugins_dir = exe_dir / "plugins"
    if plugins_dir.is_dir():
        for dll_file in plugins_dir.rglob("*.dll"):
            rel_key = dll_file.relative_to(exe_dir).as_posix()
            if rel_key not in expected_keys:
                raise RuntimeError(f"Runtime integrity check failed (unexpected plugin): {rel_key}")

    # Reject any unexpected injected DLLs inside bin/
    bin_dir = exe_dir / "bin"
    if bin_dir.is_dir():
        for dll_file in bin_dir.rglob("*.dll"):
            rel_key = dll_file.relative_to(exe_dir).as_posix()
            if rel_key not in expected_keys:
                raise RuntimeError(f"Runtime integrity check failed (unexpected binary): {rel_key}")

    # Reject any unexpected injected .py/.pyc/.pyd files inside external pypdfium2 directories
    modules_dir = exe_dir / "modules"
    for pkg_name in ("pypdfium2", "pypdfium2_cfg", "pypdfium2_raw"):
        for pkg_dir in (modules_dir / pkg_name, exe_dir / pkg_name):
            if pkg_dir.is_dir():
                for mod_file in pkg_dir.rglob("*"):
                    if mod_file.suffix.lower() in {".py", ".pyc", ".pyd"}:
                        rel_key = mod_file.relative_to(exe_dir).as_posix()
                        if rel_key not in expected_keys:
                            raise RuntimeError(f"Runtime integrity check failed (unexpected module): {rel_key}")


def _configure_frozen_runtime() -> None:
    """Configure Qt plugin and native DLL search paths safely when running from py2exe dist."""
    if not getattr(sys, "frozen", False):
        return
    if getattr(sys, "frozen", None) == "windows_exe":
        sys.stderr = _NullStream()
        sys.stdout = _NullStream()
    sys.dont_write_bytecode = True
    sys.excepthook = _safe_excepthook
    threading.excepthook = _safe_thread_excepthook
    exe_dir = Path(sys.executable).resolve().parent
    _verify_frozen_external_assets(exe_dir)

    # Append (never prepend) modules/ and exe_dir after verification so bundled library.zip takes precedence
    for mod_root in (exe_dir / "modules", exe_dir):
        if mod_root.is_dir():
            mod_root_str = str(mod_root)
            if mod_root_str not in sys.path:
                sys.path.append(mod_root_str)

    plugins_dir = exe_dir / "plugins"
    if plugins_dir.is_dir():
        os.environ["QT_PLUGIN_PATH"] = str(plugins_dir)
        os.environ["QT_QPA_PLATFORM_PLUGIN_PATH"] = str(plugins_dir / "platforms")

    bin_dir = exe_dir / "bin"
    dll_dirs = [
        bin_dir,
        exe_dir / "modules" / "pypdfium2_raw",
        exe_dir / "pypdfium2_raw",
        exe_dir / "lib",
        exe_dir,
    ]
    existing_dll_dirs = [d for d in dll_dirs if d.is_dir()]
    if existing_dll_dirs:
        if hasattr(os, "add_dll_directory"):
            for candidate in existing_dll_dirs:
                try:
                    os.add_dll_directory(str(candidate))
                except OSError:
                    pass
        # Also prepend bin/ to PATH so transitive C/FFmpeg DLL loads resolve cleanly
        if bin_dir.is_dir():
            os.environ["PATH"] = str(bin_dir) + os.pathsep + os.environ.get("PATH", "")


_configure_frozen_runtime()


def _set_windows_app_id(version: str) -> None:
    if sys.platform == "win32":
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
                f"SafeBox.PortableVault.{version}"
            )
        except Exception:
            pass


def _check(condition: bool, label: str) -> None:
    """Explicit runtime check that is never stripped by Python bytecode optimization."""
    if not condition:
        raise RuntimeError(f"Self-test assertion failed: {label}")


def _run_frozen_self_test() -> int:
    """Verify crypto, vault, integrity check, temp cleanup, PDFium, Pillow, and Qt GUI in frozen mode."""
    try:
        print("STEP 1: Importing core modules")
        import io
        import tempfile
        import pypdfium2 as pdfium
        from PIL import Image
        from PySide6.QtWidgets import QApplication
        from safebox.crypto import KDFParams, decrypt_bytes, encrypt_bytes
        from safebox.ui.preview_panel import PreviewPanel
        from safebox.ui.styles import apply_theme
        from safebox.vault import TempSessionManager, VaultManager

        print("STEP 2: AES-256-XTS roundtrip")
        key = os.urandom(32)
        pt = b"SafeBox frozen self-test payload " * 100
        _check(decrypt_bytes(key, encrypt_bytes(key, pt)) == pt, "AES-256-XTS roundtrip")

        print("STEP 3: Vault + Argon2id + integrity + temp cleanup")
        ephemeral_pw = f"Selftest!{secrets.token_hex(8)}"
        with tempfile.TemporaryDirectory() as tmp:
            vm = VaultManager.create_vault(
                Path(tmp) / "MyVault",
                ephemeral_pw,
                kdf_params=KDFParams(time_cost=2, memory_cost=19456, parallelism=1),
            )
            entry = vm.import_bytes(b"hello frozen vault", "test.txt")
            _check(vm.decrypt_to_ram(entry.entry_id) == b"hello frozen vault", "decrypt_to_ram")
            report = vm.verify_integrity()
            _check(report.is_healthy and report.ok_files == 1, "verify_integrity")

            ts = TempSessionManager(Path(tmp))
            opened_path = ts.extract_for_external_open(vm, entry.entry_id)
            _check(opened_path.is_file(), "temp extract")
            locked = ts.cleanup()
            _check(not locked and not opened_path.exists(), "temp cleanup")
            vm.lock()

        print("STEP 4: pypdfium2 in-RAM PDF rendering")
        pdf_bytes = (
            b"%PDF-1.4\n"
            b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
            b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n"
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] >>\nendobj\n"
            b"xref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n"
            b"0000000058 00000 n \n0000000115 00000 n \n"
            b"trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n184\n%%EOF\n"
        )
        doc = pdfium.PdfDocument(pdf_bytes)
        _check(len(doc) == 1, "pdf page count")
        page = doc[0]
        img = page.render(scale=1.0).to_pil()
        _check(img.width > 0 and img.height > 0, "pdf render size")
        page.close()
        doc.close()

        print("STEP 5: Pillow WEBP check")
        buf = io.BytesIO()
        Image.new("RGB", (16, 16), (10, 20, 30)).save(buf, format="WEBP")
        _check(len(buf.getvalue()) > 0, "pillow webp")

        print("STEP 6: PySide6 Light + Dark themes + i18n + PreviewPanel + QtMultimedia")
        from safebox.i18n import set_language, tr
        set_language("de")
        _check(tr("common.yes") == "Ja", "i18n de")
        set_language("en")
        _check(tr("common.yes") == "Yes", "i18n en")
        set_language("de")
        app = QApplication([sys.argv[0]])
        apply_theme(app, "dark")
        apply_theme(app, "light")
        panel = PreviewPanel()
        panel.clear()
        app.quit()

        print("SAFEBOX_SELF_TEST_OK")
        return 0
    except Exception as exc:
        print(f"SAFEBOX_SELF_TEST_FAILED: {type(exc).__name__}", file=sys.stderr)
        return 1


def main() -> int:
    sys.excepthook = _safe_excepthook
    threading.excepthook = _safe_thread_excepthook
    if os.environ.get("SAFEBOX_ENABLE_SELF_TEST") == "1" and "--self-test" in sys.argv[1:]:
        return _run_frozen_self_test()

    from PySide6.QtWidgets import QApplication, QDialog
    from safebox.constants import APP_NAME, APP_VERSION
    from safebox.i18n import set_language
    from safebox.ui.icons import get_app_icon
    from safebox.ui.login_dialog import LoginDialog
    from safebox.ui.main_window import MainWindow
    from safebox.ui.styles import apply_theme
    from safebox.vault import AppSettings, TempSessionManager, VaultManager, VaultRegistry

    _set_windows_app_id(APP_VERSION)
    TempSessionManager.cleanup_stale_sessions()

    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(APP_VERSION)
    app.setWindowIcon(get_app_icon())

    settings = AppSettings()
    set_language(str(settings.get("language", "en")))
    apply_theme(app, str(settings.get("theme", "light")))

    registry = VaultRegistry()
    temp_session = TempSessionManager()
    active_vault: VaultManager | None = None

    try:
        while True:
            login = LoginDialog(registry=registry, settings=settings)
            if login.exec() != QDialog.DialogCode.Accepted or login.unlocked_vault is None:
                return 0

            active_vault = login.unlocked_vault
            window = MainWindow(
                vault=active_vault,
                registry=registry,
                settings=settings,
                temp_session=temp_session,
            )
            window.show()
            app.exec()

            if not window.relock_for_switch:
                return 0
    finally:
        if active_vault is not None and not active_vault.is_locked:
            active_vault.lock()
        temp_session.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
