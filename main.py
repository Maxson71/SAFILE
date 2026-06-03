from __future__ import annotations

import ctypes
import os
import subprocess
import sys


def is_admin() -> bool:
    if os.name != "nt":
        return True
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def _configure_utf8_console() -> None:
    for stream_name in ("stdin", "stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")


def _relaunch_as_admin() -> None:
    print("Запит прав адміністратора...")
    arguments = subprocess.list2cmdline(sys.argv)
    ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, arguments, None, 1)


def _run_cli() -> int:
    from ui import run_cli

    run_cli()
    return 0


def _run_gui() -> int:
    try:
        from gui import run_gui
    except ImportError as exc:
        if exc.name == "PySide6":
            print("PySide6 не встановлено. Встановіть залежності командою: py -m pip install -r requirements.txt")
            return 1
        raise

    return run_gui(sys.argv)


if __name__ == "__main__":
    if not is_admin():
        _relaunch_as_admin()
        sys.exit(0)

    _configure_utf8_console()
    if "--cli" in sys.argv[1:]:
        sys.exit(_run_cli())
    sys.exit(_run_gui())
