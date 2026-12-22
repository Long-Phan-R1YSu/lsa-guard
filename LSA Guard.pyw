"""Double-click to use the project's own console-free Python interpreter."""

import ctypes
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parent
python = root / ".venv" / "Scripts" / "pythonw.exe"
try:
    if not (root / ".venv/Lib/site-packages/PySide6/QtWidgets.pyd").exists():
        raise OSError("Run Setup.cmd in the LSA Guard folder first.")
    subprocess.Popen([str(python), str(root / "dashboard" / "main.py"), "--managed"],
                     cwd=root, creationflags=subprocess.CREATE_NO_WINDOW)
except OSError as exc:
    ctypes.windll.user32.MessageBoxW(None, f"Check your .venv installation.\n{exc}", "LSA Guard", 16)
