"""Double-click to use the project's own console-free Python interpreter."""

import ctypes
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parent
python = root / ".venv" / "Scripts" / "pythonw.exe"
try:
    subprocess.Popen([str(python), str(root / "dashboard" / "main.py")], cwd=root)
except OSError as exc:
    ctypes.windll.user32.MessageBoxW(None, f"Check your .venv installation.\n{exc}", "LSA Guard", 16)
