"""Install current-user Windows links without elevation or a policy change."""
import os
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[1]
script = r"""
$ErrorActionPreference = 'Stop'
$root = $env:LSA_SHORTCUT_ROOT
$shell = New-Object -ComObject WScript.Shell
foreach ($folder in 'DesktopDirectory', 'Programs') {
    $directory = [Environment]::GetFolderPath([Environment+SpecialFolder]$folder)
    $path = Join-Path $directory 'LSA Guard.lnk'
    $link = $shell.CreateShortcut($path)
    $link.TargetPath = Join-Path $root '.venv\Scripts\pythonw.exe'
    $link.Arguments = '"' + (Join-Path $root 'LSA Guard.pyw') + '"'
    $link.WorkingDirectory = $root
    $link.IconLocation = (Join-Path $root 'assets\lsa-guard.ico') + ',0'
    $link.Description = 'LSA Guard security dashboard'
    $link.Save()
    $saved = $shell.CreateShortcut($path)
    if ($saved.TargetPath -ne $link.TargetPath -or $saved.Arguments -ne $link.Arguments) {
        throw "Shortcut verification failed for $path"
    }
    Write-Output $path
}
"""
subprocess.run(
    [str(Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"),
     "-NoProfile", "-NonInteractive", "-Command", script],
    env=dict(os.environ, LSA_SHORTCUT_ROOT=str(root)), check=True,
    creationflags=subprocess.CREATE_NO_WINDOW,
)
