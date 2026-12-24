"""Build portable ZIPs from an explicit release manifest."""
import json
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

root = Path(__file__).resolve().parents[1]
dist = root / "dist"
host = [
    "LSA Guard.pyw", "Setup.cmd", "README.md", "tools/shortcuts.py",
    "assets/lsa-guard.ico", "sysmon/lsa-guard.xml",
    "assets/fonts/inter/Inter.ttf", "assets/fonts/inter/OFL.txt",
    "assets/fonts/jetbrainsmono/JetBrainsMono.ttf", "assets/fonts/jetbrainsmono/OFL.txt",
    "server/main.py", "server/activity.py", "server/database.py", "server/detection.py",
    "server/reports.py", "server/requirements.txt", "server/rules.json",
    "dashboard/main.py", "dashboard/backend.py", "dashboard/connection.py", "dashboard/pages.py",
    "dashboard/protection.py", "dashboard/report_page.py", "dashboard/style.py",
    "dashboard/widgets.py", "dashboard/requirements.txt",
]
agent = ["dist/lsa-guard-agent.exe", "agent/agent.json", "agent/Start Agent.cmd"]
template = json.loads((root / "agent/agent.json").read_text(encoding="utf-8"))
if set(template) != {"server_ip", "lab_cidr", "port"}:
    raise SystemExit("Unexpected keys in agent template")

for name, prefix in (
    ("LSA-Guard-Phase08.zip", "LSA Guard/VM Agent"),
    ("LSA-Guard-Agent.zip", "VM Agent"),
    ("VM-Agent.zip", "VM-Agent"),
):
    path = dist / name
    with ZipFile(path, "w", ZIP_DEFLATED, compresslevel=9) as archive:
        if name == "LSA-Guard-Phase08.zip":
            for item in host:
                archive.write(root / item, f"LSA Guard/{item}")
        for item in agent:
            archive.write(root / item, f"{prefix}/{Path(item).name}")
    with ZipFile(path) as archive:
        if archive.testzip() is not None:
            raise SystemExit(f"Archive verification failed for {path}")
    print(f"{path} ({path.stat().st_size / 1048576:.2f} MiB)")
