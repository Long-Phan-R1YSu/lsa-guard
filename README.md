# LSA Guard · Phase 08

Lightweight Windows monitoring for an isolated VMware lab.

## Install on the host

1. Install 64-bit Python 3.14 and make sure `python` is on PATH.
2. Extract `LSA-Guard-Phase08.zip` to a permanent, writable folder. Double-click
   `Setup.cmd` to create a local virtual environment, install dependencies and
   add Desktop and Start Menu shortcuts for the current user. Setup needs access
   to the Python packages. Run it again after moving the folder.
3. Launch **LSA Guard** from either shortcut or double-click `LSA Guard.pyw`.
   On first use, open **Settings**, enter the host's lab address and subnet
   (VMnet1 example `192.168.202.1:8000` and `192.168.202.0/24`), and enter a
   unique random token using printable ASCII without spaces. Select **Remember
   token for this Windows account** and **Save and connect**.

Settings are stored in `%LOCALAPPDATA%\LSA Guard\dashboard.ini`. Remembered
tokens use Windows DPAPI and are bound to the user and server address. With
remembering disabled, re-enter the token each session. The launcher starts the
local backend when configured, reuses a listening server and stops only its own
backend on exit. A remote address works in client-only mode.

## Run on each Windows x64 VM

1. Copy the complete **VM Agent** folder or extract `LSA-Guard-Agent.zip`.
   Give each VM a unique hostname.
2. Edit `agent.json` beside the executable. Set `server_ip`, numeric `port`
   and `lab_cidr` to match the host. Keep the token out of this file.
3. Run **Start Agent.cmd** from a Windows account with Security log read access.
   Enter the same token at the hidden prompt. The agent saves it with DPAPI in
   `%LOCALAPPDATA%\LSA Guard\agent.dpapi`. Leave the console open. Use Ctrl+C
   to stop, or run `.\lsa-guard-agent.exe --set-token` to replace the saved token.

The agent still accepts `LSA_SERVER_IP`, `LSA_PORT`, `LSA_LAB_CIDR` and
`LSA_TOKEN` environment overrides. Existing deployments can also run
`.\.venv\Scripts\python.exe .\server\main.py` separately with those variables.
Use the same token for that server and the dashboard.

## Architecture and use

The Go agent subscribes to Security, System and optional Sysmon events using
native Windows callbacks. It sends selected metadata, 30-second heartbeats
with agent metrics, and read-only protection assessments every minute.
FastAPI authenticates requests, restricts peers to the configured subnet and
stores data in `server/lsa-guard.sqlite3`. The PySide6 dashboard uses the API.

- **Overview** and **Endpoints** show activity, connectivity and agent performance.
- **Protection** shows current configuration, runtime evidence and recommendations.
- **Live Events** filters the latest 300 events. **Detections** shows the latest
  200 alerts. Select an alert for evidence. Edit `server/rules.json` and restart
  the backend to tune LSASS, SAM and NTLM rules.
- **Reports** exports filtered PDFs and CSVs over inclusive UTC dates.
  Protection is the latest snapshot. Delivery latency includes retries from
  enqueue to acknowledgment. Missing measurements show as Unknown.

## Limitations

- HTTP transports the shared token in clear text. Use only an isolated lab.
  DPAPI protects saved tokens at rest. Setup changes no firewall or audit policies.
- Missing permissions or unavailable logs limit coverage. Review the optional
  `sysmon/lsa-guard.xml` profile manually. Hive metadata requires process command
  telemetry. Raw command lines are excluded. Alerts are indicators for review.
- Agents retry delivery with 256 queued events and batches of 16. Overflow and
  unsent events at shutdown can be lost. SQLite has no automatic retention limit.
  Keep databases, tokens, logs and exported reports private.

## Build from source

With Go 1.24+ on Windows x64, run these commands from the repository root.

```powershell
.\Setup.cmd
go -C agent build -trimpath -ldflags="-s -w" -o ..\dist\lsa-guard-agent.exe .
.\.venv\Scripts\python.exe .\tools\package.py
```

The two ZIPs in `dist` use an explicit file list and exclude the virtual
environment, local settings, databases and logs.
