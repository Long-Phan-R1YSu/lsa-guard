# LSA Guard · Phase 05

Use an isolated VMware network. HTTP carries the shared bearer token in clear text.
Each Windows machine needs a unique hostname.

## Build and install

Run these PowerShell commands from the project root. Building needs Go 1.24+.
The server was tested with Python 3.14.

```powershell
go -C agent build -trimpath -ldflags="-s -w" -o ..\dist\lsa-guard-agent.exe .
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r .\server\requirements.txt
.\.venv\Scripts\python.exe -m pip install -r .\dashboard\requirements.txt
```

## Run

Set these variables in each server, agent and status shell. This example runs
the server on the host at VMnet1. Attach the lab VMs to that network. Enter the
same random token in each shell. Use printable ASCII without spaces.

```powershell
$env:LSA_LAB_CIDR = '192.168.202.0/24'
$env:LSA_SERVER_IP = '192.168.202.1'
$env:LSA_PORT = '8000'
$env:LSA_TOKEN = Read-Host 'Shared lab token'
```

Start the server from the project root. It adds assessment storage to
`server/lsa-guard.sqlite3` and preserves existing endpoints, events and alerts.
Older agents keep working but cannot submit assessments.

```powershell
.\.venv\Scripts\python.exe .\server\main.py
```

### Desktop dashboard

On the host, double-click `LSA Guard.pyw` or launch it from the project root.

```powershell
.\.venv\Scripts\pythonw.exe ".\LSA Guard.pyw"
```

In **Settings**, enter `192.168.202.1:8000` and the server token, then select
**Save and connect**. The dashboard uses the server environment variables when
available. It saves preferences in `%LOCALAPPDATA%\LSA Guard\dashboard.ini`.
Remembering the token is optional and uses Windows user-scoped DPAPI.

Overview totals cover the full database. Times are local. Live Events refreshes
every three seconds and filters the latest 300 events. Detections filters the
latest 200 alerts. Select a row to inspect details. Existing endpoint IPs appear
after the next heartbeat or registration and reflect the server's view of the peer.

### Protection

Select an endpoint to see recommendations and evidence. The rebuilt agent reports
after registration and every 60 seconds. Only the latest assessment is kept.
Reports older than 150 seconds since receipt are marked stale.

RunAsPPL and Credential Guard configuration are separate from runtime checks.
LSA runtime needs a current-boot WinInit 12 record with level 4. Missing evidence
stays unknown. SMB shows whether each side requires signing. Individual sessions
are outside its scope. Sysmon checks the service and Operational channel. Nothing is
changed on the endpoint.

The authenticated routes are `POST /assessments`, `GET /assessments` and
`GET /endpoints/{hostname}/assessment`.

### Windows agents

Copy only `dist\lsa-guard-agent.exe` to each Windows x64 client.
Run it from its folder in a shell with Security log read access and leave it open.

```powershell
.\lsa-guard-agent.exe
```

Check status and recent events from another configured shell. Replace `WIN-CLIENT`
with a registered hostname. Results are newest first, with a limit of 1–200.

```powershell
$base = "http://$($env:LSA_SERVER_IP):$env:LSA_PORT"
$headers = @{Authorization = "Bearer $env:LSA_TOKEN"}
Invoke-RestMethod "$base/endpoints" -Headers $headers
Invoke-RestMethod "$base/endpoints/WIN-CLIENT/events?limit=20" -Headers $headers
```

Agents register at startup and retry after connection failures. Heartbeats run
every 30 seconds. After 90 seconds without an update, status becomes offline.
Use Ctrl+C to stop either process.

## Alerts

The server evaluates incoming Sysmon 10 records targeting `lsass.exe`. Query-only
access is ignored. Default rules rate handle duplication Low, memory read or
process modification Medium, and combined read and modification High. A read
grant can also rate High for an unusual source or parent path, or a subsequent
dump-like file creation. [T1003.001](https://attack.mitre.org/techniques/T1003/001/)
indicates a possible technique. Access rights alone do not establish a memory read.

```powershell
Invoke-RestMethod "$base/alerts?hostname=WIN-CLIENT&severity=High" -Headers $headers
Invoke-RestMethod "$base/alerts/1" -Headers $headers
```

Use the returned alert ID for details and supporting events. Optional list filters
are `hostname`, `severity`, `rule`, `since` and `until` (ISO 8601 with timezone).
Page with `limit` (1–200) and `offset`.

Edit `server/rules.json` and restart the server to change severities, paths,
file extensions and time windows. Set a rule's severity to `null` to disable it.
Allowlist entries require full source and target paths, source user and an exact
access mask. Add `hostname` to scope an entry. A correlated file overrides the
allowlist.

Related creation (1) and file (11) events need a matching host and process GUID
within 120 seconds of access. The optional Sysmon profile limits which records
exist. Matching accesses group in fixed 60-second windows. Without a valid GUID,
only retries of the same record are deduplicated. There is no historical rescan.

## Event collection

The agent subscribes to new Security events 4624, 4625, 4672, 4688, 4776, 5140
and 5145, and Sysmon events 1, 10 and 11. It also includes System Wininit 12
from the current boot. Only selected metadata is forwarded. The agent never
changes audit settings. Missing or denied channels are skipped until restart.

Up to 16 events are sent per batch, with a two-second flush deadline. During
outages the agent retries the batch and queues up to 256 more events in RAM.
Overflow and unsent events at exit are lost. SQLite has no automatic retention limit.

### Optional Sysmon setup

For a fresh lab VM, copy [Sysmon64.exe](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
and `sysmon/lsa-guard.xml` into the same folder. For a new install, run the
following manually in an elevated PowerShell shell before starting the agent.

```powershell
.\Sysmon64.exe -i .\lsa-guard.xml
```

The profile covers LSASS process creation, children, access and related file
creation. For an existing installation, review and merge the rules first.
Sysmon's `-c` option with a file replaces the active configuration.
