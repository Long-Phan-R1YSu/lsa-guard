import os
import secrets
import socket
import sys
import threading
from datetime import date
from ipaddress import IPv4Address, IPv4Network
from typing import Annotated, Literal

import uvicorn
from fastapi import FastAPI, HTTPException, Query, Request, Response
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

import database
import reports
from detection import Severity

MANAGED = __name__ == "__main__" and "--managed" in sys.argv


def read_config():
    try:
        lab = IPv4Network(os.environ["LSA_LAB_CIDR"])
        ip = IPv4Address(os.environ["LSA_SERVER_IP"])
        port = int(os.getenv("LSA_PORT") or "8000")
    except (KeyError, ValueError) as error:
        raise SystemExit(f"Check LSA_LAB_CIDR, LSA_SERVER_IP and LSA_PORT. {error}")
    blocks = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
    if not any(lab.subnet_of(IPv4Network(block)) for block in blocks) or ip not in lab:
        raise SystemExit("Use a private or loopback IPv4 subnet and a server IP inside it")
    if not 1 <= port <= 65535:
        raise SystemExit("LSA_PORT must be between 1 and 65535")
    token = sys.stdin.buffer.readline().rstrip(b"\r\n").decode("ascii") if MANAGED else os.getenv("LSA_TOKEN", "")
    if not token or not all("!" <= char <= "~" for char in token):
        raise SystemExit("LSA_TOKEN must contain visible ASCII characters without spaces")
    return lab, str(ip), port, f"Bearer {token}".encode("ascii")


lab, host, port, authorization = read_config()
app = FastAPI(openapi_url=None, redirect_slashes=False)
instance = secrets.token_hex(8)


@app.middleware("http")
async def authorize(request: Request, call_next):
    if not request.client or IPv4Address(request.client.host) not in lab:
        return Response(status_code=403)
    supplied = request.headers.get("authorization", "").encode("latin-1")
    if not secrets.compare_digest(supplied, authorization):
        return Response(status_code=401, headers={"WWW-Authenticate": "Bearer"})
    if request.url.path in {"/events", "/assessments"} and request.method == "POST":
        size = request.headers.get("content-length")
        if size is None:
            return Response(status_code=411)
        if int(size) > (16384 if request.url.path == "/assessments" else 1024 * 1024):
            return Response(status_code=413)
    return await call_next(request)


class Heartbeat(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    hostname: str = Field(min_length=1, max_length=255)


Counter = Annotated[int, Field(ge=0, le=2**63 - 1)]


class Metrics(BaseModel, extra="forbid", allow_inf_nan=False):
    cpu_percent: float | None = Field(ge=0, le=100)
    ram_bytes: Counter | None
    queue_size: Counter
    dropped_events: Counter
    dropped_interval: Counter
    delivered_events: Counter
    delivery_ms: float | None = Field(ge=0)


class AgentHeartbeat(Heartbeat):
    metrics: Metrics | None = None


class Registration(Heartbeat):
    os: str = Field(min_length=1, max_length=255)


class Configuration(BaseModel, extra="forbid"):
    state: Literal["configured", "disabled", "unknown"]
    evidence: str = Field(min_length=1, max_length=512)


class RuntimeCheck(BaseModel, extra="forbid"):
    state: Literal["active", "disabled", "unknown"]
    evidence: str = Field(min_length=1, max_length=512)


class ProtectionChecks(BaseModel, extra="forbid"):
    lsa_configuration: Configuration
    lsa_protection: RuntimeCheck
    credential_guard_configuration: Configuration
    credential_guard: RuntimeCheck
    smb_client_signing: Configuration
    smb_server_signing: Configuration
    sysmon: RuntimeCheck


class Assessment(Heartbeat):
    assessed_at: AwareDatetime
    checks: ProtectionChecks


EVENT_IDS = {
    ("Security", "Microsoft-Windows-Security-Auditing"): {4624, 4625, 4672, 4688, 4776, 5140, 5145},
    ("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon"): {1, 10, 11},
    ("System", "Microsoft-Windows-Wininit"): {12},
}
EVENT_FIELDS = set("""
    TargetUserName TargetDomainName TargetLogonId LogonType AuthenticationPackageName
    WorkstationName IpAddress IpPort ProcessName Status SubStatus FailureReason
    SubjectUserName SubjectDomainName SubjectLogonId PrivilegeList NewProcessId
    NewProcessName ProcessId ParentProcessName Workstation PackageName ShareName
    ShareLocalPath RelativeTargetName AccessMask ProcessGuid Image User IntegrityLevel
    ParentProcessGuid ParentProcessId ParentImage SourceProcessGUID SourceProcessId
    SourceImage TargetProcessGUID TargetProcessId TargetImage GrantedAccess SourceUser
    TargetUser TargetFilename Level HiveName HiveOperation
""".split())


class Event(BaseModel):
    model_config = ConfigDict(extra="forbid")
    timestamp: AwareDatetime
    record_id: int = Field(gt=0, le=2**63 - 1)
    event_id: int
    channel: str = Field(max_length=64)
    provider: str = Field(max_length=64)
    fields: dict[str, Annotated[str, Field(max_length=512)]] = Field(max_length=16)

    @model_validator(mode="after")
    def check_event(self):
        if self.event_id not in EVENT_IDS.get((self.channel, self.provider), ()):
            raise ValueError("Unsupported event source or ID")
        if not self.fields.keys() <= EVENT_FIELDS:
            raise ValueError("Unsupported event fields")
        if self.fields.keys() & {"HiveName", "HiveOperation"} and (
            self.event_id not in (1, 4688)
            or self.fields.get("HiveName") not in {"SAM", "SYSTEM", "SECURITY"}
            or self.fields.get("HiveOperation") not in {"save", "export"}
        ):
            raise ValueError("Invalid hive metadata")
        return self


class EventBatch(Heartbeat):
    events: list[Event] = Field(min_length=1, max_length=16)


@app.post("/register", status_code=204)
def register(data: Registration, request: Request):
    database.register(data.hostname, data.os, request.client.host)


@app.post("/heartbeat", status_code=204)
def heartbeat(data: AgentHeartbeat, request: Request):
    metrics = data.metrics.model_dump() if data.metrics else None
    if not database.heartbeat(data.hostname, request.client.host, metrics):
        raise HTTPException(status_code=404, detail="Register this endpoint first")


@app.get("/endpoints")
def endpoints():
    return database.endpoints()


@app.get("/reports/{kind}")
def export_report(
    kind: Literal["summary.pdf", "events.csv", "detections.csv"],
    start: date, end: date,
    hostname: str | None = Query(default=None, min_length=1, max_length=255),
    category: Literal["LSASS", "SAM", "NTLM"] | None = None,
):
    if start > end or end == date.max:
        raise HTTPException(status_code=422, detail="Invalid date range")
    return reports.export(kind, start, end, hostname, category)


@app.post("/assessments", status_code=204)
def submit_assessment(data: Assessment):
    if not database.store_assessment(data.hostname, data.assessed_at, data.checks.model_dump_json()):
        raise HTTPException(status_code=404, detail="Register this endpoint first")


@app.get("/assessments")
def assessments():
    return database.assessments()


@app.get("/endpoints/{hostname}/assessment")
def assessment(hostname: str):
    rows = database.assessments(hostname)
    if not rows:
        raise HTTPException(status_code=404, detail="Endpoint not found")
    return rows[0]


@app.get("/overview")
def overview():
    return database.overview()


@app.get("/events")
def event_feed(request: Request, response: Response, limit: int = Query(default=300, ge=1, le=300)):
    tag, rows = database.event_feed(limit, request.headers.get("if-none-match"), instance)
    if rows is None:
        return Response(status_code=304, headers={"ETag": tag})
    response.headers["ETag"] = tag
    return rows


@app.post("/events", status_code=204)
def ingest(data: EventBatch):
    if not database.store_events(data.hostname, data.events):
        raise HTTPException(status_code=404, detail="Register this endpoint first")


@app.delete("/events")
def clear_events(request: Request):
    global instance
    # The dashboard connects to our bound IP. Uvicorn ignores proxy headers.
    if request.client.host != host:
        raise HTTPException(status_code=403, detail="Only the server host can clear events")
    database.clear_events()
    instance = secrets.token_hex(8)
    return database.overview()


@app.get("/endpoints/{hostname}/events")
def recent_events(hostname: str, limit: int = Query(default=50, ge=1, le=200)):
    return database.recent_events(hostname, limit)


@app.get("/alerts")
def alerts(
    hostname: str | None = Query(default=None, min_length=1, max_length=255),
    category: Literal["LSASS", "SAM", "NTLM"] | None = None,
    severity: Severity | None = None,
    rule: str | None = Query(default=None, max_length=64),
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0, le=2**63 - 1),
):
    if since and until and since > until:
        raise HTTPException(status_code=422, detail="since must be earlier than or equal to until")
    return database.list_alerts(hostname, severity, rule, since, until, limit, offset, category)


@app.get("/alerts/{alert_id}")
def alert_details(alert_id: int):
    if not 1 <= alert_id <= 2**63 - 1:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert = database.alert_details(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


def run():
    # Bind before touching the database. Windows must reject other listeners,
    # even if two launchers check an available address at the same time.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        listener.bind((host, port))
        database.initialize()
        options = {"log_config": None} if MANAGED else {}
        server = uvicorn.Server(uvicorn.Config(app, host=host, port=port, proxy_headers=False,
            access_log=False, ws="none", timeout_graceful_shutdown=6, **options))
        if MANAGED:
            # Only this launcher's private pipe can request shutdown. EOF also
            # covers unexpected launcher exit. There is no network stop API.
            def watch_parent():
                try:
                    sys.stdin.buffer.read(1)
                finally:
                    server.should_exit = True

            threading.Thread(target=watch_parent, daemon=True).start()
        server.run(sockets=[listener])


if __name__ == "__main__":
    run()
