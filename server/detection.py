"""Server-side rules for Sysmon process access to LSASS."""

import json
import ntpath
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator

SYSMON = "Microsoft-Windows-Sysmon/Operational"
Severity = Literal["Low", "Medium", "High"]
VM_READ = 0x0010
MODIFY = 0x0002 | 0x0008 | 0x0020  # Create thread, VM operation, VM write
DUP_HANDLE = 0x0040


def access_mask(value: str) -> int:
    value = value.strip().lower()
    if not re.fullmatch(r"0x[0-9a-f]{1,8}|[0-9]{1,10}", value):
        return 0
    number = int(value, 16 if value.startswith("0x") else 10)
    return number if number <= 0xFFFFFFFF else 0


def path(value: str) -> str:
    return value.replace("/", "\\").casefold()


class AllowEntry(BaseModel, extra="forbid"):
    hostname: str | None = None
    image: str
    user: str = Field(min_length=1)
    target: str
    access: list[str] = Field(min_length=1)

    @field_validator("image", "target")
    @classmethod
    def full_path(cls, value):
        if not ntpath.isabs(value) or not ntpath.splitdrive(value)[0]:
            raise ValueError("Allowlist entries need full Windows paths")
        return path(value)

    @field_validator("access")
    @classmethod
    def valid_masks(cls, values):
        if not all(access_mask(value) for value in values):
            raise ValueError("Invalid allowlist access mask")
        return values

    def matches(self, hostname, fields, mask):
        return (
            (self.hostname is None or self.hostname.casefold() == hostname.casefold())
            and self.image == path(fields.get("SourceImage", ""))
            and self.target == path(fields["TargetImage"])
            and self.user.casefold() == fields.get("SourceUser", "").casefold()
            and any(mask == access_mask(value) for value in self.access)
        )


class Severities(BaseModel, extra="forbid"):
    read_then_file: Severity | None
    read_and_modify: Severity | None
    read_unusual_source: Severity | None
    memory_read: Severity | None
    process_modification: Severity | None
    handle_duplication: Severity | None


class HiveRules(BaseModel, extra="forbid"):
    window_seconds: int = Field(ge=1, le=120)
    sam_export: Severity | None
    other_export: Severity | None
    named_file: Severity | None
    extensions: list[str]


class NTLMRules(BaseModel, extra="forbid"):
    window_seconds: int = Field(ge=5, le=600)
    failures_before_success: int = Field(ge=3, le=100)
    distinct_failed_accounts: int = Field(ge=3, le=100)
    relay_window_seconds: int = Field(ge=1, le=120)
    administrative_shares: list[str]
    failure_then_success: Severity | None
    multi_account_failures: Severity | None
    possible_relay: Severity | None
    excluded_sources: list[str]

    @field_validator("excluded_sources")
    @classmethod
    def normalize_sources(cls, values):
        return [value.strip().casefold() for value in values]

    @field_validator("administrative_shares")
    @classmethod
    def normalize_shares(cls, values):
        return [value.strip().upper() for value in values]


class Rules(BaseModel, extra="forbid"):
    hives: HiveRules
    ntlm: NTLMRules
    correlation_seconds: int = Field(ge=1, le=3600)
    group_seconds: int = Field(ge=1, le=3600)
    file_extensions: list[str]
    unusual_paths: list[str]
    severity: Severities
    allowlist: list[AllowEntry]


RULES = Rules.model_validate_json(Path(__file__).with_name("rules.json").read_bytes())


@dataclass
class Record:
    timestamp: str
    record_id: int
    event_id: int
    fields: dict[str, str]
    channel: str = SYSMON

    def guid(self):
        key = "SourceProcessGUID" if self.event_id == 10 else "ProcessGuid"
        value = self.fields.get(key, "").strip("{}").lower()
        if re.fullmatch(r"[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}", value) and value.strip("0-"):
            return value
        return None


# Use the same expression in the partial index and the bounded context lookup.
GUID_SQL = """lower(trim(json_extract(fields, CASE WHEN event_id = 10
              THEN '$.SourceProcessGUID' ELSE '$.ProcessGuid' END), '{}'))"""


def related(db, hostname, record, event_id):
    guid = record.guid()
    if not guid:
        return
    # Creation precedes access, which precedes file creation. Use Windows event
    # time and record number, independent of network delivery order.
    later = event_id > record.event_id  # 1 -> 10 -> 11
    moment = datetime.fromisoformat(record.timestamp)
    window = timedelta(seconds=RULES.correlation_seconds)
    try:
        start, end = (moment, moment + window) if later else (moment - window, moment)
    except OverflowError:
        return
    order = "ASC" if later else "DESC"
    rows = db.execute(f"""
        SELECT timestamp, record_id, fields FROM events
        WHERE channel = '{SYSMON}' AND hostname = ? AND {GUID_SQL} = ?
          AND event_id = ? AND timestamp BETWEEN ? AND ?
        ORDER BY timestamp {order}, record_id {order}
    """, (hostname, guid, event_id, start.isoformat(timespec="microseconds"),
          end.isoformat(timespec="microseconds")))
    for timestamp, record_id, fields in rows:
        if timestamp == record.timestamp and (record_id > record.record_id) != later:
            continue
        other = Record(timestamp, record_id, event_id, json.loads(fields))
        access, context = (record, other) if record.event_id == 10 else (other, record)
        if same_identity(access.fields, context.fields):
            yield other


def same_identity(access, context):
    for source, process in (("SourceProcessId", "ProcessId"), ("SourceImage", "Image"),
                            ("SourceUser", "User")):
        if access.get(source) and context.get(process) and path(access[source]) != path(context[process]):
            return False
    return True


def relevant_file(record):
    name = path(record.fields.get("TargetFilename", ""))
    return any(ext and name.endswith(ext.casefold()) for ext in RULES.file_extensions)


def evaluate(db, hostname, access):
    fields = access.fields
    target = fields.get("TargetImage", "")
    mask = access_mask(fields.get("GrantedAccess", ""))
    if ntpath.basename(target).casefold() != "lsass.exe" or not mask & (VM_READ | MODIFY | DUP_HANDLE):
        return None

    source = fields.get("SourceImage", "")
    if (access.guid() and access.guid() == fields.get("TargetProcessGUID", "").strip("{}").lower()
            and path(source) == path(target)):
        return None

    creation = next(related(db, hostname, access, 1), None)
    file = None
    if mask & VM_READ:
        file = next((r for r in related(db, hostname, access, 11) if relevant_file(r)), None)
    if not file and any(entry.matches(hostname, fields, mask) for entry in RULES.allowlist):
        return None

    context = creation.fields if creation else {}
    source = source or context.get("Image", "")
    parent = context.get("ParentImage", "")
    if file:
        rule = "read_then_file"
        reason = "LSASS read rights followed by creation of a dump-like file by the same process"
    elif mask & VM_READ and mask & MODIFY:
        rule = "read_and_modify"
        reason = "Combined memory read and process modification rights on LSASS"
    elif mask & VM_READ:
        unusual = any(part and path(part) in path(image)
                      for part in RULES.unusual_paths for image in (source, parent))
        rule = "read_unusual_source" if unusual else "memory_read"
        reason = "Memory read rights on LSASS"
        if unusual:
            reason += " with a source or parent in an unusual directory"
    elif mask & MODIFY:
        rule = "process_modification"
        reason = "Process modification rights on LSASS"
    else:
        rule = "handle_duplication"
        reason = "Handle duplication rights on LSASS"

    severity = getattr(RULES.severity, rule)
    if not severity:
        return None
    return {
        "timestamp": access.timestamp,
        "source_process": source or "Unknown",
        "source_user": fields.get("SourceUser") or context.get("User"),
        "source_guid": access.guid(),
        "source_pid": fields.get("SourceProcessId") or context.get("ProcessId"),
        "target_process": target,
        "granted_access": hex(mask),
        "rule": rule,
        "severity": severity,
        "reason": f"{reason} (GrantedAccess {mask:#x})",
        "mitre_id": "T1003.001" if mask & VM_READ else None,
        "evidence": [r for r in (creation, access, file) if r],
    }


def findings(db, hostname, record):
    if record.event_id == 11 and not relevant_file(record):
        return
    # Revisit matching access records if creation/file evidence arrives late.
    accesses = (record,) if record.event_id == 10 else related(db, hostname, record, 10)
    for access in accesses:
        finding = evaluate(db, hostname, access)
        if finding:
            yield access, finding


def group_key(access):
    # With no stable process identity, only deduplicate the original record.
    guid = access.guid()
    if not guid:
        return f"{access.timestamp}/{access.record_id}"
    fields = access.fields
    bucket = int(datetime.fromisoformat(access.timestamp).timestamp()) // RULES.group_seconds
    return json.dumps([
        bucket, guid, path(fields.get("SourceImage", "")), fields.get("SourceProcessId"),
        fields.get("SourceUser", "").casefold(), path(fields["TargetImage"]),
        fields.get("TargetProcessGUID", "").strip("{}").lower(), fields.get("TargetProcessId"),
        access_mask(fields["GrantedAccess"]),
    ], separators=(",", ":"))
