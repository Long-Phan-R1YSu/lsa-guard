"""Host-local hive and NTLM correlations over bounded event-time windows."""

import json
import ntpath
from datetime import datetime, timedelta
from ipaddress import ip_address

from detection import RULES, Record, path


def nearby(db, host, row, ids, before, after):
    moment = datetime.fromisoformat(row.timestamp)
    try:
        bounds = [(moment + timedelta(seconds=n)).isoformat(timespec="microseconds")
                  for n in (-before, after)]
    except OverflowError:
        return
    records = db.execute(f"""
        SELECT timestamp, record_id, event_id, fields, channel FROM events
        WHERE hostname = ? AND event_id IN ({','.join('?' for _ in ids)})
          AND timestamp BETWEEN ? AND ? ORDER BY timestamp DESC, record_id DESC LIMIT 256
    """, (host, *ids, *bounds))
    for stamp, number, event_id, fields, channel in records:
        if (channel, stamp, number) != (row.channel, row.timestamp, row.record_id):
            yield Record(stamp, number, event_id, json.loads(fields), channel)


def finding(row, category, rule, group, reason, source, user, target, evidence, mitre=None):
    config = RULES.hives if category == "SAM" else RULES.ntlm
    return {
        "key": json.dumps([category, *group]), "category": category, "timestamp": row.timestamp,
        "rule": rule, "severity": getattr(config, rule), "reason": reason, "mitre_id": mitre,
        "source_process": source, "source_user": user, "source_pid": None, "source_guid": None,
        "target_process": target, "granted_access": "", "evidence": evidence,
    }


def number(text):
    try:
        return int(text, 16 if text.lower().startswith("0x") else 10)
    except ValueError:
        return None


def image(row):
    return row.fields.get("NewProcessName" if row.event_id == 4688 else "Image", "")


def pid(row):
    return number(row.fields.get("NewProcessId" if row.event_id == 4688 else "ProcessId", ""))


def hive_activity(db, host, row):
    if ntpath.basename(image(row)).casefold() != "reg.exe":
        return
    cfg = RULES.hives
    evidence = [row]
    for other in nearby(db, host, row, (1, 4688, 11), cfg.window_seconds, cfg.window_seconds):
        if other.event_id == row.event_id or path(image(row)) != path(image(other)):
            continue
        if pid(row) and pid(other) and pid(row) != pid(other):
            continue
        if row.guid() and other.guid():
            if row.guid() != other.guid():
                continue
        elif not pid(row) or pid(row) != pid(other):
            continue
        if ((row.event_id == 11 and other.timestamp > row.timestamp)
                or (other.event_id == 11 and other.timestamp < row.timestamp)):
            continue
        evidence.append(other)

    request = next((r for r in evidence if r.fields.get("HiveName")), None)
    if request:
        hive = request.fields["HiveName"]
        rule = "sam_export" if hive == "SAM" else "other_export"
        reason = f"Registry utility requested {request.fields['HiveOperation']} on the {hive} hive"
        if any(r.event_id == 11 for r in evidence):
            reason += " and the process created a file"
    else:
        # A filename alone is weak. Require the registry utility as its writer.
        file = next((r for r in evidence if r.event_id == 11), None)
        if not file:
            return
        filename = path(file.fields.get("TargetFilename", ""))
        hive, ext = ntpath.splitext(ntpath.basename(filename))
        hive = hive.upper()
        if (hive not in {"SAM", "SYSTEM", "SECURITY"} or ext not in cfg.extensions
                or "\\system32\\config\\" in filename):
            return
        rule = "named_file"
        reason = f"Registry utility created a file named for the {hive} hive. Export unverified."
        request = file

    identity = pid(request) or request.guid() or [request.channel, request.record_id]
    bucket = int(datetime.fromisoformat(request.timestamp).timestamp()) // RULES.group_seconds
    user = next((r.fields.get("User") or r.fields.get("SubjectUserName") for r in evidence
                 if r.fields.get("User") or r.fields.get("SubjectUserName")), None)
    alert = finding(request, "SAM", rule, [identity, hive, bucket], reason, image(request), user,
                    hive, evidence, "T1003.002" if hive == "SAM" else None)
    alert["source_pid"] = str(pid(request)) if pid(request) else None
    alert["source_guid"] = next((r.guid() for r in evidence if r.guid()), None)
    if alert["severity"]:
        yield request, alert


def remote(row):
    try:
        ip = ip_address(row.fields.get("IpAddress", ""))
    except ValueError:
        return None
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if not (ip.is_loopback or ip.is_unspecified or ip.is_multicast):
        return str(ip)


def workstation(row):
    return row.fields.get("WorkstationName", row.fields.get("Workstation", "")).lstrip("\\").casefold()


def account(row):
    prefix = "Subject" if row.event_id in (5140, 5145) else "Target"
    return tuple(row.fields.get(prefix + suffix, "").casefold() for suffix in ("DomainName", "UserName"))


def usable(row):
    name = account(row)[1]
    if name in {"", "-", "anonymous logon"} or name.endswith("$"):
        return False
    if workstation(row) in RULES.ntlm.excluded_sources:
        return False
    if row.event_id == 4776:
        return workstation(row) not in ("", "-")
    if row.event_id in (4624, 4625):
        if (row.fields.get("LogonType") != "3"
                or row.fields.get("AuthenticationPackageName", "").casefold() != "ntlm"):
            return False
    if row.event_id in (5140, 5145):
        share = path(row.fields.get("ShareName", "")).rstrip("\\").rsplit("\\", 1)[-1]
        if share.upper() not in RULES.ntlm.administrative_shares:
            return False
    source = remote(row)
    return source is not None and source not in RULES.ntlm.excluded_sources


def failed(row):
    return any(number(row.fields.get(key, "")) in (0xc0000064, 0xc000006a, 0xc000006d)
               for key in ("Status", "SubStatus"))


def share_matches(login, share):
    session = number(login.fields.get("TargetLogonId", ""))
    return (session and session == number(share.fields.get("SubjectLogonId", ""))
            and account(login) == account(share) and remote(login) == remote(share))


def login_findings(db, host, login):
    cfg = RULES.ntlm
    source, user, station = remote(login), account(login), workstation(login)
    group = [login.timestamp, login.record_id]
    name = login.fields["TargetUserName"]
    if cfg.failure_then_success:
        failures = [r for r in nearby(db, host, login, (4625,), cfg.window_seconds, 0)
                    if usable(r) and failed(r) and account(r) == user and remote(r) == source
                    and (r.timestamp, r.record_id) < (login.timestamp, login.record_id)]
        if len(failures) >= cfg.failures_before_success:
            reason = f"NTLM network logon succeeded after {len(failures)} failures for the same account from {source}"
            yield login, finding(login, "NTLM", "failure_then_success", ["retry", *group], reason,
                                 source, name, host, [login, *failures])

    if not cfg.possible_relay or station in ("", "-"):
        return
    window = cfg.relay_window_seconds
    prior = next((r for r in nearby(db, host, login, (4624,), window, 0)
                  if usable(r) and account(r) == user and workstation(r) == station
                  and remote(r) != source and (r.timestamp, r.record_id) < (login.timestamp, login.record_id)), None)
    if prior is None:
        return
    share = next((r for r in nearby(db, host, login, (5140, 5145), 0, window)
                  if usable(r) and share_matches(login, r)
                  and (r.timestamp, r.record_id) > (login.timestamp, login.record_id)), None)
    if share:
        reason = (f"Possible NTLM relay indicator. Same account and workstation reported from "
                  f"{remote(prior)} and {source}, followed by an administrative share event. Relay unverified.")
        yield login, finding(login, "NTLM", "possible_relay", ["relay", *group], reason,
                             source, name, host, [prior, login, share], "T1557.001")


def findings(db, host, row):
    if row.event_id in (1, 4688, 11):
        yield from hive_activity(db, host, row)
        return
    if row.event_id not in (4624, 4625, 4776, 5140, 5145) or not usable(row):
        return
    cfg = RULES.ntlm
    if row.event_id == 4776:
        if not cfg.multi_account_failures or not failed(row):
            return
        station = workstation(row)
        users = {account(row)[1]: row}
        for other in nearby(db, host, row, (4776,), cfg.window_seconds, 0):
            if usable(other) and failed(other) and workstation(other) == station:
                users.setdefault(account(other)[1], other)
        if len(users) >= cfg.distinct_failed_accounts:
            bucket = int(datetime.fromisoformat(row.timestamp).timestamp()) // cfg.window_seconds
            reason = f"NTLM validation failures for {len(users)} distinct accounts from {station}"
            yield row, finding(row, "NTLM", "multi_account_failures", ["burst", station, bucket],
                               reason, station, None, host, list(users.values()))
        return

    # Revisit the successful logon when another part of the sequence arrives late.
    if row.event_id == 4624:
        yield from login_findings(db, host, row)
    if row.event_id == 4625:
        if not failed(row) or not cfg.failure_then_success:
            return
        before, after = 0, cfg.window_seconds
    elif not cfg.possible_relay:
        return
    elif row.event_id == 4624:
        before, after = 0, cfg.relay_window_seconds
    else:
        before, after = cfg.relay_window_seconds, 0
    for login in nearby(db, host, row, (4624,), before, after):
        if not usable(login) or account(row) != account(login):
            continue
        if row.event_id in (5140, 5145) and not share_matches(login, row):
            continue
        if row.event_id == 4624 and (workstation(row) != workstation(login) or remote(row) == remote(login)):
            continue
        if row.event_id == 4625 and remote(row) != remote(login):
            continue
        yield from login_findings(db, host, login)
