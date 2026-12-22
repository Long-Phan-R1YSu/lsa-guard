import json
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import detection

DB_PATH = Path(__file__).with_name("lsa-guard.sqlite3")
OFFLINE_AFTER = 90


def connect():
    # Autocommit single statements. Event batches use an explicit transaction.
    return closing(sqlite3.connect(DB_PATH, isolation_level=None))


def initialize():
    with connect() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS endpoints (
                hostname TEXT PRIMARY KEY COLLATE NOCASE,
                os TEXT NOT NULL,
                last_seen INTEGER NOT NULL
            )
        """)
        if "ip" not in {row[1] for row in db.execute("PRAGMA table_info(endpoints)")}:
            db.execute("ALTER TABLE endpoints ADD COLUMN ip TEXT")
        db.execute("""
            CREATE TABLE IF NOT EXISTS events (
                hostname TEXT NOT NULL COLLATE NOCASE,
                timestamp TEXT NOT NULL,
                channel TEXT NOT NULL,
                record_id INTEGER NOT NULL,
                event_id INTEGER NOT NULL,
                provider TEXT NOT NULL,
                fields TEXT NOT NULL,
                PRIMARY KEY (hostname, timestamp, channel, record_id)
            ) WITHOUT ROWID
        """)
        db.execute(f"""
            CREATE INDEX IF NOT EXISTS sysmon_identity
            ON events(hostname, {detection.GUID_SQL}, event_id, timestamp, record_id)
            WHERE channel = '{detection.SYSMON}'
        """)
        db.executescript("""
            CREATE TABLE IF NOT EXISTS assessments (
                hostname TEXT PRIMARY KEY COLLATE NOCASE REFERENCES endpoints(hostname),
                assessed_at TEXT NOT NULL,
                received_at INTEGER NOT NULL,
                checks TEXT NOT NULL
            ) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS recent_events ON events(timestamp DESC, hostname, channel, record_id DESC);
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY,
                hostname TEXT NOT NULL COLLATE NOCASE,
                group_key TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                source_process TEXT NOT NULL,
                source_user TEXT,
                source_guid TEXT,
                source_pid TEXT,
                target_process TEXT NOT NULL,
                granted_access TEXT NOT NULL,
                rule TEXT NOT NULL,
                severity TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High')),
                reason TEXT NOT NULL,
                mitre_id TEXT,
                UNIQUE (hostname, group_key)
            );
            CREATE INDEX IF NOT EXISTS recent_alerts ON alerts(last_seen DESC, id DESC);
            CREATE INDEX IF NOT EXISTS host_alerts ON alerts(hostname, last_seen DESC, id DESC);
            CREATE TABLE IF NOT EXISTS alert_events (
                alert_id INTEGER NOT NULL REFERENCES alerts(id),
                timestamp TEXT NOT NULL,
                record_id INTEGER NOT NULL,
                PRIMARY KEY (alert_id, timestamp, record_id)
            ) WITHOUT ROWID;
        """)


def register(hostname: str, os_info: str, ip=None):
    with connect() as db:
        db.execute("""
            INSERT INTO endpoints (hostname, os, last_seen, ip) VALUES (?, ?, ?, ?)
            ON CONFLICT(hostname) DO UPDATE SET
                os = excluded.os, last_seen = excluded.last_seen, ip = excluded.ip
        """, (hostname, os_info, int(time.time()), ip))


def heartbeat(hostname: str, ip=None) -> bool:
    with connect() as db:
        result = db.execute(
            "UPDATE endpoints SET last_seen = ?, ip = ? WHERE hostname = ?",
            (int(time.time()), ip, hostname),
        )
        return result.rowcount == 1


def endpoints():
    now = int(time.time())
    with connect() as db:
        rows = db.execute("SELECT hostname, ip, os, last_seen FROM endpoints ORDER BY hostname")
        return [
            {
                "hostname": hostname,
                "ip": ip,
                "os": os_info,
                "last_seen": datetime.fromtimestamp(last_seen, timezone.utc),
                "status": "online" if now - last_seen < OFFLINE_AFTER else "offline",
            }
            for hostname, ip, os_info, last_seen in rows
        ]


def store_assessment(hostname, assessed_at, checks):
    stamp = assessed_at.astimezone(timezone.utc).isoformat(timespec="microseconds")
    with connect() as db:
        endpoint = db.execute("SELECT hostname FROM endpoints WHERE hostname = ?", (hostname,)).fetchone()
        if not endpoint:
            return False
        db.execute("""
            INSERT INTO assessments (hostname, assessed_at, received_at, checks) VALUES (?, ?, ?, ?)
            ON CONFLICT(hostname) DO UPDATE SET assessed_at = excluded.assessed_at,
                received_at = excluded.received_at, checks = excluded.checks
            WHERE excluded.assessed_at > assessments.assessed_at
        """, (endpoint[0], stamp, int(time.time()), checks))
        return True


def assessments(hostname=None):
    now = int(time.time())
    with connect() as db:
        rows = db.execute("""
            SELECT e.hostname, e.last_seen, a.assessed_at, a.received_at, a.checks
            FROM endpoints e LEFT JOIN assessments a ON e.hostname = a.hostname
            WHERE ? IS NULL OR e.hostname = ? ORDER BY e.hostname
        """, (hostname, hostname))
        return [
            {
                "hostname": name,
                "status": "online" if now - seen < OFFLINE_AFTER else "offline",
                "assessed_at": assessed,
                "received_at": datetime.fromtimestamp(received, timezone.utc) if received else None,
                "stale": received is not None and now - received > 150,
                "checks": json.loads(checks) if checks else None,
            }
            for name, seen, assessed, received, checks in rows
        ]


def latest(db, limit):
    rows = db.execute("""
        SELECT * FROM events ORDER BY timestamp DESC, hostname, channel, record_id DESC LIMIT ?
    """, (limit,))
    return [dict(row) | {"fields": json.loads(row["fields"])} for row in rows]


def overview():
    now = datetime.now(timezone.utc)
    start = now.replace(second=0, microsecond=0) - timedelta(minutes=29)
    with connect() as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        total, online = db.execute("""
            SELECT count(*), count(*) FILTER (WHERE last_seen > ?) FROM endpoints
        """, (int(now.timestamp()) - OFFLINE_AFTER,)).fetchone()
        alerts = dict(db.execute("SELECT severity, count(*) FROM alerts GROUP BY severity"))
        minutes = dict(db.execute("""
            SELECT substr(timestamp, 1, 16), count(*) FROM events
            WHERE timestamp BETWEEN ? AND ? GROUP BY 1
        """, (start.isoformat(timespec="microseconds"), now.isoformat(timespec="microseconds"))))
        return {
            "endpoints": total, "online": online,
            "events": db.execute("SELECT count(*) FROM events").fetchone()[0],
            "alerts": sum(alerts.values()), "high": alerts.get("High", 0),
            "start": start,
            "volume": [minutes.get((start + timedelta(minutes=i)).isoformat()[:16], 0)
                       for i in range(30)],
            "recent": latest(db, 12),
        }


def event_feed(limit, previous, instance):
    with connect() as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        # Events are append-only. Skip JSON decoding and transfer on idle polls.
        count = db.execute("SELECT count(*) FROM events").fetchone()[0]
        tag = f'"{instance}-{limit}-{count}"'
        return tag, None if previous == tag else latest(db, limit)


def store_events(hostname: str, events) -> bool:
    with connect() as db:
        endpoint = db.execute("SELECT hostname FROM endpoints WHERE hostname = ?", (hostname,)).fetchone()
        if endpoint is None:
            return False
        # Commit the batch and its detections together. Retries skip existing records.
        db.execute("BEGIN")
        hostname = endpoint[0]
        for event in events:
            timestamp = event.timestamp.astimezone(timezone.utc).isoformat(timespec="microseconds")
            inserted = db.execute("""
                INSERT INTO events (hostname, timestamp, channel, record_id, event_id, provider, fields)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT DO NOTHING
            """, (hostname, timestamp, event.channel, event.record_id, event.event_id, event.provider,
                  json.dumps(event.fields, separators=(",", ":"), ensure_ascii=False)))
            if inserted.rowcount and event.channel == detection.SYSMON:
                record = detection.Record(timestamp, event.record_id, event.event_id, event.fields)
                for access, finding in detection.findings(db, hostname, record):
                    save_alert(db, hostname, access, finding)
        db.commit()
        return True


def recent_events(hostname: str, limit: int):
    with connect() as db:
        db.row_factory = sqlite3.Row
        rows = db.execute("""
            SELECT * FROM events WHERE hostname = ?
            ORDER BY timestamp DESC, channel DESC, record_id DESC LIMIT ?
        """, (hostname, limit))
        return [dict(row) | {"fields": json.loads(row["fields"])} for row in rows]


def save_alert(db, hostname, access, finding):
    key = detection.group_key(access)
    existing = db.execute(
        "SELECT id, severity, rule FROM alerts WHERE hostname = ? AND group_key = ?",
        (hostname, key),
    ).fetchone()
    if existing is None:
        alert_id = db.execute("""
            INSERT INTO alerts (hostname, group_key, timestamp, last_seen, source_process,
                source_user, source_guid, source_pid, target_process, granted_access,
                rule, severity, reason, mitre_id)
            VALUES (:hostname, :key, :timestamp, :timestamp, :source_process, :source_user,
                :source_guid, :source_pid, :target_process, :granted_access,
                :rule, :severity, :reason, :mitre_id)
        """, finding | {"hostname": hostname, "key": key}).lastrowid
    else:
        alert_id, severity, rule = existing
        db.execute("""
            UPDATE alerts SET timestamp = min(timestamp, ?), last_seen = max(last_seen, ?)
            WHERE id = ?
        """, (access.timestamp, access.timestamp, alert_id))
        # Late evidence may strengthen an alert. A later routine hit must not downgrade it.
        ranks = {"Low": 1, "Medium": 2, "High": 3}
        if (ranks[finding["severity"]], finding["rule"] == "read_then_file") >= (
            ranks[severity], rule == "read_then_file"
        ):
            db.execute("""
                UPDATE alerts SET rule = :rule, severity = :severity, reason = :reason,
                    source_process = :source_process, source_user = :source_user, source_pid = :source_pid
                WHERE id = :id
            """, finding | {"id": alert_id})
    # All evidence belongs to this alert's hostname and the Sysmon channel.
    db.executemany("""
        INSERT OR IGNORE INTO alert_events (alert_id, timestamp, record_id) VALUES (?, ?, ?)
    """, [(alert_id, r.timestamp, r.record_id) for r in finding["evidence"]])


def list_alerts(hostname, severity, rule, since, until, limit, offset):
    clauses, values = [], []
    for column, value in (("hostname", hostname), ("severity", severity), ("rule", rule)):
        if value is not None:
            clauses.append(f"{column} = ?")
            values.append(value)
    if since is not None:
        clauses.append("last_seen >= ?")
        values.append(since.astimezone(timezone.utc).isoformat(timespec="microseconds"))
    if until is not None:
        clauses.append("timestamp <= ?")
        values.append(until.astimezone(timezone.utc).isoformat(timespec="microseconds"))
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    with connect() as db:
        db.row_factory = sqlite3.Row
        rows = db.execute(f"""
            SELECT * FROM alerts {where} ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?
        """, [*values, limit, offset])
        return [{k: row[k] for k in row.keys() if k != "group_key"} for row in rows]


def alert_details(alert_id):
    with connect() as db:
        db.row_factory = sqlite3.Row
        row = db.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
        if row is None:
            return None
        alert = dict(row)
        del alert["group_key"]
        records = db.execute("""
            SELECT e.* FROM alert_events a JOIN events e
              ON e.timestamp = a.timestamp AND e.record_id = a.record_id
            WHERE a.alert_id = ? AND e.hostname = ? AND e.channel = ?
            ORDER BY a.timestamp, a.record_id
        """, (alert_id, alert["hostname"], detection.SYSMON))
        alert["evidence"] = [dict(r) | {"fields": json.loads(r["fields"])} for r in records]
        return alert
