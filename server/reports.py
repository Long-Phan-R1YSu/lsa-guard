"""On-demand exports from the authenticated server, independent of dashboard row limits."""

import csv
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from html import escape
from io import TextIOWrapper
from pathlib import Path
from tempfile import SpooledTemporaryFile

from fastapi.responses import StreamingResponse

import database


def export(kind, start, end, hostname, category):
    params = {"start": start.isoformat(), "stop": (end + timedelta(days=1)).isoformat(),
              "host": hostname, "category": category}
    output = SpooledTemporaryFile(max_size=1024 * 1024)
    try:
        with database.connect() as db:
            db.row_factory = sqlite3.Row
            db.execute("BEGIN")
            if kind == "summary.pdf":
                write_pdf(output, db, params, end)
                media = "application/pdf"
            else:
                write_csv(output, db, params, kind)
                media = "text/csv"
        output.seek(0)
    except Exception:
        output.close()
        raise

    def chunks():
        with output:
            while block := output.read(65536):
                yield block

    return StreamingResponse(chunks(), media_type=media, headers={
        "Content-Disposition": f'attachment; filename="lsa-guard-{kind}"', "Cache-Control": "no-store"})


ALERT_FILTER = """
    timestamp >= :start AND timestamp < :stop AND (:host IS NULL OR hostname = :host)
    AND (:category IS NULL OR category = :category)
"""
EVENT_FILTER = """
    e.timestamp >= :start AND e.timestamp < :stop AND (:host IS NULL OR e.hostname = :host)
    AND (:category IS NULL OR EXISTS (
        SELECT 1 FROM alert_events x JOIN alerts a ON a.id = x.alert_id
        WHERE x.timestamp = e.timestamp AND x.channel = e.channel AND x.record_id = e.record_id
          AND a.hostname = e.hostname AND a.category = :category
    ))
"""
ALERT_COLUMNS = """id, timestamp, last_seen, hostname, category, severity, rule, reason,
                   mitre_id, source_process, source_user, source_pid, source_guid, target_process, granted_access"""


def csv_cell(value):
    if value is None or value == "":
        return "Unknown"
    if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
        return "'" + value
    return value


def write_csv(output, db, params, kind):
    query = (f"SELECT e.* FROM events e WHERE {EVENT_FILTER} ORDER BY e.timestamp DESC"
             if kind == "events.csv" else
             f"SELECT {ALERT_COLUMNS} FROM alerts WHERE {ALERT_FILTER} ORDER BY timestamp DESC, id DESC")
    rows = db.execute(query, params)
    text = TextIOWrapper(output, encoding="utf-8-sig", newline="")
    try:
        writer = csv.writer(text)
        writer.writerow([column[0] for column in rows.description])
        writer.writerows([csv_cell(v) for v in row] for row in rows)
    finally:
        text.detach()


def metric(value, unit="", digits=0):
    return "Unknown" if value is None else f"{value:,.{digits}f}{unit}"


def write_pdf(output, db, params, end):
    # Import the document renderer only when a PDF is requested.
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.pdfgen.canvas import Canvas
    from reportlab.platypus import Paragraph

    regular, bold = "Helvetica", "Helvetica-Bold"
    fonts = Path("C:/Windows/Fonts")
    if all((fonts / f).exists() for f in ("segoeui.ttf", "seguisb.ttf")):
        regular, bold = "GuardText", "GuardBold"
        for name, filename in ((regular, "segoeui.ttf"), (bold, "seguisb.ttf")):
            if name not in pdfmetrics.getRegisteredFontNames():
                pdfmetrics.registerFont(TTFont(name, str(fonts / filename)))
    pdf = Canvas(output, pagesize=A4, pageCompression=1)
    pdf.setTitle("LSA Guard | Security report")
    width, height = A4
    left, right = 42, width - 42
    ink, blue, muted = "#16263C", "#255AA8", "#485D76"
    now = datetime.now(timezone.utc)
    y = 0

    def page():
        nonlocal y
        if y:
            pdf.showPage()
        pdf.setFillColor(blue)
        pdf.setFont(bold, 12)
        pdf.drawString(left, height - 40, "LSA GUARD")
        pdf.setFillColor(muted)
        pdf.setFont(regular, 9)
        pdf.drawRightString(right, height - 40, f"{params['start']}  to  {end}   /   UTC")
        pdf.setStrokeColor("#CBD7E6")
        pdf.line(left, height - 51, right, height - 51)
        pdf.line(left, 42, right, 42)
        pdf.drawString(left, 25, f"Generated {now:%Y-%m-%d %H:%M UTC}")
        pdf.drawRightString(right, 25, f"Page {pdf.getPageNumber()}")
        y = height - 66

    def line(value, size=10, color=ink, strong=False, gap=5, keep=0):
        nonlocal y
        style = ParagraphStyle("line", fontName=bold if strong else regular, fontSize=size,
                               leading=size * 1.4, textColor=color, splitLongWords=True)
        para = Paragraph(escape(str(value)), style)
        _, h = para.wrap(right - left, height)
        if y - h - keep < 51:
            page()
        y -= h
        para.drawOn(pdf, left, y)
        y -= gap

    page()
    line("Security report", 24, ink, True)
    line(f"{params['host'] or 'All endpoints'}   /   {params['category'] or 'All detection categories'}", 11, blue, True, 14)
    stats = db.execute(f"""
        SELECT category, count(*) AS total, sum(severity='High') AS high,
               sum(severity='Medium') AS medium, sum(severity='Low') AS low
        FROM alerts WHERE {ALERT_FILTER} GROUP BY category ORDER BY category
    """, params).fetchall()
    count = db.execute(f"SELECT count(*) FROM events e WHERE {EVENT_FILTER}", params).fetchone()[0]
    line(f"{sum(s['total'] for s in stats):,} detections     /     {count:,} matching events", 15, ink, True)
    for s in stats:
        line(f"{s['category']}     {s['high']} high     {s['medium']} medium     {s['low']} low", 11)
    line("Dates apply to event time, detection first seen and metric receipt. Category limits events to linked evidence. Endpoint and protection information are the latest available.", 9, muted, gap=12)
    line("Endpoints and performance", 15, blue, True, keep=60)
    line("CPU and RAM are sample averages and peaks. Queue is the sampled peak. Delivery is the event-weighted mean from enqueue to acknowledgment, including retries.", 9, muted, gap=9)
    endpoints = db.execute("""
        SELECT e.*, a.assessed_at, a.checks, a.received_at
        FROM endpoints e LEFT JOIN assessments a ON e.hostname = a.hostname
        WHERE :host IS NULL OR e.hostname = :host ORDER BY e.hostname
    """, params)
    for e in endpoints:
        status = "Online" if int(now.timestamp()) - e["last_seen"] < database.OFFLINE_AFTER else "Offline"
        line(f"{e['hostname']}    /    {status}    /    {e['ip'] or 'Unknown'}", 12, ink, True, keep=105)
        seen = datetime.fromtimestamp(e["last_seen"], timezone.utc)
        line(f"{e['os']}    /    Last heartbeat {seen:%Y-%m-%d %H:%M:%S} UTC", 9, muted)
        if e["checks"]:
            checks = json.loads(e["checks"])
            stale = " (stale)" if now.timestamp() - e["received_at"] > 150 else ""
            line(f"Protection assessed {e['assessed_at'][:19].replace('T', ' ')} UTC{stale}", strong=True)
            for title, config, active in (("LSA", "lsa_configuration", "lsa_protection"),
                                          ("Credential Guard", "credential_guard_configuration", "credential_guard")):
                line(f"{title}    /    Configuration {checks[config]['state']}    /    Runtime {checks[active]['state']}")
            signing = {"configured": "Required", "disabled": "Optional", "unknown": "Unknown"}
            line(f"SMB client {signing[checks['smb_client_signing']['state']]}    /    "
                 f"SMB server {signing[checks['smb_server_signing']['state']]}    /    Sysmon {checks['sysmon']['state']}")
        else:
            line("Protection status    /    Unknown")
        m = db.execute("""
            SELECT count(*), avg(cpu_percent), max(cpu_percent), avg(ram_bytes)/1048576.0,
                   max(ram_bytes)/1048576.0, max(queue_size), sum(dropped_interval),
                   sum(delivery_ms * delivered_events) /
                   nullif(sum(CASE WHEN delivery_ms IS NOT NULL THEN delivered_events END), 0)
            FROM agent_metrics WHERE hostname = :endpoint AND sampled_at >= :start AND sampled_at < :stop
        """, params | {"endpoint": e["hostname"]}).fetchone()
        line(f"Agent performance    /    {m[0]:,} samples", strong=True, keep=38)
        line(f"CPU {metric(m[1], '%', 2)} avg, {metric(m[2], '%', 2)} peak    /    "
             f"RAM {metric(m[3], ' MiB', 1)} avg, {metric(m[4], ' MiB', 1)} peak")
        line(f"Queue {metric(m[5])} peak    /    Dropped {metric(m[6])}    /    Delivery {metric(m[7], ' ms', 1)}", gap=13)

    line("Detections and supporting evidence", 15, blue, True, keep=55)
    if not stats:
        line("No detections matched these filters.")
    for a in db.execute(f"SELECT {ALERT_COLUMNS} FROM alerts WHERE {ALERT_FILTER} ORDER BY timestamp DESC, id DESC", params):
        tone = {"High": "#B52B45", "Medium": "#915400", "Low": blue}[a["severity"]]
        line(f"#{a['id']}   {a['category']}   /   {a['severity']}   /   {a['hostname']}", 12, tone, True, keep=80)
        line(f"{a['timestamp'][:19].replace('T',' ')} UTC    /    {a['rule']}    /    ATT&CK {a['mitre_id'] or 'Unmapped'}", 9, muted)
        line(a["reason"], strong=True, keep=32)
        line(f"Source {a['source_process']}    /    Target {a['target_process']}", keep=15)
        for r in db.execute("""
            SELECT e.* FROM alert_events x JOIN events e ON e.hostname = ? AND e.channel = x.channel
                AND e.timestamp = x.timestamp AND e.record_id = x.record_id
            WHERE x.alert_id = ? ORDER BY x.timestamp, x.record_id
        """, (a["hostname"], a["id"])):
            channel = "Sysmon" if r["channel"] == "Microsoft-Windows-Sysmon/Operational" else r["channel"]
            line(f"#{a['id']}   /   {channel} {r['event_id']}   /   Record {r['record_id']}   /   {r['timestamp'][:19].replace('T',' ')} UTC", 9, blue, True, 2, 22)
            fields = json.loads(r["fields"])
            for key, value in fields.items():
                line(f"{key}    {value}", 9, muted, gap=1)
            y -= 7
    pdf.save()
