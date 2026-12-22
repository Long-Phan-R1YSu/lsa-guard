import ntpath
from datetime import datetime
from html import escape

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QBoxLayout, QDialog, QLineEdit, QSizePolicy, QTextEdit, QToolButton, QWidget,
)

from style import C, icon, set_mark, style_evidence, ui_font
from widgets import (
    ALERTS, ENDPOINTS, EVENTS, Check, Combo, IconButton, Table, Volume, activity, button, channel, label,
    layout, line, local, measurement, panel,
)


class Overview(QWidget):
    def __init__(self, open_record, view_events):
        super().__init__()
        box = layout(self, gap=12)
        strip = panel()
        box.addWidget(strip)
        row = layout(strip, True, (17, 11, 17, 10), 18)
        self.metrics = []
        for name, glyph in (("Online endpoints", "endpoints"), ("Events", "live"),
                            ("Detections", "detections")):
            group = layout(None, gap=2)
            header = layout(None, True, gap=8)
            mark = label()
            mark.setToolTip(name)
            header.addWidget(mark)
            header.addWidget(label(name, "muted"))
            header.addStretch()
            group.addLayout(header)
            values = layout(None, True, gap=10)
            value, detail = label("—", "metric"), label("", "small")
            detail.setMinimumWidth(0)
            detail.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
            values.addWidget(value)
            values.addWidget(detail, 1, Qt.AlignmentFlag.AlignBottom)
            detail.setContentsMargins(0, 0, 0, 5)
            group.addLayout(values)
            row.addLayout(group, 1)
            self.metrics.append((mark, glyph, value, detail))

        graph = panel()
        graph.setMaximumHeight(240)
        box.addWidget(graph, 2)
        content = layout(graph, margins=(18, 11, 18, 13), gap=10)
        header = layout(None, True, gap=8)
        header.addWidget(label("Events per minute", "section"))
        self.total = label("", "small")
        header.addWidget(self.total)
        header.addStretch()
        self.clock = label()
        self.clock.setToolTip("Last 30 minutes")
        header.addWidget(self.clock)
        header.addWidget(label("Last 30 min", "small"))
        header.addSpacing(4)
        self.chart = Volume()
        self.modes = []
        for glyph, title in (("line", "Line chart"), ("bars", "Bar chart")):
            action = IconButton(glyph, title, lambda checked=False, g=glyph: self.chart.set_bars(g == "bars"))
            action.setCheckable(True)
            action.setAutoExclusive(True)
            header.addWidget(action)
            action.setChecked(glyph == "line")
            self.modes.append((action, glyph))
        content.addLayout(header)
        content.addWidget(self.chart, 1)
        self.recent = panel()
        box.addWidget(self.recent, 3)
        box.addStretch()
        content = layout(self.recent, margins=(0, 0, 0, 4), gap=0)
        header = layout(None, True, (17, 5, 10, 5), 8)
        header.addWidget(label("Recent events", "section"))
        header.addStretch()
        self.more = IconButton("arrow", "Open live events", view_events)
        header.addWidget(self.more)
        content.addLayout(header)
        self.table = Table(EVENTS, open_record)
        content.addWidget(self.table, 1)
        self.table.limit_height(self.recent, 46)
        self.last_data = None

    def refresh_icons(self):
        for mark, glyph, _, _ in self.metrics:
            set_mark(mark, glyph)
        set_mark(self.clock, "clock", "subtle", 14)

    def display(self, data):
        if data is not None and data == self.last_data:
            return
        self.chart.set_data(data)
        self.total.setText(f"{sum(data['volume']):,} total" if data else "")
        self.table.show_rows(data["recent"] if data else [], "No events yet",
                             "New Windows events will appear here.")
        values = [
            (data["online"], f"of {data['endpoints']:,}"),
            (data["events"], "all time"),
            (data["alerts"], f"{data['high']:,} high severity"),
        ] if data else [(None, "")] * 3
        for (_, _, value, detail), (v, note) in zip(self.metrics, values):
            value.setText("—" if v is None else f"{v:,}")
            detail.setText(note)
            detail.setToolTip(note)
        high = self.metrics[2][3]
        color = f"color: {C['red']}" if data and data["high"] else ""
        if high.styleSheet() != color:
            high.setStyleSheet(color)
        self.last_data = data


LIVE_FILTERS = ["All", "Security relevant", "LSASS", "SAM", "NTLM"]
HIVES = {"sam", "system", "security"}


def live_match(row, category):
    """Display context only. An event can belong to more than one view."""
    if category == "All":
        return True
    eid, fields = row["event_id"], row["fields"]
    relevant = category == "Security relevant"
    if relevant and (eid in (10, 4625, 4672) or
                     (eid == 4624 and fields.get("LogonType") in ("3", "10")) or
                     (eid in (5140, 5145) and fields.get("ShareName", "").endswith("$"))):
        return True
    if relevant or category == "NTLM":
        if eid == 4776 or (eid in (4624, 4625) and
                           "ntlm" in fields.get("AuthenticationPackageName", "").casefold()):
            return True
    if relevant or category == "LSASS":
        if eid == 12 or (eid in (1, 10, 11, 4688) and any(
                ntpath.basename(fields[key]).casefold() == "lsass.exe"
                for key in ("TargetImage", "SourceImage", "Image", "NewProcessName", "ParentImage")
                if key in fields)):
            return True
    if (relevant or category == "SAM") and fields.get("HiveName", "").casefold() in HIVES:
        return True
    if eid in (11, 5145):
        target = fields.get("TargetFilename") or fields.get("RelativeTargetName", "")
        name, ext = ntpath.splitext(ntpath.basename(target).casefold())
        if ext in (".dmp", ".mdmp", ".dump"):
            return relevant or (category == "LSASS" and name.startswith("lsass"))
        return (relevant or category == "SAM") and name in HIVES and ext in (
            "", ".hiv", ".hive", ".sav", ".save", ".bak", ".reg", ".dat", ".bin")
    return False


def group_events(rows):
    # Only create a display copy for a repeated row. Keep the source records intact.
    grouped = []
    for row in rows:
        first = grouped[-1] if grouped else None
        if (first and row["event_id"] == first["event_id"] and row["hostname"] == first["hostname"]
                and row["channel"] == first["channel"] and row["provider"] == first["provider"]
                and row["fields"] and row["fields"] == first["fields"]):
            span = datetime.fromisoformat(first["timestamp"]) - datetime.fromisoformat(row["timestamp"])
            if 0 <= span.total_seconds() <= 30:
                if "_events" not in first:
                    grouped[-1] = dict(first, _events=[first])
                grouped[-1]["_events"].append(row)
                continue
        grouped.append(row)
    return grouped


def live_activity(row):
    return (f"×{len(row['_events'])}  " if "_events" in row else "") + activity(row)


class Records(QWidget):
    def __init__(self, kind, opened, pause, clear_events):
        super().__init__()
        self.kind = kind
        self.rows = None
        self.paused = False
        columns, choices, self.empty_text = {
            "endpoints": (ENDPOINTS, ["All statuses", "Online", "Offline"],
                          ("No endpoints", "Start an agent to register an endpoint.")),
            "live": ([*EVENTS[:-1], ("Activity", 0, live_activity)], ["All channels", "Security", "Sysmon", "System"],
                     ("No events yet", "Waiting for Windows events from registered endpoints.")),
            "detections": (ALERTS, ["All severities", "High", "Medium", "Low"],
                           ("No detections", "Detections appear when a rule matches.")),
        }[kind]
        box = layout(self, gap=11)
        toolbar = layout(None, True, gap=8)
        self.search = QLineEdit()
        self.search.setClearButtonEnabled(True)
        for clear in self.search.findChildren(QToolButton):
            clear.setToolTip("Clear search")
            clear.setAccessibleName("Clear search")
        self.search.setPlaceholderText("Search")
        self.search.setToolTip({"endpoints": "Search endpoint details", "live": "Search events, IDs and fields",
                                "detections": "Search detections"}[kind])
        self.search.setAccessibleName(self.search.toolTip())
        self.search.setMinimumWidth(140)
        self.search.setMaximumWidth(340)
        self.search_icon = self.search.addAction(icon("search", "subtle", 16), QLineEdit.ActionPosition.LeadingPosition)
        self.search_icon.setToolTip(self.search.toolTip())
        toolbar.addWidget(self.search, 3)
        self.count = label("", "small")
        self.count.setToolTip("Select a row for details." if kind == "endpoints" else
                              "Showing recent records. Select a row for details.")
        toolbar.addWidget(self.count)
        toolbar.addStretch(1)
        if kind == "live":
            self.live_toolbar = layout(None, True, gap=8)
            self.live_toolbar.addLayout(toolbar)
            toolbar = layout(None, True, gap=8)
            self.live_toolbar.addLayout(toolbar)
        self.host = Combo(["All endpoints"]) if kind != "endpoints" else None
        self.category = Combo(["All categories", "LSASS", "SAM", "NTLM"]) if kind == "detections" else None
        if kind == "live":
            self.category = Combo(LIVE_FILTERS)
            self.category.setAccessibleName("Event focus")
            self.category.setToolTip("Filter by event context. Security relevant includes process access, selected "
                                     "logons, privileges, administrative shares and sensitive files.")
            self.count.setToolTip("Counts include all matching events. Open a ×N row to see each record in a 30-second group.")
        self.choice = Combo(choices)
        for control in (self.host, self.category, self.choice):
            if control is not None:
                control.setMinimumWidth(136)
                control.setMaximumWidth(170)
                control.currentIndexChanged.connect(self.filter)
                toolbar.addWidget(control)
        if kind == "live":
            self.category.setFixedWidth(158)
            self.host.setMinimumWidth(116)
            self.choice.setMinimumWidth(121)
            self.search.setMinimumWidth(90)
            self.pause_button = IconButton("pause", "Pause live events", pause)
            self.pause_button.setEnabled(False)
            toolbar.addWidget(self.pause_button)
            self.clear_button = IconButton("trash", "Clear all events and detections", clear_events)
            self.clear_button.setEnabled(False)
            toolbar.addWidget(self.clear_button)
        box.addLayout(self.live_toolbar if kind == "live" else toolbar)
        self.table = Table(columns, opened, kind, min_flex=125 if kind == "endpoints" else 154)
        self.table.limit_height(self.table)
        box.addWidget(self.table, 1)
        box.addStretch()
        self.search.textChanged.connect(self.filter)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if self.kind == "live":
            self.live_toolbar.setDirection(QBoxLayout.Direction.TopToBottom if self.width() < 800
                                           else QBoxLayout.Direction.LeftToRight)

    def refresh_icons(self):
        self.search_icon.setIcon(icon("search", "subtle", 16))
        if self.kind == "live":
            if self.paused:
                self.pause_button.set_action("play", "Resume live events")
            else:
                self.pause_button.set_action("pause", "Pause live events")

    def display(self, data):
        if self.rows == data and data is not None:
            return
        self.rows = data
        self.terms = None
        if self.kind == "live":
            self.pause_button.setEnabled(data is not None)
            self.clear_button.setEnabled(bool(data))
        if self.host is not None:
            self.host.set_endpoints(sorted({r["hostname"] for r in data or []}, key=str.casefold))
        if data is None:
            self.count.clear()
            self.table.model.replace([])
        else:
            self.filter()

    def filter(self):
        if self.rows is None:
            return
        term = self.search.text().strip().casefold()
        host = self.host.currentText() if self.host is not None and self.host.currentIndex() > 0 else ""
        category = self.category.currentText() if self.category is not None and self.category.currentIndex() > 0 else ""
        choice = self.choice.currentText().casefold() if self.choice.currentIndex() > 0 else ""
        items = self.rows
        if term:
            if self.terms is None:
                self.terms = [(str(r) + (" " + activity(r) if self.kind == "live" else "")).casefold()
                              for r in self.rows]
            items = [r for r, text in zip(items, self.terms) if term in text]
        if host:
            items = [r for r in items if r["hostname"] == host]
        if category and self.kind == "live":
            items = [r for r in items if live_match(r, category)]
        elif category:
            items = [r for r in items if r.get("category", "LSASS") == category]
        if choice:
            items = [r for r in items if (channel(r) if self.kind == "live" else
                     r.get("severity", r.get("status"))).casefold() == choice]
        total = len(self.rows)
        noun = {"endpoints": "endpoint", "live": "event", "detections": "detection"}[self.kind]
        count = f"{len(items):,} of {total:,}" if len(items) != total else f"{total:,} {noun}{'' if total == 1 else 's'}"
        if self.paused:
            count = f"{count}  ·  Paused"
        self.count.setText(count if total or self.paused else "")
        empty = ("No matches", "Try a different search or filter.") if self.rows else self.empty_text
        self.table.show_rows(group_events(items) if self.kind == "live" else items, *empty)


class Settings(QWidget):
    def __init__(self, server, token, theme, remember, apply, lab):
        super().__init__()
        frame = panel()
        frame.setMaximumWidth(740)
        frame.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Maximum)
        outer = layout(self)
        outer.addWidget(frame)
        outer.addStretch()
        box = layout(frame, margins=(18, 16, 18, 16), gap=12)
        header = layout(None, True, gap=9)
        self.server_icon = label()
        self.server_icon.setToolTip("Server connection")
        header.addWidget(self.server_icon)
        header.addWidget(label("Connection", "section"))
        header.addStretch()
        box.addLayout(header)
        self.server = QLineEdit(server)
        self.server.setFont(ui_font(technical=True))
        self.server.setPlaceholderText("192.168.202.1:8000")
        self.server.setToolTip("Private IPv4 address and port")
        self.lab = QLineEdit(lab)
        self.lab.setFont(ui_font(technical=True))
        self.lab.setPlaceholderText("192.168.202.0/24")
        self.lab.setToolTip("Lab network in CIDR notation")
        self.token = QLineEdit(token)
        self.token.setEchoMode(QLineEdit.EchoMode.Password)
        self.eye = self.token.addAction(icon("eye"), QLineEdit.ActionPosition.TrailingPosition)
        self.eye.triggered.connect(self.toggle_token)
        network = layout(None, True)
        for text, widget in (("Server address", self.server), ("Lab subnet", self.lab)):
            group = layout(None, gap=6)
            group.addWidget(label(text, "label"))
            group.addWidget(widget)
            network.addLayout(group, 1)
        box.addLayout(network)
        auth = layout(None, gap=6)
        auth.addWidget(label("Authentication token", "label"))
        auth.addWidget(self.token)
        box.addLayout(auth)
        self.remember = Check("Remember token for this account")
        self.remember.setToolTip("Use Windows DPAPI to save the token for this Windows account.")
        self.remember.setChecked(remember)
        box.addWidget(self.remember)
        box.addWidget(line())
        theme_row = layout(None, True, gap=9)
        self.theme_icon = label()
        self.theme_icon.setToolTip("Dashboard theme")
        theme_row.addWidget(self.theme_icon)
        theme_row.addWidget(label("Theme", "section"))
        theme_row.addStretch()
        self.theme = Combo(["Dark", "Light"])
        self.theme.setAccessibleName("Theme")
        self.theme.setCurrentText(theme)
        self.theme.currentTextChanged.connect(self.refresh_icons)
        self.theme.setMinimumWidth(155)
        theme_row.addWidget(self.theme)
        box.addLayout(theme_row)
        self.note = label("", "muted")
        self.note.setWordWrap(True)
        actions = layout(None, True, gap=18)
        actions.addWidget(self.note, 1)
        actions.addWidget(button("Save and connect", apply, "primary"))
        box.addLayout(actions)
        self.token.returnPressed.connect(apply)

    def toggle_token(self):
        self.token.setEchoMode(QLineEdit.EchoMode.Normal if self.token.echoMode() == QLineEdit.EchoMode.Password
                               else QLineEdit.EchoMode.Password)
        self.refresh_icons()

    def refresh_icons(self):
        hidden = self.token.echoMode() == QLineEdit.EchoMode.Password
        set_mark(self.server_icon, "server", size=17)
        set_mark(self.theme_icon, "sun" if self.theme.currentText() == "Light" else "theme", size=17)
        self.eye.setIcon(icon("eye" if hidden else "hide", size=16))
        self.eye.setToolTip("Show token" if hidden else "Hide token")

    def message(self, text, error=False):
        if not text and not self.note.text():
            return
        self.note.setText(text)
        self.note.setStyleSheet(f"color: {C['red' if error else 'green']};")


def table_html(pairs):
    cells = []
    for key, value in pairs:
        if value is not None:
            cells.append(f'<tr><td width="166" style="color:{C["muted"]}">{escape(key)}</td>'
                         f'<td class="technical">{escape(str(value))}</td></tr>')
    return '<table width="100%" cellpadding="4">' + "".join(cells) + "</table>"


def event_html(row):
    when = local(row["timestamp"]).strftime("%d %b %Y  %H:%M:%S.%f")
    return (f'<p class="heading" style="color:{C["blue"]}"><span class="technical">{row["event_id"]}</span>'
            f' &nbsp; {escape(activity(row))}</p>'
            + table_html([("Time", when), ("Endpoint", row["hostname"]), ("Record ID", row["record_id"]),
                          ("Provider", row["provider"]), ("Channel", row["channel"]), *row["fields"].items()]))


class Details(QDialog):
    page_size = 10

    def __init__(self, parent, title):
        super().__init__(parent)
        self.setWindowTitle(title + " — LSA Guard")
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        height = 450 if title == "Endpoint details" else 620
        self.resize(min(740, parent.width() - 60), min(height, parent.height() - 54))
        box = layout(self, margins=(14, 14, 14, 14))
        self.text = QTextEdit()
        style_evidence(self.text)
        self.text.setReadOnly(True)
        self.text.setPlainText("Loading evidence…")
        box.addWidget(self.text, 1)
        self.footer = layout(None, True, gap=8)
        self.footer.addStretch()
        self.footer.addWidget(button("Close", self.accept))
        box.addLayout(self.footer)

    def evidence_page(self, offset):
        self.offset = offset
        total = len(self.evidence)
        end = min(total, offset + self.page_size)
        if total > self.page_size:
            if not hasattr(self, "previous"):
                self.previous = IconButton("previous", "Previous page", lambda: self.evidence_page(self.offset - self.page_size))
                self.next = IconButton("next", "Next page", lambda: self.evidence_page(self.offset + self.page_size))
                self.range = label("", "muted")
                for i, widget in enumerate((self.previous, self.range, self.next)):
                    self.footer.insertWidget(i, widget)
            self.previous.setEnabled(offset > 0)
            self.next.setEnabled(end < total)
            self.range.setText(f"{self.range_label} {offset + 1}–{end} of {total}")
        html = self.summary if not offset else ""
        self.text.setHtml(html + "".join(event_html(event) for event in self.evidence[offset:end]))

    def display(self, row, error=""):
        if error:
            self.text.setPlainText(error)
            return
        if "_events" in row:
            self.evidence = row["_events"]
            self.range_label = "Events"
            self.summary = f'<p class="heading">{len(self.evidence)} matching events</p>'
            self.evidence_page(0)
            return
        if "fields" in row:
            html = event_html(row)
        elif "severity" in row:
            category = row.get("category", "LSASS")
            target_label = {"NTLM": "Destination", "SAM": "Registry hive"}.get(category, "Target")
            tone = C[{"High": "red", "Medium": "amber", "Low": "blue"}[row["severity"]]]
            html = (f'<p class="heading" style="color:{tone}">{row["severity"]} severity &nbsp; · &nbsp; '
                    f'<span class="technical">#{row["id"]}</span></p>'
                    f'<p>{escape(row["reason"])}</p>')
            html += table_html([
                ("Category", category), ("Endpoint", row["hostname"]),
                ("First seen", local(row["timestamp"]).strftime("%d %b %Y  %H:%M:%S")),
                ("Last seen", local(row["last_seen"]).strftime("%d %b %Y  %H:%M:%S")),
                ("Source", row["source_process"]), ("Source user", row["source_user"]),
                ("Source PID", row["source_pid"]), ("Process GUID", row["source_guid"]),
                (target_label, row["target_process"]), ("Granted access", row["granted_access"] or None),
                ("MITRE ATT&CK", row["mitre_id"] or "—"), ("Rule", row["rule"]),
            ])
            html += f'<p class="heading">Evidence ({len(row["evidence"])})</p>'
            self.summary = html
            self.range_label = "Evidence"
            self.evidence = row["evidence"]
            self.evidence_page(0)
            return
        else:
            html = table_html([("Endpoint", row["hostname"]), ("IP address", row.get("ip") or "—"),
                               ("Operating system", row["os"]), ("Status", row["status"].title()),
                               ("Last heartbeat", local(row["last_seen"]).strftime("%d %b %Y  %H:%M:%S")),
                               ("Agent CPU", measurement(row, "cpu_percent")),
                               ("RAM (working set)", measurement(row, "ram_bytes")),
                               ("Mean delivery", measurement(row, "delivery_ms")),
                               ("Events delivered", measurement(row, "delivered_events")),
                               ("Queued events", measurement(row, "queue_size")),
                               ("Drops since start", measurement(row, "dropped_events"))])
        self.text.setHtml(html)
