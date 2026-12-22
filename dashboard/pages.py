from html import escape

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog, QLineEdit, QSizePolicy, QTextEdit, QWidget,
)

from style import C, icon, set_icon, set_mark, style_evidence, ui_font
from widgets import (
    ALERTS, ENDPOINTS, EVENTS, Check, Combo, Table, Volume, activity, button, channel, label,
    layout, line, local, measurement, panel,
)


class Overview(QWidget):
    def __init__(self, open_record, view_events):
        super().__init__()
        box = layout(self, gap=14)
        row = layout(None, True, gap=14)
        box.addLayout(row)
        self.metrics = []
        for name, glyph in (("Online endpoints", "endpoints"), ("Events collected", "live"),
                            ("Detections", "detections")):
            tile = panel()
            group = layout(tile, margins=(17, 13, 17, 12), gap=5)
            header = layout(None, True, gap=8)
            mark = label()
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
            row.addWidget(tile, 1)
            self.metrics.append((mark, glyph, value, detail))

        graph = panel()
        graph.setMaximumHeight(300)
        box.addWidget(graph, 2)
        content = layout(graph, margins=(18, 11, 18, 13), gap=10)
        header = layout(None, True, gap=10)
        header.addWidget(label("Events per minute", "section"))
        self.total = label("", "small")
        header.addWidget(self.total)
        header.addStretch()
        self.clock = label()
        header.addWidget(self.clock)
        header.addWidget(label("Last 30 minutes", "small"))
        header.addSpacing(4)
        switch = panel()
        switch.setObjectName("switch")
        options = layout(switch, True, (2, 2, 2, 2), 2)
        self.chart = Volume()
        self.modes = []
        for glyph, title in (("line", "Line chart"), ("bars", "Bar chart")):
            action = button("", lambda checked=False, g=glyph: self.chart.set_bars(g == "bars"), "segment")
            action.setToolTip(title)
            action.setAccessibleName(title)
            action.setFixedSize(30, 26)
            action.setCheckable(True)
            action.setAutoExclusive(True)
            options.addWidget(action)
            action.setChecked(glyph == "line")
            self.modes.append((action, glyph))
        header.addWidget(switch)
        content.addLayout(header)
        content.addWidget(self.chart, 1)
        recent = panel()
        box.addWidget(recent, 3)
        content = layout(recent, margins=(1, 0, 1, 6), gap=0)
        header = layout(None, True, (17, 8, 10, 8))
        header.addWidget(label("Recent activity", "section"))
        header.addStretch()
        self.more = button("View all events", view_events, "link")
        self.more.setLayoutDirection(Qt.LayoutDirection.RightToLeft)
        header.addWidget(self.more)
        content.addLayout(header)
        self.table = Table(EVENTS, open_record)
        content.addWidget(self.table, 1)

    def refresh_icons(self):
        for mark, glyph, _, _ in self.metrics:
            set_mark(mark, glyph)
        set_mark(self.clock, "clock", "subtle", 14)
        set_icon(self.more, "arrow", "blue", 14)
        for action, glyph in self.modes:
            set_icon(action, glyph, "text", 15)

    def display(self, data):
        self.chart.set_data(data)
        self.total.setText(f"{sum(data['volume']):,} total" if data else "")
        self.table.show_rows(data["recent"] if data else [], "No events yet",
                             "New Windows events will appear here.")
        values = [
            (data["online"], f"of {data['endpoints']:,} total"),
            (data["events"], "all time"),
            (data["alerts"], f"{data['high']:,} high severity"),
        ] if data else [(None, "")] * 3
        for (_, _, value, detail), (v, note) in zip(self.metrics, values):
            value.setText("—" if v is None else f"{v:,}")
            detail.setText(note)
            detail.setToolTip(note)
        self.metrics[2][3].setStyleSheet(f"color: {C['red']}" if data and data["high"] else "")


class Records(QWidget):
    def __init__(self, kind, opened, pause):
        super().__init__()
        self.kind = kind
        self.rows = None
        self.paused = False
        columns, prompt, choices, self.empty_text = {
            "endpoints": (ENDPOINTS, "Search endpoints", ["All statuses", "Online", "Offline"],
                          ("No endpoints registered", "Start an agent to see its status here.")),
            "live": (EVENTS, "Search events, IDs or fields", ["All channels", "Security", "Sysmon", "System"],
                     ("No events yet", "Waiting for Windows events from registered endpoints.")),
            "detections": (ALERTS, "Search detections", ["All severities", "High", "Medium", "Low"],
                           ("No detections yet", "Alerts will appear here when a rule matches.")),
        }[kind]
        card = panel()
        layout(self).addWidget(card)
        box = layout(card, margins=(1, 0, 1, 0), gap=0)
        toolbar = layout(None, True, (13, 13, 13, 13), 8)
        self.search = QLineEdit()
        self.search.setClearButtonEnabled(True)
        self.search.setPlaceholderText(prompt)
        self.search.setMinimumWidth(155)
        self.search.setMaximumWidth(340)
        self.search_icon = self.search.addAction(icon("search"), QLineEdit.ActionPosition.LeadingPosition)
        toolbar.addWidget(self.search, 3)
        toolbar.addStretch(1)
        self.host = Combo(["All endpoints"])
        self.host.setVisible(kind != "endpoints")
        self.host.setMaximumWidth(170)
        self.host.setMinimumWidth(136)
        toolbar.addWidget(self.host)
        self.category = Combo(["All categories", "LSASS", "SAM", "NTLM"])
        self.category.setVisible(kind == "detections")
        self.category.setMinimumWidth(136)
        toolbar.addWidget(self.category)
        self.choice = Combo(choices)
        self.choice.setMinimumWidth(136)
        toolbar.addWidget(self.choice)
        self.pause_button = button("Pause", pause)
        self.pause_button.setVisible(kind == "live")
        self.pause_button.setEnabled(False)
        toolbar.addWidget(self.pause_button)
        box.addLayout(toolbar)
        self.table = Table(columns, opened, kind, min_flex=125 if kind == "endpoints" else 177)
        box.addWidget(self.table, 1)
        box.addWidget(line())
        footer = layout(None, True, (15, 9, 15, 10))
        self.count = label("", "small")
        footer.addWidget(self.count)
        footer.addStretch()
        footer.addWidget(label("Select a row for details", "small"))
        box.addLayout(footer)
        self.search.textChanged.connect(self.filter)
        self.choice.currentIndexChanged.connect(self.filter)
        self.category.currentIndexChanged.connect(self.filter)
        self.host.currentIndexChanged.connect(self.filter)

    def refresh_icons(self):
        self.search_icon.setIcon(icon("search", "subtle", 16))
        self.pause_button.setText("Resume" if self.paused else "Pause")
        set_icon(self.pause_button, "play" if self.paused else "pause", "muted", 14)

    def display(self, data):
        self.pause_button.setEnabled(data is not None)
        if self.rows == data and data is not None:
            return
        self.rows = data
        self.terms = [(str(r) + (" " + activity(r) if self.kind == "live" else "")).casefold()
                      for r in data or []]
        if self.kind != "endpoints":
            previous = self.host.currentText()
            hosts = sorted({r["hostname"] for r in data or []}, key=str.casefold)
            self.host.blockSignals(True)
            self.host.clear()
            self.host.addItems(["All endpoints"] + hosts)
            if previous in hosts:
                self.host.setCurrentText(previous)
            self.host.blockSignals(False)
        if data is None:
            self.count.clear()
            self.table.model.replace([])
        else:
            self.filter()

    def filter(self):
        if self.rows is None:
            return
        term = self.search.text().strip().casefold()
        choice = self.choice.currentText()
        items = []
        for row, text in zip(self.rows, self.terms):
            if term not in text or (self.host.currentIndex() > 0 and self.host.currentText() != row["hostname"]):
                continue
            if self.category.currentIndex() and self.category.currentText() != row.get("category", "LSASS"):
                continue
            if self.choice.currentIndex():
                value = channel(row) if self.kind == "live" else row.get("severity", row.get("status"))
                if value.casefold() != choice.casefold():
                    continue
            items.append(row)
        total = len(self.rows)
        noun = {"live": "events", "detections": "alerts", "endpoints": "endpoints"}[self.kind]
        scope = "recent " if self.kind != "endpoints" else ""
        self.count.setText(f"{len(items):,} of {total:,} {scope}{noun}" + ("   ·   Paused" if self.paused else ""))
        empty = ("No matching records", "Try a different search or filter.") if self.rows else self.empty_text
        self.table.show_rows(items, *empty)


class Settings(QWidget):
    def __init__(self, server, token, theme, remember, apply, lab):
        super().__init__()
        frame = panel()
        frame.setMaximumWidth(740)
        frame.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Maximum)
        outer = layout(self)
        outer.addWidget(frame)
        outer.addStretch()
        box = layout(frame, margins=(21, 19, 21, 20), gap=14)
        header = layout(None, True, gap=9)
        self.server_icon = label()
        header.addWidget(self.server_icon)
        header.addWidget(label("Server connection", "section"))
        header.addStretch()
        box.addLayout(header)
        box.addWidget(line())
        self.server = QLineEdit(server)
        self.server.setFont(ui_font(technical=True))
        self.server.setPlaceholderText("192.168.202.1:8000")
        self.lab = QLineEdit(lab)
        self.lab.setFont(ui_font(technical=True))
        self.lab.setPlaceholderText("192.168.202.0/24")
        self.token = QLineEdit(token)
        self.token.setEchoMode(QLineEdit.EchoMode.Password)
        self.token.setPlaceholderText("Enter the server token")
        self.eye = self.token.addAction(icon("eye"), QLineEdit.ActionPosition.TrailingPosition)
        self.eye.triggered.connect(self.toggle_token)
        network = layout(None, True)
        for text, widget in (("Server address", self.server), ("Lab subnet (CIDR)", self.lab)):
            group = layout(None, gap=6)
            group.addWidget(label(text, "label"))
            group.addWidget(widget)
            network.addLayout(group, 1)
        box.addLayout(network)
        auth = layout(None, gap=6)
        auth.addWidget(label("Authentication token", "label"))
        auth.addWidget(self.token)
        box.addLayout(auth)
        self.remember = Check("Remember token for this Windows account")
        self.remember.setChecked(remember)
        box.addWidget(self.remember)
        box.addWidget(line())
        theme_row = layout(None, True, gap=9)
        self.theme_icon = label()
        theme_row.addWidget(self.theme_icon)
        theme_row.addWidget(label("Appearance", "section"))
        theme_row.addStretch()
        self.theme = Combo(["Dark", "Light"])
        self.theme.setAccessibleName("Theme")
        self.theme.setCurrentText(theme)
        self.theme.currentTextChanged.connect(self.refresh_icons)
        self.theme.setMinimumWidth(155)
        theme_row.addWidget(self.theme)
        box.addLayout(theme_row)
        box.addWidget(line())
        self.note = label("", "muted")
        self.note.setWordWrap(True)
        actions = layout(None, True, gap=18)
        actions.addWidget(self.note, 1)
        actions.addWidget(button("Save and connect", apply, "primary"))
        box.addLayout(actions)
        self.token.returnPressed.connect(apply)
        self.refresh_icons()

    def toggle_token(self):
        self.token.setEchoMode(QLineEdit.EchoMode.Normal if self.token.echoMode() == QLineEdit.EchoMode.Password
                               else QLineEdit.EchoMode.Password)
        self.refresh_icons()

    def refresh_icons(self):
        hidden = self.token.echoMode() == QLineEdit.EchoMode.Password
        set_mark(self.server_icon, "server", size=17)
        set_mark(self.theme_icon, "sun" if self.theme.currentText() == "Light" else "theme", size=17)
        self.eye.setIcon(icon("eye" if hidden else "hide"))
        self.eye.setToolTip("Show token" if hidden else "Hide token")

    def message(self, text, error=False):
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
        self.resize(min(740, parent.width() - 60), min(660, parent.height() - 54))
        box = layout(self, margins=(22, 18, 22, 18))
        box.addWidget(label(title, "section"))
        self.text = QTextEdit()
        style_evidence(self.text)
        self.text.setReadOnly(True)
        self.text.setPlainText("Loading evidence…")
        box.addWidget(self.text, 1)
        footer = layout(None, True)
        self.previous = button("Previous", lambda: self.evidence_page(self.offset - self.page_size))
        self.next = button("Next", lambda: self.evidence_page(self.offset + self.page_size))
        self.range = label("", "muted")
        for widget in (self.previous, self.range, self.next):
            widget.hide()
            footer.addWidget(widget)
        footer.addStretch()
        footer.addWidget(button("Close", self.accept))
        box.addLayout(footer)

    def evidence_page(self, offset):
        self.offset = offset
        total = len(self.evidence)
        end = min(total, offset + self.page_size)
        if total > self.page_size:
            self.previous.setEnabled(offset > 0)
            self.next.setEnabled(end < total)
            self.range.setText(f"Evidence {offset + 1}–{end} of {total}")
            for widget in (self.previous, self.range, self.next):
                widget.show()
        html = self.summary if not offset else ""
        self.text.setHtml(html + "".join(event_html(event) for event in self.evidence[offset:end]))

    def display(self, row, error=""):
        if error:
            self.text.setPlainText(error)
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
            self.evidence = row["evidence"]
            self.evidence_page(0)
            return
        else:
            html = table_html([("Hostname", row["hostname"]), ("IP address", row.get("ip") or "—"),
                               ("Operating system", row["os"]), ("Status", row["status"].title()),
                               ("Last heartbeat", local(row["last_seen"]).strftime("%d %b %Y  %H:%M:%S")),
                               ("Agent CPU", measurement(row, "cpu_percent")),
                               ("Working set", measurement(row, "ram_bytes")),
                               ("Mean delivery", measurement(row, "delivery_ms")),
                               ("Events delivered", measurement(row, "delivered_events")),
                               ("Queued events", measurement(row, "queue_size")),
                               ("Drops since start", measurement(row, "dropped_events"))])
        self.text.setHtml(html)
