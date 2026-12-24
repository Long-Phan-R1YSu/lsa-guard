import re
from math import ceil

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPen, QTextOption
from PySide6.QtWidgets import (
    QFrame, QPushButton, QScrollArea, QSizePolicy, QTextEdit, QWidget,
)

from style import C, SEVERITY_TONES, icon, set_mark, set_tone, ui_font
from widgets import Cells, IconButton, Table, divider, label, layout, local, panel, stamp


def state(row, key):
    return row["checks"][key]["state"] if row["checks"] else "unknown"


def freshness(row):
    if not row["checks"] or not row["assessed_at"]:
        return "Awaiting"
    return "Stale" if row["stale"] or row["status"] == "offline" else "Current"


def recommendations(row):
    """Order observed gaps by impact. Inconclusive checks get separate verification steps."""
    if not row["checks"]:
        return []
    gaps, verify = [], []
    lsa = state(row, "lsa_protection")
    policy = state(row, "lsa_configuration")
    if lsa == "disabled":
        gaps.append(("High", "LSA protection disabled",
                     "LSASS lacks protected-process isolation. Check plug-in compatibility and review the LSA protection policy."))
    elif lsa == "unknown":
        verify.append(("Verify", "LSA protection unknown",
                       "Check System log access and look for WinInit event 12 from this boot. A missing record leaves runtime status unknown."))
    if policy == "disabled" and lsa != "disabled":
        if lsa == "active":
            gaps.append(("Low", "LSA policy mismatch",
                         "Protection is active despite RunAsPPL being zero. Review firmware and policy settings before the next restart."))
        else:
            gaps.append(("Medium", "RunAsPPL disabled",
                         "Check plug-in compatibility and the effective LSA protection policy. The registry value alone cannot establish runtime status."))

    guard = state(row, "credential_guard")
    config = state(row, "credential_guard_configuration")
    if guard == "disabled":
        guidance = ("Policy is configured but isolation is inactive. Check virtualization-based security and the WinInit startup log."
                    if config == "configured" else
                    "Credential isolation is inactive. Confirm device support and review the Credential Guard policy.")
        gaps.append(("High", "Credential Guard inactive", guidance))
    elif guard == "unknown":
        verify.append(("Verify", "Credential Guard unknown",
                       "Check access to Win32_DeviceGuard and compare the running services with System Information."))
    elif config == "disabled":
        gaps.append(("Low", "Credential Guard policy mismatch",
                     "Isolation is running despite a disabled configuration. Check the effective device policy before restart."))

    for flag, priority in (("disabled", "Medium"), ("unknown", "Verify")):
        roles = [role for role in ("client", "server") if state(row, f"smb_{role}_signing") == flag]
        if roles:
            scope = f"SMB {roles[0]} signing" if len(roles) == 1 else "SMB signing"
            both = "Both client and server are affected. " if len(roles) == 2 else ""
            if flag == "disabled":
                gaps.append((priority, f"{scope} optional",
                             both + "Unsigned connections may be allowed. Check peer compatibility before requiring signatures."))
            else:
                verify.append((priority, f"{scope} unknown",
                               both + "The agent could not read the effective setting. Verify the local signing requirement."))
    sysmon = state(row, "sysmon")
    if sysmon == "disabled":
        gaps.append(("Medium", "Sysmon disabled",
                     "Process events may be missing. Check the Sysmon service and its Operational channel against the monitoring policy."))
    elif sysmon == "unknown":
        verify.append(("Verify", "Sysmon status unknown",
                       "Verify service status, Operational log access and agent permissions before relying on Sysmon coverage."))
    return sorted(gaps, key=lambda item: ("High", "Medium", "Low").index(item[0])) + verify


def priority(row):
    if freshness(row) != "Current":
        return "Unknown"
    actions = recommendations(row)
    return actions[0][0] if actions else "None"


COLUMNS = [
    ("Endpoint", 0, "hostname"),
    ("Assessment", 123, freshness),
    ("Review", 91, priority),
]
TONES = {
    **SEVERITY_TONES, "Current": "success", "Stale": "warning", "Awaiting": "muted",
    "Verify": "secondary", "Unknown": "muted",
    "Active": "success", "Required": "success", "Disabled": "critical", "Optional": "warning",
    "Configured": "secondary",
}


class EndpointCells(Cells):
    def paint(self, painter, option, index):
        row = index.model().items[index.row()]
        text, col = index.data(), index.column()
        painter.save()
        self.row_background(painter, option, index)
        rect = option.rect.adjusted(12, 0, -4, 0)
        align = Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter
        font = QFont(option.font)
        font.setWeight(QFont.Weight.Medium)
        note = ""
        tone = "text" if col == 0 else TONES.get(text, "secondary")
        if col == 0:
            note = row["status"].title()
        elif col == 1 and row["assessed_at"]:
            note = stamp(row["assessed_at"])
        if col:
            font.setPixelSize(12)
        painter.setFont(font)
        painter.setPen(QColor(C[tone]))
        top = rect.adjusted(0, 0, 0, -18 if note else 0)
        painter.drawText(top, align, painter.fontMetrics().elidedText(text, Qt.TextElideMode.ElideRight, top.width()))
        if note:
            font.setPixelSize(12)
            font.setWeight(QFont.Weight.Normal)
            painter.setFont(font)
            painter.setPen(QColor(C["secondary"]))
            bottom = rect.adjusted(0, 19, 0, 0)
            if col == 0:
                color = "success" if row["status"] == "online" else "offline"
                icon("dot", color, 9).paint(painter, bottom.x(), bottom.center().y() - 4, 9, 9)
                bottom.adjust(13, 0, 0, 0)
            painter.drawText(bottom, align, note)
        painter.restore()


class FleetTable(Table):
    def __init__(self, selected):
        super().__init__(COLUMNS, selected, "protection", min_flex=103)
        self.cells = EndpointCells(self.view, ())
        self.view.setItemDelegate(self.cells)
        self.view.verticalHeader().setDefaultSectionSize(52)
        self.header.setObjectName("fleetHeader")
        self.setFixedHeight(self.header.height() + self.empty_height)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.view.setColumnHidden(2, self.width() < 365)

    def display(self, rows):
        self.show_rows(rows, "No endpoints", "Start an agent to receive protection assessments.")
        self.setFixedHeight(self.header.height() + (52 * min(len(rows), 5) if rows else self.empty_height))


class Evidence(QTextEdit):
    """Selectable, plain-text evidence that grows with wrapped paths and provider output."""

    def __init__(self):
        super().__init__()
        self.setObjectName("protectionDetails")
        self.setReadOnly(True)
        self.setFont(ui_font(technical=True))
        self.setWordWrapMode(QTextOption.WrapMode.WrapAtWordBoundaryOrAnywhere)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Fixed)
        self.document().setDocumentMargin(0)
        self.document().documentLayout().documentSizeChanged.connect(
            lambda size: self.setFixedHeight(ceil(size.height()) + 2))
        self.setFixedHeight(self.fontMetrics().height() + 2)

    def display(self, text):
        # Allow wrapping at registry and property boundaries without changing copied evidence.
        wrapped = re.sub(r"(?<=[\\.])(?=[A-Za-z_])", "\u200b", text)
        if wrapped != self.toPlainText():
            self.setPlainText(wrapped)

    def createMimeDataFromSelection(self):
        data = super().createMimeDataFromSelection()
        data.setText(data.text().replace("\u200b", ""))
        data.removeFormat("text/html")
        return data


# Each summary uses the measured runtime or signing requirement, independently
# of configuration. The raw readings remain individually available underneath.
CHECKS = (
    ("LSA protection", "lsa_protection", "lsa_configuration"),
    ("Credential Guard", "credential_guard", "credential_guard_configuration"),
    ("SMB client signing", "smb_client_signing", None),
    ("SMB server signing", "smb_server_signing", None),
    ("Sysmon", "sysmon", None),
)
SOURCES = {
    "lsa_configuration": "Registry · RunAsPPL",
    "lsa_protection": "System log · WinInit 12",
    "credential_guard_configuration": "WMI · Policy",
    "credential_guard": "WMI · Running services",
    "smb_client_signing": "Outbound connections",
    "smb_server_signing": "Inbound connections",
    "sysmon": "Service and Operational log",
}


class StatusIcon(QWidget):
    def __init__(self):
        super().__init__()
        self.setFixedSize(16, 16)
        self.value = "Unknown"

    def paintEvent(self, event):
        tone = TONES[self.value]
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        if self.value == "Optional":
            icon("detections", tone, 16).paint(painter, self.rect())
        else:
            painter.setPen(QPen(QColor(C[tone]), 1.4, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
            painter.drawEllipse(QRectF(1.5, 1.5, 13, 13))
            if self.value == "Disabled":
                painter.drawLine(QPointF(3.5, 12.5), QPointF(12.5, 3.5))
            elif self.value == "Unknown":
                font = painter.font()
                font.setPixelSize(10)
                font.setWeight(QFont.Weight.DemiBold)
                painter.setFont(font)
                painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "?")
            else:
                icon("check", tone, 11).paint(painter, 3, 3, 10, 10)
        painter.end()


class Disclosure(QFrame):
    def __init__(self, name, *indicators):
        super().__init__()
        box = layout(self, gap=0)
        self.toggle = QPushButton()
        self.toggle.setObjectName("disclosure")
        self.toggle.setCheckable(True)
        self.toggle.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        box.addWidget(self.toggle)
        self.header = layout(self.toggle, True, (8, 0, 8, 0), 7)
        self.title = label(name, "label")
        self.title.setWordWrap(True)
        self.header.addWidget(self.title, 1)
        for widget in indicators:
            self.header.addWidget(widget)
        self.chevron = label()
        self.header.addWidget(self.chevron)
        for child in self.toggle.findChildren(QWidget):
            child.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.raw = QWidget()
        self.body = layout(self.raw, margins=(8, 2, 8, 11), gap=5)
        box.addWidget(self.raw)
        self.raw.hide()
        self.toggle.toggled.connect(self.expand)

    def expand(self, opened):
        self.raw.setVisible(opened)
        self.toggle.setToolTip("Collapse details" if opened else "Expand details")
        set_mark(self.chevron, "down" if opened else "next", "muted", 14)


class CheckRow(Disclosure):
    def __init__(self, name, key, config):
        symbol, value = StatusIcon(), label("", "label")
        super().__init__(name, symbol, value)
        self.symbol, self.value = symbol, value
        self.key, self.config = key, config
        self.fields = {}
        self.readings = None

    def build_evidence(self):
        for field in (self.config, self.key):
            if field:
                source = label(SOURCES[field], "small")
                self.body.addWidget(source)
                if field == self.config:
                    self.policy = source
                self.fields[field] = Evidence()
                self.body.addWidget(self.fields[field])

    def display(self, row):
        value = state(row, self.key)
        if self.key.startswith("smb_"):
            value = {"configured": "Required", "disabled": "Optional"}.get(value, "Unknown")
        else:
            value = value.title()
        self.symbol.value = value
        self.symbol.update()
        self.value.setText(value)
        set_tone(self.value, TONES[value])
        self.readings = row["checks"]
        self.toggle.setAccessibleName(f"{self.title.text()}, {value}, technical evidence")
        self.expand(self.toggle.isChecked())

    def expand(self, opened):
        if opened and self.readings:
            if not self.fields:
                self.build_evidence()
            if self.config:
                config = self.readings[self.config]["state"].title()
                self.policy.setText(f"{SOURCES[self.config]}  ·  {config}")
                set_tone(self.policy, "critical" if config == "Disabled" else "")
            for key, field in self.fields.items():
                field.display(self.readings[key]["evidence"])
        super().expand(opened)


class FindingRow(Disclosure):
    def __init__(self):
        severity = label("", "severity")
        super().__init__("", severity)
        self.severity = severity
        self.text = label("", "secondary")
        self.text.setWordWrap(True)
        self.text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.body.addWidget(self.text)

    def display(self, level, title, guidance):
        if self.title.text() != title:
            self.toggle.setChecked(False)
        self.title.setText(title)
        self.toggle.setAccessibleName(f"{title}, {level}, guidance")
        self.severity.setText(level)
        set_tone(self.severity, TONES[level])
        self.text.setText(guidance)
        self.expand(self.toggle.isChecked())


def scroll_area():
    area = QScrollArea()
    area.setFrameShape(QFrame.Shape.NoFrame)
    area.setWidgetResizable(True)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    content = QWidget()
    area.setWidget(content)
    area.viewport().setAutoFillBackground(False)
    content.setAutoFillBackground(False)
    return area


class Protection(QWidget):
    def __init__(self):
        super().__init__()
        self.selected = None
        outer = layout(self, gap=12)
        metrics = panel(outer, True, (12, 11, 12, 11), 6)
        self.metrics = {}
        for name in ("Endpoints", "Current", "Stale", "Awaiting", "Needs review"):
            if self.metrics:
                metrics.addStretch()
                metrics.addWidget(divider(vertical=True))
                metrics.addStretch()
            mark, value = label(), label("—", "section")
            mark.setToolTip(name)
            metrics.addWidget(mark)
            metrics.addWidget(label(name, "secondary"))
            metrics.addWidget(value)
            self.metrics[name] = mark, value
        split = layout(None, True, gap=14)
        outer.addLayout(split, 1)
        self.left = scroll_area()
        split.addWidget(self.left, 43)
        left = layout(self.left.widget(), gap=0)
        self.table = FleetTable(self.select)
        self.table.view.selectionModel().currentRowChanged.connect(self.row_changed)
        left.addWidget(self.table)
        self.advice = QWidget()
        left.addWidget(self.advice)
        self.notes = layout(self.advice, margins=(0, 14, 4, 4), gap=0)
        self.notes.addWidget(divider())
        heading = layout(None, True, (8, 10, 0, 5), 8)
        self.recommend = label("Findings", "section")
        self.count = label("", "small")
        heading.addWidget(self.recommend)
        heading.addWidget(self.count)
        heading.addStretch()
        self.notes.addLayout(heading)
        self.empty = label("No findings", "secondary")
        self.empty.setContentsMargins(8, 6, 0, 0)
        self.notes.addWidget(self.empty)
        self.entries = []
        left.addStretch()

        self.scroll = scroll_area()
        split.addWidget(self.scroll, 57)
        right = layout(self.scroll.widget(), gap=0)
        self.detail = QFrame()
        self.detail.setObjectName("assessment")
        right.addWidget(self.detail)
        right.addStretch()
        body = layout(self.detail, margins=(10, 12, 10, 8), gap=0)
        header = layout(None, True, (6, 0, 6, 0), 8)
        self.mark, self.host = label(), label("", "host")
        self.mark.setToolTip("Selected endpoint")
        self.host.setWordWrap(True)
        header.addWidget(self.mark)
        header.addWidget(self.host, 1)
        self.when = label("", "small")
        self.when.setToolTip("Last assessment · local time")
        header.addWidget(self.when)
        body.addLayout(header)
        body.addSpacing(9)

        self.banner = Disclosure("")
        self.banner.setObjectName("reportNotice")
        self.warning = label()
        self.warning.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        self.banner.header.insertWidget(0, self.warning)
        self.notice_text = label("", "secondary")
        self.notice_text.setWordWrap(True)
        self.banner.body.addWidget(self.notice_text)
        body.addWidget(self.banner)
        self.checks = QWidget()
        body.addWidget(self.checks)
        checks = layout(self.checks, gap=0)
        controls = layout(None, True, (6, 4, 0, 4), 8)
        self.check_title = label("", "section")
        controls.addWidget(self.check_title)
        controls.addStretch()
        self.expand_all = IconButton("expand", "Show all evidence", self.toggle_all)
        controls.addWidget(self.expand_all)
        checks.addLayout(controls)
        self.components = [CheckRow(*check) for check in CHECKS]
        for item in self.components:
            checks.addWidget(divider())
            checks.addWidget(item)
            item.toggle.toggled.connect(self.update_action)
        self.scroll.hide()
        self.advice.hide()

    def refresh_icons(self):
        set_mark(self.mark, "endpoints", size=17)
        for (mark, _), (glyph, tone) in zip(self.metrics.values(), (
            ("endpoints", "secondary"), ("dot", "success"), ("clock", "warning"),
            ("dot", "muted"), ("detections", "secondary"),
        )):
            set_mark(mark, glyph, tone, 9 if glyph == "dot" else 15)
        if self.selected:
            self.render_selection()

    def display(self, rows):
        if rows and self.table.model.items == rows:
            return
        results = rows or []
        counts = {"Endpoints": len(results), "Current": 0, "Stale": 0, "Awaiting": 0}
        review = 0
        for row in results:
            age = freshness(row)
            counts[age] += 1
            if age == "Current" and recommendations(row):
                review += 1
        current = counts["Current"]
        for name, count in counts.items():
            self.metrics[name][1].setText(f"{count:,}" if rows is not None else "—")
        value = self.metrics["Needs review"][1]
        if not current:
            value.setText("Unknown" if results else "—")
        elif current < len(results):
            value.setText(f"{review} of {current} current")
        else:
            value.setText(str(review))
        value.setToolTip("Current endpoints with recommendations or checks to verify. Stale and missing reports are excluded.")
        hostname = self.selected["hostname"] if self.selected else None
        self.table.display(results)
        self.scroll.setVisible(bool(rows))
        self.advice.setVisible(bool(rows))
        if not rows:
            self.selected = None
            return
        index = next((i for i, row in enumerate(rows) if row["hostname"] == hostname), 0)
        self.table.view.selectRow(index)
        self.select(rows[index])

    def row_changed(self, current, previous):
        if current.isValid():
            self.select(self.table.model.items[current.row()])

    def select(self, row):
        if self.selected == row:
            return
        if not self.selected or self.selected["hostname"] != row["hostname"]:
            for item in [self.banner, *self.entries, *self.components]:
                item.toggle.setChecked(False)
            self.scroll.verticalScrollBar().setValue(0)
            self.left.verticalScrollBar().setValue(0)
        self.selected = row
        self.render_selection()

    def toggle_all(self):
        show = not all(item.toggle.isChecked() for item in self.components)
        for item in self.components:
            item.toggle.setChecked(show)

    def update_action(self):
        opened = all(item.toggle.isChecked() for item in self.components)
        if opened:
            self.expand_all.set_action("collapse", "Hide all evidence")
        else:
            self.expand_all.set_action("expand", "Show all evidence")

    def render_selection(self):
        row = self.selected
        age = freshness(row)
        offline = row["status"] == "offline"
        self.host.setText(row["hostname"])
        when = local(row["assessed_at"]).strftime("%d %b %Y  ·  %H:%M:%S") if row["assessed_at"] else ""
        self.when.setText(when)
        self.banner.setVisible(age != "Current")
        if age != "Current":
            waiting = age == "Awaiting"
            tone = "muted" if waiting and not offline else "warning"
            set_mark(self.warning, "clock", tone, 16)
            title = "Awaiting first report" if waiting else "Stale assessment"
            self.banner.title.setText(title)
            set_tone(self.banner.title, tone)
            self.banner.toggle.setAccessibleName(title)
            self.banner.expand(self.banner.toggle.isChecked())
            if offline:
                message = "The agent is offline. Check its connection to the server."
            elif waiting:
                message = "Check that the Windows agent is running and wait for its first report."
            else:
                message = "The report is overdue. Check assessment delivery from the agent."
            if not waiting:
                message += " Confirm these results with a fresh report before acting."
            self.notice_text.setText(message)
        self.checks.setVisible(bool(row["checks"]))
        if row["checks"]:
            self.check_title.setText("Checks" if age == "Current" else "Last reported checks")
            for item in self.components:
                item.display(row)
            self.update_action()
        self.show_advice(row, age)

    def show_advice(self, row, age):
        actions = recommendations(row)
        self.advice.setVisible(bool(row["checks"]))
        self.recommend.setText("Findings" if age == "Current" else "Previous findings")
        self.count.setText(str(len(actions)) if actions else "")
        self.empty.setVisible(not actions)
        for i, action in enumerate(actions):
            if i == len(self.entries):
                entry = FindingRow()
                self.notes.addWidget(entry)
                self.entries.append(entry)
            self.entries[i].display(*action)
        for i, entry in enumerate(self.entries):
            if i >= len(actions):
                entry.toggle.setChecked(False)
            entry.setVisible(i < len(actions))
