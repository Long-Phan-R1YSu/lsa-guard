from math import ceil
import re

from PySide6.QtCore import QEvent, Qt
from PySide6.QtGui import QTextOption
from PySide6.QtWidgets import QFrame, QGridLayout, QScrollArea, QSizePolicy, QTextEdit, QWidget

from style import C, set_mark, ui_font
from widgets import Cells, Table, label, layout, line, local, panel, stamp


def state(row, key):
    return row["checks"][key]["state"] if row["checks"] else "unknown"


def summary(row, key, configuration=None):
    if not row["checks"]:
        return "—"
    value = state(row, key)
    if configuration and value != "active" and state(row, configuration) == "configured":
        return "Configured"
    if key.startswith("smb_"):
        return {"configured": "Required", "disabled": "Optional"}.get(value, "Unknown")
    return value.title()


def freshness(row):
    if not row["checks"] or not row["assessed_at"]:
        return "Awaiting"
    return "Stale" if row["stale"] or row["status"] == "offline" else "Current"


def last_assessment(row):
    if freshness(row) == "Awaiting":
        return "Awaiting report"
    if freshness(row) == "Stale":
        return "Stale · " + local(row["assessed_at"]).strftime("%H:%M:%S")
    return stamp(row["assessed_at"])


COLUMNS = [
    ("Endpoint", 0, "hostname"),
    ("LSA", 107, lambda r: summary(r, "lsa_protection", "lsa_configuration")),
    ("Credential Guard", 134, lambda r: summary(r, "credential_guard", "credential_guard_configuration")),
    ("SMB client", 96, lambda r: summary(r, "smb_client_signing")),
    ("SMB server", 96, lambda r: summary(r, "smb_server_signing")),
    ("Sysmon", 94, lambda r: summary(r, "sysmon")),
    ("Last assessment", 137, last_assessment),
]

COMPONENTS = (
    ("lsa_configuration", "LSA configuration"),
    ("lsa_protection", "LSA runtime"),
    ("credential_guard_configuration", "Credential Guard config"),
    ("credential_guard", "Credential Guard runtime"),
    ("smb_client_signing", "SMB client signing"),
    ("smb_server_signing", "SMB server signing"),
    ("sysmon", "Sysmon"),
)


def recommendations(row):
    if row["stale"] or row["status"] == "offline":
        yield "Check the agent connection. These results describe the last report."
    if not row["checks"]:
        yield "Start the Phase 05 agent and wait for the first assessment."
        return
    lsa = state(row, "lsa_protection")
    if lsa != "active":
        if state(row, "lsa_configuration") == "disabled":
            yield "Review the disabled RunAsPPL setting and check compatibility before enabling LSA protection."
        yield "Verify System log access and look for a WinInit 12 record from this boot."
    elif state(row, "lsa_configuration") == "disabled":
        yield "LSA protection is active despite RunAsPPL being zero. Review policy and firmware settings."
    guard = state(row, "credential_guard")
    if guard == "unknown":
        yield "Check access to the local Win32_DeviceGuard provider."
    elif guard == "disabled":
        if state(row, "credential_guard_configuration") == "configured":
            yield "Credential Guard is configured but not running. Check virtualization support and boot diagnostics."
        else:
            yield "Review Credential Guard support and policy for this endpoint."
    for role in ("client", "server"):
        signing = state(row, f"smb_{role}_signing")
        if signing == "disabled":
            yield f"Review SMB {role} compatibility before requiring signing."
        elif signing == "unknown":
            yield f"Verify the SMB {role} signing requirement locally."
    if state(row, "sysmon") != "active":
        yield "Check the Sysmon service, Operational channel and agent permissions."


class FleetTable(Table):
    def __init__(self, selected):
        badges = [c[0] for c in COLUMNS[1:-1]]
        super().__init__(COLUMNS, selected, "protection", badges, min_flex=100)
        self.history = Cells(self.view, badges + ["Last assessment"])
        self.compact = None
        self.view.horizontalScrollBar().rangeChanged.connect(self.fit_height)
        self.fit_height()

    def eventFilter(self, obj, event):
        if event.type() == QEvent.Type.Resize:
            # Share spare width across all seven columns. The hostname takes the remainder.
            compact = obj.width() < 800
            if compact != self.compact:
                self.compact = compact
                self.view.setStyleSheet("""
                    QTableView { font-size: 12px; }
                    QHeaderView::section { font-size: 12px; padding-right: 1px; }
                """ if compact else "")
            widths = (99, 116, 89, 89, 87, 123) if compact else [c[1] for c in COLUMNS[1:]]
            self.min_flex = 94 if compact else 128
            extra = max(0, obj.width() - self.min_flex - sum(widths))
            shares = (0, 0, 0, 0, 0, 0) if compact else (12, 14, 11, 11, 10, 16)
            for i, (width, share) in enumerate(zip(widths, shares), 1):
                self.view.setColumnWidth(i, width + extra * share // 100)
        result = super().eventFilter(obj, event)
        if event.type() in (QEvent.Type.MouseMove, QEvent.Type.Leave):
            self.history.hover = self.cells.hover
        return result

    def fit_height(self):
        rows = min(4, self.model.rowCount())
        height = rows * self.view.verticalHeader().defaultSectionSize() if rows else 130
        bar = self.view.horizontalScrollBar()
        self.setFixedHeight(self.view.horizontalHeader().height() + height +
                            (bar.sizeHint().height() if bar.maximum() else 0))

    def display(self, rows):
        for i, row in enumerate(self.model.items):
            if freshness(row) == "Stale":
                self.view.setItemDelegateForRow(i, None)
        self.show_rows(rows, "No endpoints registered", "Start an agent to receive protection assessments.")
        # The historical delegate mutes check values and highlights only the stale timestamp.
        self.history.colors = {}
        for i, row in enumerate(rows):
            if freshness(row) == "Stale":
                self.history.colors[last_assessment(row)] = "amber"
                self.view.setItemDelegateForRow(i, self.history)
        self.fit_height()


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


class Component(QFrame):
    def __init__(self, key, name):
        super().__init__()
        self.key = key
        inline = key == "sysmon"
        box = layout(self, inline, (15, 11, 15, 11), 14 if inline else 6)
        heading = layout(None, True, gap=6)
        heading.addWidget(label(name, "label"))
        if inline:
            heading.addSpacing(5)
        else:
            heading.addStretch()
        self.dot, self.status = label(), label("", "small")
        heading.addWidget(self.dot)
        heading.addWidget(self.status)
        box.addLayout(heading)
        self.evidence = Evidence()
        box.addWidget(self.evidence, 1 if inline else 0)
        if not inline:
            box.addStretch()

    def display(self, row, current):
        value = summary(row, self.key)
        tone = Cells.colors.get(value, "muted") if current else "muted"
        set_mark(self.dot, "dot", tone, 8)
        self.status.setText(value)
        self.status.setStyleSheet(f"color: {C[tone]}")
        self.evidence.setStyleSheet(f"color: {C['muted']}")
        self.evidence.display(row["checks"][self.key]["evidence"])


class Protection(QWidget):
    def __init__(self):
        super().__init__()
        self.selected = None
        self.columns = 0
        self.scroll = QScrollArea()
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setWidgetResizable(True)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        layout(self).addWidget(self.scroll)
        content = QWidget()
        self.scroll.setWidget(content)
        self.scroll.viewport().setAutoFillBackground(False)
        content.setAutoFillBackground(False)
        outer = layout(content, gap=14)

        fleet = panel()
        outer.addWidget(fleet)
        box = layout(fleet, margins=(1, 0, 1, 6), gap=0)
        metrics = layout(None, True, (15, 11, 15, 11), 14)
        self.metrics = {}
        for name, tip in (
            ("Endpoints", "All registered endpoints"),
            ("Current", "Online endpoints with a current assessment"),
            ("Stale", "Last report is stale or the endpoint is offline"),
            ("Awaiting", "Endpoints without an assessment"),
            ("Needs review", "Current assessments with recommendations"),
        ):
            if self.metrics:
                divider = line(True)
                divider.setFixedHeight(18)
                metrics.addWidget(divider)
            group = layout(None, True, gap=7)
            mark, title, value = label(), label(name, "muted"), label("—", "section")
            for item in (mark, title, value):
                item.setToolTip(tip)
                group.addWidget(item)
            group.addStretch()
            metrics.addLayout(group, 1)
            self.metrics[name] = mark, value
        box.addLayout(metrics)
        self.table = FleetTable(self.select)
        self.table.view.selectionModel().currentRowChanged.connect(self.row_changed)
        box.addWidget(self.table)

        self.detail = panel()
        outer.addWidget(self.detail)
        box = layout(self.detail, gap=0)
        header = layout(None, True, (15, 12, 15, 12), 8)
        self.mark, self.host = label(), label("", "section")
        self.host.setWordWrap(True)
        self.connection = label("", "small")
        self.age, self.when = label("", "label"), label("", "small")
        header.addWidget(self.mark)
        header.addWidget(self.host)
        header.addWidget(self.connection)
        header.addStretch()
        header.addWidget(self.age)
        header.addWidget(self.when)
        box.addLayout(header)
        self.checks = QWidget()
        box.addWidget(self.checks)
        self.grid = QGridLayout(self.checks)
        self.grid.setContentsMargins(0, 0, 0, 0)
        self.grid.setSpacing(0)
        self.components = [Component(*item) for item in COMPONENTS]

        self.advice = panel()
        outer.addWidget(self.advice)
        self.notes = layout(self.advice, margins=(15, 11, 15, 4), gap=0)
        heading = layout(None, True, (0, 0, 0, 9), 8)
        heading.addWidget(label("Recommendations", "section"))
        self.count = label("", "small")
        heading.addWidget(self.count)
        heading.addStretch()
        self.notes.addLayout(heading)
        self.entries = []
        self.detail.hide()
        self.advice.hide()
        outer.addStretch()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        columns = 3 if event.size().width() >= 980 else 2
        if self.columns == columns:
            return
        self.columns = columns
        # Keep configuration and runtime paired, vertically in wide windows and side by side in narrow ones.
        order = (0, 2, 4, 1, 3, 5) if columns == 3 else range(6)
        for i, key in enumerate(order):
            self.grid.addWidget(self.components[key], i // columns, i % columns)
        self.grid.addWidget(self.components[-1], 6 // columns, 0, 1, columns)
        for i in range(3):
            self.grid.setColumnStretch(i, int(i < columns))
        self.grid_lines()

    def grid_lines(self):
        for i, item in enumerate(self.components):
            right = i != 6 and (i < 4 if self.columns == 3 else i % 2 == 0)
            item.setObjectName("component")
            item.setStyleSheet(f"#component {{border-top: 1px solid {C['line']};"
                               f"border-right: {int(right)}px solid {C['line']};}}")

    def refresh_icons(self):
        set_mark(self.mark, "endpoints", size=16)
        for (mark, _), (glyph, tone) in zip(self.metrics.values(), (
            ("endpoints", "muted"), ("dot", "green"), ("dot", "amber"),
            ("dot", "subtle"), ("detections", "muted"),
        )):
            set_mark(mark, glyph, tone, 9 if glyph == "dot" else 15)
        self.grid_lines()
        if self.selected:
            self.render_selection()

    def display(self, rows):
        if rows and self.table.model.items == rows:
            return
        results = rows or []
        counts = {"Endpoints": len(results), "Current": 0, "Stale": 0, "Awaiting": 0, "Needs review": 0}
        for row in results:
            age = freshness(row)
            counts[age] += 1
            if age == "Current" and any(recommendations(row)):
                counts["Needs review"] += 1
        for name, (_, value) in self.metrics.items():
            value.setText(f"{counts[name]:,}" if rows is not None else "—")
        hostname = self.selected["hostname"] if self.selected else None
        self.table.display(results)
        self.detail.setVisible(bool(rows))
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
            self.scroll.verticalScrollBar().setValue(0)
        self.selected = row
        self.render_selection()

    def render_selection(self):
        row = self.selected
        age = freshness(row)
        tone = {"Current": "green", "Stale": "amber", "Awaiting": "muted"}[age]
        self.host.setText(row["hostname"])
        self.connection.setText(row["status"].title())
        self.age.setText("Awaiting report" if age == "Awaiting" else age + " assessment")
        self.age.setStyleSheet(f"color: {C[tone]}")
        self.when.setText(local(row["assessed_at"]).strftime("·   %d %b %Y  %H:%M:%S") if row["assessed_at"] else "")
        self.checks.setVisible(bool(row["checks"]))
        if row["checks"]:
            for item in self.components:
                item.display(row, age == "Current")
        advice = list(recommendations(row))
        self.count.setText(str(len(advice)))
        for i, text in enumerate(advice or ["No changes suggested by these checks."]):
            if i == len(self.entries):
                entry = QWidget()
                box = layout(entry, gap=0)
                box.addWidget(line())
                body = layout(None, True, (0, 9, 0, 9), 9)
                mark, message = label(), label()
                message.setWordWrap(True)
                message.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                body.addWidget(mark, 0, Qt.AlignmentFlag.AlignTop)
                body.addWidget(message, 1)
                box.addLayout(body)
                self.notes.addWidget(entry)
                self.entries.append((entry, mark, message))
            entry, mark, message = self.entries[i]
            set_mark(mark, "arrow" if advice else "check", "subtle" if advice else "green", 15)
            message.setText(text)
        for i, (entry, _, _) in enumerate(self.entries):
            entry.setVisible(i < max(1, len(advice)))
