from pathlib import Path
from urllib.parse import urlencode

from PySide6.QtCore import QDateTime
from PySide6.QtWidgets import QFileDialog, QWidget

from style import C, set_icon, set_mark
from widgets import Combo, DateField, button, label, layout, line, panel


class Reports(QWidget):
    def __init__(self, client):
        super().__init__()
        self.client = client
        self.ready = False
        outer = layout(self, gap=10)
        scope = panel()
        outer.addWidget(scope)
        box = layout(scope, margins=(18, 16, 18, 16), gap=12)
        header = layout(None, True, gap=9)
        self.funnel = label()
        header.addWidget(self.funnel)
        header.addWidget(label("Filters", "section"))
        header.addStretch()
        box.addLayout(header)
        today = QDateTime.currentDateTimeUtc().date()
        self.start, self.end = DateField(today.addDays(-6)), DateField(today)
        for editor in (self.start, self.end):
            editor.setCalendarPopup(True)
            editor.setDisplayFormat("dd MMM yyyy")
            editor.setToolTip("Both dates are included. Exports use UTC.")
        self.host = Combo(["All endpoints"])
        self.category = Combo(["All categories", "LSASS", "SAM", "NTLM"])
        fields = layout(None, True)
        for title, widget in (("Endpoint", self.host), ("Category", self.category),
                              ("From (UTC)", self.start), ("Through (UTC)", self.end)):
            field = layout(None, gap=6)
            field.addWidget(label(title, "label"))
            field.addWidget(widget)
            fields.addLayout(field, 1)
        box.addLayout(fields)
        box.addWidget(line())
        self.buttons = []
        self.marks = []
        for name, text, kind in (
            ("Security report", "Endpoint details, latest protection, performance, detections and evidence.", "summary.pdf"),
            ("Events", "A category limits this export to events linked to matching detections.", "events.csv"),
            ("Detections", "Detections first seen in the date range, including severity, reason and MITRE ATT&CK.", "detections.csv"),
        ):
            row = layout(None, True, gap=10)
            mark = label()
            row.addWidget(mark)
            self.marks.append(mark)
            title = label(name, "label")
            title.setToolTip(text)
            row.addWidget(title, 1)
            if kind == "events.csv":
                self.category.currentIndexChanged.connect(
                    lambda index, field=title: field.setText("Linked events" if index else "Events"))
            pdf = kind.endswith(".pdf")
            action = button("Export PDF" if pdf else "Export CSV",
                            lambda checked=False, k=kind: self.export(k), "primary" if pdf else "")
            action.setFixedWidth(124)
            action.setToolTip(text)
            action.setAccessibleName(f"Export {name.lower()} as {'PDF' if pdf else 'CSV'}")
            action.setEnabled(False)
            self.buttons.append(action)
            row.addWidget(action)
            box.addLayout(row)
        self.note = label("", "muted")
        self.note.setWordWrap(True)
        outer.addWidget(self.note)
        outer.addStretch()

    def refresh_icons(self):
        set_mark(self.funnel, "filter", size=17)
        for mark, action, glyph in zip(self.marks, self.buttons, ("reports", "file", "detections")):
            set_mark(mark, glyph, size=19)
            set_icon(action, "download", "white" if action.objectName() == "primary" else "muted", 15)
        self.note.setStyleSheet("")

    def display(self, data):
        self.ready = data is not None
        if not self.ready:
            self.note.clear()
        self.host.set_endpoints([row["hostname"] for row in data or []])
        for action in self.buttons:
            action.setEnabled(self.ready and "export" not in self.client.pending)

    def export(self, kind):
        if self.start.date() > self.end.date():
            self.finished(None, "Start date must precede or match the end date.")
            return
        params = {"start": self.start.date().toString("yyyy-MM-dd"),
                  "end": self.end.date().toString("yyyy-MM-dd")}
        if self.host.currentIndex():
            params["hostname"] = self.host.currentText()
        if self.category.currentIndex():
            params["category"] = self.category.currentText()
        ext = kind.split(".")[1]
        name = f"lsa-guard-{params['start']}-{params['end']}-{kind}"
        destination, _ = QFileDialog.getSaveFileName(self, "Save report", name, f"{ext.upper()} (*.{ext})")
        if not destination:
            return
        if not destination.lower().endswith("." + ext):
            self.finished(None, f"Choose a file with the .{ext} extension.")
            return
        self.note.setStyleSheet("")
        self.note.setText("Preparing export…")
        for action in self.buttons:
            action.setEnabled(False)
        self.client.get("export", "/reports/" + kind + "?" + urlencode(params), self.finished, destination)

    def finished(self, destination, error):
        for action in self.buttons:
            action.setEnabled(self.ready)
        self.note.setStyleSheet(f"color: {C['red' if error else 'green']};")
        self.note.setText(error or f"Saved {Path(destination).name}")
