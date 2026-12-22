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
        outer = layout(self, gap=14)
        scope = panel()
        outer.addWidget(scope)
        box = layout(scope, margins=(18, 15, 18, 15))
        header = layout(None, True, gap=9)
        self.funnel = label()
        header.addWidget(self.funnel)
        header.addWidget(label("Report filters", "section"))
        header.addStretch()
        box.addLayout(header)
        today = QDateTime.currentDateTimeUtc().date()
        self.start, self.end = DateField(today.addDays(-6)), DateField(today)
        for editor in (self.start, self.end):
            editor.setCalendarPopup(True)
            editor.setDisplayFormat("dd MMM yyyy")
        self.host = Combo(["All endpoints"])
        self.category = Combo(["All categories", "LSASS", "SAM", "NTLM"])
        fields = layout(None, True)
        for title, widget in (("Endpoint", self.host), ("Detection category", self.category),
                              ("From (UTC)", self.start), ("Through (UTC)", self.end)):
            field = layout(None, gap=6)
            field.addWidget(label(title, "label"))
            field.addWidget(widget)
            fields.addLayout(field, 1)
        box.addLayout(fields)
        box.addWidget(label("Exports include both dates and all matching records.", "small"))

        exports = panel()
        outer.addWidget(exports)
        box = layout(exports, margins=(18, 16, 18, 16), gap=15)
        self.buttons = []
        self.marks = []
        for name, text, kind in (
            ("Security report", "Endpoint details, latest protection, performance, detections and evidence.", "summary.pdf"),
            ("Events", "A category limits this export to events linked to matching detections.", "events.csv"),
            ("Detections", "Alerts first seen in the date range, with severity, reason and MITRE mapping.", "detections.csv"),
        ):
            if self.buttons:
                box.addWidget(line())
            row = layout(None, True, gap=13)
            mark = label()
            row.addWidget(mark)
            self.marks.append(mark)
            info = layout(None, gap=3)
            info.addWidget(label(name, "label"))
            caption = label(text, "small")
            caption.setWordWrap(True)
            info.addWidget(caption)
            row.addLayout(info, 1)
            pdf = kind.endswith(".pdf")
            action = button("Export PDF" if pdf else "Export CSV",
                            lambda checked=False, k=kind: self.export(k), "primary" if pdf else "")
            action.setFixedWidth(124)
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
        hosts = [row["hostname"] for row in data or []]
        if hosts != [self.host.itemText(i) for i in range(1, self.host.count())]:
            selected = self.host.currentText()
            self.host.clear()
            self.host.addItems(["All endpoints", *hosts])
            if selected in hosts:
                self.host.setCurrentText(selected)
        for action in self.buttons:
            action.setEnabled(self.ready and "export" not in self.client.pending)

    def export(self, kind):
        if self.start.date() > self.end.date():
            self.finished(None, "Choose a start date on or before the end date.")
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
