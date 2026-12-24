from pathlib import Path
from urllib.parse import urlencode

from PySide6.QtCore import QDateTime
from PySide6.QtWidgets import QFileDialog, QWidget

from style import set_mark, set_tone
from widgets import Combo, DateField, IconButton, divider, label, layout, panel


class Reports(QWidget):
    def __init__(self, client):
        super().__init__()
        self.client = client
        self.ready = False
        box = layout(self, gap=12)
        filters = panel(box)
        header = layout(None, True, gap=8)
        self.funnel = label()
        self.funnel.setToolTip("Report filters")
        header.addWidget(self.funnel)
        header.addWidget(label("Filters", "section"))
        header.addStretch()
        filters.addLayout(header)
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
        filters.addLayout(fields)
        exports = panel(box)
        exports.addWidget(label("Export", "section"))
        self.buttons = []
        self.marks = []
        for name, text, kind in (
            ("Security report", "Endpoint details, latest protection, performance, detections and evidence.", "summary.pdf"),
            ("Events", "A category limits this export to events linked to matching detections.", "events.csv"),
            ("Detections", "Detections first seen in the date range, including severity, reason and MITRE ATT&CK.", "detections.csv"),
        ):
            exports.addWidget(divider())
            row = layout(None, True, gap=12)
            mark = label()
            mark.setToolTip(name)
            row.addWidget(mark)
            self.marks.append(mark)
            title = label(name, "label")
            title.setToolTip(text)
            description = layout(None, gap=3)
            description.addWidget(title)
            description.addWidget(label(text, "small"))
            row.addLayout(description, 1)
            if kind == "events.csv":
                self.category.currentIndexChanged.connect(
                    lambda index, field=title: field.setText("Linked events" if index else "Events"))
            extension = kind.rsplit(".", 1)[1].upper()
            row.addWidget(label(extension, "small"))
            action = IconButton("download", f"Export {name.lower()} as {extension}",
                                lambda checked=False, k=kind: self.export(k))
            action.setEnabled(False)
            self.buttons.append(action)
            row.addWidget(action)
            exports.addLayout(row)
        self.note = label("", "secondary")
        self.note.setWordWrap(True)
        box.addWidget(self.note)
        box.addStretch()

    def refresh_icons(self):
        set_mark(self.funnel, "filter", size=17)
        for mark, glyph in zip(self.marks, ("reports", "file", "detections")):
            set_mark(mark, glyph, size=19)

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
        set_tone(self.note, "")
        self.note.setText("Preparing export…")
        for action in self.buttons:
            action.setEnabled(False)
        self.client.get("export", "/reports/" + kind + "?" + urlencode(params), self.finished, destination)

    def finished(self, destination, error):
        for action in self.buttons:
            action.setEnabled(self.ready)
        set_tone(self.note, "critical" if error else "success")
        self.note.setText(error or f"Saved {Path(destination).name}")
