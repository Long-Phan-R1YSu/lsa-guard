import math
import ntpath
from datetime import datetime, timedelta
from html import escape

from PySide6.QtCore import QAbstractTableModel, QEvent, QModelIndex, QRectF, Qt
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import (
    QAbstractItemView, QComboBox, QFrame, QHeaderView, QHBoxLayout, QLabel, QListView,
    QPushButton, QStackedLayout, QStyledItemDelegate, QTableView, QToolTip, QVBoxLayout, QWidget,
)

from style import C, icon


def layout(parent, horizontal=False, margins=(0, 0, 0, 0), gap=12):
    box = QHBoxLayout(parent) if horizontal else QVBoxLayout(parent)
    box.setContentsMargins(*margins)
    box.setSpacing(gap)
    return box


def panel():
    frame = QFrame()
    frame.setObjectName("panel")
    return frame


def line(vertical=False):
    frame = QFrame()
    frame.setObjectName("rule")
    if vertical:
        frame.setFixedWidth(1)
    else:
        frame.setFixedHeight(1)
    return frame


def label(text="", role=""):
    widget = QLabel()
    widget.setTextFormat(Qt.TextFormat.PlainText)
    widget.setText(text)
    widget.setObjectName(role)
    return widget


def button(text, action, role=""):
    widget = QPushButton(text)
    widget.setObjectName(role)
    widget.setCursor(Qt.CursorShape.PointingHandCursor)
    widget.clicked.connect(action)
    return widget


class Combo(QComboBox):
    def __init__(self, choices):
        super().__init__()
        self.setView(QListView())
        self.addItems(choices)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def paintEvent(self, event):
        super().paintEvent(event)
        painter = QPainter(self)
        icon("down", size=15).paint(painter, self.width() - 25, (self.height() - 15) // 2, 15, 15)
        painter.end()


def local(iso):
    return datetime.fromisoformat(iso).astimezone()


def stamp(iso):
    return local(iso).strftime("%d %b  %H:%M:%S")


EVENT_NAMES = {1: "Process created", 10: "Process access", 11: "File created",
               12: "LSASS protection", 4624: "Successful logon", 4625: "Failed logon",
               4672: "Special privileges assigned", 4688: "Process created",
               4776: "Credential validation", 5140: "Network share accessed",
               5145: "Network share access check"}


def channel(row):
    return "Sysmon" if row["channel"] == "Microsoft-Windows-Sysmon/Operational" else row["channel"]


def activity(row):
    fields = row["fields"]
    name = EVENT_NAMES.get(row["event_id"], row["provider"])
    if row["event_id"] == 10:
        detail = " → ".join(ntpath.basename(fields[k]) for k in ("SourceImage", "TargetImage") if fields.get(k))
    else:
        detail = next((ntpath.basename(fields[k]) for k in ("TargetFilename", "NewProcessName",
                       "Image", "TargetUserName", "SubjectUserName", "ShareName") if fields.get(k)), "")
    return f"{name}  ·  {detail}" if detail else name


# Each table has one flexible column. The remaining widths are in logical pixels.
EVENTS = [("Time", 152, lambda r: stamp(r["timestamp"])), ("Endpoint", 155, "hostname"),
          ("Channel", 106, channel), ("Event ID", 88, "event_id"), ("Activity", 0, activity)]
def measurement(row, key):
    value = (row.get("metrics") or {}).get(key)
    if value is None:
        return "Unknown"
    if key == "cpu_percent":
        return f"{value:.2f}%"
    if key == "ram_bytes":
        return f"{value / 1048576:.1f} MiB"
    if key == "delivery_ms":
        return f"{value:,.1f} ms"
    return f"{value:,}"


ENDPOINTS = [("Hostname", 142, "hostname"), ("Status", 108, lambda r: r["status"].title()),
             ("Agent CPU", 100, lambda r: measurement(r, "cpu_percent")),
             ("RAM", 110, lambda r: measurement(r, "ram_bytes")),
             ("Delivery", 115, lambda r: measurement(r, "delivery_ms")),
             ("Queue", 94, lambda r: measurement(r, "queue_size")),
             ("Dropped", 98, lambda r: measurement(r, "dropped_events")),
             ("IP address", 140, "ip"), ("Operating system", 0, "os"),
             ("Last heartbeat", 156, lambda r: stamp(r["last_seen"]))]
ALERTS = [("Last seen", 152, lambda r: stamp(r["last_seen"])), ("Severity", 111, "severity"),
          ("Category", 95, lambda r: r.get("category", "LSASS")), ("Endpoint", 134, "hostname"),
          ("Detection reason", 0, "reason"), ("MITRE ATT&CK", 132, "mitre_id")]


class Rows(QAbstractTableModel):
    def __init__(self, columns, parent):
        super().__init__(parent)
        self.columns, self.items, self.cells = columns, [], []

    def replace(self, items):
        if self.items == items:
            return
        cells = []
        for item in items:
            cells.append([str((key(item) if callable(key) else item.get(key)) or "—")
                          for _, _, key in self.columns])
        self.beginResetModel()
        self.items, self.cells = items, cells
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return len(self.items)

    def columnCount(self, parent=QModelIndex()):
        return len(self.columns)

    def headerData(self, section, orientation, role):
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return self.columns[section][0]

    def data(self, index, role):
        if not index.isValid():
            return None
        if role == Qt.ItemDataRole.DisplayRole:
            return self.cells[index.row()][index.column()]
        if role == Qt.ItemDataRole.ToolTipRole:
            return "<span>" + escape(self.cells[index.row()][index.column()]) + "</span>"


class Badge(QStyledItemDelegate):
    def paint(self, painter, option, index):
        painter.save()
        text = index.data()
        key = {"High": "red", "Medium": "amber", "Low": "blue", "Online": "green",
               "Active": "green", "Configured": "blue", "Disabled": "amber",
               "Required": "green", "Optional": "amber"}.get(text, "muted")
        base = QColor(C[key])
        option.text = ""
        painter.fillRect(option.rect, QColor(C["active"] if self.parent().selectionModel().isRowSelected(index.row())
                                             else C["panel"]))
        painter.setPen(QColor(C["line"]))
        painter.drawLine(option.rect.bottomLeft(), option.rect.bottomRight())
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        font = painter.font()
        font.setPixelSize(12)
        font.setWeight(font.Weight.DemiBold)
        painter.setFont(font)
        width = painter.fontMetrics().horizontalAdvance(text) + 26
        rect = QRectF(option.rect.left() + 12, option.rect.center().y() - 11, width, 23)
        bg = QColor(base)
        bg.setAlpha(32)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(bg)
        painter.drawRoundedRect(rect, 7, 7)
        painter.setBrush(base)
        painter.drawEllipse(rect.left() + 8, rect.top() + 9, 5, 5)
        painter.setPen(base)
        painter.drawText(rect.adjusted(17, 0, -4, 0), Qt.AlignmentFlag.AlignVCenter, text)
        painter.restore()


class Table(QWidget):
    def __init__(self, columns, opened, badges=("Status", "Severity"), min_flex=190):
        super().__init__()
        self.stack = QStackedLayout(self)
        self.view = QTableView()
        self.model = Rows(columns, self.view)
        self.min_flex = min_flex
        self.view.setModel(self.model)
        self.view.setShowGrid(False)
        self.view.verticalHeader().hide()
        self.view.verticalHeader().setDefaultSectionSize(43)
        self.view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.view.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.view.setWordWrap(False)
        self.view.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.view.setMouseTracking(True)
        self.view.viewport().setCursor(Qt.CursorShape.PointingHandCursor)
        self.view.clicked.connect(lambda i: opened(self.model.items[i.row()]))
        self.view.activated.connect(lambda i: opened(self.model.items[i.row()]) if self.isVisible() else None)
        header = self.view.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        header.setFixedHeight(36)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setMinimumSectionSize(70)
        header.setHighlightSections(False)
        for i, (name, width, _) in enumerate(columns):
            if width:
                self.view.setColumnWidth(i, width)
            else:
                self.flex = i
            if name in badges:
                self.view.setItemDelegateForColumn(i, Badge(self.view))
        self.view.viewport().installEventFilter(self)
        self.stack.addWidget(self.view)
        self.empty = QWidget()
        box = layout(self.empty, gap=6)
        box.addStretch()
        self.caption = label("", "section")
        self.hint = label("", "muted")
        for widget in (self.caption, self.hint):
            widget.setAlignment(Qt.AlignmentFlag.AlignCenter)
            box.addWidget(widget)
        box.addStretch()
        self.stack.addWidget(self.empty)
        self.message("Loading…")

    def eventFilter(self, obj, event):
        if event.type() == QEvent.Type.Resize:
            used = sum(self.view.columnWidth(i) for i in range(len(self.model.columns)) if i != self.flex)
            self.view.setColumnWidth(self.flex, max(self.min_flex, obj.width() - used))
        return False

    def message(self, title, hint=""):
        self.caption.setText(title)
        self.hint.setText(hint)
        self.stack.setCurrentWidget(self.empty)

    def show_rows(self, rows, title, hint):
        self.model.replace(rows)
        if rows:
            self.stack.setCurrentWidget(self.view)
        else:
            self.message(title, hint)


class Volume(QWidget):
    def __init__(self):
        super().__init__()
        self.values = []
        self.setMinimumHeight(86)
        self.setMouseTracking(True)
        self.hover = -1

    def set_data(self, data):
        self.values = data["volume"] if data else []
        if data:
            self.start = local(data["start"])
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(QColor(C["muted"]))
        if not any(self.values):
            text = "No events in the last 30 minutes" if self.values else "Waiting for activity data"
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, text)
            p.end()
            return
        font = p.font()
        font.setPixelSize(12)
        p.setFont(font)
        peak = max(self.values)
        step = 10 ** max(0, len(str(peak)) - 2)
        top = max(2, math.ceil(peak / (2 * step)) * 2 * step)
        h = self.height() - 37
        self.left = p.fontMetrics().horizontalAdvance(f"{top:,}") + 14
        self.dx = (self.width() - self.left - 10) / len(self.values)
        for i in range(3):
            y = int(10 + i * h / 2)
            p.setPen(QColor(C["subtle"]))
            p.drawText(0, y + 4, f"{top * (2 - i) // 2:,}")
            p.setPen(QColor(C["grid"]))
            p.drawLine(self.left, y, self.width() - 5, y)
        for i, value in enumerate(self.values):
            center = self.left + (i + 0.5) * self.dx
            height = value * h / top
            if value:
                w = min(24, self.dx * 0.62)
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QColor(C["blue" if i == self.hover else "bars"]))
                p.drawRoundedRect(QRectF(center - w / 2, 10 + h - height, w, height), 3, 3)
            if i in (0, 5, 10, 15, 20, 25, 29):
                p.setPen(QColor(C["subtle"]))
                p.drawText(int(center - 16), self.height() - 4, (self.start + timedelta(minutes=i)).strftime("%H:%M"))
        p.end()

    def mouseMoveEvent(self, event):
        if any(self.values) and hasattr(self, "dx"):
            i = math.floor((event.position().x() - self.left) / self.dx)
            if 0 <= i < len(self.values) and self.hover != i:
                self.hover = i
                time = self.start + timedelta(minutes=i)
                QToolTip.showText(event.globalPosition().toPoint(), f"{time:%H:%M}   ·   {self.values[i]:,} events", self)
                self.update()

    def leaveEvent(self, event):
        self.hover = -1
        self.update()
