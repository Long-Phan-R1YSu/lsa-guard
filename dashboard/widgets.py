import math
import ntpath
from datetime import datetime, timedelta
from html import escape

from PySide6.QtCore import QAbstractTableModel, QEvent, QModelIndex, QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QDateEdit, QFrame, QHeaderView, QHBoxLayout, QLabel, QListView,
    QPushButton, QStyle, QStyledItemDelegate, QTableView, QVBoxLayout, QWidget,
)

from style import C, CONTROL_RADIUS, PANEL_RADIUS, icon, rounded_region, set_icon, set_mark, tint, ui_font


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


class IconButton(QPushButton):
    def __init__(self, glyph, hint, action):
        super().__init__()
        self.setObjectName("tool")
        self.setFixedSize(32, 32)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.set_action(glyph, hint)
        self.clicked.connect(action)
        self.toggled.connect(self.refresh_icon)

    def set_action(self, glyph, hint):
        self.glyph = glyph
        self.setToolTip(hint)
        self.setAccessibleName(hint)
        self.refresh_icon()

    def refresh_icon(self):
        tone = "red" if self.glyph == "trash" else "blue" if self.isChecked() else "muted"
        set_icon(self, self.glyph, tone, 16)

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.PaletteChange and hasattr(self, "glyph"):
            self.refresh_icon()


class Check(QCheckBox):
    def paintEvent(self, event):
        super().paintEvent(event)
        if self.isChecked():
            painter = QPainter(self)
            icon("check", "white", 12).paint(painter, 2, (self.height() - 12) // 2, 12, 12)
            painter.end()


class DateField(QDateEdit):
    def paintEvent(self, event):
        super().paintEvent(event)
        painter = QPainter(self)
        icon("calendar", size=15).paint(painter, self.width() - 26, (self.height() - 15) // 2, 15, 15)
        painter.end()


class Combo(QComboBox):
    def __init__(self, choices):
        super().__init__()
        self.setView(QListView())
        self.addItems(choices)
        self.setCursor(Qt.CursorShape.PointingHandCursor)

    def showPopup(self):
        super().showPopup()
        popup = self.view().window()
        if popup.windowType() == Qt.WindowType.Popup:
            popup.setMask(rounded_region(popup.rect(), CONTROL_RADIUS))

    def set_endpoints(self, hosts):
        if hosts == getattr(self, "_hosts", []):
            return
        self._hosts = hosts
        previous = self.currentText()
        self.blockSignals(True)
        self.clear()
        self.addItems(["All endpoints", *hosts])
        if previous in hosts:
            self.setCurrentText(previous)
        self.blockSignals(False)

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
EVENTS = [("Time", 140, lambda r: stamp(r["timestamp"])), ("Endpoint", 154, "hostname"),
          ("Channel", 116, channel), ("Event ID", 86, "event_id"), ("Activity", 0, activity)]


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


ENDPOINTS = [("Endpoint", 128, "hostname"), ("Status", 84, lambda r: r["status"].title()),
             ("Agent CPU", 88, lambda r: measurement(r, "cpu_percent")),
             ("RAM", 85, lambda r: measurement(r, "ram_bytes")),
             ("Delivery", 88, lambda r: measurement(r, "delivery_ms")),
             ("Queue", 84, lambda r: measurement(r, "queue_size")),
             ("Dropped", 82, lambda r: measurement(r, "dropped_events")),
             ("IP address", 122, "ip"), ("Operating system", 0, "os"),
             ("Last heartbeat", 124, lambda r: stamp(r["last_seen"]))]
ALERTS = [("Last seen", 124, lambda r: stamp(r["last_seen"])), ("Severity", 102, "severity"),
          ("Category", 86, lambda r: r.get("category", "LSASS")), ("Endpoint", 126, "hostname"),
          ("Reason", 0, "reason"), ("MITRE ATT&CK", 118, "mitre_id")]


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


class Cells(QStyledItemDelegate):
    colors = {"High": "red", "Medium": "amber", "Low": "blue", "Online": "green",
              "Active": "green", "Configured": "blue", "Disabled": "amber",
              "Required": "green", "Optional": "amber"}

    def __init__(self, view, badges):
        super().__init__(view)
        self.badges = badges
        self.hover = -1
        self.mono = ui_font(technical=True)

    def paint(self, painter, option, index):
        painter.save()
        selected = option.state & QStyle.StateFlag.State_Selected
        fill = "active" if selected else "hover" if self.hover == index.row() else "panel"
        rect = option.rect
        painter.fillRect(rect, QColor(C[fill]))
        painter.setPen(QColor(C["grid"]))
        painter.drawLine(rect.bottomLeft(), rect.bottomRight())
        painter.setClipRect(rect)
        rect = rect.adjusted(15, 0, -7, -1)
        text = index.data()
        name = index.model().columns[index.column()][0]
        font = option.font
        tone = "text"
        if name in self.badges:
            tone = self.colors.get(text, "subtle")
            font.setWeight(QFont.Weight.Medium)
            painter.setFont(font)
            painter.setRenderHint(QPainter.RenderHint.Antialiasing)
            ink = QColor(C[tone])
            painter.setPen(Qt.PenStyle.NoPen)
            if name == "Severity":
                box = QRectF(rect.x(), rect.center().y() - 10, painter.fontMetrics().horizontalAdvance(text) + 26, 21)
                painter.setBrush(tint(C[tone], C[fill]))
                painter.drawRoundedRect(box, 4, 4)
                rect.adjust(7, 0, 0, 0)
            if text != "—":
                painter.setBrush(ink)
                painter.drawEllipse(QPointF(rect.x() + 3, rect.center().y() + .5), 3, 3)
                rect.adjust(12, 0, 0, 0)
        elif name == "Channel":
            glyph, color = {"Security": ("protection", "violet"), "Sysmon": ("layers", "blue"),
                            "System": ("endpoints", "muted")}.get(text, ("live", "muted"))
            icon(glyph, color, 14).paint(painter, rect.x(), rect.center().y() - 7, 14, 14)
            rect.adjust(21, 0, 0, 0)
            tone = "muted"
        elif name in ("Event ID", "MITRE ATT&CK", "IP address"):
            font = self.mono
            tone = {"Event ID": "muted", "MITRE ATT&CK": "blue"}.get(name, "text")
            if name == "IP address":
                font = QFont(self.mono)
                font.setLetterSpacing(QFont.SpacingType.AbsoluteSpacing, -0.15)
                rect.setRight(option.rect.right())
        elif name in ("Time", "Last seen", "Last heartbeat", "Last assessment"):
            font.setPixelSize(12)
            tone = "muted"
        elif name in ("Hostname", "Endpoint"):
            font.setWeight(QFont.Weight.Medium)
        elif text == "Unknown":
            tone = "subtle"
        painter.setFont(font)
        fm = painter.fontMetrics()
        align = Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft
        text = fm.elidedText(text, Qt.TextElideMode.ElideRight, rect.width())
        if name == "Activity" and "·" in text:
            title, detail = text.split("·", 1)
            painter.setPen(QColor(C["text"]))
            painter.drawText(rect, align, title)
            rect.adjust(fm.horizontalAdvance(title), 0, 0, 0)
            text, tone = "·" + detail, "muted"
        painter.setPen(QColor(C[tone]))
        painter.drawText(rect, align, text)
        painter.restore()


class Table(QFrame):
    def __init__(self, columns, opened, symbol="live", badges=("Status", "Severity"), min_flex=165, toolbar=None):
        super().__init__()
        self.setObjectName("panel")
        self.toolbar = toolbar
        box = layout(self, gap=0)
        if toolbar is not None:
            box.addLayout(toolbar)
        self.view = QTableView()
        box.addWidget(self.view, 1)
        self.model = Rows(columns, self.view)
        self.min_flex = min_flex
        self.view.setModel(self.model)
        self.cells = Cells(self.view, badges)
        self.view.setItemDelegate(self.cells)
        self.view.setShowGrid(False)
        self.view.verticalHeader().hide()
        self.view.verticalHeader().setDefaultSectionSize(36)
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
        header.setFixedHeight(32)
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setMinimumSectionSize(70)
        header.setHighlightSections(False)
        for i, (_, width, _) in enumerate(columns):
            if width:
                self.view.setColumnWidth(i, width)
            else:
                self.flex = i
        self.symbol = symbol
        self.empty = QWidget(self.view.viewport())
        self.empty.setCursor(Qt.CursorShape.ArrowCursor)
        box = layout(self.empty, gap=5)
        box.addStretch()
        self.mark = label()
        self.mark.setContentsMargins(0, 0, 0, 4)
        self.caption = label("", "label")
        for widget in (self.mark, self.caption):
            widget.setAlignment(Qt.AlignmentFlag.AlignCenter)
            box.addWidget(widget)
        box.addStretch()
        self.view.installEventFilter(self)
        self.view.viewport().installEventFilter(self)
        self.message("Loading…")

    def eventFilter(self, obj, event):
        if obj is self.view:
            # Clip the header, viewport and scrollbars together inside the frame.
            if event.type() == QEvent.Type.Resize:
                obj.setMask(rounded_region(obj.rect(), PANEL_RADIUS - self.frameWidth(),
                                           square_top=self.toolbar is not None))
            return False
        if event.type() == QEvent.Type.Resize:
            used = sum(self.view.columnWidth(i) for i in range(len(self.model.columns)) if i != self.flex)
            self.view.setColumnWidth(self.flex, max(self.min_flex, obj.width() - used))
            self.empty.setGeometry(obj.rect())
            self.mark.setVisible(obj.height() >= 108)
        elif event.type() in (QEvent.Type.MouseMove, QEvent.Type.Leave):
            row = self.view.rowAt(int(event.position().y())) if event.type() == QEvent.Type.MouseMove else -1
            if row != self.cells.hover:
                for changed in (self.cells.hover, row):
                    if 0 <= changed < self.model.rowCount():
                        obj.update(0, self.view.rowViewportPosition(changed), obj.width(), self.view.rowHeight(changed))
                self.cells.hover = row
        return False

    def header_height(self):
        toolbar = self.toolbar.sizeHint().height() if self.toolbar is not None else 0
        return toolbar + self.view.horizontalHeader().height() + 2 * self.frameWidth()

    def limit_height(self):
        # Leave short lists at their natural height. Longer lists scroll in the available space.
        bar = self.view.horizontalScrollBar()

        def resize():
            rows = self.model.rowCount()
            height = rows * self.view.verticalHeader().defaultSectionSize() if rows else 136
            if bar.maximum():
                height += bar.sizeHint().height()
            self.setMaximumHeight(self.header_height() + height)

        bar.rangeChanged.connect(resize)
        self.model.modelReset.connect(resize)
        resize()

    def message(self, title, hint=""):
        self.model.replace([])
        set_mark(self.mark, self.symbol, "subtle", 24)
        self.caption.setText(title)
        self.empty.setToolTip(hint)
        self.empty.setAccessibleDescription(hint)
        self.empty.show()

    def show_rows(self, rows, title, hint=""):
        if rows:
            self.empty.hide()
            self.model.replace(rows)
        else:
            self.message(title, hint)


class Volume(QWidget):
    """One sample per server minute. The last minute can still be in progress."""

    def __init__(self):
        super().__init__()
        self.values = []
        self.setMinimumHeight(92)
        self.setMouseTracking(True)
        self.hover = -1
        self.bars = False

    def set_data(self, data):
        values = data["volume"] if data else []
        start = local(data["start"]) if data else None
        if values == self.values and start == getattr(self, "start", None):
            return
        self.values, self.start = values, start
        if self.hover >= len(self.values):
            self.hover = -1
        self.update()

    def set_bars(self, bars):
        if bars == self.bars:
            return
        self.bars = bars
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.setPen(QColor(C["subtle"]))
        font = p.font()
        font.setPixelSize(12)
        font.setWeight(QFont.Weight.Medium)
        p.setFont(font)
        if not self.values:
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "Waiting for activity data")
            p.end()
            return

        n = len(self.values)
        peak = max(self.values)
        # Choose an integer scale with room for the time labels on short windows.
        intervals = min(4, max(2, (self.height() - 30) // 30))
        rough = max(1, peak / intervals)
        unit = 10 ** math.floor(math.log10(rough))
        step = next(m * unit for m in (1, 2, 3, 4, 5, 6, 8, 10) if m * unit >= rough)
        intervals = max(2, math.ceil(peak / step)) if peak else intervals
        top = intervals * step
        fm = p.fontMetrics()
        left = fm.horizontalAdvance(f"{top:,}") + 15
        right = self.width() - fm.horizontalAdvance("00:00") // 2 - 2
        y0, base = 9, self.height() - 26
        height = base - y0
        grid = QPen(QColor(C["grid"]), 1)
        grid.setCosmetic(True)
        for i in range(intervals + 1):
            y = round(base - i * height / intervals)
            p.setPen(QColor(C["subtle"]))
            p.drawText(0, y - 9, left - 13, 18, Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, f"{i * step:,}")
            p.setPen(grid)
            p.drawLine(left, y, right, y)
        self.dx = (right - left) / max(1, n if self.bars else n - 1)
        self.first = left + (self.dx / 2 if self.bars else 0)
        points = [QPointF(self.first + i * self.dx, base - value / top * height)
                  for i, value in enumerate(self.values)]
        stride = 5 if self.dx * 5 >= 78 else 10
        for i, point in enumerate(points):
            if i == n - 1 or (i % stride == 0 and (n - 1 - i) * self.dx > 52):
                when = self.start + timedelta(minutes=i)
                p.setPen(QColor(C["subtle"]))
                p.drawText(QRectF(point.x() - 22, base + 8, 44, 18), Qt.AlignmentFlag.AlignCenter, f"{when:%H:%M}")

        signal = QColor(C["bars"])
        if not peak:
            p.setPen(QColor(C["muted"]))
            p.drawText(QRectF(left, y0, right - left, height), Qt.AlignmentFlag.AlignCenter,
                       "No events in the last 30 minutes")
        elif self.bars:
            w = min(self.dx * .63, 32)
            p.setPen(Qt.PenStyle.NoPen)
            for i, point in enumerate(points):
                if self.values[i]:
                    h = max(1.5, base - point.y())
                    p.setBrush(QColor(C["blue"]) if i == self.hover else signal)
                    p.drawRoundedRect(QRectF(point.x() - w / 2, base - h, w, h), 2, 2)
        else:
            trace = QPainterPath(points[0])
            for point in points[1:]:
                trace.lineTo(point)
            fill = QPainterPath(trace)
            fill.lineTo(right, base)
            fill.lineTo(left, base)
            p.fillPath(fill, tint(C["bars"], C["panel"]))
            p.setPen(QPen(signal, 2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
            p.drawPath(trace)
        if peak and self.hover >= 0:
            point = points[self.hover]
            p.setPen(QPen(QColor(C["subtle"]), 1, Qt.PenStyle.DashLine))
            p.drawLine(QPointF(point.x(), y0), QPointF(point.x(), base))
            when = self.start + timedelta(minutes=self.hover)
            count = self.values[self.hover]
            text = f"{when:%H:%M}    {count:,} event{'s' if count != 1 else ''}"
            width = fm.horizontalAdvance(text) + 20
            x = point.x() + 12 if self.width() - point.x() > width + 14 else point.x() - width - 12
            bubble = QRectF(x, y0, width, 27)
            p.setBrush(QColor(C["field"]))
            p.setPen(QColor(C["edge"]))
            p.drawRoundedRect(bubble, 5, 5)
            p.setPen(QColor(C["text"]))
            p.drawText(bubble, Qt.AlignmentFlag.AlignCenter, text)
        if peak and not self.bars:
            p.setBrush(signal)
            p.setPen(QPen(QColor(C["panel"]), 1.5))
            p.drawEllipse(points[self.hover], 4, 4)
        p.end()

    def mouseMoveEvent(self, event):
        if self.values and hasattr(self, "dx"):
            pos = event.position()
            i = round((pos.x() - self.first) / self.dx)
            i = i if 0 <= i < len(self.values) and pos.y() < self.height() - 18 else -1
            if self.hover != i:
                self.hover = i
                self.update()

    def leaveEvent(self, event):
        self.hover = -1
        self.update()
