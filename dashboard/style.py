from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPalette, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QApplication


DARK = dict(bg="#0c1017", nav="#10151e", panel="#141b25", field="#101620", line="#26303e",
            text="#eef3fb", muted="#9caec5", subtle="#8395af", blue="#89b3ff", active="#1c3151",
            button="#2862bc", hover="#1c2737", green="#5dd6b0", red="#ff808b", amber="#f4bc65",
            bars="#689aed", grid="#293342")
LIGHT = dict(bg="#f3f6fb", nav="#ffffff", panel="#ffffff", field="#f6f8fc", line="#dce3ee",
             text="#18253a", muted="#4c607a", subtle="#63758f", blue="#235bb0", active="#e2edff",
             button="#255ebb", hover="#edf3fb", green="#067a5e", red="#bf3049", amber="#995900",
             bars="#578cdf", grid="#e2e8f0")
C = {}

# Scalable line icons share a 24-unit grid.
PATHS = {
    "overview": "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
    "endpoints": "M4 4h16q1 0 1 1v11H3V5q0-1 1-1 M12 16v4 M8 20h8",
    "protection": "M12 2l8 3v6q0 7-8 11-8-4-8-11V5z M8 11l3 3 5-6",
    "reports": "M5 2h9l5 5v15H5z M14 2v6h5 M9 17v-3 M12 17v-6 M15 17v-4",
    "live": "M2 12h5l3-9 4 18 3-9h5",
    "detections": "M12 2l8 3v6q0 7-8 11-8-4-8-11V5z M12 8v5 M12 16h.01",
    "settings": "M4 7h6 M14 7h6 M4 17h11 M19 17h1 M10 7a2 2 0 1 0 4 0a2 2 0 1 0-4 0 M15 17a2 2 0 1 0 4 0a2 2 0 1 0-4 0",
    "refresh": "M20 10a8 8 0 1 0-1.1 6.2 M20 4v6h-6",
    "search": "M17 10a7 7 0 1 1-14 0a7 7 0 1 1 14 0 M15 15l6 6",
    "next": "M9 6l6 6-6 6", "down": "M6 9l6 6 6-6",
    "pause": "M7 5v14 M17 5v14", "play": "M6 4l13 8-13 8z",
    "eye": "M2 12q10-16 20 0-10 16-20 0 M15 12a3 3 0 1 1-6 0a3 3 0 1 1 6 0",
    "hide": "M3 3l18 18 M2 12q3-5 5-5 M10 5q7-1 12 7l-3 4 M4 14q6 7 12 4",
    "server": "M3 4h18v6H3z M3 14h18v6H3z M6 7h1 M6 17h1",
    "clock": "M21 12a9 9 0 1 1-18 0a9 9 0 1 1 18 0 M12 7v5l3 2",
}


def icon(name, color="muted", size=18):
    if name == "brand":
        body = ('<path fill="#709ff9" d="M12 1L22 4.5v7Q22 18 12 23 2 18 2 11.5v-7z"/>'
                '<path stroke="#10264b" fill="none" stroke-width="2.1" stroke-linejoin="round" '
                'd="M5 12h3l2-5 3 10 2-5h4"/>')
    elif name == "dot":
        body = f'<circle cx="12" cy="12" r="9" fill="{C[color]}"/>'
    else:
        body = (f'<path d="{PATHS[name]}" fill="none" stroke="{C[color]}" stroke-width="1.8" '
                'stroke-linecap="round" stroke-linejoin="round"/>')
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">{body}</svg>'
    pixmap = QPixmap(size * 3, size * 3)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    QSvgRenderer(svg.encode()).render(painter)
    painter.end()
    pixmap.setDevicePixelRatio(3)
    return QIcon(pixmap)


def set_icon(widget, name, color="muted", size=18):
    widget.setIcon(icon(name, color, size))
    widget.setIconSize(QSize(size, size))


def apply_theme(theme):
    C.update(LIGHT if theme == "Light" else DARK)
    app = QApplication.instance()
    palette = QPalette()
    for role, key in (("Window", "bg"), ("WindowText", "text"), ("Base", "panel"),
                      ("Text", "text"), ("Button", "panel"), ("ButtonText", "text"),
                      ("Highlight", "active"), ("HighlightedText", "blue"),
                      ("PlaceholderText", "subtle"), ("ToolTipBase", "panel"), ("ToolTipText", "text")):
        palette.setColor(getattr(QPalette.ColorRole, role), QColor(C[key]))
    app.setPalette(palette)
    app.setStyleSheet("""
    QWidget { font-family: 'Segoe UI'; font-size: 14px; color: %(text)s; }
    QMainWindow, QDialog, #body { background: %(bg)s; }
    QLabel, QStackedWidget, QCheckBox { background: transparent; border: none; }
    #sidebar { background: %(nav)s; border-right: 1px solid %(line)s; }
    #panel { background: %(panel)s; border: 1px solid %(line)s; border-radius: 13px; }
    #rule { background: %(line)s; border: none; }
    #brand { font-size: 20px; font-weight: 700; }
    #title { font-size: 28px; font-weight: 650; }
    #section { font-size: 17px; font-weight: 600; }
    #metric { font-size: 31px; font-weight: 600; }
    #label { color: %(muted)s; font-size: 14px; font-weight: 500; }
    #muted { color: %(muted)s; font-size: 13px; }
    #small { color: %(subtle)s; font-size: 12px; }
    #error { color: %(red)s; font-size: 13px; }
    #ok { color: %(green)s; font-size: 13px; }
    QPushButton, QLineEdit, QComboBox, QDateEdit { background: %(field)s; border-radius: 7px;
        border: 1px solid %(line)s; min-height: 34px; padding: 0 11px; }
    QPushButton { font-weight: 500; background: %(panel)s; }
    QPushButton:hover, QComboBox:hover { background: %(hover)s; }
    QPushButton:pressed, QPushButton:checked { background: %(active)s; color: %(blue)s; }
    QPushButton:disabled { color: %(subtle)s; }
    QPushButton:focus, QLineEdit:focus, QComboBox:focus, QDateEdit:focus { border-color: %(blue)s; }
    QPushButton#nav { text-align: left; background: transparent; border: none;
        color: %(muted)s; min-height: 42px; border-radius: 8px; padding: 0 12px; }
    QPushButton#nav:hover { background: %(hover)s; color: %(text)s; }
    QPushButton#nav:checked { background: %(active)s; color: %(blue)s; font-weight: 600; }
    QPushButton#nav[compact="true"] { text-align: center; padding: 0; }
    QPushButton#link { border: 0; padding: 0 4px; color: %(blue)s; background: transparent; font-size: 13px; }
    QPushButton#link:hover { background: %(hover)s; }
    QPushButton#primary { color: white; background: %(button)s; border: none;
        padding: 0 18px; min-height: 38px; font-weight: 600; }
    QPushButton#primary:hover { background: #346fd2; }
    QComboBox { padding-right: 32px; }
    QComboBox::drop-down { border: none; width: 0; }
    QComboBox QAbstractItemView { background: %(panel)s; border: 1px solid %(line)s;
        selection-color: %(text)s; selection-background-color: %(active)s; outline: 0; padding: 4px; }
    QComboBox QAbstractItemView::item { min-height: 30px; padding: 0 8px; }
    QCheckBox { spacing: 8px; }
    QCheckBox::indicator { width: 15px; height: 15px; }
    QCheckBox::indicator:unchecked { border: 1px solid %(subtle)s; border-radius: 4px; background: %(field)s; }
    QCheckBox::indicator:unchecked:hover { border-color: %(blue)s; }
    QTableView { background: %(panel)s; border: none; outline: none; gridline-color: transparent; }
    QTableView::item { padding: 0 10px; border: none; border-bottom: 1px solid %(line)s; }
    QTableView::item:hover { background: %(hover)s; }
    QTableView::item:selected { background: %(active)s; color: %(text)s; }
    QHeaderView, QHeaderView::section { background: %(field)s; border: none; }
    QHeaderView::section { color: %(muted)s; font-size: 12px; font-weight: 600;
        padding: 0 13px; border-bottom: 1px solid %(line)s; border-top: 1px solid %(line)s; }
    QTextEdit { background: %(panel)s; border: 1px solid %(line)s; border-radius: 9px; padding: 10px; }
    QTextEdit#protectionDetails { border: none; padding: 0; }
    QScrollBar:vertical { background: transparent; width: 9px; margin: 0; }
    QScrollBar:horizontal { background: transparent; height: 9px; margin: 0; }
    QScrollBar::handle { background: %(grid)s; border-radius: 4px; min-width: 24px; min-height: 24px; }
    QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
    QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
    QToolTip { background: %(panel)s; color: %(text)s; border: 1px solid %(line)s; padding: 4px; }
    """ % C)
