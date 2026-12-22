from functools import lru_cache
from pathlib import Path

from PySide6.QtCore import QRectF, QSize, Qt
from PySide6.QtGui import QColor, QFont, QFontDatabase, QIcon, QPainter, QPainterPath, QPalette, QPixmap, QRegion
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QApplication


DARK = dict(bg="#121316", nav="#16171a", panel="#1b1c20", field="#202126", line="#2e3036",
            grid="#292b30", edge="#383a41", text="#f1f2f4", muted="#b5b8c1", subtle="#90949f",
            blue="#a4baff", bars="#86a5ff", active="#242e46", button="#4669d7", pressed="#5376e4",
            hover="#24262b", green="#68cba4", red="#fa858c", amber="#e9b568", violet="#b2a2e5")
LIGHT = dict(bg="#f5f6f8", nav="#f0f1f4", panel="#ffffff", field="#f9fafb", line="#e3e5ea",
             grid="#edeef2", edge="#d5d8df", text="#191c22", muted="#505665", subtle="#686f7c",
             blue="#3058bd", bars="#476fd8", active="#e4ebfd", button="#3b60c9", pressed="#3456b6",
             hover="#eceef3", green="#147956", red="#bc3344", amber="#925700", violet="#6b51b0")
C = {}
WINDOW_RADIUS = 14
PANEL_RADIUS = 12
CONTROL_RADIUS = 8


def rounded_region(rect, radius, *, square_top=False):
    path = QPainterPath()
    path.addRoundedRect(QRectF(rect), radius, radius)
    region = QRegion(path.toFillPolygon().toPolygon())
    if square_top:
        region |= QRegion(0, 0, rect.width(), radius)
    return region


@lru_cache(maxsize=32)
def tint(color, base):
    # Use solid fills for badges, notices and the chart.
    fg, bg = QColor(color).getRgb()[:3], QColor(base).getRgb()[:3]
    return QColor(*(round((f + 9 * b) / 10) for f, b in zip(fg, bg)))

# Scalable line icons share a 24-unit grid.
PATHS = {
    "overview": "M4 3h5q1 0 1 1v5q0 1-1 1H4q-1 0-1-1V4q0-1 1-1z M15 3h5q1 0 1 1v5q0 1-1 1h-5q-1 0-1-1V4q0-1 1-1z M4 14h5q1 0 1 1v5q0 1-1 1H4q-1 0-1-1v-5q0-1 1-1z M15 14h5q1 0 1 1v5q0 1-1 1h-5q-1 0-1-1v-5q0-1 1-1z",
    "endpoints": "M4 3h16q2 0 2 2v10q0 2-2 2H4q-2 0-2-2V5q0-2 2-2z M12 17v4 M8 21h8",
    "protection": "M12 2l8 3v6q0 7-8 11-8-4-8-11V5z M8 11l3 3 5-6",
    "reports": "M6 2h8l6 6v12q0 2-2 2H6q-2 0-2-2V4q0-2 2-2z M14 2v6h6 M9 17v-3 M12 17v-6 M15 17v-4",
    "live": "M2 12h4l3.5-9 5 18 3.5-9h4",
    "detections": "M10.25 4a2 2 0 0 1 3.5 0l8.1 14a2 2 0 0 1-1.75 3H3.9a2 2 0 0 1-1.75-3z M12 9v5 M12 17h.01",
    "settings": "M4 7h6 M14 7h6 M4 17h11 M19 17h1 M10 7a2 2 0 1 0 4 0a2 2 0 1 0-4 0 M15 17a2 2 0 1 0 4 0a2 2 0 1 0-4 0",
    "refresh": "M3 11a9 9 0 0 1 15.5-5L21 9 M21 4v5h-5 M21 13a9 9 0 0 1-15.5 5L3 15 M3 20v-5h5",
    "sidebar": "M5 3h14q2 0 2 2v14q0 2-2 2H5q-2 0-2-2V5q0-2 2-2z M9 3v18",
    "line": "M3 3v17h18 M6 14l5-6 4 4 6-7",
    "bars": "M4 20v-7 M12 20V4 M20 20V9",
    "arrow": "M4 12h16 M14 6l6 6-6 6",
    "download": "M12 3v12 M7 10l5 5 5-5 M3 15v4q0 2 2 2h14q2 0 2-2v-4",
    "trash": "M3 6h18 M9 6V4q0-1 1-1h4q1 0 1 1v2 M5 6l1 14q0 1 2 1h8q2 0 2-1l1-14 M10 10v7 M14 10v7",
    "previous": "M15 6l-6 6 6 6",
    "expand": "M7 9l5-5 5 5 M7 15l5 5 5-5",
    "collapse": "M7 4l5 5 5-5 M7 20l5-5 5 5",
    "file": "M6 2h8l6 6v12q0 2-2 2H6q-2 0-2-2V4q0-2 2-2z M14 2v6h6 M8 12h8 M8 16h6",
    "filter": "M3 5h18 M6 12h12 M9 19h6",
    "check": "M4 12l5 5L20 6",
    "calendar": "M5 5h14q2 0 2 2v12q0 2-2 2H5q-2 0-2-2V7q0-2 2-2z M3 10h18 M8 3v4 M16 3v4",
    "theme": "M21 13a9 9 0 0 1-10-10 9 9 0 1 0 10 10z",
    "sun": "M17 12a5 5 0 1 1-10 0a5 5 0 1 1 10 0 M12 2v2 M12 20v2 M2 12h2 M20 12h2 M5 5l1 1 M18 18l1 1 M5 19l1-1 M18 6l1-1",
    "layers": "M12 3l10 5-10 5L2 8z M2 12l10 5 10-5 M2 16l10 5 10-5",
    "search": "M17 10a7 7 0 1 1-14 0a7 7 0 1 1 14 0 M15 15l6 6",
    "next": "M9 6l6 6-6 6", "down": "M6 9l6 6 6-6",
    "pause": "M7 5v14 M17 5v14", "play": "M6 4l13 8-13 8z",
    "eye": "M2 12q10-16 20 0-10 16-20 0 M15 12a3 3 0 1 1-6 0a3 3 0 1 1 6 0",
    "hide": "M3 3l18 18 M2 12q3-5 5-5 M10 5q7-1 12 7l-3 4 M4 14q6 7 12 4",
    "server": "M4 3h16q2 0 2 2v3q0 2-2 2H4q-2 0-2-2V5q0-2 2-2z M4 14h16q2 0 2 2v3q0 2-2 2H4q-2 0-2-2v-3q0-2 2-2z M6 6.5h.1 M6 17.5h.1",
    "clock": "M21 12a9 9 0 1 1-18 0a9 9 0 1 1 18 0 M12 7v5l3 2",
}


@lru_cache(maxsize=64)
def icon(name, color="muted", size=18):
    if name == "brand":
        body = ('<path fill="#709ff9" d="M12 1L22 4.5v7Q22 18 12 23 2 18 2 11.5v-7z"/>'
                '<path stroke="#10264b" fill="none" stroke-width="2.1" stroke-linejoin="round" '
                'd="M5 12h3l2-5 3 10 2-5h4"/>')
    elif name == "github":
        # GitHub Octicons, mark-github-24.svg (https://github.com/primer/octicons)
        body = (f'<path fill="{C[color]}" d="M10.226 17.284c-2.965-.36-5.054-2.493-5.054-5.256 '
                '0-1.123.404-2.336 1.078-3.144-.292-.741-.247-2.314.09-2.965.898-.112 2.111.36 2.83 1.01'
                '.853-.269 1.752-.404 2.853-.404 1.1 0 1.999.135 2.807.382.696-.629 1.932-1.1 2.83-.988'
                '.315.606.36 2.179.067 2.942.72.854 1.101 2 1.101 3.167 0 2.763-2.089 4.852-5.098 5.234'
                '.763.494 1.28 1.572 1.28 2.807v2.336c0 .674.561 1.056 1.235.786 4.066-1.55 7.255-5.615 '
                '7.255-10.646C23.5 6.188 18.334 1 11.978 1 5.62 1 .5 6.188.5 12.545c0 4.986 3.167 9.12 '
                '7.435 10.669.606.225 1.19-.18 1.19-.786V20.63a2.9 2.9 0 0 1-1.078.224c-1.483 0-2.359-.808'
                '-2.987-2.313-.247-.607-.517-.966-1.034-1.033-.27-.023-.359-.135-.359-.27 0-.27.45-.471'
                '.898-.471.652 0 1.213.404 1.797 1.235.45.651.921.943 1.483.943.561 0 .92-.202 1.437-.719'
                '.382-.381.674-.718.944-.943"/>')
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
    result = QIcon(pixmap)
    result.addPixmap(pixmap, QIcon.Mode.Active)
    result.addPixmap(pixmap, QIcon.Mode.Selected)
    return result


def set_icon(widget, name, color="muted", size=18):
    widget.setIcon(icon(name, color, size))
    widget.setIconSize(QSize(size, size))


def set_mark(label, name, color="muted", size=16):
    label.setPixmap(icon(name, color, size).pixmap(QSize(size, size), label.devicePixelRatioF()))


@lru_cache(maxsize=1)
def load_fonts():
    folder = Path(__file__).resolve().parents[1] / "assets" / "fonts"
    for path in ("inter/Inter.ttf", "jetbrainsmono/JetBrainsMono.ttf"):
        QFontDatabase.addApplicationFont(str(folder / path))


def ui_font(technical=False):
    families = ["JetBrains Mono", "Consolas"] if technical else ["Inter", "Segoe UI Variable Text", "Segoe UI"]
    font = QFont(families)
    font.setPixelSize(12 if technical else 13)
    font.setHintingPreference(QFont.HintingPreference.PreferVerticalHinting)
    return font


def style_evidence(editor):
    editor.document().setDefaultStyleSheet("""
        .heading, b { font-size: 14px; font-weight: 600; }
        .technical { font-family: 'JetBrains Mono', Consolas; font-size: 12px; }
    """)


def apply_theme(theme):
    icon.cache_clear()
    C.update(LIGHT if theme == "Light" else DARK)
    C["white"] = "#ffffff"
    app = QApplication.instance()
    load_fonts()
    app.setFont(ui_font())
    palette = QPalette()
    for role, key in (("Window", "bg"), ("WindowText", "text"), ("Base", "panel"),
                      ("Text", "text"), ("Button", "panel"), ("ButtonText", "text"),
                      ("Highlight", "active"), ("HighlightedText", "blue"),
                      ("PlaceholderText", "subtle"), ("ToolTipBase", "panel"), ("ToolTipText", "text")):
        palette.setColor(getattr(QPalette.ColorRole, role), QColor(C[key]))
    app.setPalette(palette)
    app.setStyleSheet("""
    QWidget { color: %(text)s; }
    QMainWindow, QDialog, #body { background: %(bg)s; }
    QLabel, QStackedWidget, QCheckBox { background: transparent; border: none; }
    #sidebar { background: %(nav)s; border-right: 1px solid %(line)s; }
    #titlebar { background: %(nav)s; border-bottom: 1px solid %(line)s; }
    #panel, #notice, QTextEdit { background: %(panel)s; border: 1px solid %(line)s;
        border-radius: %(panel_radius)dpx; }
    #rule { background: %(line)s; border: none; }
    #brand { font-size: 15px; font-weight: 600; }
    #title { font-size: 26px; font-weight: 700; }
    #section { font-size: 14px; font-weight: 600; }
    #metric { font-size: 29px; font-weight: 600; }
    #label { font-weight: 500; }
    #muted { color: %(muted)s; }
    #small { color: %(subtle)s; font-size: 12px; font-weight: 500; }
    #group { color: %(subtle)s; font-size: 12px; font-weight: 600; letter-spacing: 0.6px; }
    #error { color: %(red)s; }
    #ok { color: %(green)s; }
    QPushButton, QLineEdit, QComboBox, QDateEdit { background: %(field)s; border-radius: %(control_radius)dpx;
        border: 1px solid %(edge)s; min-height: 30px; padding: 0 10px; }
    QPushButton { font-weight: 500; }
    QPushButton:hover, QComboBox:hover, QDateEdit:hover { background: %(hover)s; }
    QPushButton:pressed, QPushButton:checked { background: %(active)s; color: %(blue)s; }
    QPushButton:disabled { color: %(subtle)s; border-color: %(line)s; background: %(field)s; }
    QPushButton:focus, QLineEdit:focus, QComboBox:focus, QDateEdit:focus { border-color: %(bars)s; }
    QPushButton#nav { text-align: left; background: transparent; border: none;
        color: %(muted)s; min-height: 35px; padding: 0 11px; }
    QPushButton#nav:hover, QPushButton#nav:focus { background: %(hover)s; color: %(text)s; }
    QPushButton#nav:checked { background: %(active)s; color: %(blue)s; font-weight: 600; }
    QPushButton#nav[compact="true"] { text-align: center; padding: 0; }
    QPushButton#tool { padding: 0; background: %(field)s;
        border: 1px solid %(line)s; }
    QPushButton#tool:hover { background: %(hover)s; border-color: %(edge)s; }
    QPushButton#tool:checked { background: %(active)s; border-color: %(edge)s; }
    QPushButton#tool:pressed { background: %(active)s; border-color: %(bars)s; }
    QPushButton#tool:focus { border-color: %(bars)s; }
    QPushButton#tool:disabled { background: transparent; border-color: %(line)s; }
    QPushButton#primary { color: white; background: %(button)s; border: 1px solid %(button)s;
        padding: 0 14px; font-weight: 600; }
    QPushButton#primary:hover { background: %(pressed)s; }
    QPushButton#primary:disabled { background: %(field)s; border-color: %(line)s; color: %(subtle)s; }
    QPushButton#caption, QPushButton#close { background: %(nav)s; border: none; min-height: 32px;
        padding: 0; color: %(text)s; }
    QPushButton#caption:hover { background: %(edge)s; }
    QPushButton#close:hover { background: #c42b38; color: white; }
    QComboBox { padding-right: 27px; }
    QComboBox::drop-down { border: none; width: 0; }
    QDateEdit { max-height: 30px; }
    QDateEdit QLineEdit { border: none; padding: 0; min-height: 0; }
    QDateEdit::drop-down { border: none; width: 33px; background: transparent; }
    QDateEdit::down-arrow { image: none; width: 0; height: 0; }
    QComboBox QAbstractItemView { background: %(panel)s; border: 1px solid %(line)s; border-radius: %(control_radius)dpx;
        selection-color: %(text)s; selection-background-color: %(active)s; outline: 0; padding: 4px; }
    QComboBox QAbstractItemView::item { min-height: 29px; padding: 0 8px; }
    QCheckBox { spacing: 8px; color: %(muted)s; }
    QCheckBox::indicator { width: 14px; height: 14px; }
    QCheckBox::indicator:unchecked { border: 1px solid %(subtle)s; border-radius: 4px; background: %(field)s; }
    QCheckBox::indicator:unchecked:hover { border-color: %(blue)s; }
    QCheckBox::indicator:checked { border: 1px solid %(button)s; border-radius: 4px; background: %(button)s; }
    QCheckBox::indicator:checked:hover { background: %(pressed)s; }
    QAbstractItemView, QToolTip { font-family: 'Inter'; font-size: 13px; }
    QTableView { background: %(panel)s; border: none; outline: none; gridline-color: transparent; }
    QTableView::item { border: none; }
    QHeaderView, QHeaderView::section { background: %(field)s; border: none; }
    QHeaderView::section { color: %(muted)s; font-size: 13px; font-weight: 500; letter-spacing: -0.2px;
        padding: 0 7px 0 15px; border-bottom: 1px solid %(line)s; }
    QTextEdit { padding: 12px; }
    QTextEdit#protectionDetails { border: none; border-radius: 0; padding: 0; }
    QScrollBar:vertical { background: transparent; width: 8px; margin: 0; }
    QScrollBar:horizontal { background: transparent; height: 8px; margin: 0; }
    QScrollBar::handle { background: %(edge)s; border-radius: 4px; min-width: 24px; min-height: 24px; }
    QScrollBar::handle:hover { background: %(subtle)s; }
    QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
    QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
    QToolTip { background: %(panel)s; color: %(text)s; border: 1px solid %(line)s; padding: 4px; }
    """ % dict(C, panel_radius=PANEL_RADIUS, control_radius=CONTROL_RADIUS))
