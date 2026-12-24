from functools import lru_cache
from pathlib import Path

from PySide6.QtCore import QRectF, QSize, Qt
from PySide6.QtGui import QColor, QFont, QFontDatabase, QIcon, QPainter, QPainterPath, QPalette, QPixmap, QRegion
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QApplication


DARK = dict(
    bg="#0C0C0C", nav="#121212", surface="#171717", elevated="#1C1C1C", border="#292929",
    text="#E5E5E5", secondary="#A1A1A1", muted="#A1A1A1", accent="#C0C0C0",
    active="#262626", offline="#858585", success="#6BBF92", warning="#D9A65A", critical="#E06C75",
    selection_bg="#82AAE8", selection_text="#10141C",
)
LIGHT = dict(
    bg="#F5F5F5", nav="#ECECEC", surface="#FFFFFF", elevated="#FAFAFA", border="#D3D3D3",
    text="#191919", secondary="#545454", muted="#606060", accent="#343434",
    active="#E2E2E2", offline="#606060", success="#206841", warning="#80500F", critical="#A42C38",
    selection_bg="#365F9F", selection_text="#FFFFFF",
)
SEVERITY_TONES = {"High": "critical", "Medium": "warning", "Low": "accent"}
C = {}
WINDOW_RADIUS = 5
PANEL_RADIUS = 4
CONTROL_RADIUS = 3


def rounded_region(rect, radius):
    path = QPainterPath()
    path.addRoundedRect(QRectF(rect), radius, radius)
    return QRegion(path.toFillPolygon().toPolygon())


@lru_cache(maxsize=32)
def tint(color, base, percent=10):
    # Opaque fills keep hover, selection and status colors independent of their parent.
    fg, bg = QColor(color).getRgb()[:3], QColor(base).getRgb()[:3]
    return QColor(*(round(b + (f - b) * percent / 100) for f, b in zip(fg, bg)))

# Scalable line icons share a 24-unit grid.
PATHS = {
    "minimize": "M4 12h16",
    "maximize": "M4 4h16v16H4z",
    "restore": "M4 8h12v12H4z M8 8V4h12v12h-4",
    "close": "M4 4l16 16M20 4L4 20",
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
def icon(name, color="secondary", size=18):
    if name == "brand":
        body = (f'<path fill="{C["text"]}" d="M12 1L22 4.5v7Q22 18 12 23 2 18 2 11.5v-7z"/>'
                f'<path stroke="{C["nav"]}" fill="none" stroke-width="2.1" stroke-linejoin="round" '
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


def set_icon(widget, name, color="secondary", size=18):
    widget.setIcon(icon(name, color, size))
    widget.setIconSize(QSize(size, size))


def set_mark(label, name, color="secondary", size=16):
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


def set_tone(label, tone):
    if label.property("tone") != tone:
        label.setProperty("tone", tone)
        label.style().unpolish(label)
        label.style().polish(label)
        label.update()


def style_evidence(editor):
    editor.document().setDefaultStyleSheet("""
        .heading, .critical, .warning, .accent, b { font-size: 14px; font-weight: 600; }
        .critical { color: %(critical)s; }
        .warning { color: %(warning)s; }
        .accent { color: %(accent)s; }
        .key { color: %(secondary)s; }
        .technical { font-family: 'JetBrains Mono', Consolas; font-size: 12px; }
    """ % C)


def apply_theme(theme):
    icon.cache_clear()
    C.update(LIGHT if theme == "Light" else DARK)
    C.update(
        canvas=C["bg"],
        band=C["surface"],
        on_accent=C["surface"] if theme == "Light" else C["bg"],
        hover=C["active"],
        edge=tint(C["secondary"], C["border"], 35).name(),
        accent_hover=C["text"],
        warning_bg=tint(C["warning"], C["surface"]).name(),
        critical_bg=tint(C["critical"], C["surface"]).name(),
    )
    C["grid"] = C["border"]
    app = QApplication.instance()
    load_fonts()
    app.setFont(ui_font())
    palette = QPalette()
    for role, key in (("Window", "bg"), ("WindowText", "text"), ("Base", "surface"),
                      ("AlternateBase", "elevated"), ("Text", "text"), ("Button", "elevated"),
                      ("ButtonText", "text"), ("Highlight", "active"), ("HighlightedText", "text"),
                      ("Accent", "accent"), ("Link", "accent"), ("LinkVisited", "accent"),
                      ("PlaceholderText", "muted"), ("ToolTipBase", "elevated"), ("ToolTipText", "text")):
        palette.setColor(getattr(QPalette.ColorRole, role), QColor(C[key]))
    for role in (QPalette.ColorRole.WindowText, QPalette.ColorRole.ButtonText, QPalette.ColorRole.Text):
        palette.setColor(QPalette.ColorGroup.Disabled, role, QColor(C["muted"]))
    app.setPalette(palette)
    app.setStyleSheet("""
    QWidget { color: %(text)s; }
    QMainWindow, #shell, #sidebar, #titlebar { background: %(nav)s; border: none; }
    #sidebar { border-right: 1px solid %(border)s; }
    #titlebar { border-bottom: 1px solid %(border)s; }
    #body { background: %(canvas)s; border: none; }
    QDialog { background: %(canvas)s; }
    QLabel, QStackedWidget, QCheckBox { background: transparent; border: none; }
    #assessment, #notice, #panel, QTextEdit { background: %(band)s; border: 1px solid %(border)s;
        border-radius: %(panel_radius)dpx; }
    #divider { background: %(border)s; border: none; }
    #reportNotice, #offlineNotice { background: %(warning_bg)s; border-left: 2px solid %(warning)s;
        border-radius: %(control_radius)dpx; }
    #brand { font-size: 15px; font-weight: 600; letter-spacing: 0.3px; }
    #title { font-size: 20px; font-weight: 600; }
    #section { font-size: 14px; font-weight: 600; }
    #host { font-size: 16px; font-weight: 600; }
    #metric { font-family: 'JetBrains Mono', Consolas; font-size: 23px; font-weight: 600; }
    #label { font-weight: 500; }
    #small { font-size: 12px; font-weight: 500; }
    #severity { font-size: 12px; font-weight: 600; }
    #group { color: %(muted)s; font-size: 11px; font-weight: 600; letter-spacing: 1px; }
    QLabel[objectName="secondary"], QLabel[tone="secondary"] { color: %(secondary)s; }
    QLabel[objectName="small"], QLabel[tone="muted"] { color: %(muted)s; }
    QLabel[tone="accent"] { color: %(accent)s; }
    QLabel[tone="success"] { color: %(success)s; }
    QLabel[tone="warning"] { color: %(warning)s; }
    #error, QLabel[tone="critical"] { color: %(critical)s; }
    QPushButton, QLineEdit, QComboBox, QDateEdit { background: %(elevated)s; border-radius: %(control_radius)dpx;
        border: 1px solid %(border)s; min-height: 28px; padding: 0 9px; }
    QLineEdit, QComboBox, QDateEdit { background: %(nav)s; }
    QLineEdit, QTextEdit, QDateEdit { selection-background-color: %(selection_bg)s; selection-color: %(selection_text)s; }
    QPushButton { font-weight: 500; }
    QPushButton:hover, QComboBox:hover, QDateEdit:hover { background: %(hover)s; border-color: %(edge)s; }
    QLineEdit:hover { border-color: %(edge)s; }
    QPushButton:pressed, QPushButton:checked { background: %(active)s; color: %(accent)s; }
    QPushButton:disabled { color: %(muted)s; border-color: %(border)s; background: %(surface)s; }
    QPushButton:focus, QLineEdit:focus, QComboBox:focus, QDateEdit:focus { border-color: %(accent)s; }
    QPushButton#nav { text-align: left; background: transparent; border: none; border-left: 2px solid transparent;
        color: %(secondary)s; min-height: 33px; padding: 0 9px; }
    QPushButton#nav:hover, QPushButton#nav:focus { background: %(hover)s; color: %(text)s; }
    QPushButton#nav:checked { background: %(active)s; border-left-color: %(accent)s; color: %(text)s; font-weight: 600; }
    QPushButton#nav[compact="true"] { text-align: center; padding: 0; }
    QPushButton#tool { padding: 0; background: %(band)s; border-color: %(border)s; }
    #titlebar QPushButton#tool { background: %(nav)s; border-color: %(nav)s; }
    #titlebar QPushButton#tool:hover, QPushButton#tool:hover { background: %(hover)s; border-color: %(edge)s; }
    QPushButton#tool:pressed, QPushButton#tool:checked { background: %(active)s; }
    QPushButton#tool:checked { border-color: %(accent)s; }
    #titlebar QPushButton#tool:focus, QPushButton#tool:pressed, QPushButton#tool:focus { border-color: %(accent)s; }
    QPushButton#tool:disabled { background: %(canvas)s; border-color: %(canvas)s; }
    QPushButton#primary { color: %(on_accent)s; background: %(accent)s; border: 1px solid %(accent)s;
        padding: 0 14px; font-weight: 600; }
    QPushButton#primary:hover { background: %(accent_hover)s; }
    QPushButton#primary:disabled { background: %(elevated)s; border-color: %(border)s; color: %(muted)s; }
    QPushButton#destructive { color: %(critical)s; background: %(critical_bg)s; }
    QPushButton#destructive:hover, QPushButton#destructive:focus { border-color: %(critical)s; }
    QPushButton#disclosure { background: transparent; border: none; padding: 0; min-height: 40px; max-height: 40px; }
    QPushButton#disclosure:hover, QPushButton#disclosure:focus { background: %(hover)s; }
    QPushButton#caption, QPushButton#close { background: %(nav)s; border: none; min-height: 32px;
        padding: 0; color: %(text)s; }
    QPushButton#caption:hover { background: %(hover)s; }
    QPushButton#close:hover { background: %(critical_bg)s; border: 1px solid %(critical)s; }
    QComboBox { padding-right: 27px; }
    QComboBox::drop-down { border: none; width: 0; }
    QDateEdit { max-height: 28px; }
    QDateEdit QLineEdit { background: transparent; border: none; padding: 0; min-height: 0; }
    QDateEdit::drop-down { border: none; width: 33px; background: transparent; }
    QDateEdit::down-arrow { image: none; width: 0; height: 0; }
    QComboBox QAbstractItemView { background: %(elevated)s; border: 1px solid %(border)s; border-radius: %(control_radius)dpx;
        selection-color: %(text)s; selection-background-color: %(active)s; outline: 0; padding: 4px; }
    QComboBox QAbstractItemView::item { min-height: 29px; padding: 0 8px; }
    QCheckBox { spacing: 8px; color: %(secondary)s; }
    QCheckBox::indicator { width: 14px; height: 14px; }
    QCheckBox::indicator:unchecked { border: 1px solid %(muted)s; border-radius: 4px; background: %(elevated)s; }
    QCheckBox::indicator:unchecked:hover { border-color: %(accent)s; }
    QCheckBox::indicator:checked { border: 1px solid %(accent)s; border-radius: 4px; background: %(accent)s; }
    QCheckBox::indicator:checked:hover { background: %(accent_hover)s; }
    QAbstractItemView, QToolTip { font-family: 'Inter'; font-size: 13px; }
    QTableView { background: %(canvas)s; border: none; outline: none; gridline-color: transparent; }
    QTableView::item { border: none; }
    QHeaderView, QHeaderView::section { background: %(band)s; border: none; }
    QHeaderView::section { color: %(secondary)s; font-size: 12px; font-weight: 600;
        border-bottom: 1px solid %(border)s; border-right: 1px solid %(border)s; padding: 0 6px 0 11px; }
    QHeaderView#fleetHeader::section { padding: 0 4px 0 12px; font-size: 12px; }
    QTextEdit { padding: 12px; }
    QTextEdit#protectionDetails { color: %(secondary)s; border: none; border-radius: 0; padding: 0; }
    QMessageBox QLabel#qt_msgbox_label { font-size: 14px; font-weight: 600; }
    QMessageBox QLabel#qt_msgbox_informativelabel { color: %(secondary)s; }
    QCalendarWidget #qt_calendar_navigationbar, QCalendarWidget QToolButton { background: %(elevated)s; }
    QCalendarWidget QToolButton:hover { background: %(hover)s; }
    QCalendarWidget QAbstractItemView { selection-background-color: %(accent)s; selection-color: %(on_accent)s; }
    QMenu { background: %(elevated)s; border: 1px solid %(border)s; padding: 4px; }
    QMenu::item { padding: 5px 20px; }
    QMenu::item:selected { background: %(active)s; }
    QMenu::item:disabled { color: %(muted)s; }
    QMenu::separator { height: 6px; background: %(elevated)s; }
    QScrollBar:vertical { background: transparent; width: 8px; margin: 0; }
    QScrollBar:horizontal { background: transparent; height: 8px; margin: 0; }
    QScrollBar::handle { background: %(edge)s; border-radius: 4px; min-width: 24px; min-height: 24px; }
    QScrollBar::handle:hover { background: %(muted)s; }
    QScrollBar::add-line, QScrollBar::sub-line { height: 0; width: 0; }
    QScrollBar::add-page, QScrollBar::sub-page { background: transparent; }
    QToolTip { background: %(elevated)s; color: %(text)s; border: 1px solid %(border)s; padding: 5px 8px; }
    """ % dict(C, panel_radius=PANEL_RADIUS, control_radius=CONTROL_RADIUS))
