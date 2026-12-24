import ctypes
from ctypes import wintypes
import os
import sys
from datetime import datetime
from math import ceil
from time import monotonic

from PySide6.QtCore import QEvent, QSize, Qt, QTimer, QLockFile, QUrl
from PySide6.QtGui import QDesktopServices, QIcon
from PySide6.QtWidgets import (
    QApplication, QBoxLayout, QDateEdit, QFrame, QLineEdit, QMainWindow, QMessageBox,
    QPushButton, QStackedWidget, QTextEdit, QWidget,
)

import connection
from backend import Backend, ROOT
from pages import Details, Overview, Records, Settings
from protection import Protection
from report_page import Reports
from style import WINDOW_RADIUS, apply_theme, icon, rounded_region, set_icon, set_mark, ui_font
from widgets import IconButton, button, divider, label, layout


APP_ICON = str(ROOT / "assets/lsa-guard.ico")
REPOSITORY = "https://github.com/Long-Phan-R1YSu/lsa-guard"

PAGES = {
    "overview": ("Overview", "/overview", 10),
    "endpoints": ("Endpoints", "/endpoints", 10),
    "protection": ("Protection", "/assessments", 15),
    "live": ("Live Events", "/events", 3),
    "detections": ("Detections", "/alerts?limit=200", 8),
    "reports": ("Reports", "/endpoints", 30),
    "settings": ("Settings", "/endpoints", 30),
}


class Dashboard(QMainWindow):
    def __init__(self, backend=None):
        super().__init__()
        self.backend = backend
        server, token, theme, remember = connection.load()
        prefs = connection.preferences()
        lab = os.getenv("LSA_LAB_CIDR") or prefs.value("lab", "192.168.202.0/24")
        apply_theme(theme)
        self.theme = theme
        self.setWindowTitle("LSA Guard")
        QApplication.instance().installEventFilter(self)
        self.setWindowFlag(Qt.WindowType.FramelessWindowHint)
        logo = QIcon(APP_ICON)
        self.setWindowIcon(logo if not logo.isNull() else icon("brand", size=40))
        self.setMinimumSize(860, 550)
        self.client = connection.Client(self)
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self.refresh)
        self.updated = {}
        self.endpoint_rows = None
        self.failures = 0
        self.current = ""
        self.compact = self.collapsed = False
        self.dialog = None
        self.configured = False
        self.status_color = "muted"

        root = QFrame()
        root.setObjectName("shell")
        self.setCentralWidget(root)
        shell = layout(root, gap=0)
        self.titlebar = QFrame()
        self.titlebar.setObjectName("titlebar")
        self.titlebar.setFixedHeight(44)
        shell.addWidget(self.titlebar)
        bar = layout(self.titlebar, True, (16, 0, 0, 0), 0)
        self.brand = label()
        self.brand.setToolTip("LSA Guard")
        bar.addWidget(self.brand)
        bar.addSpacing(9)
        bar.addWidget(label("LSA Guard", "brand"))
        bar.addSpacing(18)
        self.toggle = IconButton("sidebar", "Collapse sidebar", self.toggle_sidebar)
        bar.addWidget(self.toggle)
        bar.addStretch()
        self.address = label("", "small")
        self.address.setFont(ui_font(technical=True))
        self.dot = label()
        self.status = label("Not connected", "small")
        bar.addWidget(self.address)
        bar.addSpacing(14)
        bar.addWidget(self.dot)
        bar.addSpacing(6)
        bar.addWidget(self.status)
        bar.addSpacing(20)
        self.captions = []
        for name, slot in (("Minimize", self.showMinimized), ("Maximize", self.toggle_maximized),
                           ("Close", self.close)):
            control = button("", slot, "close" if name == "Close" else "caption")
            self.captions.append(control)
            control.setFixedSize(32, 32)
            control.setFocusPolicy(Qt.FocusPolicy.NoFocus)
            control.setToolTip(name)
            control.setAccessibleName(name)
            bar.addSpacing(8)
            bar.addWidget(control)
            if name == "Maximize":
                self.maximize = control
        bar.addSpacing(12)

        frame = layout(None, True, gap=0)
        shell.addLayout(frame, 1)
        self.sidebar = QFrame()
        self.sidebar.setObjectName("sidebar")
        frame.addWidget(self.sidebar)
        side = layout(self.sidebar, margins=(9, 16, 9, 10), gap=3)
        self.groups = []
        self.nav = {}
        for key, (name, _, _) in PAGES.items():
            if key in ("overview", "live"):
                if self.groups:
                    side.addSpacing(10)
                    side.addWidget(divider())
                    side.addSpacing(10)
                heading = label("WORKSPACE" if key == "overview" else "MONITORING", "group")
                heading.setContentsMargins(11, 2, 0, 6)
                self.groups.append(heading)
                side.addWidget(heading)
            action = button("", lambda checked=False, k=key: self.navigate(k), "nav")
            action.setCheckable(True)
            action.setToolTip(name)
            action.setAccessibleName(name)
            self.nav[key] = action
            if key != "settings":
                side.addWidget(action)

        side.addStretch()
        side.addWidget(divider())
        side.addSpacing(4)
        self.footer = layout(None, True, gap=4)
        self.footer.addWidget(self.nav["settings"])
        self.github = button("", lambda: QDesktopServices.openUrl(QUrl(REPOSITORY)), "nav")
        self.github.setProperty("compact", True)
        self.github.setFixedSize(35, 35)
        self.github.setToolTip("GitHub Repository")
        self.github.setAccessibleName(self.github.toolTip())
        self.footer.addWidget(self.github, 0, Qt.AlignmentFlag.AlignCenter)
        side.addLayout(self.footer)

        body = QFrame()
        body.setObjectName("body")
        frame.addWidget(body, 1)
        self.main_box = layout(body, gap=12)
        header = layout(None, True, gap=8)
        self.title = label("", "title")
        self.last_update = label("", "small")
        self.reload = IconButton("refresh", "Refresh (F5)", self.refresh)
        self.reload.setShortcut("F5")
        header.addWidget(self.title)
        header.addStretch()
        header.addWidget(self.last_update)
        header.addWidget(self.reload)
        self.main_box.addLayout(header)
        self.main_box.addWidget(divider())
        self.banner = QFrame()
        self.banner.setObjectName("notice")
        alert = layout(self.banner, True, (12, 5, 8, 5))
        self.error = label("", "error")
        self.error.setWordWrap(True)
        alert.addWidget(self.error, 1)
        alert.addWidget(IconButton("settings", "Open settings", lambda: self.navigate("settings")))
        self.main_box.addWidget(self.banner)
        self.banner.hide()

        self.stack = QStackedWidget()
        self.main_box.addWidget(self.stack, 1)
        self.settings = Settings(server, token, theme, remember or not prefs.contains("address"), self.apply_settings, lab)
        self.pages = {"overview": Overview(self.open_record, lambda: self.navigate("live"),
                                           lambda: self.navigate("endpoints"))}
        self.pages["protection"] = Protection()
        self.pages["reports"] = Reports(self.client)
        for kind in ("endpoints", "live", "detections"):
            self.pages[kind] = Records(kind, self.open_record, self.pause, self.clear_events)
        self.pages["settings"] = self.settings
        for page in self.pages.values():
            self.stack.addWidget(page)
        self.apply_size()
        self.icons()
        if token:
            self.configure(server, token, save=bool(backend and not prefs.contains("address")))
        elif remember:
            self.settings.message("Unable to load the saved token. Enter it again.", True)
        self.navigate("overview" if self.configured else "settings")
        screen = self.screen().availableGeometry()
        self.resize(min(1260, screen.width() - 48), min(806, screen.height() - 75))
        if QApplication.platformName() == "windows":
            # Keep Windows sizing, snapping and the system menu with our own caption.
            hwnd = ctypes.c_void_p(self.winId())
            user32 = ctypes.windll.user32
            style = user32.GetWindowLongW(hwnd, -16)
            user32.SetWindowLongW(hwnd, -16, style | 0x000F0000)  # WS_THICKFRAME, SYSMENU, MIN/MAXBOX

    def eventFilter(self, obj, event):
        if event.type() == QEvent.Type.MouseButtonPress and isinstance(obj, QWidget):
            # Labels and empty areas don't take focus. An editor can also pass a click
            # up to its parent, so check the click position before clearing focus.
            editor = QApplication.focusWidget()
            if (isinstance(editor, (QLineEdit, QDateEdit, QTextEdit)) and editor.window() == obj.window()
                    and not editor.rect().contains(editor.mapFromGlobal(event.globalPosition().toPoint()))):
                editor.clearFocus()
        elif event.type() == QEvent.Type.FocusOut and isinstance(obj, QTextEdit):
            # Unlike line edits, text views retain their selection after losing focus.
            if event.reason() not in (Qt.FocusReason.PopupFocusReason, Qt.FocusReason.ActiveWindowFocusReason):
                cursor = obj.textCursor()
                if cursor.hasSelection():
                    cursor.clearSelection()
                    obj.setTextCursor(cursor)
        return super().eventFilter(obj, event)

    def nativeEvent(self, event_type, message):
        if event_type == b"windows_generic_MSG":
            msg = wintypes.MSG.from_address(int(message))
            if msg.message == 0x0083:  # WM_NCCALCSIZE
                # Retain the system's resize margins when maximized to fit the work area.
                if not ctypes.windll.user32.IsZoomed(ctypes.c_void_p(msg.hWnd)):
                    return True, 0
            elif msg.message == 0x0084:  # WM_NCHITTEST
                point = wintypes.POINT(ctypes.c_short(msg.lParam).value, ctypes.c_short(msg.lParam >> 16).value)
                ctypes.windll.user32.ScreenToClient(ctypes.c_void_p(msg.hWnd), ctypes.byref(point))
                scale = self.devicePixelRatioF()
                px, py = int(point.x / scale), int(point.y / scale)
                if not self.isMaximized() and not self.isFullScreen():
                    # Keep diagonal resize grips reachable inside the rounded corners.
                    corner = (min(px, self.width() - 1 - px) < WINDOW_RADIUS and
                              min(py, self.height() - 1 - py) < WINDOW_RADIUS)
                    grip = 10 if corner else 5
                    x = -1 if px < grip else int(px >= self.width() - grip)
                    y = -1 if py < grip else int(py >= self.height() - grip)
                    if x or y:
                        return True, ((13, 12, 14), (10, 1, 11), (16, 15, 17))[y + 1][x + 1]
                if py < self.titlebar.height() and not isinstance(self.childAt(px, py), QPushButton):
                    return True, 2  # HTCAPTION: Windows handles drag, double click and right click.
                return True, 1
        return super().nativeEvent(event_type, message)

    def toggle_maximized(self):
        if self.isMaximized():
            self.showNormal()
        else:
            self.showMaximized()

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.WindowStateChange:
            self.update_corners()
            name = "Restore" if self.isMaximized() else "Maximize"
            set_icon(self.maximize, name.lower(), "text", 14)
            self.maximize.setToolTip(name)
            self.maximize.setAccessibleName(name)

    def toggle_sidebar(self):
        self.collapsed = not self.compact
        self.apply_size()

    def icons(self):
        set_mark(self.brand, "brand", size=21)
        for control in self.captions:
            set_icon(control, control.accessibleName().lower(), "text", 14)
        set_mark(self.dot, "dot", self.status_color, 10)
        set_icon(self.github, "github", "secondary", 17)
        for key, page in self.pages.items():
            page.refresh_icons()
            set_icon(self.nav[key], key, "accent" if key == self.current else "secondary", 17)

    def apply_size(self):
        self.compact = self.collapsed or self.width() < 960
        self.toggle.setEnabled(self.width() >= 960)
        name = "Expand sidebar" if self.compact else "Collapse sidebar"
        self.toggle.setToolTip(name)
        self.toggle.setAccessibleName(name)
        self.sidebar.setFixedWidth(56 if self.compact else 184)
        self.footer.setDirection(QBoxLayout.Direction.TopToBottom if self.compact else QBoxLayout.Direction.LeftToRight)
        self.footer.setStretch(0, 0 if self.compact else 1)
        for widget in self.groups:
            widget.setVisible(not self.compact)
        for key, action in self.nav.items():
            action.setText("" if self.compact else "  " + PAGES[key][0])
            action.setProperty("compact", self.compact)
            action.style().unpolish(action)
            action.style().polish(action)
        self.main_box.setContentsMargins(*((12, 10, 12, 12) if self.compact else (18, 12, 18, 16)))

    def update_corners(self):
        if self.isMaximized() or self.isFullScreen():
            self.clearMask()
        else:
            self.setMask(rounded_region(self.rect(), WINDOW_RADIUS))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self.update_corners()
        if self.toggle.isEnabled() != (event.size().width() >= 960):
            self.apply_size()

    def state(self, status, color):
        if self.status.text() == status and self.status_color == color:
            return
        self.status_color = color
        set_mark(self.dot, "dot", color, 10)
        self.status.setText(status)
        self.dot.setToolTip(f"{status}   {self.address.text()}")

    def navigate(self, key):
        if self.current == key:
            self.nav[key].setChecked(True)
            return
        name, route, interval = PAGES[key]
        self.timer.stop()
        if self.current:
            previous = self.nav[self.current]
            previous.setChecked(False)
            set_icon(previous, self.current, "secondary", 17)
            if PAGES[self.current][1] != route:
                self.client.cancel("page")
        if self.current == "settings" and self.settings.token.echoMode() != QLineEdit.EchoMode.Password:
            self.settings.toggle_token()
        self.current = key
        self.stack.setCurrentWidget(self.pages[key])
        self.title.setText(name)
        self.nav[key].setChecked(True)
        set_icon(self.nav[key], key, "accent", 17)
        self.banner.hide()
        fetched, timestamp = self.updated.get(route, (0, ""))
        self.last_update.setText(timestamp)
        self.reload.setEnabled(self.configured and not self.paused() and "page" not in self.client.pending)
        if not self.configured:
            if key != "settings":
                self.error.setText("Server connection required.")
                self.banner.show()
                if key != "reports":
                    self.pages[key].table.message("Not connected")
                if key == "overview":
                    self.pages[key].endpoints.message("Not connected")
            return
        if self.paused() or "page" in self.client.pending:
            return
        # Navigation reuses the last successful response only until the next scheduled refresh.
        remaining = interval - (monotonic() - fetched)
        if fetched and remaining > 0 and not self.failures:
            if route == "/endpoints":
                self.received(self.endpoint_rows, "", cached=True)
            else:
                self.timer.start(ceil(remaining * 1000))
            return
        self.refresh()

    def configure(self, server, token, save=False):
        try:
            if not token or not all("!" <= c <= "~" for c in token):
                raise ValueError("Enter a token using visible ASCII characters without spaces.")
            server = connection.address(server)
            lab = connection.subnet(self.settings.lab.text(), server)
            if save:
                connection.save(server, token, self.settings.theme.currentText(),
                                self.settings.remember.isChecked(), lab)
            if self.backend:
                self.backend.start(server, lab, token)
            self.client.configure(server, token)
        except (ValueError, OSError) as error:
            self.settings.message(str(error), True)
            return False
        self.address.setText(self.client.server)
        self.configured = True
        self.failures = 0
        self.updated.clear()
        self.endpoint_rows = None
        self.state("Connecting…", "warning")
        return True

    def apply_settings(self):
        form = self.settings
        if not self.configure(form.server.text(), form.token.text(), save=True):
            return
        theme = form.theme.currentText()
        form.server.setText(self.client.server)
        form.message("")
        if self.theme != theme:
            apply_theme(theme)
            self.theme = theme
        self.pages["live"].paused = False
        for key, page in self.pages.items():
            if key != "settings":
                page.display(None)
                if key != "reports":
                    page.table.message("Loading…")
                if isinstance(page, Records):
                    page.search.clear()
                    if page.category is not None:
                        page.category.setCurrentIndex(0)
                    page.choice.setCurrentIndex(0)
        self.icons()
        self.navigate("overview")

    def paused(self):
        return self.current == "live" and self.pages["live"].paused

    def pause(self):
        live = self.pages["live"]
        live.paused = not live.paused
        live.refresh_icons()
        live.filter()
        self.reload.setEnabled(not live.paused and self.configured)
        if live.paused:
            self.timer.stop()
            self.client.cancel("page")
        else:
            self.refresh()

    def warning_dialog(self, title, text):
        dialog = QMessageBox(self)
        dialog.setOption(QMessageBox.Option.DontUseNativeDialog)
        dialog.setWindowTitle(title)
        dialog.setIconPixmap(icon("detections", "warning", 28).pixmap(QSize(28, 28), self.devicePixelRatioF()))
        dialog.setText(text)
        return dialog

    def clear_events(self):
        dialog = self.warning_dialog("Clear events", "Permanently delete all stored events and related detections?")
        dialog.setInformativeText(
            f"This clears every endpoint and date on {self.client.server}, including detection evidence. "
            "Filters do not limit deletion.\n\nWindows Event Logs and Sysmon logs are unchanged.")
        cancel = dialog.addButton(QMessageBox.StandardButton.Cancel)
        confirm = dialog.addButton("Clear events", QMessageBox.ButtonRole.DestructiveRole)
        confirm.setObjectName("destructive")
        dialog.setDefaultButton(cancel)
        dialog.setEscapeButton(cancel)
        dialog.exec()
        if dialog.clickedButton() != confirm:
            return
        self.timer.stop()
        self.client.cancel("page")
        self.banner.hide()
        self.sidebar.setEnabled(False)
        self.stack.setEnabled(False)
        self.reload.setEnabled(False)
        self.last_update.setText("Clearing…")
        self.client.clear_events(self.events_cleared)

    def events_cleared(self, overview, error):
        self.sidebar.setEnabled(True)
        self.stack.setEnabled(True)
        self.reload.setEnabled(not self.paused())
        if error:
            self.last_update.setText(self.updated.get("/events", (0, ""))[1])
            self.warning_dialog("Could not confirm deletion", error).exec()
        else:
            for key in ("overview", "live", "detections"):
                self.updated.pop(PAGES[key][1], None)
            self.pages["live"].display([])
            self.pages["detections"].display([])
            self.pages["overview"].display(overview)
            self.last_update.setText("Events cleared")
        self.refresh()

    def refresh(self):
        if not self.configured or self.paused() or "page" in self.client.pending:
            return
        self.timer.stop()
        self.reload.setEnabled(False)
        route = PAGES[self.current][1]
        if route not in self.updated:
            self.last_update.setText("Connecting…" if self.failures else "Loading…")
        self.client.get("page", route, self.received)

    def received(self, data, error, cached=False):
        key = self.current
        route = PAGES[key][1]
        page = self.pages[key]
        self.reload.setEnabled(True)
        if not error and key != "settings" and data is not None:
            try:
                page.display(data)
            except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                error = "Unexpected server response. Check the server version."
        if error:
            if route in self.updated:
                self.updated[route] = (0, self.updated[route][1])
            self.failures = min(self.failures + 1, 4)
            delay = min(30, 2 ** self.failures)
            self.state("Disconnected", "critical")
            if key == "settings":
                self.settings.message(error, True)
            else:
                self.error.setText(f"{error} Retrying…")
                self.banner.show()
                if key == "reports":
                    page.display(None)
                elif route not in self.updated or (key == "endpoints" and page.rows is None):
                    page.table.message("Server unavailable")
            self.last_update.setText(self.updated.get(route, (0, ""))[1])
        else:
            self.failures = 0
            self.state("Server connected", "success")
            self.banner.hide()
            if key == "overview":
                self.client.get("overview_endpoints", "/endpoints", page.display_endpoints)
            if route == "/endpoints":
                self.endpoint_rows = data
            if key == "settings" and self.settings.server.text() == self.client.server and self.settings.token.text() == self.client.token:
                self.settings.message("")
            delay = PAGES[key][2]
            if cached:
                delay = max(0, delay - (monotonic() - self.updated[route][0]))
            else:
                timestamp = datetime.now().strftime("Updated %H:%M:%S")
                self.updated[route] = (monotonic(), timestamp)
                self.last_update.setText(timestamp)
        self.timer.start(max(1, ceil(delay * 1000)))

    def open_record(self, row):
        if self.dialog:
            return
        title = "Detection details" if "severity" in row else ("Event details" if "fields" in row else "Endpoint details")
        dialog = Details(self, title)
        self.dialog = dialog
        dialog.finished.connect(self.close_record)
        if "severity" in row:
            self.client.get("detail", f"/alerts/{row['id']}", dialog.display)
        else:
            dialog.display(row)
        dialog.open()

    def close_record(self):
        self.client.cancel("detail")
        self.dialog = None

    def closeEvent(self, event):
        self.timer.stop()
        self.client.cancel("page")
        self.client.cancel("overview_endpoints")
        self.client.cancel("detail")
        self.client.cancel("export")
        self.client.cancel("clear")
        super().closeEvent(event)


if __name__ == "__main__":
    if sys.platform == "win32":
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("LongPhan.LSAGuard")
    app = QApplication(sys.argv)
    app.setApplicationName("LSA Guard")
    app.setWindowIcon(QIcon(APP_ICON))
    app.setStyle("Fusion")
    backend = None
    if "--managed" in sys.argv:
        folder = os.path.dirname(connection.preferences().fileName())
        os.makedirs(folder, exist_ok=True)
        lock = QLockFile(os.path.join(folder, "launcher.lock"))
        lock.setStaleLockTime(0)
        if not lock.tryLock(0):
            user32 = ctypes.windll.user32
            user32.FindWindowW.restype = ctypes.c_void_p
            hwnd = user32.FindWindowW(None, "LSA Guard")
            if hwnd:
                user32.ShowWindow(ctypes.c_void_p(hwnd), 9)
                user32.SetForegroundWindow(ctypes.c_void_p(hwnd))
            sys.exit(0)
        backend = Backend()
        app.aboutToQuit.connect(backend.stop)
    window = Dashboard(backend)
    window.show()
    sys.exit(app.exec())
