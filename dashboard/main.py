import ctypes
import os
import sys
from datetime import datetime

from PySide6.QtCore import Qt, QTimer, QLockFile
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication, QFrame, QLineEdit, QMainWindow, QStackedWidget, QWidget

import connection
from backend import Backend, ROOT
from pages import Details, Overview, Records, Settings
from protection import Protection
from report_page import Reports
from style import apply_theme, icon, set_icon
from widgets import button, label, layout, line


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
        self.setWindowTitle("LSA Guard")
        logo = QIcon(str(ROOT / "assets/lsa-guard.ico"))
        self.setWindowIcon(logo if not logo.isNull() else icon("brand", size=40))
        self.setMinimumSize(860, 550)
        self.client = connection.Client(self)
        self.timer = QTimer(self)
        self.timer.setSingleShot(True)
        self.timer.timeout.connect(self.refresh)
        self.updated = {}
        self.failures = 0
        self.current = ""
        self.compact = False
        self.dialog = None
        self.configured = False
        self.status_color = "subtle"

        root = QWidget()
        self.setCentralWidget(root)
        frame = layout(root, True, gap=0)
        self.sidebar = QFrame()
        self.sidebar.setObjectName("sidebar")
        frame.addWidget(self.sidebar)
        side = layout(self.sidebar, margins=(12, 23, 12, 19), gap=6)
        brand = layout(None, True, (0, 0, 0, 22), 9)
        self.logo = label()
        self.brand = label("LSA Guard", "brand")
        brand.addWidget(self.logo)
        brand.addWidget(self.brand)
        brand.setAlignment(Qt.AlignmentFlag.AlignCenter)
        side.addLayout(brand)
        self.nav = {}
        for key, (name, _, _) in PAGES.items():
            if key == "settings":
                side.addStretch()
            action = button("", lambda checked=False, k=key: self.navigate(k), "nav")
            action.setCheckable(True)
            action.setToolTip(name)
            action.setAccessibleName(name)
            self.nav[key] = action
            side.addWidget(action)
        side.addSpacing(6)
        side.addWidget(line())
        state = layout(None, True, (6, 9, 6, 0), 9)
        self.dot = label()
        self.status = label("Not connected", "label")
        self.address = label("", "small")
        server_info = layout(None, gap=3)
        server_info.addWidget(self.status)
        server_info.addWidget(self.address)
        state.addWidget(self.dot)
        state.addLayout(server_info)
        state.setAlignment(Qt.AlignmentFlag.AlignCenter)
        side.addLayout(state)

        body = QWidget()
        body.setObjectName("body")
        frame.addWidget(body, 1)
        self.main_box = layout(body, margins=(28, 22, 28, 24), gap=18)
        header = layout(None, True, gap=14)
        self.title = label("", "title")
        self.last_update = label("", "muted")
        self.reload = button("", self.refresh)
        self.reload.setToolTip("Refresh now (F5)")
        self.reload.setShortcut("F5")
        self.reload.setAccessibleName("Refresh now")
        self.reload.setFixedWidth(38)
        header.addWidget(self.title)
        header.addStretch()
        header.addWidget(self.last_update)
        header.addWidget(self.reload)
        self.main_box.addLayout(header)
        self.banner = QWidget()
        alert = layout(self.banner, True)
        self.error = label("", "error")
        self.error.setWordWrap(True)
        alert.addWidget(self.error, 1)
        alert.addWidget(button("Open settings", lambda: self.navigate("settings"), "link"))
        self.main_box.addWidget(self.banner)
        self.banner.hide()

        self.stack = QStackedWidget()
        self.main_box.addWidget(self.stack, 1)
        self.settings = Settings(server, token, theme, remember or not prefs.contains("address"), self.apply_settings, lab)
        self.pages = {"overview": Overview(self.open_record, lambda: self.navigate("live"))}
        self.pages["protection"] = Protection()
        self.pages["reports"] = Reports(self.client)
        for kind in ("endpoints", "live", "detections"):
            self.pages[kind] = Records(kind, self.open_record, self.pause)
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

    def icons(self):
        self.logo.setPixmap(icon("brand", size=33).pixmap(33, 33))
        self.dot.setPixmap(icon("dot", self.status_color, 12).pixmap(12, 12))
        set_icon(self.reload, "refresh")
        for key, page in self.pages.items():
            page.refresh_icons()
            set_icon(self.nav[key], key, "blue" if key == self.current else "muted", 19)

    def apply_size(self):
        self.sidebar.setFixedWidth(70 if self.compact else 202)
        for widget in (self.brand, self.status, self.address):
            widget.setVisible(not self.compact)
        for key, action in self.nav.items():
            action.setText("" if self.compact else "  " + PAGES[key][0])
            action.setProperty("compact", self.compact)
            action.style().unpolish(action)
            action.style().polish(action)
        self.main_box.setContentsMargins(*((18, 16, 18, 16) if self.compact else (28, 22, 28, 24)))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        compact = event.size().width() < 1040
        if self.compact != compact:
            self.compact = compact
            self.apply_size()

    def state(self, status, color):
        self.status_color = color
        self.dot.setPixmap(icon("dot", color, 12).pixmap(12, 12))
        self.status.setText(status)
        self.dot.setToolTip(f"{status}   {self.address.text()}")

    def navigate(self, key):
        self.timer.stop()
        self.client.cancel("page")
        self.current = key
        self.stack.setCurrentWidget(self.pages[key])
        self.title.setText(PAGES[key][0])
        for k, action in self.nav.items():
            action.setChecked(k == key)
            set_icon(action, k, "blue" if k == key else "muted", 19)
        self.banner.hide()
        self.last_update.setText(self.updated.get(key, ""))
        self.reload.setEnabled(self.configured and not self.paused())
        if key != "settings":
            self.settings.token.setEchoMode(QLineEdit.EchoMode.Password)
            self.settings.refresh_icons()
        if not self.configured:
            if key != "settings":
                self.error.setText("Connect to the server to load monitoring data.")
                self.banner.show()
                if key != "reports":
                    self.pages[key].table.message("Not connected", "Enter the server address and token in Settings.")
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
        self.state("Connecting…", "amber")
        return True

    def apply_settings(self):
        form = self.settings
        if not self.configure(form.server.text(), form.token.text(), save=True):
            return
        theme = form.theme.currentText()
        form.server.setText(self.client.server)
        form.message("")
        apply_theme(theme)
        self.pages["live"].paused = False
        for key, page in self.pages.items():
            if key != "settings":
                page.display(None)
                if key != "reports":
                    page.table.message("Loading…")
                if isinstance(page, Records):
                    page.search.clear()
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

    def refresh(self):
        if not self.configured or self.paused() or "page" in self.client.pending:
            return
        self.timer.stop()
        self.reload.setEnabled(False)
        if self.current not in self.updated:
            self.last_update.setText("Connecting…" if self.failures else "Loading…")
        self.client.get("page", PAGES[self.current][1], self.received)

    def received(self, data, error):
        key = self.current
        page = self.pages[key]
        self.reload.setEnabled(True)
        if not error and key != "settings" and data is not None:
            try:
                page.display(data)
            except (ValueError, KeyError, TypeError, AttributeError, OverflowError):
                error = "Unexpected server response. Check the server version."
        if error:
            self.failures = min(self.failures + 1, 4)
            delay = min(30, 2 ** self.failures)
            self.state("Disconnected", "red")
            if key == "settings":
                self.settings.message(error, True)
            else:
                self.error.setText(f"{error} Retrying automatically.")
                self.banner.show()
                if key == "reports":
                    page.display(None)
                elif key not in self.updated:
                    page.table.message("Server unavailable", "Waiting to reconnect.")
            self.last_update.setText(self.updated.get(key, "Disconnected"))
        else:
            self.failures = 0
            self.state("Connected", "green")
            self.banner.hide()
            if key == "settings" and self.settings.server.text() == self.client.server and self.settings.token.text() == self.client.token:
                self.settings.message("Connected to the server.")
            self.updated[key] = datetime.now().strftime("Updated %H:%M:%S")
            self.last_update.setText(self.updated[key])
            delay = PAGES[key][2]
        self.timer.start(delay * 1000)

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
        self.client.cancel("detail")
        self.client.cancel("export")
        super().closeEvent(event)


if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setApplicationName("LSA Guard")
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
