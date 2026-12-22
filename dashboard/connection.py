import ctypes
import json
import os
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

from PySide6.QtCore import QByteArray, QIODevice, QObject, QSaveFile, QSettings, QUrl
from PySide6.QtNetwork import QNetworkAccessManager, QNetworkProxy, QNetworkReply, QNetworkRequest


def address(value):
    host, _, port = value.strip().removeprefix("http://").rstrip("/").partition(":")
    try:
        ip = IPv4Address(host)
        port = int(port or "8000")
    except ValueError:
        raise ValueError("Enter an IPv4 address and port, for example 192.168.202.1:8000.")
    ranges = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
    if not any(ip in IPv4Network(net) for net in ranges) or not 1 <= port <= 65535:
        raise ValueError("Use a private or loopback IPv4 address and port 1–65535.")
    if os.getenv("LSA_LAB_CIDR") and ip not in IPv4Network(os.environ["LSA_LAB_CIDR"]):
        raise ValueError("The address is outside LSA_LAB_CIDR.")
    return f"{ip}:{port}"


def subnet(value, server):
    try:
        lab = IPv4Network(value.strip())
    except ValueError:
        raise ValueError("Enter a lab subnet such as 192.168.202.0/24.")
    ranges = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
    if not any(lab.subnet_of(IPv4Network(net)) for net in ranges) or IPv4Address(server.split(":")[0]) not in lab:
        raise ValueError("Use a private or loopback subnet containing the server IP.")
    return str(lab)


class Blob(ctypes.Structure):
    _fields_ = [("length", ctypes.c_uint32), ("data", ctypes.c_void_p)]


def protect(data, server, decrypt=False):
    # DPAPI user scope. Bind the saved token to the address it was entered for.
    api = ctypes.windll.crypt32
    function = api.CryptUnprotectData if decrypt else api.CryptProtectData
    secret = ctypes.create_string_buffer(data)
    extra = ctypes.create_string_buffer(server.encode())
    source = Blob(len(data), ctypes.addressof(secret))
    entropy = Blob(len(extra), ctypes.addressof(extra))
    result = Blob()
    if not function(ctypes.byref(source), None, ctypes.byref(entropy), None, None, 1, ctypes.byref(result)):
        raise OSError("Windows could not access the saved token.")
    try:
        return ctypes.string_at(result.data, result.length)
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(result.data))


def preferences():
    file = Path(os.environ["LOCALAPPDATA"]) / "LSA Guard" / "dashboard.ini"
    return QSettings(str(file), QSettings.Format.IniFormat)


def load():
    settings = preferences()
    default = f"{os.getenv('LSA_SERVER_IP', '192.168.202.1')}:{os.getenv('LSA_PORT', '8000')}"
    server = settings.value("address", default)
    token = os.getenv("LSA_TOKEN", "") if server == default and os.getenv("LSA_SERVER_IP") else ""
    if settings.contains("protected"):
        try:
            token = protect(bytes(settings.value("protected")), server, True).decode()
        except (OSError, ValueError, TypeError):
            token = ""
    return server, token, settings.value("theme", "Dark"), settings.contains("protected")


def save(server, token, theme, remember, lab):
    secret = QByteArray(protect(token.encode(), server)) if remember else None
    settings = preferences()
    settings.setValue("address", server)
    settings.setValue("lab", lab)
    settings.setValue("theme", theme)
    if remember:
        settings.setValue("protected", secret)
    else:
        settings.remove("protected")
    settings.sync()
    if settings.status() != QSettings.Status.NoError:
        raise OSError("Cannot save dashboard settings in Local AppData.")


class Client(QObject):
    def __init__(self, parent):
        super().__init__(parent)
        self.manager = QNetworkAccessManager(self)
        self.manager.setProxy(QNetworkProxy(QNetworkProxy.ProxyType.NoProxy))
        self.pending = {}
        self.etag = b""

    def configure(self, server, token):
        server = address(server)
        for key in list(self.pending):
            self.cancel(key)
        self.server, self.token = server, token
        self.etag = b""

    def cancel(self, key):
        reply = self.pending.pop(key, None)
        if reply:
            reply.abort()

    def get(self, key, route, callback, destination=None):
        self._request(key, route, callback, destination)

    def clear_events(self, callback):
        self._request("clear", "/events", callback, delete=True)

    def _request(self, key, route, callback, destination=None, *, delete=False):
        if key in self.pending:
            return
        output = QSaveFile(destination) if destination else None
        if output is not None and not output.open(QIODevice.OpenModeFlag.WriteOnly):
            callback(None, output.errorString())
            return
        req = QNetworkRequest(QUrl(f"http://{self.server}{route}"))
        req.setAttribute(QNetworkRequest.Attribute.RedirectPolicyAttribute,
                         QNetworkRequest.RedirectPolicy.ManualRedirectPolicy)
        req.setTransferTimeout(120000 if destination else 30000 if delete else 5000)
        req.setRawHeader(b"Authorization", b"Bearer " + self.token.encode("ascii"))
        if not delete and route == "/events" and self.etag:
            req.setRawHeader(b"If-None-Match", self.etag)
        reply = self.manager.deleteResource(req) if delete else self.manager.get(req)
        self.pending[key] = reply

        def drain():
            block = reply.readAll()
            if output.write(block) != block.size():
                output.cancelWriting()
                reply.abort()

        if output is not None:
            reply.setReadBufferSize(262144)
            reply.readyRead.connect(drain)

        def done():
            reply.deleteLater()
            if self.pending.get(key) is not reply:
                if output is not None:
                    output.cancelWriting()
                return
            del self.pending[key]
            status = reply.attribute(QNetworkRequest.Attribute.HttpStatusCodeAttribute)
            if status == 304 and route == "/events" and not delete:
                callback(None, "")
                return
            if status != 200:
                if output is not None:
                    output.cancelWriting()
                message = {401: "Authentication failed. Check your token.",
                           403: "Only the server host can clear events." if delete else "Access denied. Check the lab subnet.",
                           404: "Resource unavailable. Check the server version."}
                callback(None, message.get(status, f"Server error (HTTP {status})." if status
                                           else "Cannot reach the server. Check the address and connection."))
                return
            if output is not None:
                if reply.bytesAvailable():
                    drain()
                if reply.error() != QNetworkReply.NetworkError.NoError or output.pos() <= 0:
                    output.cancelWriting()
                    callback(None, "Export interrupted. Check the connection and disk space.")
                elif not output.commit():
                    callback(None, output.errorString())
                else:
                    callback(destination, "")
                return
            try:
                data = json.loads(bytes(reply.readAll()))
            except (ValueError, UnicodeError):
                callback(None, "The server returned an invalid response.")
                return
            if delete:
                self.etag = b""
            elif route == "/events":
                self.etag = bytes(reply.rawHeader("ETag"))
            callback(data, "")

        reply.finished.connect(done)
