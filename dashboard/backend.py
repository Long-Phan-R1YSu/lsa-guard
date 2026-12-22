"""Own only the local Uvicorn process started by this dashboard."""

import errno
import os
import socket
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class Backend:
    def __init__(self):
        self.child = None
        self.config = None

    def start(self, address, lab, token):
        if self.child and self.child.poll() is None and self.config == (address, lab, token):
            return
        self.stop()
        if self.child is not None:
            raise OSError("The previous backend is still shutting down. Try again shortly.")
        host, port = address.split(":")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                probe.bind((host, int(port)))
        except OSError as exc:
            # Already listening, or a remote server. Remain a client only.
            if exc.errno in (errno.EADDRINUSE, errno.EADDRNOTAVAIL, errno.EACCES) or exc.winerror in (10048, 10049, 10013):
                return
            raise

        env = os.environ.copy()
        env.pop("LSA_TOKEN", None)
        env.update(LSA_LAB_CIDR=lab, LSA_SERVER_IP=host, LSA_PORT=port)
        self.child = subprocess.Popen(
            [sys.executable, str(ROOT / "server/main.py"), "--managed"],
            cwd=ROOT, env=env, creationflags=subprocess.CREATE_NO_WINDOW,
            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.child.stdin.write(token.encode("ascii") + b"\n")
        self.child.stdin.flush()
        self.config = address, lab, token

    def stop(self):
        child = self.child
        if child is None:
            return
        try:
            child.stdin.close()
        except BrokenPipeError:
            pass
        try:
            child.wait(timeout=10)
        except subprocess.TimeoutExpired:
            # Let Uvicorn finish outstanding work. Never terminate by port or PID.
            return
        self.child = self.config = None
