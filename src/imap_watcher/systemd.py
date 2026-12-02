"""Pure-Python systemd sd_notify helper (no external dependencies)."""

from __future__ import annotations

import logging
import os
import socket

logger = logging.getLogger(__name__)


class SystemdNotifier:
    """Sends sd_notify datagrams to $NOTIFY_SOCKET when running under systemd."""

    def __init__(self) -> None:
        self._socket_path = os.environ.get("NOTIFY_SOCKET")

    @property
    def enabled(self) -> bool:
        return bool(self._socket_path)

    def notify(self, state: str) -> bool:
        """Send an sd_notify payload string (e.g. 'READY=1'). No-op outside systemd."""
        if not self._socket_path:
            return False
        addr = self._socket_path
        if addr.startswith("@"):
            # Linux abstract namespace socket
            addr = "\0" + addr[1:]
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
                sock.connect(addr)
                sock.sendall(state.encode("utf-8"))
            return True
        except OSError as exc:
            logger.debug("sd_notify('%s') failed: %s", state, exc)
            return False

    def ready(self, status: str = "") -> None:
        payload = f"READY=1\nSTATUS={status}" if status else "READY=1"
        self.notify(payload)

    def watchdog(self) -> None:
        self.notify("WATCHDOG=1")

    def status(self, message: str) -> None:
        self.notify(f"STATUS={message}")

    def stopping(self) -> None:
        self.notify("STOPPING=1")
