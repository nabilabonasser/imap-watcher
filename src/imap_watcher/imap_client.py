"""Certificate-authenticated IMAP client with RFC 2177 IDLE support."""

from __future__ import annotations

import imaplib
import logging
import re
import select
import ssl
import time
from dataclasses import dataclass
from typing import Callable, Iterable

from imap_watcher.auth import AuthProvider
from imap_watcher.config import ImapConfig

logger = logging.getLogger(__name__)

_EXISTS_OR_RECENT_RE = re.compile(rb"^\*\s+\d+\s+(?:EXISTS|RECENT)\b", re.IGNORECASE)
_UIDVALIDITY_RE = re.compile(rb"UIDVALIDITY\s+(\d+)", re.IGNORECASE)
_UIDNEXT_RE = re.compile(rb"UIDNEXT\s+(\d+)", re.IGNORECASE)


class ImapClientError(RuntimeError):
    """Raised on IMAP protocol or connection failures."""


@dataclass(frozen=True)
class SelectedFolder:
    folder: str
    uidvalidity: int
    uidnext: int | None
    exists: int


def _quote_mailbox(name: str) -> str:
    escaped = name.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


class ImapWatcherClient:
    """Thin, reliable wrapper around imaplib supporting certificate auth and IDLE."""

    def __init__(self, config: ImapConfig, auth_provider: AuthProvider) -> None:
        self._config = config
        self._auth_provider = auth_provider
        self._conn: imaplib.IMAP4 | None = None
        self._capabilities: frozenset[str] = frozenset()

    @property
    def supports_idle(self) -> bool:
        return "IDLE" in self._capabilities

    @property
    def connected(self) -> bool:
        return self._conn is not None

    def connect(self) -> SelectedFolder:
        """Open TLS connection, authenticate via certificate, and select folder."""
        self.close()
        ssl_ctx = self._auth_provider.ssl_context()

        logger.info(
            "Connecting to IMAP %s:%d (starttls=%s, shared_mailbox=%s)",
            self._config.host,
            self._config.port,
            self._config.use_starttls,
            self._config.shared_mailbox,
        )

        if self._config.use_starttls:
            conn: imaplib.IMAP4 = imaplib.IMAP4(
                host=self._config.host,
                port=self._config.port,
                timeout=self._config.socket_timeout_seconds,
            )
            conn.starttls(ssl_context=ssl_ctx)
        else:
            conn = imaplib.IMAP4_SSL(
                host=self._config.host,
                port=self._config.port,
                ssl_context=ssl_ctx,
                timeout=self._config.socket_timeout_seconds,
            )

        self._conn = conn
        try:
            self._auth_provider.authenticate_imap(conn, self._config.shared_mailbox)
            self._refresh_capabilities(conn)
            return self.select_folder(self._config.folder)
        except Exception:
            self.close()
            raise

    def _refresh_capabilities(self, conn: imaplib.IMAP4) -> None:
        typ, data = conn.capability()
        caps: set[str] = set()
        if typ == "OK" and data:
            for item in data:
                if isinstance(item, bytes):
                    caps.update(tok.upper() for tok in item.decode("ascii", "ignore").split())
        if not caps and conn.capabilities:
            caps.update(c.upper() for c in conn.capabilities)
        self._capabilities = frozenset(caps)
        logger.debug("IMAP capabilities: %s", ", ".join(sorted(self._capabilities)))

    def _require_conn(self) -> imaplib.IMAP4:
        if self._conn is None:
            raise ImapClientError("IMAP client is not connected")
        return self._conn

    def select_folder(self, folder: str) -> SelectedFolder:
        """Select the target shared mailbox folder (read-write if flags/seen enabled)."""
        conn = self._require_conn()
        # Keep read-write so we can optionally set flags or \Seen; BODY.PEEK[] still avoids mutating \Seen
        typ, data = conn.select(_quote_mailbox(folder), readonly=False)
        if typ != "OK":
            raise ImapClientError(f"Failed to SELECT folder '{folder}': {data}")

        exists = 0
        if data and isinstance(data[0], bytes) and data[0].isdigit():
            exists = int(data[0])

        uidvalidity = self._extract_response_int(conn, "UIDVALIDITY", _UIDVALIDITY_RE)
        if uidvalidity is None:
            # Fallback to STATUS if server omitted UIDVALIDITY in SELECT untagged responses
            uidvalidity = self._status_uidvalidity(conn, folder)
        uidnext = self._extract_response_int(conn, "UIDNEXT", _UIDNEXT_RE)

        logger.info(
            "Selected folder '%s' (EXISTS=%d, UIDVALIDITY=%d, UIDNEXT=%s, IDLE=%s)",
            folder,
            exists,
            uidvalidity,
            uidnext,
            self.supports_idle,
        )
        return SelectedFolder(
            folder=folder,
            uidvalidity=uidvalidity,
            uidnext=uidnext,
            exists=exists,
        )

    @staticmethod
    def _extract_response_int(
        conn: imaplib.IMAP4,
        code: str,
        fallback_re: re.Pattern[bytes],
    ) -> int | None:
        _, values = conn.response(code)
        for val in values or ():
            if isinstance(val, bytes):
                digits = val.strip()
                if digits.isdigit():
                    return int(digits)
                match = fallback_re.search(val)
                if match:
                    return int(match.group(1))
        return None

    @staticmethod
    def _status_uidvalidity(conn: imaplib.IMAP4, folder: str) -> int:
        typ, data = conn.status(_quote_mailbox(folder), "(UIDVALIDITY)")
        if typ == "OK" and data:
            for item in data:
                if isinstance(item, bytes):
                    match = _UIDVALIDITY_RE.search(item)
                    if match:
                        return int(match.group(1))
        raise ImapClientError(f"Server did not provide UIDVALIDITY for folder '{folder}'")

    def get_highest_uid(self) -> int:
        """Return the highest UID currently present in the selected folder, or 0 if empty."""
        conn = self._require_conn()
        typ, data = conn.uid("SEARCH", None, "ALL")
        if typ != "OK":
            raise ImapClientError(f"UID SEARCH ALL failed: {data}")
        if not data or not data[0]:
            return 0
        uids = [int(tok) for tok in data[0].split() if tok.isdigit()]
        return max(uids) if uids else 0

    def fetch_uids_since(self, last_uid: int) -> list[int]:
        """Return sorted UIDs strictly greater than last_uid."""
        conn = self._require_conn()
        search_range = f"{last_uid + 1}:*"
        typ, data = conn.uid("SEARCH", None, "UID", search_range)
        if typ != "OK":
            raise ImapClientError(f"UID SEARCH {search_range} failed: {data}")
        if not data or not data[0]:
            return []
        # Per RFC 3501, UID n:* always includes the highest UID even if <= n; filter strictly >
        uids = sorted(
            int(tok) for tok in data[0].split() if tok.isdigit() and int(tok) > last_uid
        )
        return uids

    def fetch_raw_message(self, uid: int) -> bytes | None:
        """Fetch raw RFC 5322 bytes using BODY.PEEK[] (does not set \\Seen)."""
        conn = self._require_conn()
        typ, data = conn.uid("FETCH", str(uid), "(BODY.PEEK[])")
        if typ != "OK":
            raise ImapClientError(f"UID FETCH {uid} failed: {data}")
        if not data:
            return None
        for item in data:
            if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], bytes):
                return item[1]
        return None

    def apply_flags(
        self,
        uid: int,
        *,
        mark_seen: bool = False,
        extra_flags: Iterable[str] = (),
    ) -> None:
        """Add \\Seen and/or custom IMAP keywords to a message."""
        flags: list[str] = []
        if mark_seen:
            flags.append("\\Seen")
        for flag in extra_flags:
            cleaned = flag.strip()
            if cleaned and cleaned not in flags:
                flags.append(cleaned)
        if not flags:
            return
        conn = self._require_conn()
        flag_expr = f"({' '.join(flags)})"
        typ, data = conn.uid("STORE", str(uid), "+FLAGS.SILENT", flag_expr)
        if typ != "OK":
            logger.warning("Failed to apply IMAP flags %s to UID %d: %s", flag_expr, uid, data)

    def noop(self) -> None:
        conn = self._require_conn()
        typ, data = conn.noop()
        if typ != "OK":
            raise ImapClientError(f"NOOP failed: {data}")

    def idle(
        self,
        timeout_seconds: int,
        *,
        wakeup_fd: int | None = None,
        on_heartbeat: Callable[[], None] | None = None,
        heartbeat_interval: float = 30.0,
    ) -> bool:
        """Enter RFC 2177 IDLE and wait for new mail, timeout, or shutdown wakeup.

        Returns True if the server announced new messages (EXISTS/RECENT).
        """
        conn = self._require_conn()
        sock = conn.socket()
        if sock is None:
            raise ImapClientError("IMAP connection has no underlying socket")

        tag = conn._new_tag()  # type: ignore[attr-defined]
        conn.send(tag + b" IDLE\r\n")

        # Wait for '+ idling' continuation (server may send untagged updates first)
        has_updates = False
        while True:
            line = conn.readline()
            if not line:
                raise ImapClientError("IMAP connection closed while entering IDLE")
            if line.startswith(b"+"):
                break
            if line.startswith(tag + b" "):
                raise ImapClientError(
                    f"Server rejected IDLE: {line.decode('utf-8', 'replace').strip()}"
                )
            if _EXISTS_OR_RECENT_RE.match(line):
                has_updates = True

        deadline = time.monotonic() + timeout_seconds
        watch_fds = [sock] if wakeup_fd is None else [sock, wakeup_fd]

        try:
            while not has_updates:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break

                if isinstance(sock, ssl.SSLSocket) and sock.pending() > 0:
                    readable = [sock]
                else:
                    slice_sec = min(remaining, heartbeat_interval)
                    readable, _, _ = select.select(watch_fds, [], [], slice_sec)

                if on_heartbeat is not None:
                    on_heartbeat()

                if not readable:
                    continue

                if wakeup_fd is not None and wakeup_fd in readable:
                    logger.debug("IDLE interrupted by shutdown wakeup signal")
                    break

                if sock in readable:
                    line = conn.readline()
                    if not line:
                        raise ImapClientError("IMAP server closed connection during IDLE")
                    logger.debug("IDLE server line: %s", line.decode("utf-8", "replace").strip())
                    if _EXISTS_OR_RECENT_RE.match(line):
                        has_updates = True
                        break
                    if line.upper().startswith(b"* BYE"):
                        raise ImapClientError(
                            f"IMAP server sent BYE during IDLE: "
                            f"{line.decode('utf-8', 'replace').strip()}"
                        )
        finally:
            try:
                conn.send(b"DONE\r\n")
                while True:
                    line = conn.readline()
                    if not line:
                        raise ImapClientError("IMAP connection closed while finishing IDLE")
                    if _EXISTS_OR_RECENT_RE.match(line):
                        has_updates = True
                    if line.startswith(tag + b" "):
                        break
            except Exception as exc:
                logger.debug("Error while terminating IDLE cleanly: %s", exc)
                self.close()
                raise

        return has_updates

    def close(self) -> None:
        conn = self._conn
        self._conn = None
        if conn is None:
            return
        try:
            conn.logout()
        except Exception:
            try:
                conn.shutdown()
            except Exception:
                pass
