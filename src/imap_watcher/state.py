"""SQLite state store for UID watermarks, deduplication, and rate-limiting."""

from __future__ import annotations

import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path


@dataclass(frozen=True)
class FolderWatermark:
    folder: str
    uidvalidity: int
    last_uid: int


class StateStore:
    """Persistent SQLite storage for processed messages and rate limits."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(db_path), timeout=15.0)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS mailbox_state (
                    folder TEXT PRIMARY KEY,
                    uidvalidity INTEGER NOT NULL,
                    last_uid INTEGER NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS processed_messages (
                    uidvalidity INTEGER NOT NULL,
                    uid INTEGER NOT NULL,
                    message_id TEXT,
                    action TEXT NOT NULL,
                    rule_name TEXT,
                    processed_at TEXT NOT NULL,
                    PRIMARY KEY (uidvalidity, uid)
                );

                CREATE INDEX IF NOT EXISTS idx_processed_message_id
                    ON processed_messages(message_id)
                    WHERE message_id IS NOT NULL AND message_id != '';

                CREATE TABLE IF NOT EXISTS reply_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    sender_email TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    message_id TEXT,
                    replied_at INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_reply_log_sender_rule
                    ON reply_log(sender_email, rule_name, replied_at);

                CREATE INDEX IF NOT EXISTS idx_reply_log_replied_at
                    ON reply_log(replied_at);
                """
            )

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> StateStore:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    @staticmethod
    def _now_iso() -> str:
        return datetime.now(timezone.utc).isoformat()

    def get_watermark(self, folder: str) -> FolderWatermark | None:
        row = self._conn.execute(
            "SELECT folder, uidvalidity, last_uid FROM mailbox_state WHERE folder = ?",
            (folder,),
        ).fetchone()
        if row is None:
            return None
        return FolderWatermark(folder=row[0], uidvalidity=int(row[1]), last_uid=int(row[2]))

    def set_watermark(self, folder: str, uidvalidity: int, last_uid: int) -> None:
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO mailbox_state (folder, uidvalidity, last_uid, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(folder) DO UPDATE SET
                    uidvalidity = excluded.uidvalidity,
                    last_uid = excluded.last_uid,
                    updated_at = excluded.updated_at
                """,
                (folder, uidvalidity, last_uid, self._now_iso()),
            )

    def is_processed(self, uidvalidity: int, uid: int, message_id: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM processed_messages WHERE uidvalidity = ? AND uid = ? LIMIT 1",
            (uidvalidity, uid),
        ).fetchone()
        if row is not None:
            return True
        if message_id:
            row = self._conn.execute(
                "SELECT 1 FROM processed_messages WHERE message_id = ? LIMIT 1",
                (message_id,),
            ).fetchone()
            if row is not None:
                return True
        return False

    def mark_processed(
        self,
        uidvalidity: int,
        uid: int,
        message_id: str,
        action: str,
        rule_name: str = "",
    ) -> None:
        with self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO processed_messages
                    (uidvalidity, uid, message_id, action, rule_name, processed_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (uidvalidity, uid, message_id or "", action, rule_name, self._now_iso()),
            )

    def is_in_cooldown(
        self,
        sender_email: str,
        rule_name: str,
        cooldown_minutes: int,
        *,
        now: int | None = None,
    ) -> bool:
        if cooldown_minutes <= 0:
            return False
        ts = int(time.time()) if now is None else now
        cutoff = ts - (cooldown_minutes * 60)
        row = self._conn.execute(
            """
            SELECT 1 FROM reply_log
            WHERE sender_email = ? AND rule_name = ? AND replied_at > ?
            LIMIT 1
            """,
            (sender_email.lower(), rule_name, cutoff),
        ).fetchone()
        return row is not None

    def replies_sent_last_hour(self, *, now: int | None = None) -> int:
        ts = int(time.time()) if now is None else now
        cutoff = ts - 3600
        row = self._conn.execute(
            "SELECT COUNT(*) FROM reply_log WHERE replied_at > ?",
            (cutoff,),
        ).fetchone()
        return int(row[0]) if row else 0

    def record_reply(
        self,
        sender_email: str,
        rule_name: str,
        message_id: str,
        *,
        now: int | None = None,
    ) -> None:
        ts = int(time.time()) if now is None else now
        prune_before = ts - (30 * 86400)  # retain 30 days of reply history
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO reply_log (sender_email, rule_name, message_id, replied_at)
                VALUES (?, ?, ?, ?)
                """,
                (sender_email.lower(), rule_name, message_id or "", ts),
            )
            self._conn.execute(
                "DELETE FROM reply_log WHERE replied_at < ?",
                (prune_before,),
            )
