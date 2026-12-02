"""End-to-end unit tests for ImapWatcherService orchestration."""

from __future__ import annotations

import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path
from typing import Iterable

from imap_watcher.config import (
    AppConfig,
    AuthConfig,
    ImapConfig,
    RuleConfig,
    SafetyConfig,
    ServiceConfig,
    SmtpConfig,
)
from imap_watcher.imap_client import SelectedFolder
from imap_watcher.mailer import build_reply_message
from imap_watcher.parser import ParsedEmail
from imap_watcher.rules import RenderedReply
from imap_watcher.state import StateStore
from imap_watcher.watcher import ImapWatcherService


def _raw_mail(
    *,
    sender: str,
    subject: str,
    body: str,
    message_id: str,
    extra_headers: dict[str, str] | None = None,
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "support@example.com"
    msg["Subject"] = subject
    msg["Message-ID"] = message_id
    if extra_headers:
        for k, v in extra_headers.items():
            msg[k] = v
    msg.set_content(body)
    return msg.as_bytes()


class _FakeImapClient:
    def __init__(self, uidvalidity: int = 500) -> None:
        self.uidvalidity = uidvalidity
        self.messages: dict[int, bytes] = {}
        self.applied_flags: list[tuple[int, bool, tuple[str, ...]]] = []
        self.supports_idle = True

    def connect(self) -> SelectedFolder:
        return SelectedFolder(
            folder="INBOX",
            uidvalidity=self.uidvalidity,
            uidnext=(max(self.messages) + 1) if self.messages else 1,
            exists=len(self.messages),
        )

    def get_highest_uid(self) -> int:
        return max(self.messages) if self.messages else 0

    def fetch_uids_since(self, last_uid: int) -> list[int]:
        return sorted(uid for uid in self.messages if uid > last_uid)

    def fetch_raw_message(self, uid: int) -> bytes | None:
        return self.messages.get(uid)

    def apply_flags(
        self,
        uid: int,
        *,
        mark_seen: bool = False,
        extra_flags: Iterable[str] = (),
    ) -> None:
        self.applied_flags.append((uid, mark_seen, tuple(extra_flags)))

    def close(self) -> None:
        pass


class _FakeMailer:
    def __init__(self, smtp_cfg: SmtpConfig) -> None:
        self._smtp_cfg = smtp_cfg
        self.sent: list[EmailMessage] = []

    def send_reply(self, original: ParsedEmail, reply: RenderedReply) -> EmailMessage:
        msg = build_reply_message(original, reply, self._smtp_cfg)
        self.sent.append(msg)
        return msg


def _make_config(
    db_path: Path,
    *,
    dry_run: bool = False,
    cooldown_minutes: int = 60,
    max_replies_per_hour: int = 100,
    process_existing: bool = False,
) -> AppConfig:
    return AppConfig(
        auth=AuthConfig(
            mode="mtls_external",
            cert_file=Path("/tmp/fake.crt"),
            key_file=Path("/tmp/fake.key"),
        ),
        imap=ImapConfig(
            host="imap.example.com",
            shared_mailbox="support@example.com",
            folder="INBOX",
            process_existing_on_first_run=process_existing,
            mark_as_seen=False,
            add_flags=("$AutoReplied",),
        ),
        smtp=SmtpConfig(
            host="smtp.example.com",
            from_address="support@example.com",
            from_name="Support Desk",
        ),
        safety=SafetyConfig(
            dry_run=dry_run,
            cooldown_minutes=cooldown_minutes,
            max_replies_per_hour=max_replies_per_hour,
        ),
        service=ServiceConfig(state_db=db_path),
        rules=(
            RuleConfig(
                name="urgent-ack",
                subject_regex=r"\burgent\b",
                body_contains=("production",),
                reply_subject="Re: {subject} [ACK]",
                reply_body="Received urgent issue from {sender_email}.",
                add_flags=("$UrgentAck",),
            ),
        ),
    )


class WatcherServiceTests(unittest.TestCase):
    def test_first_run_skips_existing_and_replies_to_new_mail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "state.db"
            cfg = _make_config(db, process_existing=False)
            imap = _FakeImapClient(uidvalidity=500)
            imap.messages[10] = _raw_mail(
                sender="old@customer.com",
                subject="Urgent old ticket",
                body="Production down last week",
                message_id="<old-10@customer.com>",
            )
            mailer = _FakeMailer(cfg.smtp)
            store = StateStore(db)
            svc = ImapWatcherService(cfg, imap_client=imap, mailer=mailer, state_store=store)
            try:
                # First run initializes watermark at UID 10 -> sends 0 replies
                self.assertEqual(svc.run_once(), 0)
                self.assertEqual(len(mailer.sent), 0)

                # New matching mail arrives at UID 11
                imap.messages[11] = _raw_mail(
                    sender="Alice <alice@customer.com>",
                    subject="URGENT DB issue",
                    body="Our production database is slow",
                    message_id="<new-11@customer.com>",
                )
                # Non-matching mail arrives at UID 12
                imap.messages[12] = _raw_mail(
                    sender="Bob <bob@customer.com>",
                    subject="General question",
                    body="Just saying hi",
                    message_id="<new-12@customer.com>",
                )
                # Auto-submitted mail arrives at UID 13 (must be ignored)
                imap.messages[13] = _raw_mail(
                    sender="Carol <carol@customer.com>",
                    subject="URGENT out of office",
                    body="Production contact away",
                    message_id="<new-13@customer.com>",
                    extra_headers={"Auto-Submitted": "auto-replied"},
                )

                self.assertEqual(svc.run_once(), 3)
                self.assertEqual(len(mailer.sent), 1)
                sent = mailer.sent[0]
                self.assertEqual(sent["To"], "Alice <alice@customer.com>")
                self.assertEqual(sent["Subject"], "Re: URGENT DB issue [ACK]")
                self.assertEqual(sent["In-Reply-To"], "<new-11@customer.com>")
                self.assertEqual(sent["Auto-Submitted"], "auto-replied")
                self.assertEqual(sent["Precedence"], "bulk")
                self.assertEqual(sent["X-Auto-Response-Suppress"], "All")

                # Flags applied only to UID 11 and \Seen untouched
                self.assertEqual(
                    imap.applied_flags,
                    [(11, False, ("$AutoReplied", "$UrgentAck"))],
                )

                # Same sender sends another urgent mail within cooldown -> suppressed
                imap.messages[14] = _raw_mail(
                    sender="Alice <alice@customer.com>",
                    subject="URGENT follow-up",
                    body="Still production issue",
                    message_id="<new-14@customer.com>",
                )
                self.assertEqual(svc.run_once(), 1)
                self.assertEqual(len(mailer.sent), 1)
            finally:
                svc.close()
                store.close()

    def test_dry_run_and_uidvalidity_deduplication(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "state.db"
            cfg = _make_config(db, process_existing=True, dry_run=True)
            imap = _FakeImapClient(uidvalidity=1)
            imap.messages[1] = _raw_mail(
                sender="dave@customer.com",
                subject="Urgent outage",
                body="Production API 500",
                message_id="<dave-1@customer.com>",
            )
            mailer = _FakeMailer(cfg.smtp)
            store = StateStore(db)
            svc = ImapWatcherService(cfg, imap_client=imap, mailer=mailer, state_store=store)
            try:
                self.assertEqual(svc.run_once(), 1)
                # Dry-run must never transmit SMTP or modify flags
                self.assertEqual(len(mailer.sent), 0)
                self.assertEqual(imap.applied_flags, [])

                # Simulate UIDVALIDITY change with the same Message-ID re-indexed as UID 1
                imap.uidvalidity = 2
                # Even in live mode, Message-ID deduplication prevents re-processing
                cfg_live = _make_config(db, process_existing=True, dry_run=False)
                svc_live = ImapWatcherService(
                    cfg_live, imap_client=imap, mailer=mailer, state_store=store
                )
                try:
                    self.assertEqual(svc_live.run_once(), 1)
                    self.assertEqual(len(mailer.sent), 0)
                finally:
                    svc_live.close()
            finally:
                svc.close()
                store.close()


if __name__ == "__main__":
    unittest.main()
