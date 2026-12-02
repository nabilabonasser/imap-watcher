"""Main IMAP watcher service loop, message processor, and signal handling."""

from __future__ import annotations

import logging
import select
import signal
import socket
import time
from typing import Any

from imap_watcher.auth import create_auth_provider
from imap_watcher.config import AppConfig
from imap_watcher.imap_client import ImapWatcherClient, SelectedFolder
from imap_watcher.mailer import SmtpMailer
from imap_watcher.parser import check_auto_reply_eligibility, parse_email_bytes
from imap_watcher.rules import RuleEngine
from imap_watcher.state import StateStore
from imap_watcher.systemd import SystemdNotifier

logger = logging.getLogger(__name__)


class ImapWatcherService:
    """Monitors a shared IMAP mailbox and sends rule-based auto-replies."""

    def __init__(
        self,
        config: AppConfig,
        *,
        dry_run_override: bool = False,
        imap_client: ImapWatcherClient | None = None,
        mailer: SmtpMailer | None = None,
        state_store: StateStore | None = None,
        notifier: SystemdNotifier | None = None,
    ) -> None:
        self._config = config
        self._dry_run = dry_run_override or config.safety.dry_run
        self._rule_engine = RuleEngine(config.rules)
        self._notifier = notifier or SystemdNotifier()

        if imap_client is None or mailer is None:
            auth_provider = create_auth_provider(config.auth)
            self._imap = imap_client or ImapWatcherClient(config.imap, auth_provider)
            self._mailer = mailer or SmtpMailer(
                config.smtp, auth_provider, config.imap.shared_mailbox
            )
        else:
            self._imap = imap_client
            self._mailer = mailer

        self._state = state_store or StateStore(config.service.state_db)
        self._owns_state = state_store is None

        self._stop_requested = False
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)
        self._ready_notified = False

    def request_stop(self, *_args: Any) -> None:
        """Signal the watcher to exit cleanly (safe to invoke from signal handlers)."""
        if not self._stop_requested:
            logger.info("Shutdown signal received; stopping watcher cleanly...")
            self._stop_requested = True
            self._notifier.stopping()
            try:
                self._wake_w.send(b"\x01")
            except OSError:
                pass

    def install_signal_handlers(self) -> None:
        signal.signal(signal.SIGTERM, self.request_stop)
        signal.signal(signal.SIGINT, self.request_stop)

    def close(self) -> None:
        self._imap.close()
        if self._owns_state:
            self._state.close()
        for sock in (self._wake_r, self._wake_w):
            try:
                sock.close()
            except OSError:
                pass

    def _interruptible_sleep(self, seconds: float) -> None:
        """Sleep up to `seconds`, waking early on stop signal and pinging watchdog."""
        deadline = time.monotonic() + seconds
        while not self._stop_requested:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            slice_sec = min(remaining, 15.0)
            readable, _, _ = select.select([self._wake_r], [], [], slice_sec)
            self._notifier.watchdog()
            if readable:
                return

    def _ensure_watermark(self, selected: SelectedFolder) -> int:
        """Initialize or reconcile the folder UID watermark and return last_uid."""
        wm = self._state.get_watermark(selected.folder)
        if wm is None:
            if self._config.imap.process_existing_on_first_run:
                last_uid = 0
                logger.info(
                    "First run on '%s' with process_existing_on_first_run=true; "
                    "starting from UID 0",
                    selected.folder,
                )
            else:
                last_uid = self._imap.get_highest_uid()
                logger.info(
                    "First run on '%s': initialized watermark at UID %d "
                    "(only newly arriving messages will be processed)",
                    selected.folder,
                    last_uid,
                )
            self._state.set_watermark(selected.folder, selected.uidvalidity, last_uid)
            return last_uid

        if wm.uidvalidity != selected.uidvalidity:
            logger.warning(
                "UIDVALIDITY changed on '%s' (%d -> %d); resetting UID watermark to 0 "
                "(Message-ID deduplication remains active)",
                selected.folder,
                wm.uidvalidity,
                selected.uidvalidity,
            )
            self._state.set_watermark(selected.folder, selected.uidvalidity, 0)
            return 0

        return wm.last_uid

    def process_new_messages(self, selected: SelectedFolder) -> int:
        """Fetch and process all messages with UID > last_uid. Returns processed count."""
        last_uid = self._ensure_watermark(selected)
        uids = self._imap.fetch_uids_since(last_uid)
        if not uids:
            return 0

        logger.info("Found %d new message(s) in '%s': %s", len(uids), selected.folder, uids)
        processed = 0
        for uid in uids:
            if self._stop_requested:
                break
            self._process_single_uid(selected, uid)
            self._state.set_watermark(selected.folder, selected.uidvalidity, uid)
            processed += 1
            self._notifier.watchdog()
        return processed

    def _process_single_uid(self, selected: SelectedFolder, uid: int) -> None:
        raw = self._imap.fetch_raw_message(uid)
        if raw is None:
            logger.debug("UID %d disappeared before fetch; skipping", uid)
            return

        parsed = parse_email_bytes(uid, raw)
        if self._state.is_processed(selected.uidvalidity, uid, parsed.message_id):
            logger.debug(
                "UID %d (Message-ID=%s) already processed; skipping",
                uid,
                parsed.message_id,
            )
            return

        eligible, reason = check_auto_reply_eligibility(
            parsed,
            self._config.imap.shared_mailbox,
            self._config.safety,
        )
        if not eligible:
            logger.info(
                "Skipping UID %d from %r (%s): %s",
                uid,
                parsed.sender_email,
                parsed.subject,
                reason,
            )
            self._state.mark_processed(
                selected.uidvalidity, uid, parsed.message_id, action=f"skipped:{reason}"
            )
            return

        replies = self._rule_engine.evaluate(parsed, self._config.imap.shared_mailbox)
        if not replies:
            logger.debug(
                "UID %d from %r (%s) did not match any auto-reply rule",
                uid,
                parsed.sender_email,
                parsed.subject,
            )
            self._state.mark_processed(
                selected.uidvalidity, uid, parsed.message_id, action="no_match"
            )
            return

        sent_rules: list[str] = []
        flags_to_add: list[str] = list(self._config.imap.add_flags)

        for reply in replies:
            recipient = parsed.effective_reply_email
            if self._state.is_in_cooldown(
                recipient,
                reply.rule_name,
                self._config.safety.cooldown_minutes,
            ):
                logger.info(
                    "Suppressing rule '%s' for UID %d: recipient %s is within %d-min cooldown",
                    reply.rule_name,
                    uid,
                    recipient,
                    self._config.safety.cooldown_minutes,
                )
                continue

            hourly_count = self._state.replies_sent_last_hour()
            if hourly_count >= self._config.safety.max_replies_per_hour:
                logger.warning(
                    "Hourly auto-reply limit reached (%d/%d); suppressing rule '%s' for UID %d",
                    hourly_count,
                    self._config.safety.max_replies_per_hour,
                    reply.rule_name,
                    uid,
                )
                continue

            if self._dry_run:
                logger.info(
                    "[DRY-RUN] Matched rule '%s' for UID %d -> would reply to %s "
                    "with subject %r",
                    reply.rule_name,
                    uid,
                    recipient,
                    reply.subject,
                )
                sent_rules.append(f"dry_run:{reply.rule_name}")
                continue

            self._mailer.send_reply(parsed, reply)
            self._state.record_reply(recipient, reply.rule_name, parsed.message_id)
            sent_rules.append(reply.rule_name)
            flags_to_add.extend(reply.add_flags)

        if sent_rules and not self._dry_run:
            self._imap.apply_flags(
                uid,
                mark_seen=self._config.imap.mark_as_seen,
                extra_flags=flags_to_add,
            )

        action = "replied" if sent_rules else "suppressed"
        self._state.mark_processed(
            selected.uidvalidity,
            uid,
            parsed.message_id,
            action=action,
            rule_name=",".join(sent_rules),
        )

    def run_once(self) -> int:
        """Connect, process all pending new messages once, and disconnect."""
        try:
            selected = self._imap.connect()
            return self.process_new_messages(selected)
        finally:
            self._imap.close()

    def run_forever(self) -> None:
        """Run the persistent watcher loop with IDLE/polling and exponential backoff."""
        backoff = self._config.service.reconnect_min_seconds
        logger.info(
            "Starting imap-watcher for %s (folder=%s, auth_mode=%s, rules=%d, dry_run=%s)",
            self._config.imap.shared_mailbox,
            self._config.imap.folder,
            self._config.auth.mode,
            self._rule_engine.rule_count,
            self._dry_run,
        )

        try:
            while not self._stop_requested:
                try:
                    selected = self._imap.connect()
                    backoff = self._config.service.reconnect_min_seconds
                    if not self._ready_notified:
                        self._notifier.ready(
                            f"Watching {self._config.imap.shared_mailbox} ({selected.folder})"
                        )
                        self._ready_notified = True
                    else:
                        self._notifier.status(
                            f"Watching {self._config.imap.shared_mailbox} ({selected.folder})"
                        )

                    self.process_new_messages(selected)

                    while not self._stop_requested:
                        self._notifier.watchdog()
                        if self._config.imap.use_idle and self._imap.supports_idle:
                            logger.debug(
                                "Entering IMAP IDLE for up to %ds",
                                self._config.imap.idle_refresh_seconds,
                            )
                            self._imap.idle(
                                self._config.imap.idle_refresh_seconds,
                                wakeup_fd=self._wake_r.fileno(),
                                on_heartbeat=self._notifier.watchdog,
                            )
                        else:
                            self._interruptible_sleep(self._config.imap.poll_interval_seconds)
                            if not self._stop_requested:
                                self._imap.noop()

                        if self._stop_requested:
                            break
                        self.process_new_messages(selected)

                except Exception as exc:
                    if self._stop_requested:
                        break
                    logger.error("Watcher connection/processing error: %s", exc, exc_info=True)
                    self._notifier.status(f"Reconnecting in {backoff}s after error: {exc}")
                    self._imap.close()
                    self._interruptible_sleep(backoff)
                    backoff = min(backoff * 2, self._config.service.reconnect_max_seconds)
        finally:
            self.close()
            logger.info("imap-watcher stopped cleanly.")
