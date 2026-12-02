"""Certificate-authenticated SMTP auto-reply builder and sender."""

from __future__ import annotations

import email.utils
import logging
import smtplib
from email.message import EmailMessage

from imap_watcher.auth import AuthProvider
from imap_watcher.config import SmtpConfig
from imap_watcher.parser import ParsedEmail
from imap_watcher.rules import RenderedReply

logger = logging.getLogger(__name__)


def build_reply_message(
    original: ParsedEmail,
    reply: RenderedReply,
    smtp_config: SmtpConfig,
) -> EmailMessage:
    """Construct an RFC 5322 / RFC 3834 compliant auto-reply EmailMessage."""
    msg = EmailMessage()

    from_addr = smtp_config.from_address
    msg["From"] = (
        email.utils.formataddr((smtp_config.from_name, from_addr))
        if smtp_config.from_name
        else from_addr
    )

    to_email = original.effective_reply_email
    to_name = original.effective_reply_name
    msg["To"] = email.utils.formataddr((to_name, to_email)) if to_name else to_email

    if smtp_config.reply_to:
        msg["Reply-To"] = smtp_config.reply_to

    msg["Subject"] = reply.subject
    msg["Date"] = email.utils.formatdate(localtime=True)

    domain = from_addr.split("@", 1)[1] if "@" in from_addr else None
    msg["Message-ID"] = email.utils.make_msgid(domain=domain)

    # Threading headers
    if original.message_id:
        msg["In-Reply-To"] = original.message_id
        refs = (
            f"{original.references} {original.message_id}".strip()
            if original.references
            else original.message_id
        )
        msg["References"] = refs

    # RFC 3834 auto-response headers to prevent reply loops
    msg["Auto-Submitted"] = "auto-replied"
    msg["Precedence"] = "bulk"
    msg["X-Auto-Response-Suppress"] = "All"

    msg.set_content(reply.body_text, subtype="plain", charset="utf-8")
    if reply.body_html is not None:
        msg.add_alternative(reply.body_html, subtype="html", charset="utf-8")

    return msg


class SmtpMailer:
    """Sends auto-replies via TLS SMTP authenticated exclusively by certificate."""

    def __init__(
        self,
        smtp_config: SmtpConfig,
        auth_provider: AuthProvider,
        shared_mailbox: str,
    ) -> None:
        self._smtp_config = smtp_config
        self._auth_provider = auth_provider
        self._shared_mailbox = shared_mailbox

    def send_reply(self, original: ParsedEmail, reply: RenderedReply) -> EmailMessage:
        """Build and transmit an auto-reply over certificate-authenticated SMTP."""
        msg = build_reply_message(original, reply, self._smtp_config)
        ssl_ctx = self._auth_provider.ssl_context()

        if self._smtp_config.use_starttls:
            with smtplib.SMTP(
                host=self._smtp_config.host,
                port=self._smtp_config.port,
                timeout=self._smtp_config.timeout_seconds,
            ) as conn:
                conn.ehlo()
                conn.starttls(context=ssl_ctx)
                conn.ehlo()
                self._auth_provider.authenticate_smtp(
                    conn,
                    self._shared_mailbox,
                    use_auth_command=self._smtp_config.authenticate,
                )
                conn.send_message(msg)
        else:
            with smtplib.SMTP_SSL(
                host=self._smtp_config.host,
                port=self._smtp_config.port,
                timeout=self._smtp_config.timeout_seconds,
                context=ssl_ctx,
            ) as conn:
                conn.ehlo()
                self._auth_provider.authenticate_smtp(
                    conn,
                    self._shared_mailbox,
                    use_auth_command=self._smtp_config.authenticate,
                )
                conn.send_message(msg)

        logger.info(
            "Sent auto-reply (rule=%s) to %s for UID=%d (Message-ID=%s)",
            reply.rule_name,
            original.effective_reply_email,
            original.uid,
            msg["Message-ID"],
        )
        return msg
