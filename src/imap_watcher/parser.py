"""Email MIME parsing and RFC 3834 auto-response safety filtering."""

from __future__ import annotations

import email
import email.policy
import email.utils
from dataclasses import dataclass
from email.message import EmailMessage
from html.parser import HTMLParser
from typing import Iterable

from imap_watcher.config import SafetyConfig

_SUPPRESS_PRECEDENCE = frozenset({"bulk", "junk", "list", "auto_reply", "auto-reply"})


class _HtmlToText(HTMLParser):
    """Minimal stdlib HTML-to-plain-text extractor skipping script/style blocks."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._parts: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        if lower in ("script", "style"):
            self._skip_depth += 1
        elif lower in ("br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6"):
            self._parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower in ("script", "style") and self._skip_depth > 0:
            self._skip_depth -= 1
        elif lower in ("p", "div", "tr"):
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._parts.append(data)

    def text(self) -> str:
        raw = "".join(self._parts)
        lines = [line.strip() for line in raw.splitlines()]
        return "\n".join(line for line in lines if line)


def html_to_text(html_content: str) -> str:
    parser = _HtmlToText()
    parser.feed(html_content)
    parser.close()
    return parser.text()


@dataclass(frozen=True)
class ParsedEmail:
    """Normalized view of an incoming IMAP email message."""

    uid: int
    message_id: str
    subject: str
    sender_email: str
    sender_name: str
    reply_to_email: str
    reply_to_name: str
    return_path: str | None
    references: str
    in_reply_to: str
    body_text: str
    headers: dict[str, tuple[str, ...]]

    @property
    def effective_reply_email(self) -> str:
        return self.reply_to_email or self.sender_email

    @property
    def effective_reply_name(self) -> str:
        if self.reply_to_email:
            return self.reply_to_name or self.sender_name
        return self.sender_name

    def header_values(self, name: str) -> tuple[str, ...]:
        return self.headers.get(name.lower(), ())

    def first_header(self, name: str) -> str:
        vals = self.header_values(name)
        return vals[0] if vals else ""


def _decode_part(part: EmailMessage) -> str:
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
    except Exception:
        pass
    payload = part.get_payload(decode=True)
    if not isinstance(payload, (bytes, bytearray)):
        return ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError:
        return payload.decode("utf-8", errors="replace")


def _extract_body_text(msg: EmailMessage) -> str:
    plain_parts: list[str] = []
    html_parts: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disposition = (part.get_content_disposition() or "").lower()
            if disposition == "attachment":
                continue
            ctype = part.get_content_type().lower()
            if ctype == "text/plain":
                text = _decode_part(part).strip()
                if text:
                    plain_parts.append(text)
            elif ctype == "text/html":
                html = _decode_part(part).strip()
                if html:
                    html_parts.append(html)
    else:
        ctype = msg.get_content_type().lower()
        if ctype == "text/plain":
            plain_parts.append(_decode_part(msg).strip())
        elif ctype == "text/html":
            html_parts.append(_decode_part(msg).strip())

    if plain_parts:
        return "\n\n".join(plain_parts)
    if html_parts:
        return "\n\n".join(html_to_text(part) for part in html_parts)
    return ""


def _parse_single_address(raw_header: str) -> tuple[str, str]:
    if not raw_header:
        return "", ""
    addrs = email.utils.getaddresses([raw_header])
    for name, addr in addrs:
        cleaned = addr.strip().lower()
        if cleaned and "@" in cleaned:
            return name.strip(), cleaned
    return "", ""


def parse_email_bytes(uid: int, raw_bytes: bytes) -> ParsedEmail:
    """Parse raw RFC 5322 email bytes into a ParsedEmail."""
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    assert isinstance(msg, EmailMessage)

    headers_map: dict[str, list[str]] = {}
    for key, val in msg.items():
        headers_map.setdefault(key.lower(), []).append(str(val).strip())

    sender_name, sender_email = _parse_single_address(str(msg.get("From", "")))
    reply_name, reply_email = _parse_single_address(str(msg.get("Reply-To", "")))

    return_path_raw = msg.get("Return-Path")
    return_path = str(return_path_raw).strip() if return_path_raw is not None else None

    return ParsedEmail(
        uid=uid,
        message_id=str(msg.get("Message-ID", "")).strip(),
        subject=str(msg.get("Subject", "")).strip(),
        sender_email=sender_email,
        sender_name=sender_name,
        reply_to_email=reply_email,
        reply_to_name=reply_name,
        return_path=return_path,
        references=str(msg.get("References", "")).strip(),
        in_reply_to=str(msg.get("In-Reply-To", "")).strip(),
        body_text=_extract_body_text(msg),
        headers={k: tuple(v) for k, v in headers_map.items()},
    )


def _matches_ignored_sender(address: str, patterns: Iterable[str]) -> bool:
    addr = address.lower()
    return any(pat in addr for pat in patterns if pat)


def check_auto_reply_eligibility(
    parsed: ParsedEmail,
    shared_mailbox: str,
    safety: SafetyConfig,
) -> tuple[bool, str]:
    """Return (eligible, reason). Implements RFC 3834 loop-prevention checks."""
    target = parsed.effective_reply_email
    if not target:
        return False, "no valid sender/reply-to address"

    own = shared_mailbox.strip().lower()
    if parsed.sender_email == own or target == own:
        return False, "message is from our own shared mailbox"

    if _matches_ignored_sender(parsed.sender_email, safety.ignore_senders):
        return False, f"sender matches ignore_senders ({parsed.sender_email})"

    if target != parsed.sender_email and _matches_ignored_sender(target, safety.ignore_senders):
        return False, f"reply-to matches ignore_senders ({target})"

    # Null Return-Path (<>) indicates bounce / DSN (RFC 3834 Section 2)
    if parsed.return_path is not None and parsed.return_path in ("<>", ""):
        return False, "empty Return-Path (bounce/DSN)"

    if safety.ignore_auto_submitted:
        for val in parsed.header_values("auto-submitted"):
            token = val.split(";", 1)[0].strip().lower()
            if token and token != "no":
                return False, f"Auto-Submitted header is '{val}'"

        for val in parsed.header_values("precedence"):
            if val.strip().lower() in _SUPPRESS_PRECEDENCE:
                return False, f"Precedence header is '{val}'"

        for val in parsed.header_values("x-auto-response-suppress"):
            tokens = {t.strip().lower() for t in val.split(",")}
            if tokens.intersection({"all", "autoreply", "oof", "dr", "ndrn", "rn"}):
                return False, f"X-Auto-Response-Suppress header is '{val}'"

        if parsed.header_values("list-id") or parsed.header_values("list-unsubscribe"):
            return False, "mailing list message (List-Id / List-Unsubscribe)"

        for hdr in ("x-autoreply", "x-autorespond", "x-loop"):
            if parsed.header_values(hdr):
                return False, f"auto-reply suppression header present ({hdr})"

    return True, "eligible"
