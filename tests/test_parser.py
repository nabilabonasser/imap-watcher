"""Tests for MIME parsing and RFC 3834 auto-reply eligibility checks."""

from __future__ import annotations

import unittest
from email.message import EmailMessage

from imap_watcher.config import SafetyConfig
from imap_watcher.parser import check_auto_reply_eligibility, parse_email_bytes


def _make_raw_email(
    *,
    sender: str = "Alice <alice@customer.com>",
    subject: str = "Help needed",
    body: str = "Production server is down",
    html: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "support@example.com"
    msg["Subject"] = subject
    msg["Message-ID"] = "<msg-1@customer.com>"
    if extra_headers:
        for k, v in extra_headers.items():
            msg[k] = v
    if html is not None and not body:
        msg.set_content(html, subtype="html")
    else:
        msg.set_content(body)
        if html is not None:
            msg.add_alternative(html, subtype="html")
    return msg.as_bytes()


class ParserTests(unittest.TestCase):
    def test_parses_plain_text_and_addresses(self) -> None:
        raw = _make_raw_email(
            sender="Alice Smith <Alice@Customer.COM>",
            extra_headers={"Reply-To": "Team <team@customer.com>"},
        )
        parsed = parse_email_bytes(42, raw)
        self.assertEqual(parsed.uid, 42)
        self.assertEqual(parsed.sender_email, "alice@customer.com")
        self.assertEqual(parsed.sender_name, "Alice Smith")
        self.assertEqual(parsed.effective_reply_email, "team@customer.com")
        self.assertIn("Production server is down", parsed.body_text)

    def test_html_only_fallback_strips_tags_and_styles(self) -> None:
        raw = _make_raw_email(
            body="",
            html=(
                "<html><head><style>body{color:red;}</style></head>"
                "<body><p>Hello <b>team</b></p><script>alert(1)</script>"
                "<p>Invoice #INV-99</p></body></html>"
            ),
        )
        parsed = parse_email_bytes(1, raw)
        self.assertIn("Hello team", parsed.body_text)
        self.assertIn("Invoice #INV-99", parsed.body_text)
        self.assertNotIn("color:red", parsed.body_text)
        self.assertNotIn("alert(1)", parsed.body_text)

    def test_rfc3834_loop_prevention(self) -> None:
        safety = SafetyConfig()

        # Normal human message is eligible
        normal = parse_email_bytes(1, _make_raw_email())
        ok, _ = check_auto_reply_eligibility(normal, "support@example.com", safety)
        self.assertTrue(ok)

        # Auto-Submitted: no is explicitly eligible per RFC 3834
        explicit_no = parse_email_bytes(
            2, _make_raw_email(extra_headers={"Auto-Submitted": "no"})
        )
        ok, _ = check_auto_reply_eligibility(explicit_no, "support@example.com", safety)
        self.assertTrue(ok)

        blocked_cases = [
            ("own mailbox", _make_raw_email(sender="support@example.com")),
            ("noreply sender", _make_raw_email(sender="no-reply@vendor.com")),
            ("null return-path", _make_raw_email(extra_headers={"Return-Path": "<>"})),
            (
                "auto-submitted",
                _make_raw_email(extra_headers={"Auto-Submitted": "auto-replied"}),
            ),
            ("precedence bulk", _make_raw_email(extra_headers={"Precedence": "bulk"})),
            ("list-id", _make_raw_email(extra_headers={"List-Id": "<dev.lists.example.com>"})),
            (
                "exchange suppress",
                _make_raw_email(extra_headers={"X-Auto-Response-Suppress": "OOF, AutoReply"}),
            ),
        ]
        for label, raw in blocked_cases:
            with self.subTest(case=label):
                parsed = parse_email_bytes(10, raw)
                eligible, reason = check_auto_reply_eligibility(
                    parsed, "support@example.com", safety
                )
                self.assertFalse(eligible, f"Expected {label} to be blocked, got {reason}")


if __name__ == "__main__":
    unittest.main()
