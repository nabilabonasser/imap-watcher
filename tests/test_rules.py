"""Tests for subject/body rule evaluation and template rendering."""

from __future__ import annotations

import unittest

from imap_watcher.config import ConfigError, RuleConfig
from imap_watcher.parser import ParsedEmail
from imap_watcher.rules import RuleEngine


def _mail(subject: str, body: str, sender: str = "bob@acme.com") -> ParsedEmail:
    return ParsedEmail(
        uid=1,
        message_id="<m1@acme.com>",
        subject=subject,
        sender_email=sender,
        sender_name="Bob <Ops>",
        reply_to_email="",
        reply_to_name="",
        return_path=f"<{sender}>",
        references="",
        in_reply_to="",
        body_text=body,
        headers={},
    )


class RuleEngineTests(unittest.TestCase):
    def test_subject_regex_capture_and_html_escaping(self) -> None:
        rule = RuleConfig(
            name="invoice",
            subject_regex=r"invoice\s*#?(?P<inv_id>[A-Z0-9-]+)",
            reply_subject="Re: {subject}",
            reply_body="Hi {sender_name}, got invoice {inv_id}.",
            reply_html="<p>Hi {sender_name}, got invoice {inv_id}.</p>",
        )
        engine = RuleEngine([rule])
        replies = engine.evaluate(
            _mail("Re: Invoice #INV-2026-42", "Please send receipt."),
            "support@example.com",
        )
        self.assertEqual(len(replies), 1)
        r = replies[0]
        self.assertEqual(r.subject, "Re: Invoice #INV-2026-42")
        self.assertEqual(r.body_text, "Hi Bob <Ops>, got invoice INV-2026-42.")
        self.assertEqual(r.body_html, "<p>Hi Bob &lt;Ops&gt;, got invoice INV-2026-42.</p>")

    def test_combined_subject_and_body_with_exclusion(self) -> None:
        rule = RuleConfig(
            name="outage",
            subject_regex=r"\b(outage|urgent)\b",
            body_contains=("production",),
            exclude_subject_regex=r"\bresolved\b",
            reply_body="Escalated!",
        )
        engine = RuleEngine([rule])

        # Matches both subject and body
        self.assertEqual(
            len(engine.evaluate(_mail("URGENT outage", "Production DB unreachable"), "s@e.com")),
            1,
        )
        # Missing body keyword
        self.assertEqual(
            len(engine.evaluate(_mail("URGENT outage", "Staging DB unreachable"), "s@e.com")),
            0,
        )
        # Excluded by subject
        self.assertEqual(
            len(
                engine.evaluate(
                    _mail("URGENT outage - RESOLVED", "Production DB restored"), "s@e.com"
                )
            ),
            0,
        )

    def test_stop_on_match_controls_fallthrough(self) -> None:
        rules = [
            RuleConfig(
                name="first",
                subject_contains=("help",),
                reply_body="First",
                stop_on_match=False,
            ),
            RuleConfig(
                name="second",
                body_contains=("account",),
                reply_body="Second",
                stop_on_match=True,
            ),
            RuleConfig(
                name="third",
                body_contains=("account",),
                reply_body="Third",
            ),
        ]
        engine = RuleEngine(rules)
        replies = engine.evaluate(_mail("Need help", "My account is locked"), "s@e.com")
        self.assertEqual([r.rule_name for r in replies], ["first", "second"])

    def test_invalid_regex_fails_fast(self) -> None:
        bad = RuleConfig(name="bad", subject_regex="[unclosed", reply_body="x")
        with self.assertRaises(ConfigError):
            RuleEngine([bad])


if __name__ == "__main__":
    unittest.main()
