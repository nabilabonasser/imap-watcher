"""Tests for SQLite StateStore persistence, deduplication, and rate limits."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from imap_watcher.state import StateStore


class StateStoreTests(unittest.TestCase):
    def test_watermark_and_deduplication(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "state.db"
            with StateStore(db) as store:
                self.assertIsNone(store.get_watermark("INBOX"))
                store.set_watermark("INBOX", uidvalidity=100, last_uid=55)
                wm = store.get_watermark("INBOX")
                self.assertIsNotNone(wm)
                assert wm is not None
                self.assertEqual((wm.uidvalidity, wm.last_uid), (100, 55))

                self.assertFalse(store.is_processed(100, 56, "<id-56@x>"))
                store.mark_processed(100, 56, "<id-56@x>", action="replied", rule_name="ack")
                self.assertTrue(store.is_processed(100, 56, "<id-56@x>"))
                # Same Message-ID under a new UIDVALIDITY/UID is still deduplicated
                self.assertTrue(store.is_processed(200, 1, "<id-56@x>"))

    def test_cooldown_and_hourly_rate_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "state.db"
            with StateStore(db) as store:
                t0 = 1_700_000_000
                self.assertFalse(store.is_in_cooldown("alice@x.com", "ack", 60, now=t0))
                store.record_reply("alice@x.com", "ack", "<m1@x>", now=t0)

                # Within 60-min window
                self.assertTrue(store.is_in_cooldown("ALICE@x.com", "ack", 60, now=t0 + 1800))
                # Different rule is not blocked
                self.assertFalse(store.is_in_cooldown("alice@x.com", "other", 60, now=t0 + 1800))
                # Past 60-min window
                self.assertFalse(store.is_in_cooldown("alice@x.com", "ack", 60, now=t0 + 3601))

                self.assertEqual(store.replies_sent_last_hour(now=t0 + 100), 1)
                self.assertEqual(store.replies_sent_last_hour(now=t0 + 3601), 0)


if __name__ == "__main__":
    unittest.main()
