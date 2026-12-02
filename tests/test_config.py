"""Tests for TOML config parsing and certificate-only policy enforcement."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from imap_watcher.config import ConfigError, load_config


def _write_toml(directory: Path, content: str) -> Path:
    path = directory / "config.toml"
    path.write_text(content, encoding="utf-8")
    return path


class ConfigTests(unittest.TestCase):
    def test_valid_mtls_config_loads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cert = root / "client.crt"
            key = root / "client.key"
            cert.write_text("dummy cert", encoding="utf-8")
            key.write_text("dummy key", encoding="utf-8")

            cfg_path = _write_toml(
                root,
                f"""
                [auth]
                mode = "mtls_external"
                cert_file = "{cert}"
                key_file = "{key}"
                authzid = "support@example.com"

                [imap]
                host = "imap.example.com"
                shared_mailbox = "support@example.com"
                folder = "Shared/support"

                [smtp]
                host = "smtp.example.com"

                [[rules]]
                name = "ack"
                subject_contains = ["help"]
                reply_body = "Received!"
                """,
            )
            cfg = load_config(cfg_path, verify_files=True)
            self.assertEqual(cfg.auth.mode, "mtls_external")
            self.assertEqual(cfg.auth.authzid, "support@example.com")
            self.assertEqual(cfg.imap.folder, "Shared/support")
            self.assertEqual(cfg.smtp.from_address, "support@example.com")
            self.assertFalse(cfg.imap.process_existing_on_first_run)
            self.assertFalse(cfg.imap.mark_as_seen)
            self.assertEqual(len(cfg.rules), 1)

    def test_rejects_username_and_password_keys(self) -> None:
        for section, key in (
            ("auth", 'password = "secret"'),
            ("auth", 'username = "alice"'),
            ("auth", 'client_secret = "xyz"'),
            ("imap", 'password = "secret"'),
            ("smtp", 'username = "alice"'),
        ):
            with self.subTest(section=section, key=key):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    extra_auth = key if section == "auth" else ""
                    extra_imap = key if section == "imap" else ""
                    extra_smtp = key if section == "smtp" else ""
                    cfg_path = _write_toml(
                        root,
                        f"""
                        [auth]
                        mode = "mtls_external"
                        cert_file = "/tmp/c.crt"
                        key_file = "/tmp/c.key"
                        {extra_auth}

                        [imap]
                        host = "imap.example.com"
                        shared_mailbox = "support@example.com"
                        {extra_imap}

                        [smtp]
                        host = "smtp.example.com"
                        {extra_smtp}
                        """,
                    )
                    with self.assertRaises(ConfigError):
                        load_config(cfg_path, verify_files=False)

    def test_xoauth2_requires_tenant_and_client_id(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = _write_toml(
                Path(tmp),
                """
                [auth]
                mode = "xoauth2_cert"
                cert_file = "/tmp/c.crt"
                key_file = "/tmp/c.key"

                [imap]
                host = "outlook.office365.com"
                shared_mailbox = "support@contoso.com"

                [smtp]
                host = "smtp.office365.com"
                """,
            )
            with self.assertRaises(ConfigError):
                load_config(cfg_path, verify_files=False)

    def test_rule_must_have_matcher(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = _write_toml(
                Path(tmp),
                """
                [auth]
                mode = "mtls_external"
                cert_file = "/tmp/c.crt"
                key_file = "/tmp/c.key"

                [imap]
                host = "imap.example.com"
                shared_mailbox = "support@example.com"

                [smtp]
                host = "smtp.example.com"

                [[rules]]
                name = "too-broad"
                reply_body = "Matches everything!"
                """,
            )
            with self.assertRaises(ConfigError):
                load_config(cfg_path, verify_files=False)


if __name__ == "__main__":
    unittest.main()
