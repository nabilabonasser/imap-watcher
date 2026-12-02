"""Tests for certificate-only authentication providers."""

from __future__ import annotations

import base64
import shutil
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from imap_watcher.auth import (
    AuthError,
    MtlsExternalAuthProvider,
    XOAuth2CertAuthProvider,
    compute_cert_sha1_thumbprint,
)
from imap_watcher.config import AuthConfig


class _FakeImapConn:
    def __init__(self) -> None:
        self.calls: list[tuple[str, bytes | None]] = []

    def authenticate(self, mechanism: str, authobject: Any) -> tuple[str, list[bytes]]:
        response = authobject(b"")
        self.calls.append((mechanism, response))
        return "OK", [b"Authenticated"]


class _FakeSmtpConn:
    def __init__(self, docmd_code: int = 235) -> None:
        self.docmd_calls: list[tuple[str, str]] = []
        self.auth_calls: list[tuple[str, str, bool]] = []
        self._docmd_code = docmd_code

    def docmd(self, cmd: str, args: str = "") -> tuple[int, bytes]:
        self.docmd_calls.append((cmd, args))
        return self._docmd_code, b"Authentication succeeded"

    def auth(
        self,
        mechanism: str,
        authobject: Any,
        *,
        initial_response_ok: bool = True,
    ) -> tuple[int, bytes]:
        payload = authobject(None)
        self.auth_calls.append((mechanism, payload, initial_response_ok))
        return 235, b"OK"


class _FakeMsalApp:
    def __init__(self, result: dict[str, Any]) -> None:
        self.result = result
        self.requested_scopes: list[list[str]] = []

    def acquire_token_for_client(self, scopes: list[str]) -> dict[str, Any]:
        self.requested_scopes.append(scopes)
        return self.result


class AuthTests(unittest.TestCase):
    _tmpdir: tempfile.TemporaryDirectory[str]
    _cert_path: Path
    _key_path: Path
    _has_openssl: bool = False

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmpdir = tempfile.TemporaryDirectory()
        root = Path(cls._tmpdir.name)
        cls._cert_path = root / "client.crt"
        cls._key_path = root / "client.key"

        if shutil.which("openssl"):
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-keyout",
                    str(cls._key_path),
                    "-out",
                    str(cls._cert_path),
                    "-days",
                    "1",
                    "-nodes",
                    "-subj",
                    "/CN=support@example.com",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            cls._key_path.chmod(0o600)
            cls._has_openssl = True

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmpdir.cleanup()

    def test_mtls_external_loads_cert_and_authenticates(self) -> None:
        if not self._has_openssl:
            self.skipTest("openssl binary not available")

        cfg = AuthConfig(
            mode="mtls_external",
            cert_file=self._cert_path,
            key_file=self._key_path,
            authzid="support@example.com",
        )
        provider = MtlsExternalAuthProvider(cfg)
        ctx = provider.ssl_context()
        self.assertIsInstance(ctx, ssl.SSLContext)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

        imap_conn = _FakeImapConn()
        provider.authenticate_imap(imap_conn, "support@example.com")  # type: ignore[arg-type]
        self.assertEqual(imap_conn.calls, [("EXTERNAL", b"support@example.com")])

        smtp_conn = _FakeSmtpConn()
        provider.authenticate_smtp(smtp_conn, "support@example.com")  # type: ignore[arg-type]
        expected_b64 = base64.b64encode(b"support@example.com").decode("ascii")
        self.assertEqual(smtp_conn.docmd_calls, [("AUTH", f"EXTERNAL {expected_b64}")])

    def test_mtls_external_empty_authzid_uses_rfc4954_equals(self) -> None:
        if not self._has_openssl:
            self.skipTest("openssl binary not available")

        cfg = AuthConfig(
            mode="mtls_external",
            cert_file=self._cert_path,
            key_file=self._key_path,
            authzid="",
        )
        provider = MtlsExternalAuthProvider(cfg)

        smtp_conn = _FakeSmtpConn()
        provider.authenticate_smtp(smtp_conn, "support@example.com")  # type: ignore[arg-type]
        self.assertEqual(smtp_conn.docmd_calls, [("AUTH", "EXTERNAL =")])

        # When SMTP relies purely on mTLS client cert without AUTH command
        smtp_no_auth = _FakeSmtpConn()
        provider.authenticate_smtp(
            smtp_no_auth,  # type: ignore[arg-type]
            "support@example.com",
            use_auth_command=False,
        )
        self.assertEqual(smtp_no_auth.docmd_calls, [])

    def test_compute_cert_sha1_thumbprint(self) -> None:
        if not self._has_openssl:
            self.skipTest("openssl binary not available")

        thumb = compute_cert_sha1_thumbprint(self._cert_path)
        self.assertEqual(len(thumb), 40)
        self.assertTrue(all(c in "0123456789ABCDEF" for c in thumb))

    def test_xoauth2_cert_provider_uses_token(self) -> None:
        if not self._has_openssl:
            self.skipTest("openssl binary not available")

        cfg = AuthConfig(
            mode="xoauth2_cert",
            cert_file=self._cert_path,
            key_file=self._key_path,
            tenant_id="tenant-123",
            client_id="client-456",
        )
        fake_msal = _FakeMsalApp({"access_token": "tok_abc123"})
        provider = XOAuth2CertAuthProvider(cfg, msal_app=fake_msal)

        imap_conn = _FakeImapConn()
        provider.authenticate_imap(imap_conn, "shared@contoso.com")  # type: ignore[arg-type]
        self.assertEqual(
            imap_conn.calls,
            [("XOAUTH2", b"user=shared@contoso.com\x01auth=Bearer tok_abc123\x01\x01")],
        )

        smtp_conn = _FakeSmtpConn()
        provider.authenticate_smtp(smtp_conn, "shared@contoso.com")  # type: ignore[arg-type]
        self.assertEqual(
            smtp_conn.auth_calls,
            [("XOAUTH2", "user=shared@contoso.com\x01auth=Bearer tok_abc123\x01\x01", True)],
        )

    def test_xoauth2_cert_provider_raises_on_token_error(self) -> None:
        if not self._has_openssl:
            self.skipTest("openssl binary not available")

        cfg = AuthConfig(
            mode="xoauth2_cert",
            cert_file=self._cert_path,
            key_file=self._key_path,
            tenant_id="tenant-123",
            client_id="client-456",
        )
        fake_msal = _FakeMsalApp({"error": "invalid_client", "error_description": "bad cert"})
        provider = XOAuth2CertAuthProvider(cfg, msal_app=fake_msal)
        with self.assertRaises(AuthError):
            provider.authenticate_imap(_FakeImapConn(), "shared@contoso.com")  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
