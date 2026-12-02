"""Certificate-only authentication providers for IMAP and SMTP.

Supports two passwordless certificate-based authentication modes:
1. ``mtls_external``: Mutual TLS (X.509 client certificate presented during TLS
   handshake) combined with SASL ``EXTERNAL`` (standard for Dovecot, Cyrus,
   Postfix, Exim, etc.).
2. ``xoauth2_cert``: OAuth2 client-credentials flow signed with an X.509
   certificate via MSAL, producing a Bearer token for SASL ``XOAUTH2``
   (standard for Microsoft 365 / Exchange Online shared mailboxes).
"""

from __future__ import annotations

import base64
import hashlib
import imaplib
import logging
import os
import re
import smtplib
import ssl
import stat
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from imap_watcher.config import AuthConfig

logger = logging.getLogger(__name__)

_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)


class AuthError(RuntimeError):
    """Raised when certificate-based authentication fails."""


def read_passphrase(path: Path | None) -> str | None:
    """Read an optional private-key passphrase file (strips trailing newline)."""
    if path is None:
        return None
    return path.read_text(encoding="utf-8").rstrip("\r\n")


def warn_if_insecure_permissions(path: Path) -> None:
    """Warn if a private key file is readable by group or others."""
    if os.name != "posix":
        return
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return
    if mode & 0o077:
        logger.warning(
            "Private key file %s has overly permissive mode %04o; recommend chmod 0600",
            path,
            mode,
        )


def compute_cert_sha1_thumbprint(cert_path: Path) -> str:
    """Compute uppercase hex SHA-1 thumbprint of the first PEM cert in cert_path."""
    pem_data = cert_path.read_text(encoding="utf-8")
    match = _PEM_CERT_RE.search(pem_data)
    if not match:
        raise AuthError(f"No PEM certificate block found in {cert_path}")
    der_bytes = ssl.PEM_cert_to_DER_cert(match.group(0))
    return hashlib.sha1(der_bytes).hexdigest().upper()


def build_base_ssl_context(ca_file: Path | None) -> ssl.SSLContext:
    """Create a hardened TLS client context (TLS 1.2+, verified server cert)."""
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    if ca_file is not None:
        ctx.load_verify_locations(cafile=str(ca_file))
    return ctx


class AuthProvider(ABC):
    """Abstract certificate-based authenticator for IMAP and SMTP."""

    @abstractmethod
    def ssl_context(self) -> ssl.SSLContext:
        """Return the SSLContext to use for IMAP and SMTP TLS connections."""

    @abstractmethod
    def authenticate_imap(self, conn: imaplib.IMAP4, shared_mailbox: str) -> None:
        """Authenticate an established TLS IMAP connection without password."""

    @abstractmethod
    def authenticate_smtp(
        self,
        conn: smtplib.SMTP,
        shared_mailbox: str,
        *,
        use_auth_command: bool = True,
    ) -> None:
        """Authenticate an established TLS SMTP connection without password."""


class MtlsExternalAuthProvider(AuthProvider):
    """Mutual TLS client certificate + SASL EXTERNAL authentication."""

    def __init__(self, config: AuthConfig) -> None:
        self._config = config
        warn_if_insecure_permissions(config.key_file)
        self._ssl_ctx = self._create_mtls_context()

    def _create_mtls_context(self) -> ssl.SSLContext:
        ctx = build_base_ssl_context(self._config.ca_file)
        passphrase = read_passphrase(self._config.key_passphrase_file)
        try:
            ctx.load_cert_chain(
                certfile=str(self._config.cert_file),
                keyfile=str(self._config.key_file),
                password=passphrase,
            )
        except ssl.SSLError as exc:
            raise AuthError(
                f"Failed to load client certificate/key ({self._config.cert_file}): {exc}"
            ) from exc
        return ctx

    def ssl_context(self) -> ssl.SSLContext:
        return self._ssl_ctx

    def authenticate_imap(self, conn: imaplib.IMAP4, shared_mailbox: str) -> None:
        authzid_bytes = self._config.authzid.encode("utf-8")
        sent = False

        def _sasl_external(_challenge: bytes) -> bytes | None:
            nonlocal sent
            if sent:
                return None
            sent = True
            return authzid_bytes

        logger.debug(
            "Authenticating IMAP via mTLS + SASL EXTERNAL (authzid=%r)",
            self._config.authzid,
        )
        try:
            typ, _ = conn.authenticate("EXTERNAL", _sasl_external)
        except imaplib.IMAP4.error as exc:
            raise AuthError(f"IMAP SASL EXTERNAL authentication failed: {exc}") from exc
        if typ != "OK":
            raise AuthError(f"IMAP SASL EXTERNAL returned unexpected status: {typ}")

    def authenticate_smtp(
        self,
        conn: smtplib.SMTP,
        shared_mailbox: str,
        *,
        use_auth_command: bool = True,
    ) -> None:
        if not use_auth_command:
            logger.debug("SMTP using mTLS client-certificate verification without AUTH command")
            return

        authzid = self._config.authzid
        logger.debug("Authenticating SMTP via mTLS + SASL EXTERNAL (authzid=%r)", authzid)
        # RFC 4954: '=' represents an empty initial response; otherwise base64(authzid)
        initial = (
            base64.b64encode(authzid.encode("utf-8")).decode("ascii") if authzid else "="
        )
        code, resp = conn.docmd("AUTH", f"EXTERNAL {initial}")
        if code == 334:
            # Server requested continuation despite initial response
            payload = base64.b64encode(authzid.encode("utf-8")).decode("ascii")
            code, resp = conn.docmd(payload)
        if code not in (235, 503):
            raise AuthError(
                f"SMTP SASL EXTERNAL authentication failed ({code}): "
                f"{resp.decode('utf-8', 'replace')}"
            )


class XOAuth2CertAuthProvider(AuthProvider):
    """Certificate-signed OAuth2 (MSAL client credentials) + SASL XOAUTH2."""

    def __init__(self, config: AuthConfig, *, msal_app: Any | None = None) -> None:
        self._config = config
        warn_if_insecure_permissions(config.key_file)
        self._ssl_ctx = build_base_ssl_context(config.ca_file)
        self._msal_app = msal_app if msal_app is not None else self._build_msal_app()

    def _build_msal_app(self) -> Any:
        try:
            import msal  # type: ignore[import-not-found]
        except ImportError as exc:
            raise AuthError(
                "auth.mode = 'xoauth2_cert' requires the optional 'm365' dependencies. "
                "Install with: pip install 'imap-watcher[m365]'"
            ) from exc

        cert_pem = self._config.cert_file.read_text(encoding="utf-8")
        key_pem = self._config.key_file.read_text(encoding="utf-8")
        thumbprint = (
            self._config.cert_thumbprint or compute_cert_sha1_thumbprint(self._config.cert_file)
        )
        passphrase = read_passphrase(self._config.key_passphrase_file)

        credential: dict[str, Any] = {
            "private_key": key_pem,
            "thumbprint": thumbprint,
            "public_certificate": cert_pem,
        }
        if passphrase is not None:
            credential["passphrase"] = passphrase

        authority = f"https://login.microsoftonline.com/{self._config.tenant_id}"
        return msal.ConfidentialClientApplication(
            client_id=self._config.client_id,
            authority=authority,
            client_credential=credential,
        )

    def _acquire_access_token(self) -> str:
        result = self._msal_app.acquire_token_for_client(scopes=[self._config.scope])
        token = result.get("access_token") if isinstance(result, dict) else None
        if not token:
            err = result.get("error") if isinstance(result, dict) else "unknown_error"
            desc = result.get("error_description") if isinstance(result, dict) else str(result)
            raise AuthError(f"Certificate OAuth2 token acquisition failed ({err}): {desc}")
        return str(token)

    @staticmethod
    def build_xoauth2_payload(mailbox: str, access_token: str) -> str:
        return f"user={mailbox}\x01auth=Bearer {access_token}\x01\x01"

    def ssl_context(self) -> ssl.SSLContext:
        return self._ssl_ctx

    def authenticate_imap(self, conn: imaplib.IMAP4, shared_mailbox: str) -> None:
        token = self._acquire_access_token()
        payload = self.build_xoauth2_payload(shared_mailbox, token).encode("utf-8")
        sent = False

        def _xoauth2(_challenge: bytes) -> bytes | None:
            nonlocal sent
            if sent:
                return None
            sent = True
            return payload

        logger.debug("Authenticating IMAP via certificate XOAUTH2 for %s", shared_mailbox)
        try:
            typ, _ = conn.authenticate("XOAUTH2", _xoauth2)
        except imaplib.IMAP4.error as exc:
            raise AuthError(f"IMAP XOAUTH2 authentication failed: {exc}") from exc
        if typ != "OK":
            raise AuthError(f"IMAP XOAUTH2 returned unexpected status: {typ}")

    def authenticate_smtp(
        self,
        conn: smtplib.SMTP,
        shared_mailbox: str,
        *,
        use_auth_command: bool = True,
    ) -> None:
        if not use_auth_command:
            return
        token = self._acquire_access_token()
        payload = self.build_xoauth2_payload(shared_mailbox, token)
        logger.debug("Authenticating SMTP via certificate XOAUTH2 for %s", shared_mailbox)
        try:
            conn.auth("XOAUTH2", lambda _challenge=None: payload, initial_response_ok=True)
        except smtplib.SMTPException as exc:
            raise AuthError(f"SMTP XOAUTH2 authentication failed: {exc}") from exc


def create_auth_provider(config: AuthConfig) -> AuthProvider:
    """Instantiate the configured certificate-only AuthProvider."""
    if config.mode == "mtls_external":
        return MtlsExternalAuthProvider(config)
    if config.mode == "xoauth2_cert":
        return XOAuth2CertAuthProvider(config)
    raise AuthError(f"Unsupported auth mode: {config.mode}")
