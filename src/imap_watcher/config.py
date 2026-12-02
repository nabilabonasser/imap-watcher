"""Typed TOML configuration loader and validator for imap-watcher."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

AuthMode = Literal["mtls_external", "xoauth2_cert"]

_FORBIDDEN_AUTH_KEYS = frozenset({"username", "password", "passwd", "client_secret", "secret"})

_DEFAULT_IGNORE_SENDERS = (
    "mailer-daemon@",
    "postmaster@",
    "noreply@",
    "no-reply@",
    "do-not-reply@",
    "donotreply@",
    "bounce@",
    "bounces@",
)


class ConfigError(ValueError):
    """Raised when configuration is invalid or violates security constraints."""


@dataclass(frozen=True)
class AuthConfig:
    """Certificate-only authentication configuration (no username/password)."""

    mode: AuthMode
    cert_file: Path
    key_file: Path
    key_passphrase_file: Path | None = None
    ca_file: Path | None = None
    # For mode = "mtls_external": optional SASL EXTERNAL authzid (leave empty to derive from cert)
    authzid: str = ""
    # For mode = "xoauth2_cert" (Microsoft 365 / Exchange Online shared mailbox)
    tenant_id: str = ""
    client_id: str = ""
    cert_thumbprint: str = ""
    scope: str = "https://outlook.office365.com/.default"


@dataclass(frozen=True)
class ImapConfig:
    """IMAP server and shared mailbox configuration."""

    host: str
    shared_mailbox: str
    port: int = 993
    use_starttls: bool = False
    folder: str = "INBOX"
    use_idle: bool = True
    idle_refresh_seconds: int = 600
    poll_interval_seconds: int = 30
    socket_timeout_seconds: int = 30
    process_existing_on_first_run: bool = False
    mark_as_seen: bool = False
    add_flags: tuple[str, ...] = ()


@dataclass(frozen=True)
class SmtpConfig:
    """SMTP outbound server configuration for auto-replies."""

    host: str
    port: int = 465
    use_starttls: bool = False
    from_address: str = ""
    from_name: str = ""
    reply_to: str = ""
    authenticate: bool = True
    timeout_seconds: int = 30


@dataclass(frozen=True)
class SafetyConfig:
    """Anti-loop and rate-limiting safeguards."""

    dry_run: bool = False
    cooldown_minutes: int = 60
    max_replies_per_hour: int = 100
    ignore_senders: tuple[str, ...] = _DEFAULT_IGNORE_SENDERS
    ignore_auto_submitted: bool = True


@dataclass(frozen=True)
class RuleConfig:
    """Single subject/body matching rule and its auto-reply template."""

    name: str
    reply_body: str
    enabled: bool = True
    subject_regex: str | None = None
    subject_contains: tuple[str, ...] = ()
    body_regex: str | None = None
    body_contains: tuple[str, ...] = ()
    sender_regex: str | None = None
    exclude_subject_regex: str | None = None
    exclude_body_regex: str | None = None
    case_sensitive: bool = False
    reply_subject: str = "Re: {subject}"
    reply_html: str | None = None
    stop_on_match: bool = True
    add_flags: tuple[str, ...] = ()


@dataclass(frozen=True)
class ServiceConfig:
    """Daemon runtime and persistence configuration."""

    state_db: Path = Path("/var/lib/imap-watcher/state.db")
    log_level: str = "INFO"
    reconnect_min_seconds: int = 5
    reconnect_max_seconds: int = 300


@dataclass(frozen=True)
class AppConfig:
    """Top-level application configuration."""

    auth: AuthConfig
    imap: ImapConfig
    smtp: SmtpConfig
    safety: SafetyConfig
    service: ServiceConfig
    rules: tuple[RuleConfig, ...] = field(default_factory=tuple)


def _expand_path(raw: str | None) -> Path | None:
    if raw is None or raw == "":
        return None
    expanded = os.path.expandvars(os.path.expanduser(str(raw)))
    return Path(expanded)


def _reject_forbidden_keys(section_name: str, data: dict[str, Any]) -> None:
    found = _FORBIDDEN_AUTH_KEYS.intersection(k.lower() for k in data)
    if found:
        keys = ", ".join(sorted(found))
        raise ConfigError(
            f"Section [{section_name}] contains forbidden credential key(s): {keys}. "
            "Only certificate-based authentication is permitted."
        )


def _require_str(section: dict[str, Any], key: str, section_name: str) -> str:
    val = section.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ConfigError(f"Missing or empty required string '{section_name}.{key}'")
    return val.strip()


def _as_str_tuple(value: Any, field_name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return tuple(value)
    raise ConfigError(f"'{field_name}' must be a list of strings")


def load_config(path: str | Path, *, verify_files: bool = True) -> AppConfig:
    """Load and validate TOML configuration from disk."""
    config_path = Path(path)
    if not config_path.is_file():
        raise ConfigError(f"Configuration file not found: {config_path}")

    try:
        with config_path.open("rb") as fh:
            raw = tomllib.load(fh)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML syntax in {config_path}: {exc}") from exc

    for sec_name in ("auth", "imap", "smtp"):
        sec = raw.get(sec_name)
        if not isinstance(sec, dict):
            raise ConfigError(f"Missing required [{sec_name}] section")
        _reject_forbidden_keys(sec_name, sec)

    auth_raw = raw["auth"]
    mode = _require_str(auth_raw, "mode", "auth")
    if mode not in ("mtls_external", "xoauth2_cert"):
        raise ConfigError(
            f"Unsupported auth.mode '{mode}'. Expected 'mtls_external' or 'xoauth2_cert'."
        )

    cert_file = _expand_path(_require_str(auth_raw, "cert_file", "auth"))
    key_file = _expand_path(_require_str(auth_raw, "key_file", "auth"))
    assert cert_file is not None and key_file is not None

    auth = AuthConfig(
        mode=mode,  # type: ignore[arg-type]
        cert_file=cert_file,
        key_file=key_file,
        key_passphrase_file=_expand_path(auth_raw.get("key_passphrase_file")),
        ca_file=_expand_path(auth_raw.get("ca_file")),
        authzid=str(auth_raw.get("authzid", "")).strip(),
        tenant_id=str(auth_raw.get("tenant_id", "")).strip(),
        client_id=str(auth_raw.get("client_id", "")).strip(),
        cert_thumbprint=str(auth_raw.get("cert_thumbprint", "")).strip(),
        scope=str(auth_raw.get("scope", "https://outlook.office365.com/.default")).strip(),
    )

    if auth.mode == "xoauth2_cert":
        if not auth.tenant_id or not auth.client_id:
            raise ConfigError(
                "auth.tenant_id and auth.client_id are required when auth.mode = 'xoauth2_cert'"
            )

    if verify_files:
        for label, fpath in (
            ("auth.cert_file", auth.cert_file),
            ("auth.key_file", auth.key_file),
            ("auth.key_passphrase_file", auth.key_passphrase_file),
            ("auth.ca_file", auth.ca_file),
        ):
            if fpath is not None and not fpath.is_file():
                raise ConfigError(f"{label} does not exist or is not a file: {fpath}")

    imap_raw = raw["imap"]
    shared_mailbox = _require_str(imap_raw, "shared_mailbox", "imap")
    idle_refresh = int(imap_raw.get("idle_refresh_seconds", 600))
    if not 30 <= idle_refresh <= 1740:
        raise ConfigError("imap.idle_refresh_seconds must be between 30 and 1740 (RFC 2177)")

    imap = ImapConfig(
        host=_require_str(imap_raw, "host", "imap"),
        shared_mailbox=shared_mailbox,
        port=int(imap_raw.get("port", 993)),
        use_starttls=bool(imap_raw.get("use_starttls", False)),
        folder=str(imap_raw.get("folder", "INBOX")),
        use_idle=bool(imap_raw.get("use_idle", True)),
        idle_refresh_seconds=idle_refresh,
        poll_interval_seconds=max(5, int(imap_raw.get("poll_interval_seconds", 30))),
        socket_timeout_seconds=max(5, int(imap_raw.get("socket_timeout_seconds", 30))),
        process_existing_on_first_run=bool(imap_raw.get("process_existing_on_first_run", False)),
        mark_as_seen=bool(imap_raw.get("mark_as_seen", False)),
        add_flags=_as_str_tuple(imap_raw.get("add_flags"), "imap.add_flags"),
    )

    smtp_raw = raw["smtp"]
    smtp = SmtpConfig(
        host=_require_str(smtp_raw, "host", "smtp"),
        port=int(smtp_raw.get("port", 465)),
        use_starttls=bool(smtp_raw.get("use_starttls", False)),
        from_address=str(smtp_raw.get("from_address", "")).strip() or imap.shared_mailbox,
        from_name=str(smtp_raw.get("from_name", "")).strip(),
        reply_to=str(smtp_raw.get("reply_to", "")).strip(),
        authenticate=bool(smtp_raw.get("authenticate", True)),
        timeout_seconds=max(5, int(smtp_raw.get("timeout_seconds", 30))),
    )

    safety_raw = raw.get("safety", {})
    if not isinstance(safety_raw, dict):
        raise ConfigError("[safety] must be a table")
    ignore_senders = (
        _as_str_tuple(safety_raw["ignore_senders"], "safety.ignore_senders")
        if "ignore_senders" in safety_raw
        else _DEFAULT_IGNORE_SENDERS
    )
    safety = SafetyConfig(
        dry_run=bool(safety_raw.get("dry_run", False)),
        cooldown_minutes=max(0, int(safety_raw.get("cooldown_minutes", 60))),
        max_replies_per_hour=max(1, int(safety_raw.get("max_replies_per_hour", 100))),
        ignore_senders=tuple(s.lower() for s in ignore_senders),
        ignore_auto_submitted=bool(safety_raw.get("ignore_auto_submitted", True)),
    )

    service_raw = raw.get("service", {})
    if not isinstance(service_raw, dict):
        raise ConfigError("[service] must be a table")
    state_db = _expand_path(service_raw.get("state_db", "/var/lib/imap-watcher/state.db"))
    assert state_db is not None
    service = ServiceConfig(
        state_db=state_db,
        log_level=str(service_raw.get("log_level", "INFO")).upper(),
        reconnect_min_seconds=max(1, int(service_raw.get("reconnect_min_seconds", 5))),
        reconnect_max_seconds=max(5, int(service_raw.get("reconnect_max_seconds", 300))),
    )

    rules_raw = raw.get("rules", [])
    if not isinstance(rules_raw, list):
        raise ConfigError("[[rules]] must be a list of rule tables")

    rules: list[RuleConfig] = []
    seen_names: set[str] = set()
    for idx, r in enumerate(rules_raw):
        if not isinstance(r, dict):
            raise ConfigError(f"rules[{idx}] must be a table")
        name = _require_str(r, "name", f"rules[{idx}]")
        if name in seen_names:
            raise ConfigError(f"Duplicate rule name: '{name}'")
        seen_names.add(name)

        reply_body = _require_str(r, "reply_body", f"rules[{idx}]")
        rule = RuleConfig(
            name=name,
            reply_body=reply_body,
            enabled=bool(r.get("enabled", True)),
            subject_regex=r.get("subject_regex"),
            subject_contains=_as_str_tuple(
                r.get("subject_contains"), f"rules[{idx}].subject_contains"
            ),
            body_regex=r.get("body_regex"),
            body_contains=_as_str_tuple(r.get("body_contains"), f"rules[{idx}].body_contains"),
            sender_regex=r.get("sender_regex"),
            exclude_subject_regex=r.get("exclude_subject_regex"),
            exclude_body_regex=r.get("exclude_body_regex"),
            case_sensitive=bool(r.get("case_sensitive", False)),
            reply_subject=str(r.get("reply_subject", "Re: {subject}")),
            reply_html=r.get("reply_html"),
            stop_on_match=bool(r.get("stop_on_match", True)),
            add_flags=_as_str_tuple(r.get("add_flags"), f"rules[{idx}].add_flags"),
        )
        has_matcher = any(
            (
                rule.subject_regex,
                rule.subject_contains,
                rule.body_regex,
                rule.body_contains,
                rule.sender_regex,
            )
        )
        if not has_matcher:
            raise ConfigError(
                f"Rule '{rule.name}' must define at least one matcher "
                "(subject_regex, subject_contains, body_regex, body_contains, or sender_regex)"
            )
        rules.append(rule)

    return AppConfig(
        auth=auth,
        imap=imap,
        smtp=smtp,
        safety=safety,
        service=service,
        rules=tuple(rules),
    )
