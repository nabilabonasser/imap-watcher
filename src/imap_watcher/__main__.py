"""CLI entry point for the imap-watcher Linux service."""

from __future__ import annotations

import argparse
import logging
import os
import sys

from imap_watcher import __version__
from imap_watcher.auth import AuthError, create_auth_provider
from imap_watcher.config import ConfigError, load_config
from imap_watcher.rules import RuleEngine
from imap_watcher.watcher import ImapWatcherService


def _configure_logging(level_name: str) -> None:
    level = getattr(logging, level_name.upper(), logging.INFO)
    # systemd/journald adds timestamps automatically when INVOCATION_ID is set
    if os.environ.get("INVOCATION_ID"):
        fmt = "%(levelname)s %(name)s: %(message)s"
    else:
        fmt = "%(asctime)s %(levelname)s %(name)s: %(message)s"
    logging.basicConfig(level=level, format=fmt, stream=sys.stdout)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="imap-watcher",
        description=(
            "Monitor a shared IMAP mailbox using certificate-only authentication "
            "and auto-respond based on subject/body rules."
        ),
    )
    parser.add_argument(
        "-c",
        "--config",
        default=os.environ.get("IMAP_WATCHER_CONFIG", "/etc/imap-watcher/config.toml"),
        help="Path to TOML configuration file (default: $IMAP_WATCHER_CONFIG or /etc/imap-watcher/config.toml)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Evaluate rules and log actions without sending SMTP replies or changing flags",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Process pending new messages once and exit",
    )
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate configuration, regex rules, and certificate files, then exit",
    )
    parser.add_argument(
        "--log-level",
        default=None,
        help="Override log level (DEBUG, INFO, WARNING, ERROR)",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"imap-watcher {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        config = load_config(args.config, verify_files=True)
        _configure_logging(args.log_level or config.service.log_level)
        # Validate regex compilation and certificate loading upfront
        RuleEngine(config.rules)
        if args.check_config:
            create_auth_provider(config.auth)
            print(
                f"Configuration OK: {args.config} "
                f"(mode={config.auth.mode}, mailbox={config.imap.shared_mailbox}, "
                f"rules={len(config.rules)})"
            )
            return 0
    except (ConfigError, AuthError) as exc:
        print(f"Configuration/Auth error: {exc}", file=sys.stderr)
        return 2

    service = ImapWatcherService(config, dry_run_override=args.dry_run)
    service.install_signal_handlers()

    try:
        if args.once:
            count = service.run_once()
            logging.getLogger(__name__).info("Processed %d message(s) in --once mode", count)
            return 0
        service.run_forever()
        return 0
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        logging.getLogger(__name__).critical("Fatal error: %s", exc, exc_info=True)
        return 1
    finally:
        service.close()


if __name__ == "__main__":
    raise SystemExit(main())
