"""Rule matching engine and safe reply template renderer."""

from __future__ import annotations

import html
import re
from dataclasses import dataclass
from typing import Iterable

from imap_watcher.config import ConfigError, RuleConfig
from imap_watcher.parser import ParsedEmail


class _SafeFormatDict(dict[str, str]):
    """Leaves unknown {placeholders} intact instead of raising KeyError."""

    def __missing__(self, key: str) -> str:
        return "{" + key + "}"


@dataclass(frozen=True)
class RenderedReply:
    """Result of matching a rule and rendering its auto-reply template."""

    rule_name: str
    subject: str
    body_text: str
    body_html: str | None
    add_flags: tuple[str, ...]


class CompiledRule:
    """Pre-compiled regex and substring matchers for a single RuleConfig."""

    def __init__(self, config: RuleConfig) -> None:
        self.config = config
        flags = 0 if config.case_sensitive else re.IGNORECASE

        self._subject_re = self._compile(config.subject_regex, flags, "subject_regex")
        self._body_re = self._compile(config.body_regex, flags | re.MULTILINE, "body_regex")
        self._sender_re = self._compile(config.sender_regex, flags, "sender_regex")
        self._exclude_subject_re = self._compile(
            config.exclude_subject_regex, flags, "exclude_subject_regex"
        )
        self._exclude_body_re = self._compile(
            config.exclude_body_regex, flags | re.MULTILINE, "exclude_body_regex"
        )

        if config.case_sensitive:
            self._subject_contains = config.subject_contains
            self._body_contains = config.body_contains
        else:
            self._subject_contains = tuple(s.lower() for s in config.subject_contains)
            self._body_contains = tuple(s.lower() for s in config.body_contains)

    def _compile(self, pattern: str | None, flags: int, field_name: str) -> re.Pattern[str] | None:
        if pattern is None:
            return None
        try:
            return re.compile(pattern, flags)
        except re.error as exc:
            raise ConfigError(
                f"Invalid regex in rule '{self.config.name}' ({field_name}): {exc}"
            ) from exc

    def match(self, mail: ParsedEmail) -> dict[str, str] | None:
        """Return captured template variables if mail matches all rule criteria, else None."""
        if not self.config.enabled:
            return None

        subject_cmp = mail.subject if self.config.case_sensitive else mail.subject.lower()
        body_cmp = mail.body_text if self.config.case_sensitive else mail.body_text.lower()

        # Negative matchers first
        if self._exclude_subject_re and self._exclude_subject_re.search(mail.subject):
            return None
        if self._exclude_body_re and self._exclude_body_re.search(mail.body_text):
            return None

        # Substring matchers (all listed substrings must be present)
        if any(needle not in subject_cmp for needle in self._subject_contains):
            return None
        if any(needle not in body_cmp for needle in self._body_contains):
            return None

        captures: dict[str, str] = {}

        if self._sender_re:
            m = self._sender_re.search(mail.sender_email)
            if not m:
                return None
            captures.update({k: v for k, v in m.groupdict().items() if v is not None})

        if self._subject_re:
            m = self._subject_re.search(mail.subject)
            if not m:
                return None
            captures.update({k: v for k, v in m.groupdict().items() if v is not None})

        if self._body_re:
            m = self._body_re.search(mail.body_text)
            if not m:
                return None
            captures.update({k: v for k, v in m.groupdict().items() if v is not None})

        return captures

    def render(
        self,
        mail: ParsedEmail,
        shared_mailbox: str,
        captures: dict[str, str],
    ) -> RenderedReply:
        """Render subject, plain-text body, and optional HTML body."""
        base_subject = mail.subject
        # Avoid doubling "Re: Re: ..." when template starts with "Re: {subject}"
        if (
            self.config.reply_subject.lower().startswith("re:")
            and base_subject.lower().startswith("re:")
        ):
            clean_subject = re.sub(r"^(?:re:\s*)+", "", base_subject, flags=re.IGNORECASE)
        else:
            clean_subject = base_subject

        context: dict[str, str] = {
            **captures,
            "subject": clean_subject or "(no subject)",
            "raw_subject": mail.subject or "(no subject)",
            "sender_email": mail.effective_reply_email,
            "sender_name": mail.effective_reply_name or mail.effective_reply_email,
            "mailbox": shared_mailbox,
            "rule_name": self.config.name,
        }

        safe_plain = _SafeFormatDict(context)
        rendered_subject = self.config.reply_subject.format_map(safe_plain).replace("\r", " ").replace("\n", " ").strip()
        rendered_body = self.config.reply_body.format_map(safe_plain)

        rendered_html: str | None = None
        if self.config.reply_html is not None:
            safe_html = _SafeFormatDict({k: html.escape(v) for k, v in context.items()})
            rendered_html = self.config.reply_html.format_map(safe_html)

        return RenderedReply(
            rule_name=self.config.name,
            subject=rendered_subject,
            body_text=rendered_body,
            body_html=rendered_html,
            add_flags=self.config.add_flags,
        )


class RuleEngine:
    """Evaluates an ordered sequence of compiled rules against incoming messages."""

    def __init__(self, rules: Iterable[RuleConfig]) -> None:
        self._rules = tuple(CompiledRule(r) for r in rules)

    @property
    def rule_count(self) -> int:
        return len(self._rules)

    def evaluate(self, mail: ParsedEmail, shared_mailbox: str) -> list[RenderedReply]:
        """Return rendered replies for all matching rules (respecting stop_on_match)."""
        replies: list[RenderedReply] = []
        for rule in self._rules:
            captures = rule.match(mail)
            if captures is None:
                continue
            replies.append(rule.render(mail, shared_mailbox, captures))
            if rule.config.stop_on_match:
                break
        return replies
