"""PII redaction for tool outputs and audit logs."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Iterable
from typing import Any

# Field names whose values never go into logs, whatever the tool config says.
SECRET_KEYS = re.compile(
    r"(pass(word)?|secret|token|api[_-]?key|authorization|cookie|cvv|pin)$", re.I)


def _luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def _card(match: re.Match[str]) -> str | None:
    digits = re.sub(r"\D", "", match.group(0))
    return "[CARD]" if 13 <= len(digits) <= 19 and _luhn_ok(digits) else None


DETECTORS: dict[str, tuple[re.Pattern[str], Callable[[re.Match[str]], str | None]]] = {
    "email": (re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b"), lambda m: "[EMAIL]"),
    # International prefix, then Indian 5+5 mobiles or 3-5 digit area code + 3-4 + 4 digits.
    "phone": (re.compile(r"(?<!\w)(?:\+?\d{1,3}[\s-]?)?(?:\d{5}[\s-]?\d{5}|"
                         r"\(?\d{3,5}\)?[\s-]?\d{3,4}[\s-]?\d{4})(?!\w)"),
              lambda m: "[PHONE]"),
    "card": (re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), _card),
    "aadhaar": (re.compile(r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b"), lambda m: "[AADHAAR]"),
    "pan": (re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), lambda m: "[PAN]"),
    "ssn": (re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), lambda m: "[SSN]"),
}
LOG_DETECTORS = ("card", "aadhaar", "pan", "ssn", "email", "phone")


def redact_text(text: str, detectors: Iterable[str]) -> tuple[str, int]:
    count = 0
    for name in detectors:
        pattern, repl = DETECTORS[name]

        def sub(m: re.Match[str], repl: Callable[[re.Match[str]], str | None] = repl) -> str:
            nonlocal count
            out = repl(m)
            if out is None:
                return m.group(0)
            count += 1
            return out

        text = pattern.sub(sub, text)
    return text, count


def mask_value(value: Any) -> str:
    text = str(value)
    if "@" in text:
        local, _, domain = text.partition("@")
        return f"{local[:1]}***@{domain}"
    return f"***{text[-4:]}" if len(text) > 6 else "***"


def hash_value(value: Any) -> str:
    return "sha256:" + hashlib.sha256(str(value).encode()).hexdigest()[:16]


def redact(value: Any, fields: dict[str, str], detectors: Iterable[str]) -> tuple[Any, int]:
    """Apply field rules (mask/drop/hash by key name) and free-text detectors recursively."""
    detectors = tuple(detectors)
    count = 0

    def walk(node: Any) -> Any:
        nonlocal count
        if isinstance(node, dict):
            out: dict[str, Any] = {}
            for k, v in node.items():
                action = fields.get(k)
                if action == "drop":
                    count += 1
                    continue
                if action in ("mask", "hash") and v is not None and not isinstance(v, dict | list):
                    count += 1
                    out[k] = mask_value(v) if action == "mask" else hash_value(v)
                    continue
                out[k] = walk(v)
            return out
        if isinstance(node, list):
            return [walk(v) for v in node]
        if isinstance(node, str):
            text, n = redact_text(node, detectors)
            count += n
            return text
        return node

    return walk(value), count


def redact_for_log(value: Any) -> Any:
    """Redaction used before anything is written to the audit log or structured logs."""
    def walk(node: Any) -> Any:
        if isinstance(node, dict):
            return {k: "[SECRET]" if SECRET_KEYS.search(k) else walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [walk(v) for v in node]
        if isinstance(node, str):
            text = node if len(node) <= 512 else node[:512] + f"...[{len(node) - 512} more chars]"
            return redact_text(text, LOG_DETECTORS)[0]
        return node

    return walk(value)
