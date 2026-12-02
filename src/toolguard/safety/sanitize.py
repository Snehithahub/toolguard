"""Input sanitization: normalization, invisible-character stripping, size limits and
argument-level guards (path traversal, SSRF, SQL and shell metacharacters)."""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import math
import re
import socket
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote, urlsplit

from toolguard.registry import ArgPolicy


class SanitizationError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Limits:
    max_args_bytes: int = 65_536
    max_string_length: int = 8_192
    max_depth: int = 8
    max_collection_items: int = 500


@dataclass
class SanitizeReport:
    stripped_chars: int = 0
    normalized_fields: list[str] = field(default_factory=list)


# Control characters except tab/newline/carriage return, plus Unicode "format" characters
# (zero-width space/joiners, BOM, bidi overrides, tag characters) used to hide instructions.
_KEEP_CONTROLS = {"\t", "\n", "\r"}
_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_SQL_META = re.compile(
    r"('|\"|;|--|/\*|\*/|\x00|\b(union(\s+all)?\s+select|drop\s+table|or\s+1\s*=\s*1|"
    r"sleep\s*\(|benchmark\s*\(|waitfor\s+delay)\b)", re.I)
# Apostrophes inside a word (O'Brien, D'Souza) are ordinary names, not SQL string delimiters.
_INTRA_WORD_APOSTROPHE = re.compile(r"(?<=[^\W\d_])['\u2019](?=[^\W\d_])")
_SHELL_META = re.compile(r"[;&|`$<>(){}\[\]\n\r\\!*?~]")


def _strip_invisible(text: str) -> tuple[str, int]:
    out: list[str] = []
    removed = 0
    for ch in text:
        cat = unicodedata.category(ch)
        if (cat == "Cc" and ch not in _KEEP_CONTROLS) or cat in ("Cf", "Co", "Cs"):
            removed += 1
            continue
        out.append(ch)
    return "".join(out), removed


def clean_text(text: str) -> tuple[str, int]:
    """NFKC-normalize (folds full-width/compatibility look-alikes) and strip invisible chars."""
    stripped, removed = _strip_invisible(text)
    return unicodedata.normalize("NFKC", stripped), removed


def sanitize_args(args: Any, limits: Limits) -> tuple[dict[str, Any], SanitizeReport]:
    """Normalize every string in ``args`` and enforce structural limits."""
    if not isinstance(args, dict):
        raise SanitizationError("invalid_arguments", "arguments must be a JSON object")
    try:
        size = len(json.dumps(args, ensure_ascii=False, allow_nan=False).encode())
    except ValueError as exc:
        raise SanitizationError("invalid_number", "non-finite numbers are not allowed") from exc
    if size > limits.max_args_bytes:
        raise SanitizationError(
            "payload_too_large", f"arguments are {size} bytes; limit is {limits.max_args_bytes}"
        )
    report = SanitizeReport()
    cleaned = _walk(args, limits, report, depth=0, path="$")
    return cleaned, report


def _walk(value: Any, limits: Limits, report: SanitizeReport, depth: int, path: str) -> Any:
    if depth > limits.max_depth:
        raise SanitizationError("too_deep", f"nesting deeper than {limits.max_depth} at {path}")
    if isinstance(value, str):
        if len(value) > limits.max_string_length:
            raise SanitizationError(
                "string_too_long", f"{path} exceeds {limits.max_string_length} characters"
            )
        cleaned, removed = clean_text(value)
        if removed or cleaned != value:
            report.stripped_chars += removed
            report.normalized_fields.append(path)
        return cleaned
    if isinstance(value, float) and not math.isfinite(value):
        raise SanitizationError("invalid_number", f"{path} is not a finite number")
    if isinstance(value, dict):
        if len(value) > limits.max_collection_items:
            raise SanitizationError("too_many_items", f"{path} has too many keys")
        out: dict[str, Any] = {}
        for key, sub in value.items():
            if not isinstance(key, str) or not _KEY_RE.match(key) or key.startswith("__"):
                raise SanitizationError("invalid_key", f"illegal property name at {path}: {key!r}")
            out[key] = _walk(sub, limits, report, depth + 1, f"{path}.{key}")
        return out
    if isinstance(value, list):
        if len(value) > limits.max_collection_items:
            raise SanitizationError("too_many_items", f"{path} has more than "
                                    f"{limits.max_collection_items} items")
        return [_walk(v, limits, report, depth + 1, f"{path}[{i}]") for i, v in enumerate(value)]
    return value


# ---------------------------------------------------------------------------
# Argument policies


Resolver = Callable[[str], list[str]]


def default_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    return sorted({str(info[4][0]) for info in infos})


def apply_policy(name: str, value: Any, policy: ArgPolicy, resolver: Resolver) -> None:
    """Raise SanitizationError if ``value`` violates the argument policy."""
    if not isinstance(value, str):
        return
    if policy.deny_sql_meta and _SQL_META.search(_INTRA_WORD_APOSTROPHE.sub("", value)):
        raise SanitizationError("sql_metacharacters", f"'{name}' contains SQL metacharacters")
    if policy.deny_shell_meta and _SHELL_META.search(value):
        raise SanitizationError("shell_metacharacters", f"'{name}' contains shell metacharacters")
    if policy.kind == "path":
        check_path(name, value, policy.path_prefixes)
    elif policy.kind == "url":
        check_url(name, value, policy, resolver)
    elif policy.kind == "identifier" and not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", value):
        raise SanitizationError("invalid_identifier", f"'{name}' is not a plain identifier")


def _fully_decode(value: str, rounds: int = 4) -> str:
    for _ in range(rounds):
        decoded = unquote(value)
        if decoded == value:
            break
        value = decoded
    return value


def check_path(name: str, value: str, prefixes: list[str]) -> None:
    decoded = _fully_decode(value)
    if "\x00" in decoded or "%00" in value.lower():
        raise SanitizationError("path_traversal", f"'{name}' contains a null byte")
    normalized = decoded.replace("\\", "/")
    if normalized.startswith(("/", "~")) or re.match(r"^[A-Za-z]:", normalized):
        raise SanitizationError("path_traversal", f"'{name}' must be a relative path")
    parts = normalized.split("/")
    if any(p in ("..", ".") for p in parts) or any(p == "" for p in parts):
        raise SanitizationError("path_traversal", f"'{name}' contains traversal segments")
    if prefixes and not any(normalized.startswith(p.rstrip("/") + "/") for p in prefixes):
        raise SanitizationError("path_traversal", f"'{name}' is outside the allowed directories")


def _is_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse IP literals, including integer/octal/hex forms that browsers and curl accept."""
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    try:
        if re.fullmatch(r"(0x[0-9a-f]+|\d+)", host, re.I):
            return ipaddress.IPv4Address(int(host, 0))
        parts = host.split(".")
        octet = re.compile(r"(0x[0-9a-f]+|0[0-7]*|\d+)", re.I)
        if len(parts) == 4 and all(octet.fullmatch(p) for p in parts):
            nums = [int(p, 16) if p.lower().startswith("0x") else int(p, 8 if p.startswith("0") and
                    len(p) > 1 else 10) for p in parts]
            if all(0 <= n <= 255 for n in nums):
                return ipaddress.IPv4Address(".".join(map(str, nums)))
    except ValueError:
        return None
    return None


def check_url(name: str, value: str, policy: ArgPolicy, resolver: Resolver) -> None:
    try:
        parts = urlsplit(value.strip())
        host = (parts.hostname or "").lower()
        _ = parts.port  # raises on an invalid port
    except ValueError as exc:
        raise SanitizationError("ssrf", f"'{name}' is not a valid URL") from exc
    if parts.scheme.lower() not in policy.allowed_schemes:
        raise SanitizationError("ssrf", f"'{name}' scheme '{parts.scheme}' is not allowed")
    if parts.username or parts.password or "@" in parts.netloc:
        raise SanitizationError("ssrf", f"'{name}' must not contain credentials")
    if not host:
        raise SanitizationError("ssrf", f"'{name}' has no host")
    literal = _parse_ip_literal(host)
    if literal is not None and not _is_public(literal):
        raise SanitizationError("ssrf", f"'{name}' points to a non-public address")
    if policy.allowed_hosts and not any(fnmatch.fnmatch(host, p) for p in policy.allowed_hosts):
        raise SanitizationError("ssrf", f"'{name}' host '{host}' is not on the allowlist")
    if literal is None and policy.resolve_dns:
        try:
            addresses = resolver(host)
        except OSError as exc:
            raise SanitizationError("ssrf", f"'{name}' host '{host}' does not resolve") from exc
        if not addresses or not all(_is_public(ipaddress.ip_address(a)) for a in addresses):
            raise SanitizationError("ssrf", f"'{name}' host '{host}' resolves to a private address")
