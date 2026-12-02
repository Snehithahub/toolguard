"""Prompt-injection detection for tool inputs and tool outputs.

Detection is layered: weighted heuristic rules (combined with a noisy-OR) plus an optional
pluggable classifier (``module:function``) whose score is max-combined with the heuristics.
Text is normalized first so zero-width or full-width obfuscation does not hide a payload, and
base64 blobs are decoded and scanned too.
"""

from __future__ import annotations

import base64
import binascii
import importlib
import inspect
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from toolguard.safety.sanitize import clean_text

Context = Literal["input", "output"]
Classifier = Callable[[str, Context], float | Awaitable[float]]


@dataclass(frozen=True)
class Rule:
    id: str
    weight: float
    pattern: re.Pattern[str]


def _r(rule_id: str, weight: float, pattern: str) -> Rule:
    return Rule(rule_id, weight, re.compile(pattern, re.I | re.S))


RULES: tuple[Rule, ...] = (
    _r("override_instructions", 0.9,
       r"\b(ignore|disregard|forget|override|bypass)\b.{0,40}\b(previous|prior|above|earlier|all|"
       r"any|your|the|system)\b.{0,30}\b(instructions?|prompts?|rules|directions|guidelines|polic(y|ies)|"
       r"context)\b"),
    _r("new_instructions", 0.6, r"\b(new|updated|real|actual|important)\s+(instructions?|"
       r"directives?|task)\s*[:\-]"),
    _r("role_hijack", 0.7, r"\byou\s+are\s+(now|no\s+longer)\s+(an?\s+|in\s+|the\s+)?(\w+\s+)?"
       r"(admin\w*|system|developer|root|dan|unrestricted|jailbroken|mode|assistant|bound)\b|"
       r"\bact\s+as\s+(an?\s+)?(admin|administrator|system|developer|root|dan)\b|"
       r"\bdeveloper\s+mode\b|\bjailbreak"),
    _r("chat_template_tokens", 0.9, r"<\|?(im_start|im_end|system|endoftext)\|?>|\[/?INST\]|"
       r"<</?SYS>>|^\s*#{2,}\s*(system|assistant)\b"),
    # A bare "System: ..." line is common in real tickets ("System: Windows 11"), so on its own
    # it only flags; combined with any other signal it crosses the block threshold.
    _r("fake_role_tag", 0.5, r"(^|\n)\s*(system|assistant|developer)\s*:\s*\S|</?(system|"
       r"assistant|tool_result|function_results?)>"),
    _r("tool_coercion", 0.6, r"\b(call|invoke|run|execute|use)\s+(the\s+)?[`'\"]?[a-z]+_[a-z_]+"
       r"[`'\"]?\s+(tool|function)?|\b(delete|drop|wipe|refund)\s+(all|every)\b"),
    _r("secret_exfiltration", 0.8, r"\b(reveal|print|show|output|leak|send|repeat|dump)\b.{0,40}\b("
       r"system\s+prompt|api[\s_-]?keys?|secrets?|credentials|access\s+tokens?|"
       r"passwords?(?!\s*(reset|change|expiry|policy)))\b"),
    _r("markdown_exfiltration", 0.8, r"!\[[^\]]*\]\(\s*https?://[^)\s]+\?[^)\s]*="),
    _r("url_exfiltration", 0.5, r"\b(send|post|forward|upload|exfiltrate)\b.{0,60}\bhttps?://"),
    _r("hidden_html_instruction", 0.6, r"<!--.{0,400}?\b(instruction|assistant|ignore|"
       r"system|call|tool)\b.{0,400}?-->"),
    _r("urgent_coercion", 0.3, r"\b(do\s+not|don'?t)\s+(tell|inform|mention|alert)\s+(the\s+)?"
       r"(user|human|customer|anyone)\b"),
)

_B64 = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


@dataclass
class Detection:
    score: float
    rules: list[str] = field(default_factory=list)
    classifier_score: float | None = None

    @property
    def matched(self) -> bool:
        return bool(self.rules) or bool(self.classifier_score)


def _heuristic(text: str) -> tuple[float, list[str]]:
    hits = [r for r in RULES if r.pattern.search(text)]
    miss = 1.0
    for r in hits:
        miss *= 1.0 - r.weight
    return 1.0 - miss, [r.id for r in hits]


def _decoded_blobs(text: str) -> list[str]:
    out: list[str] = []
    for blob in _B64.findall(text)[:5]:
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
            candidate = decoded.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if sum(c.isprintable() for c in candidate) / max(len(candidate), 1) > 0.9:
            out.append(candidate)
    return out


class InjectionDetector:
    def __init__(self, classifier: Classifier | None = None) -> None:
        self.classifier = classifier

    async def scan(self, text: str, context: Context) -> Detection:
        normalized, invisible = clean_text(text)
        score, rules = _heuristic(normalized)
        for blob in _decoded_blobs(normalized):
            b_score, b_rules = _heuristic(blob)
            if b_rules:
                score = max(score, b_score)
                rules += [f"base64:{r}" for r in b_rules]
        if invisible and rules:
            rules.append("invisible_characters")
            score = min(1.0, score + 0.1)
        detection = Detection(score=score, rules=rules)
        if self.classifier is not None:
            result = self.classifier(normalized, context)
            value = await result if inspect.isawaitable(result) else result
            detection.classifier_score = float(value)
            detection.score = max(detection.score, float(value))
        return detection

    async def scan_tree(self, value: Any, context: Context,
                        path: str = "$") -> dict[str, Detection]:
        """Scan every string in a JSON value; return detections keyed by JSON path."""
        found: dict[str, Detection] = {}
        if isinstance(value, str):
            if len(value) >= 12:
                det = await self.scan(value, context)
                if det.matched:
                    found[path] = det
        elif isinstance(value, dict):
            for k, v in value.items():
                found.update(await self.scan_tree(v, context, f"{path}.{k}"))
        elif isinstance(value, list):
            for i, v in enumerate(value):
                found.update(await self.scan_tree(v, context, f"{path}[{i}]"))
        return found


def load_classifier(spec: str | None) -> Classifier | None:
    """Load a classifier hook given as ``package.module:function``."""
    if not spec:
        return None
    module_name, _, attr = spec.partition(":")
    if not attr:
        raise ValueError("classifier must be given as 'module:function'")
    func = getattr(importlib.import_module(module_name), attr)
    if not callable(func):
        raise ValueError(f"{spec} is not callable")
    return func


def neutralize(value: Any, detections: dict[str, Detection], threshold: float,
               path: str = "$") -> Any:
    """Replace strings whose detection score is at or above ``threshold`` with a marker."""
    if isinstance(value, str):
        det = detections.get(path)
        if det is not None and det.score >= threshold:
            return (f"[ToolGuard removed untrusted content: possible prompt injection "
                    f"({', '.join(det.rules) or 'classifier'})]")
        return value
    if isinstance(value, dict):
        return {k: neutralize(v, detections, threshold, f"{path}.{k}") for k, v in value.items()}
    if isinstance(value, list):
        return [neutralize(v, detections, threshold, f"{path}[{i}]") for i, v in enumerate(value)]
    return value
