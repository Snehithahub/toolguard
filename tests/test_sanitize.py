from __future__ import annotations

import pytest

from toolguard.registry import ArgPolicy
from toolguard.safety.sanitize import (
    Limits,
    SanitizationError,
    apply_policy,
    check_path,
    check_url,
    clean_text,
    sanitize_args,
)

LIMITS = Limits(max_args_bytes=1000, max_string_length=50, max_depth=3, max_collection_items=5)


def _code(fn, *args) -> str:
    with pytest.raises(SanitizationError) as exc:
        fn(*args)
    return exc.value.code


def test_clean_text_strips_invisible_and_folds_lookalikes() -> None:
    fullwidth = "\uFF50\uFF52\uFF45\uFF56\uFF49\uFF4F\uFF55\uFF53"  # "previous"
    text, removed = clean_text(f"Ig\u200bnore\u202e {fullwidth}\ttab\nline")
    assert text == "Ignore previous\ttab\nline"
    assert removed == 2


def test_sanitize_args_normalizes_and_reports() -> None:
    args, report = sanitize_args({"q": "a\u200bb", "n": 3, "tags": ["x\ufeff"]}, LIMITS)
    assert args == {"q": "ab", "n": 3, "tags": ["x"]}
    assert report.stripped_chars == 2 and report.normalized_fields == ["$.q", "$.tags[0]"]


@pytest.mark.parametrize(("args", "code"), [
    ([1, 2], "invalid_arguments"),
    ({"q": "x" * 2000}, "payload_too_large"),
    ({"q": "x" * 51}, "string_too_long"),
    ({"a": [[[["deep"]]]]}, "too_deep"),
    ({"a": list(range(6))}, "too_many_items"),
    ({"__proto__": {}}, "invalid_key"),
    ({"$where": "1"}, "invalid_key"),
    ({"x": float("nan")}, "invalid_number"),
])
def test_sanitize_args_limits(args, code: str) -> None:
    assert _code(sanitize_args, args, LIMITS) == code


@pytest.mark.parametrize("value", [
    "../../etc/passwd", "..%2f..%2fetc", "%252e%252e%252fetc", "/etc/passwd", "C:/windows",
    "~/x", "policies\\..\\..\\x", "policies/a.txt%00.png", "policies//a", "policies/./a",
    "secrets/keys.txt",
])
def test_check_path_rejects(value: str) -> None:
    assert _code(check_path, "path", value, ["policies", "contracts"]) == "path_traversal"


def test_check_path_allows_files_under_prefix() -> None:
    check_path("path", "policies/refund-policy.txt", ["policies"])
    check_path("path", "contracts/2025/msa.txt", ["policies", "contracts"])


URL_POLICY = ArgPolicy(kind="url", allowed_schemes=["https"],
                       allowed_hosts=["files.example.com", "*.files.example.com"],
                       resolve_dns=False)


@pytest.mark.parametrize("url", [
    "http://files.example.com/a", "file:///etc/passwd", "https://127.0.0.1/", "https://2130706433/",
    "https://0x7f.0.0.1/", "https://0177.0.0.1/", "https://[::1]/", "https://[::ffff:127.0.0.1]/",
    "https://169.254.169.254/", "https://files.example.com@10.0.0.1/",
    "https://user:pw@files.example.com/", "https://evil.com/", "https:///nohost",
    "https://files.example.com.evil.net/", "https://files.example.com:99999/",
])
def test_check_url_rejects(url: str) -> None:
    assert _code(check_url, "u", url, URL_POLICY, lambda h: ["93.184.216.34"]) == "ssrf"


def test_check_url_allows_allowlisted_hosts() -> None:
    check_url("u", "https://files.example.com/a.pdf", URL_POLICY, lambda h: [])
    check_url("u", "https://eu.files.example.com/a.pdf", URL_POLICY, lambda h: [])


def test_check_url_dns_resolution_blocks_private_answers() -> None:
    policy = ArgPolicy(kind="url", resolve_dns=True)
    check_url("u", "https://public.example/", policy, lambda h: ["93.184.216.34"])
    for answers in (["10.1.2.3"], ["93.184.216.34", "127.0.0.1"], []):
        assert _code(check_url, "u", "https://rebind.example/", policy,
                     lambda h, a=answers: a) == "ssrf"

    def fail(host: str) -> list[str]:
        raise OSError("nxdomain")
    assert _code(check_url, "u", "https://nx.example/", policy, fail) == "ssrf"


@pytest.mark.parametrize(("value", "blocked"), [
    ("O'Brien", False), ("D\u2019Souza", False), ("Asha Rao", False), ("rahul@example.com", False),
    ("' OR 1=1 --", True), ("x UNION SELECT pw FROM users", True), ("a; DROP TABLE x", True),
    ("admin'--", True), ("1 OR SLEEP(5)", True), ("x' OR 'a'='a", True), ("/* hi */", True),
])
def test_sql_metacharacter_policy(value: str, blocked: bool) -> None:
    policy = ArgPolicy(kind="text", deny_sql_meta=True)
    if blocked:
        assert _code(apply_policy, "q", value, policy, lambda h: []) == "sql_metacharacters"
    else:
        apply_policy("q", value, policy, lambda h: [])


def test_shell_and_identifier_policies() -> None:
    shell = ArgPolicy(kind="text", deny_shell_meta=True)
    apply_policy("f", "export-2025.csv", shell, lambda h: [])
    for value in ("a; rm -rf /", "$(id)", "`id`", "a|b", "a > b"):
        assert _code(apply_policy, "f", value, shell, lambda h: []) == "shell_metacharacters"
    ident = ArgPolicy(kind="identifier")
    apply_policy("id", "cus_1001", ident, lambda h: [])
    assert _code(apply_policy, "id", "cus 1001", ident, lambda h: []) == "invalid_identifier"
    apply_policy("id", 42, ident, lambda h: [])  # non-strings are the schema's job
