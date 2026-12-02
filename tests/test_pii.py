from __future__ import annotations

from toolguard.safety.pii import hash_value, mask_value, redact, redact_for_log, redact_text


def test_card_requires_luhn() -> None:
    text, n = redact_text("valid 4111 1111 1111 1111, invalid 4111 1111 1111 1112", ["card"])
    assert text == "valid [CARD], invalid 4111 1111 1111 1112" and n == 1


def test_indian_and_us_identifiers() -> None:
    text, n = redact_text("Aadhaar 2345 6789 0123 PAN ABCDE1234F SSN 123-45-6789",
                          ["aadhaar", "pan", "ssn"])
    assert text == "Aadhaar [AADHAAR] PAN [PAN] SSN [SSN]" and n == 3


def test_email_and_phone() -> None:
    text, _ = redact_text("mail asha.rao@example.com or call +91 98450 12345", ["email", "phone"])
    assert "[EMAIL]" in text and "[PHONE]" in text and "98450" not in text


def test_field_rules_mask_drop_hash() -> None:
    value = {"phone": "+91 98450 12345", "email": "asha@example.com", "ssn": "123-45-6789",
             "nested": [{"phone": "+1 415 555 0136"}], "tags": {"phone": "x"}}
    out, n = redact(value, {"phone": "mask", "email": "mask", "ssn": "drop"}, [])
    assert out["phone"] == "***2345" and out["email"] == "a***@example.com"
    assert "ssn" not in out and out["nested"][0]["phone"] == "***0136"
    assert out["tags"] == {"phone": "***"}
    assert n == 5
    assert mask_value("abc") == "***"
    assert hash_value("x").startswith("sha256:") and hash_value("x") == hash_value("x")


def test_redact_for_log_hides_secrets_and_truncates() -> None:
    out = redact_for_log({"password": "hunter2", "api_key": "k", "Authorization": "Bearer x",
                          "note": "card 4111111111111111 " + "a" * 600, "n": 1})
    assert out["password"] == out["api_key"] == out["Authorization"] == "[SECRET]"
    assert "[CARD]" in out["note"] and "more chars]" in out["note"] and out["n"] == 1
