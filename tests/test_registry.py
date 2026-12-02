from __future__ import annotations

import copy
from typing import Any

import pytest

from toolguard.registry import (
    IDEMPOTENCY_ARG,
    Registry,
    RegistryError,
    SideEffect,
    load_registry,
    make_strict,
)


def _base() -> dict[str, Any]:
    return {
        "upstreams": {"crm": {"base_url": "http://crm"}},
        "tools": [{
            "name": "get_thing", "description": "Fetch a thing", "upstream": "crm",
            "method": "get", "path": "/things/{thing_id}", "side_effect": "read",
            "scopes": ["things.read"],
            "input_schema": {"type": "object", "properties": {"thing_id": {"type": "string"}},
                             "required": ["thing_id"]},
        }],
    }


def test_real_registry_loads(registry: Registry) -> None:
    names = [t.name for t in registry.tools]
    assert len(names) == 11 and "delete_customer" in names
    assert "crm.admin" in registry.all_scopes
    delete = registry.get("delete_customer")
    assert delete is not None and delete.approval_required and not delete.retryable


def test_every_object_schema_is_made_strict(registry: Registry) -> None:
    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("type") == "object":
                assert node.get("additionalProperties") is False
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
    for tool in registry.tools:
        walk(tool.input_schema)
        walk(tool.output_schema)


def test_make_strict_rejects_open_objects_and_keeps_typed_maps() -> None:
    with pytest.raises(RegistryError, match="additionalProperties: true"):
        make_strict({"type": "object", "additionalProperties": True})
    typed_map = make_strict({"type": "object", "additionalProperties": {"type": "object"}})
    assert typed_map["additionalProperties"] == {"type": "object", "additionalProperties": False}


def test_method_is_uppercased_and_lookup_works() -> None:
    reg = load_registry(_base())
    tool = reg.get("get_thing")
    assert tool is not None and tool.method == "GET" and tool.side_effect is SideEffect.READ
    assert reg.get("nope") is None


@pytest.mark.parametrize(("mutate", "message"), [
    (lambda r: r["tools"][0].update(upstream="billing"), "unknown upstream"),
    (lambda r: r["tools"].append(copy.deepcopy(r["tools"][0])), "duplicate tool name"),
    (lambda r: r["tools"][0]["input_schema"].update(required=[]), "path variable"),
    (lambda r: r["tools"][0]["input_schema"]["properties"].update(
        {IDEMPOTENCY_ARG: {"type": "string"}}), "reserved"),
    (lambda r: r["tools"][0].update(input_schema={"type": "string"}), "type 'object'"),
    (lambda r: r["tools"][0]["input_schema"]["properties"].update(
        {"bad": {"type": "strng"}}), "invalid JSON Schema"),
    (lambda r: r["tools"][0].update(arg_policies={"ghost": {"kind": "text"}}), "not an input"),
    (lambda r: r["tools"][0].update(name="Bad-Name"), "name"),
    (lambda r: r["tools"][0].update(unexpected=True), "unexpected"),
])
def test_invalid_registries_fail_at_load(mutate, message: str) -> None:
    raw = _base()
    mutate(raw)
    with pytest.raises(RegistryError, match=message):
        load_registry(raw)


def test_env_interpolation(monkeypatch: pytest.MonkeyPatch) -> None:
    raw = _base()
    raw["upstreams"]["crm"] = {"base_url": "${THING_URL:-http://default}",
                               "headers": {"X-Key": "${THING_KEY}"}}
    monkeypatch.setenv("THING_KEY", "k1")
    reg = load_registry(raw)
    assert reg.upstreams["crm"].base_url == "http://default"
    assert reg.upstreams["crm"].headers == {"X-Key": "k1"}
    monkeypatch.delenv("THING_KEY")
    with pytest.raises(RegistryError, match="THING_KEY is not set"):
        load_registry(raw)


def test_write_tools_expose_a_required_idempotency_key(registry: Registry) -> None:
    refund = registry.get("create_refund")
    assert refund is not None and refund.needs_idempotency_key
    schema = refund.exposed_input_schema()
    assert IDEMPOTENCY_ARG in schema["properties"] and IDEMPOTENCY_ARG in schema["required"]
    assert IDEMPOTENCY_ARG not in refund.input_schema["properties"]  # original untouched
    read = registry.get("get_customer")
    assert read is not None and IDEMPOTENCY_ARG not in read.exposed_input_schema()["properties"]


def test_split_args(registry: Registry) -> None:
    search = registry.get("search_customers")
    attach = registry.get("attach_file_from_url")
    assert search is not None and attach is not None
    assert search.split_args({"query": "a", "limit": 5}) == ({}, {"query": "a", "limit": 5}, None)
    path, query, body = attach.split_args({"ticket_id": "tkt_9001", "source_url": "u",
                                           "filename": "f", IDEMPOTENCY_ARG: "k" * 16})
    assert path == {"ticket_id": "tkt_9001"} and query == {}
    assert body == {"source_url": "u", "filename": "f"}
