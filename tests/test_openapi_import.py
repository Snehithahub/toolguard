from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from demo_api.app import create_demo_app
from toolguard.cli import main
from toolguard.openapi_import import import_openapi, load_document
from toolguard.registry import load_registry


@pytest.fixture
def demo_openapi() -> dict:
    return create_demo_app("k").openapi()


def test_demo_api_openapi_imports_into_a_valid_registry(demo_openapi: dict) -> None:
    raw = import_openapi(demo_openapi, upstream="crm", base_url="http://crm:8302")
    registry = load_registry(raw)
    tools = {t.name: t for t in registry.tools}
    assert {"search_customers", "get_customer", "delete_customer", "create_refund",
            "attach_from_url", "get_document"} <= set(tools)
    assert tools["delete_customer"].side_effect.value == "destructive"
    assert tools["delete_customer"].scopes == ["crm.admin"]
    assert tools["create_refund"].side_effect.value == "write"
    assert tools["create_refund"].scopes == ["refunds.write"]
    refund_props = tools["create_refund"].input_schema["properties"]
    assert {"order_id", "amount", "reason"} <= set(refund_props)
    assert tools["create_refund"].input_schema["additionalProperties"] is False
    search = tools["search_customers"].input_schema["properties"]
    assert search["limit"]["maximum"] == 50
    assert registry.upstreams["crm"].base_url == "http://crm:8302"


def test_include_filter_refs_and_nullable() -> None:
    doc = {
        "openapi": "3.0.3",
        "servers": [{"url": "https://api.internal"}],
        "components": {"schemas": {"Note": {"type": "object", "required": ["text"],
                                            "properties": {"text": {"type": "string",
                                                                    "nullable": True}}}}},
        "paths": {
            "/notes": {"post": {"operationId": "createNote", "tags": ["Notes"],
                                "requestBody": {"content": {"application/json": {
                                    "schema": {"$ref": "#/components/schemas/Note"}}}},
                                "responses": {"201": {"content": {"application/json": {
                                    "schema": {"$ref": "#/components/schemas/Note"}}}}}}},
            "/raw": {"post": {"operationId": "uploadRaw", "requestBody": {"content": {
                "application/json": {"schema": {"type": "array"}}}}}},
        },
    }
    raw = import_openapi(doc, upstream="notes")
    assert [t["name"] for t in raw["tools"]] == ["create_note"]  # array body skipped
    tool = raw["tools"][0]
    assert tool["input_schema"]["properties"]["text"]["type"] == ["string", "null"]
    assert tool["scopes"] == ["notes.write"] and tool["output_schema"]["required"] == ["text"]
    assert raw["upstreams"]["notes"]["base_url"] == "https://api.internal"
    assert import_openapi(doc, upstream="n", include=["nothing"])["tools"] == []
    load_registry(raw)


def test_load_document_rejects_swagger_2(tmp_path: Path) -> None:
    path = tmp_path / "s.json"
    path.write_text(json.dumps({"swagger": "2.0"}))
    with pytest.raises(ValueError, match="OpenAPI 3"):
        load_document(str(path))


def test_cli_import_and_check_registry(tmp_path: Path, demo_openapi: dict,
                                       capsys: pytest.CaptureFixture[str]) -> None:
    spec = tmp_path / "openapi.json"
    spec.write_text(json.dumps(demo_openapi))
    out = tmp_path / "tools.yaml"
    assert main(["import-openapi", str(spec), "--base-url", "http://crm",
                 "--include", "getOrder", "-o", str(out)]) == 0
    assert [t["name"] for t in yaml.safe_load(out.read_text())["tools"]] == ["get_order"]
    assert main(["check-registry", str(out)]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed == {"tools": ["get_order"], "scopes": ["orders.read"]}


def test_cli_hash_secret(monkeypatch: pytest.MonkeyPatch,
                         capsys: pytest.CaptureFixture[str]) -> None:
    import io

    from toolguard.auth.server import verify_secret
    monkeypatch.setattr("sys.stdin", io.StringIO("s3cret\n"))
    assert main(["hash-secret"]) == 0
    assert verify_secret("s3cret", capsys.readouterr().out.strip())
