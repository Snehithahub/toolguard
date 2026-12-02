"""Generate tool-registry entries from an OpenAPI 3.x document.

The output is a starting point to review, not something to deploy blindly: scopes are derived
from tags, side effects from HTTP methods, and argument policies must be added by hand.
"""

from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any

import httpx
import yaml

_METHODS = ("get", "post", "put", "patch", "delete")
_DROP_KEYS = {"title", "example", "examples", "xml", "externalDocs", "deprecated", "readOnly",
              "writeOnly", "discriminator"}


def load_document(source: str) -> dict[str, Any]:
    if source.startswith(("http://", "https://")):
        resp = httpx.get(source, timeout=10.0)
        resp.raise_for_status()
        text = resp.text
    else:
        text = Path(source).read_text()
    doc = json.loads(text) if text.lstrip().startswith("{") else yaml.safe_load(text)
    if not isinstance(doc, dict) or not str(doc.get("openapi", "")).startswith("3."):
        raise ValueError("only OpenAPI 3.x documents are supported")
    return doc


def _snake(name: str) -> str:
    name = re.sub(r"[^0-9a-zA-Z]+", "_", name)
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower().strip("_")
    return name[:64] if name and name[0].isalpha() else f"op_{name}"[:64]


def _resolve(node: Any, doc: dict[str, Any], depth: int = 0) -> Any:
    """Inline local $refs and convert OpenAPI 3.0 ``nullable`` to JSON Schema."""
    if depth > 20:
        return {}
    if isinstance(node, list):
        return [_resolve(n, doc, depth + 1) for n in node]
    if not isinstance(node, dict):
        return node
    if "$ref" in node:
        ref = node["$ref"]
        if not ref.startswith("#/"):
            raise ValueError(f"external $ref not supported: {ref}")
        target: Any = doc
        for part in ref[2:].split("/"):
            target = target[part]
        return _resolve(copy.deepcopy(target), doc, depth + 1)
    out = {k: _resolve(v, doc, depth + 1) for k, v in node.items() if k not in _DROP_KEYS}
    if out.pop("nullable", False) and isinstance(out.get("type"), str):
        out["type"] = [out["type"], "null"]
    return out


def _operation_to_tool(path: str, method: str, op: dict[str, Any], doc: dict[str, Any],
                       upstream: str) -> dict[str, Any] | None:
    props: dict[str, Any] = {}
    required: list[str] = []
    query: list[str] = []
    for param in op.get("parameters", []):
        param = _resolve(param, doc)
        where, name = param.get("in"), param.get("name")
        if where not in ("path", "query") or not name:
            continue
        schema = param.get("schema", {"type": "string"})
        if param.get("description"):
            schema = {**schema, "description": param["description"]}
        props[name] = schema
        if where == "path" or param.get("required"):
            required.append(name)
        if where == "query":
            query.append(name)

    body = (op.get("requestBody") or {}).get("content", {}).get("application/json")
    if body:
        schema = _resolve(body.get("schema", {}), doc)
        if schema.get("type") != "object" or not schema.get("properties"):
            return None  # non-object bodies cannot be flattened into tool arguments
        props.update(schema["properties"])
        required += [r for r in schema.get("required", []) if r not in required]

    output_schema = None
    for status in ("200", "201"):
        content = (op.get("responses", {}).get(status) or {}).get("content", {})
        if "application/json" in content:
            candidate = _resolve(content["application/json"].get("schema", {}), doc)
            # Free-form objects (no declared properties) carry no contract worth enforcing;
            # the operator should write an output schema by hand for those.
            if candidate.get("type") == "object" and candidate.get("properties"):
                output_schema = candidate
            break

    side_effect = {"get": "read", "delete": "destructive"}.get(method, "write")
    tag = _snake((op.get("tags") or [upstream])[0])
    scope_suffix = {"read": "read", "write": "write", "destructive": "admin"}[side_effect]
    tool: dict[str, Any] = {
        "name": _snake(op.get("operationId") or f"{method}_{path}"),
        "description": (op.get("description") or op.get("summary")
                        or f"{method.upper()} {path}")[:2000],
        "upstream": upstream,
        "method": method.upper(),
        "path": path,
        "side_effect": side_effect,
        "scopes": [f"{tag}.{scope_suffix}"],
        "input_schema": {"type": "object", "properties": props, "required": required},
    }
    if output_schema is not None:
        tool["output_schema"] = output_schema
    if method not in ("get", "delete") and query:
        tool["query_params"] = query
    return tool


def import_openapi(doc: dict[str, Any], *, upstream: str, base_url: str | None = None,
                   include: list[str] | None = None) -> dict[str, Any]:
    tools = []
    for path, item in doc.get("paths", {}).items():
        for method in _METHODS:
            op = item.get(method)
            if op is None:
                continue
            if include and op.get("operationId") not in include:
                continue
            tool = _operation_to_tool(path, method, op, doc, upstream)
            if tool is not None:
                tools.append(tool)
    servers = doc.get("servers") or [{}]
    url = base_url or servers[0].get("url") or "http://localhost"
    return {"upstreams": {upstream: {"base_url": url}}, "tools": tools}
