"""Command-line entry point: serve, demo-crm, hash-secret, import-openapi, check-registry."""

from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

import yaml


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="toolguard")
    sub = parser.add_subparsers(dest="cmd", required=True)

    serve = sub.add_parser("serve", help="run the gateway")
    serve.add_argument("--host", default="0.0.0.0")  # noqa: S104 - container default
    serve.add_argument("--port", type=int, default=8301)
    serve.add_argument("--workers", type=int, default=1)

    crm = sub.add_parser("demo-crm", help="run the demo internal CRM API")
    crm.add_argument("--host", default="0.0.0.0")  # noqa: S104 - container default
    crm.add_argument("--port", type=int, default=8302)

    sub.add_parser("hash-secret", help="hash a client secret for config/clients.yaml")

    imp = sub.add_parser("import-openapi", help="generate registry entries from an OpenAPI doc")
    imp.add_argument("source", help="path or URL of an OpenAPI 3.x JSON/YAML document")
    imp.add_argument("--upstream", default="crm", help="upstream name to reference")
    imp.add_argument("--base-url", default=None, help="base URL for the generated upstream")
    imp.add_argument("--include", nargs="*", help="only these operationIds")
    imp.add_argument("-o", "--output", type=Path, help="write YAML here instead of stdout")

    chk = sub.add_parser("check-registry", help="validate a registry file")
    chk.add_argument("path", type=Path)

    args = parser.parse_args(argv)
    if args.cmd in ("serve", "demo-crm"):
        from dotenv import load_dotenv

        # Client secrets, CRM_BASE_URL and DEMO_API_KEY are read from the process environment,
        # so a local .env is loaded here (already-set variables win, as in docker compose).
        load_dotenv(override=False)
    if args.cmd == "serve":
        import uvicorn

        uvicorn.run("toolguard.app:create_app", factory=True, host=args.host, port=args.port,
                    workers=args.workers, log_config=None, access_log=False)
    elif args.cmd == "demo-crm":
        import uvicorn

        uvicorn.run("demo_api.app:app", host=args.host, port=args.port, log_level="warning")
    elif args.cmd == "hash-secret":
        from toolguard.auth.server import hash_secret

        if sys.stdin.isatty():
            secret = getpass.getpass("client secret: ")
        else:
            secret = sys.stdin.read().strip()
        print(hash_secret(secret))
    elif args.cmd == "import-openapi":
        from toolguard.openapi_import import import_openapi, load_document

        doc = load_document(args.source)
        registry = import_openapi(doc, upstream=args.upstream, base_url=args.base_url,
                                  include=args.include)
        text = yaml.safe_dump(registry, sort_keys=False, width=100)
        if args.output:
            args.output.write_text(text)
        else:
            print(text)
    elif args.cmd == "check-registry":
        from toolguard.registry import load_registry

        reg = load_registry(args.path)
        summary = {"tools": [t.name for t in reg.tools], "scopes": reg.all_scopes}
        print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
