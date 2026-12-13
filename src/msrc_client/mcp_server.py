"""A Model Context Protocol server over stdio, standard library only.

Implements the subset of MCP a tools-only server needs: ``initialize``,
``notifications/initialized``, ``ping``, ``tools/list`` and ``tools/call``, as
newline-delimited JSON-RPC 2.0 on stdin/stdout (the MCP stdio transport). Logging goes
to stderr; stdout carries protocol messages only.

Run it with ``msrc-mcp`` (console script), ``python scripts/msrc-mcp.py``, or
``python -m msrc_client.mcp_server``. See README.md for host registration.
"""
from __future__ import annotations

import argparse
import io
import json
import logging
import sys
import traceback
from typing import Any, Optional, TextIO

from . import __version__
from .tools import MsrcTools, call_tool, mcp_tool_definitions, to_text

log = logging.getLogger("msrc_client.mcp")

PROTOCOL_VERSION = "2025-06-18"
SERVER_INSTRUCTIONS = (
    "Microsoft Security Response Center data. Prefer msrc_find_fix for 'which update fixes X and where do I download "
    "it'; msrc_vulnerability for one CVE; msrc_kb for one KB; msrc_search for lists (recent, exploited, by product); "
    "msrc_verify_url to confirm a download URL. Every value comes from MSRC or the Microsoft Update Catalog; quote "
    "document_id, kb and update_id when reporting."
)


class McpServer:
    def __init__(self, tools: MsrcTools, *, name: str = "msrc", version: str = __version__):
        self.tools = tools
        self.name = name
        self.version = version
        self.initialized = False

    # -- JSON-RPC plumbing ---------------------------------------------------
    def handle(self, message: dict[str, Any]) -> Optional[dict[str, Any]]:
        """Return a response dict, or None for notifications."""
        msg_id = message.get("id")
        method = message.get("method")
        params = message.get("params") or {}
        is_notification = "id" not in message
        try:
            if method == "initialize":
                result = self._initialize(params)
            elif method == "notifications/initialized":
                self.initialized = True
                return None
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": mcp_tool_definitions()}
            elif method == "tools/call":
                result = self._tools_call(params)
            elif method in ("resources/list", "prompts/list"):
                result = {"resources": []} if method == "resources/list" else {"prompts": []}
            elif method and method.startswith("notifications/"):
                return None
            else:
                if is_notification:
                    return None
                return _error(msg_id, -32601, f"method not found: {method}")
        except ValueError as exc:
            if is_notification:
                return None
            return _error(msg_id, -32602, str(exc))
        except Exception as exc:  # defensive: never let one request kill the server
            log.error("unhandled error in %s: %s\n%s", method, exc, traceback.format_exc())
            if is_notification:
                return None
            return _error(msg_id, -32603, f"{type(exc).__name__}: {exc}")
        if is_notification:
            return None
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def _initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        requested = str(params.get("protocolVersion") or PROTOCOL_VERSION)
        return {
            "protocolVersion": requested if requested.startswith("20") else PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": self.name, "version": self.version},
            "instructions": SERVER_INSTRUCTIONS,
        }

    def _tools_call(self, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name") or ""
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            raise ValueError("arguments must be an object")
        try:
            result = call_tool(self.tools, name, arguments)
        except ValueError as exc:
            return {"content": [{"type": "text", "text": str(exc)}], "isError": True}
        except Exception as exc:
            log.warning("tool %s failed: %s", name, exc)
            return {"content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}], "isError": True}
        return {"content": [{"type": "text", "text": to_text(result)}], "structuredContent": result, "isError": False}

    # -- transport --------------------------------------------------------------
    def serve(self, stdin: TextIO, stdout: TextIO) -> None:
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                _write(stdout, _error(None, -32700, "parse error"))
                continue
            if isinstance(message, list):  # batch
                responses = [r for r in (self.handle(m) for m in message if isinstance(m, dict)) if r]
                if responses:
                    _write(stdout, responses)
                continue
            if not isinstance(message, dict):
                _write(stdout, _error(None, -32600, "invalid request"))
                continue
            response = self.handle(message)
            if response is not None:
                _write(stdout, response)


def _error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def _write(stdout: TextIO, obj: Any) -> None:
    stdout.write(json.dumps(obj, ensure_ascii=False, separators=(",", ":"), default=str) + "\n")
    stdout.flush()


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="msrc-mcp", description="MSRC MCP server (stdio, standard library only)")
    p.add_argument("--cache-dir")
    p.add_argument("--no-cache", action="store_true")
    p.add_argument("--timeout", type=float, default=60.0)
    p.add_argument("--retries", type=int, default=4)
    p.add_argument("-v", "--verbose", action="count", default=0)
    a = p.parse_args(argv)
    logging.basicConfig(level=logging.WARNING - 10 * min(a.verbose, 2), stream=sys.stderr,
                        format="%(levelname)s %(name)s: %(message)s")
    # Protocol text must be UTF-8 regardless of console code page; never print to stdout elsewhere.
    stdin = io.TextIOWrapper(sys.stdin.buffer, encoding="utf-8", errors="replace")
    stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace", write_through=True)
    tools = MsrcTools.default(cache_dir=a.cache_dir, no_cache=a.no_cache, timeout=a.timeout, retries=a.retries)
    McpServer(tools).serve(stdin, stdout)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
