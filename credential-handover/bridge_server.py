"""MCP stdio bridge for a trusted SWITCH credential handover.

The bridge deliberately has no credential-discovery mechanism. A platform
launcher/controller must deliver the handover through an authenticated local
channel and call CredentialProvider.install(..., authenticated=True).
"""
from __future__ import annotations

import json
import sys
from typing import Any, TextIO

from credential_provider import CredentialError, CredentialProvider
from diagnostics import configure_diagnostics, log_event
from switch_client import SwitchClient, SwitchError
from tool_proxy import ToolProxy

MAX_LINE_BYTES = 1024 * 1024
PROTOCOL_VERSION = "2025-03-26"


class BridgeServer:
    def __init__(self, proxy: ToolProxy, *, stdin: TextIO | None = None,
                 stdout: TextIO | None = None) -> None:
        self.proxy = proxy
        self.stdin = stdin or sys.stdin
        self.stdout = stdout or sys.stdout
        self._initialized = False

    @staticmethod
    def _error(request_id: Any, code: int, message: str) -> dict[str, Any]:
        return {"jsonrpc": "2.0", "id": request_id,
                "error": {"code": code, "message": message}}

    def dispatch(self, message: Any) -> dict[str, Any] | None:
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return self._error(message.get("id") if isinstance(message, dict) else None,
                                -32600, "Invalid Request")
        method = message.get("method")
        request_id = message.get("id")
        is_notification = "id" not in message
        if not isinstance(method, str):
            return None if is_notification else self._error(request_id, -32600, "Invalid Request")
        params = message.get("params", {})
        if not isinstance(params, dict):
            return None if is_notification else self._error(request_id, -32602, "Invalid params")
        try:
            if method == "notifications/initialized":
                self._initialized = True
                self.proxy.initialized()
                return None
            if method == "ping":
                result: Any = {}
            elif method == "initialize":
                self.proxy.initialize()
                self._initialized = True
                result = {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "switch-mcp-bridge", "version": "0.1.0"},
                }
            elif method == "tools/list":
                result = {"tools": self.proxy.list_tools()}
            elif method == "tools/call":
                name, arguments = params.get("name"), params.get("arguments", {})
                if not isinstance(name, str) or not isinstance(arguments, dict):
                    return None if is_notification else self._error(request_id, -32602, "Invalid params")
                result = self.proxy.call_tool(name, arguments)
            else:
                return None if is_notification else self._error(request_id, -32601, "Method not found")
            return None if is_notification else {"jsonrpc": "2.0", "id": request_id, "result": result}
        except (CredentialError, SwitchError) as exc:
            log_event("request_failed", error=type(exc).__name__)
            # Never forward upstream exception text: it can contain credentials or payloads.
            if is_notification:
                return None
            return self._error(request_id, -32603, "SWITCH MCP request failed")
        except Exception as exc:  # Keep unexpected details out of the protocol and logs.
            log_event("internal_error", error=type(exc).__name__)
            if is_notification:
                return None
            return self._error(request_id, -32603, "Internal error")

    def serve_forever(self) -> None:
        while True:
            line = self.stdin.buffer.readline(MAX_LINE_BYTES + 1) if hasattr(self.stdin, "buffer") else self.stdin.readline(MAX_LINE_BYTES + 1)
            if not line:
                return
            if len(line) > MAX_LINE_BYTES:
                log_event("oversized_stdio_message")
                continue
            try:
                if isinstance(line, bytes):
                    line = line.decode("utf-8")
                request = json.loads(line)
            except (UnicodeError, json.JSONDecodeError):
                response = self._error(None, -32700, "Parse error")
            else:
                response = self.dispatch(request)
            if response is not None:
                self.stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
                self.stdout.flush()


def main() -> int:
    configure_diagnostics()
    provider = CredentialProvider()
    client = SwitchClient(provider)
    BridgeServer(ToolProxy(client)).serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
