"""Minimal synchronous MCP Streamable HTTP client for SWITCH."""
from __future__ import annotations

import json
import itertools
import urllib.error
import urllib.request
from typing import Any

from credential_provider import CredentialError, CredentialProvider
from diagnostics import log_event

DEFAULT_TIMEOUT = 15.0


class SwitchError(RuntimeError):
    """Safe-to-handle upstream protocol/transport failure (message has no payload)."""


class SwitchClient:
    def __init__(self, credentials: CredentialProvider, *, timeout: float = DEFAULT_TIMEOUT,
                 opener: Any = None) -> None:
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.credentials = credentials
        self.timeout = timeout
        self._opener = opener or urllib.request.urlopen
        self._ids = itertools.count(1)
        self._protocol_version: str | None = None
        self._session_id: str | None = None
        self._initialized = False

    @staticmethod
    def _decode_response(body: bytes, content_type: str) -> dict[str, Any]:
        try:
            text = body.decode("utf-8")
        except UnicodeError as exc:
            raise SwitchError("Invalid SWITCH response encoding") from exc
        if "text/event-stream" in content_type.lower():
            candidates = []
            for block in text.replace("\r\n", "\n").split("\n\n"):
                data = "\n".join(line[5:].lstrip() for line in block.split("\n") if line.startswith("data:"))
                if data and data != "[DONE]":
                    candidates.append(data)
            for data in reversed(candidates):
                try:
                    obj = json.loads(data)
                except json.JSONDecodeError:
                    continue
                if isinstance(obj, dict) and ("id" in obj or "error" in obj):
                    return obj
            raise SwitchError("No JSON-RPC response in SWITCH event stream")
        try:
            obj = json.loads(text)
        except json.JSONDecodeError as exc:
            raise SwitchError("Invalid SWITCH JSON response") from exc
        if not isinstance(obj, dict):
            raise SwitchError("Invalid SWITCH JSON-RPC response")
        return obj

    def _post(self, payload: dict[str, Any], *, expect_response: bool = True) -> dict[str, Any] | None:
        handover = self.credentials.current()
        headers = {
            "Authorization": handover.authorization_header()["Authorization"],
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self._protocol_version:
            headers["MCP-Protocol-Version"] = self._protocol_version
        if self._session_id:
            headers["MCP-Session-Id"] = self._session_id
        request = urllib.request.Request(handover.endpoint, data=json.dumps(payload, separators=(",", ":")).encode("utf-8"), headers=headers, method="POST")
        try:
            response = self._opener(request, timeout=self.timeout)
            with response:
                status = getattr(response, "status", 200)
                response_headers = response.headers
                body = response.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 401 or exc.code == 403:
                log_event("switch_auth_rejected", status=exc.code)
                raise SwitchError("SWITCH authentication rejected") from None
            log_event("switch_http_error", status=exc.code)
            raise SwitchError("SWITCH HTTP request failed") from None
        except (TimeoutError, OSError) as exc:
            log_event("switch_transport_error", error=type(exc).__name__)
            raise SwitchError("SWITCH transport unavailable") from None
        if status < 200 or status >= 300:
            log_event("switch_http_error", status=status)
            raise SwitchError("SWITCH HTTP request failed")
        session_id = response_headers.get("MCP-Session-Id") if response_headers else None
        if session_id:
            self._session_id = session_id
        if not expect_response or not body:
            return None
        response = self._decode_response(body, response_headers.get("Content-Type", "application/json"))
        if response.get("jsonrpc") != "2.0":
            raise SwitchError("Invalid SWITCH JSON-RPC response")
        if "error" in response:
            error = response.get("error")
            code = error.get("code") if isinstance(error, dict) else None
            log_event("switch_jsonrpc_error", code=code if isinstance(code, int) else "unknown")
            raise SwitchError("SWITCH returned a JSON-RPC error")
        return response

    def _request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        request_id = next(self._ids)
        payload: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            payload["params"] = params
        response = self._post(payload)
        if response is None or response.get("id") != request_id or "result" not in response:
            raise SwitchError("Mismatched SWITCH JSON-RPC response")
        return response["result"]

    def initialize(self) -> dict[str, Any]:
        result = self._request("initialize", {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "switch-mcp-bridge", "version": "0.1.0"},
        })
        if not isinstance(result, dict) or not isinstance(result.get("protocolVersion"), str):
            raise SwitchError("Invalid SWITCH initialize response")
        self._protocol_version = result["protocolVersion"]
        self._initialized = True
        self._post({"jsonrpc": "2.0", "method": "notifications/initialized"}, expect_response=False)
        return result

    def initialized(self) -> None:
        # Upstream initialization is performed lazily on the Codex initialize request.
        if self._initialized:
            self._post({"jsonrpc": "2.0", "method": "notifications/initialized"}, expect_response=False)

    def list_tools(self) -> list[dict[str, Any]]:
        if not self._initialized:
            self.initialize()
        result = self._request("tools/list", {})
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            raise SwitchError("Invalid SWITCH tools/list response")
        return [tool for tool in result["tools"] if isinstance(tool, dict)]

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not self._initialized:
            self.initialize()
        result = self._request("tools/call", {"name": name, "arguments": arguments})
        if not isinstance(result, dict):
            raise SwitchError("Invalid SWITCH tools/call response")
        return result
