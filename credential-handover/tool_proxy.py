"""Thin validated pass-through for SWITCH MCP tool discovery and invocation."""
from __future__ import annotations

from typing import Any

from switch_client import SwitchClient


class ToolProxy:
    def __init__(self, client: SwitchClient) -> None:
        self.client = client

    def initialize(self) -> None:
        self.client.initialize()

    def initialized(self) -> None:
        self.client.initialized()

    def list_tools(self) -> list[dict[str, Any]]:
        return self.client.list_tools()

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not name or len(name) > 256:
            raise ValueError("Invalid tool name")
        return self.client.call_tool(name, arguments)
