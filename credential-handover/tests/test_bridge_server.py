import io
import json
import unittest
from unittest.mock import patch

from bridge_server import BridgeServer


class Proxy:
    def initialize(self): pass
    def initialized(self): pass
    def list_tools(self): return [{"name": "hello", "inputSchema": {"type": "object"}}]
    def call_tool(self, name, arguments): return {"content": [{"type": "text", "text": "ok"}]}


class BridgeProtocolTests(unittest.TestCase):
    def test_initialize_and_tool_call(self):
        server = BridgeServer(Proxy())
        init = server.dispatch({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        self.assertEqual(init["result"]["serverInfo"]["name"], "switch-mcp-bridge")
        tools = server.dispatch({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        self.assertEqual(tools["result"]["tools"][0]["name"], "hello")
        result = server.dispatch({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "hello", "arguments": {}}})
        self.assertEqual(result["result"]["content"][0]["text"], "ok")

    def test_notification_has_no_response(self):
        server = BridgeServer(Proxy())
        self.assertIsNone(server.dispatch({"jsonrpc": "2.0", "method": "notifications/initialized"}))

    def test_method_not_found(self):
        response = BridgeServer(Proxy()).dispatch({"jsonrpc": "2.0", "id": 4, "method": "unknown"})
        self.assertEqual(response["error"]["code"], -32601)

    def test_stdio_is_json_lines(self):
        source = io.StringIO('{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
        output = io.StringIO()
        BridgeServer(Proxy(), stdin=source, stdout=output).serve_forever()
        self.assertEqual(json.loads(output.getvalue())["result"], {})

    def test_upstream_exception_is_sanitized(self):
        class Broken(Proxy):
            def list_tools(self): raise RuntimeError("Bearer secret-value")
        with patch("bridge_server.log_event"):
            response = BridgeServer(Broken()).dispatch({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        self.assertNotIn("secret-value", json.dumps(response))
        self.assertEqual(response["error"]["message"], "Internal error")
