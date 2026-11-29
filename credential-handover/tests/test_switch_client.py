import json
import unittest
from unittest.mock import patch

from credential_handover import create_handover, new_bearer
from credential_provider import CredentialError, CredentialProvider
from switch_client import SwitchClient, SwitchError


class FakeResponse:
    status = 200
    def __init__(self, body, headers=None): self.body, self.headers = body, headers or {"Content-Type": "application/json"}
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def read(self): return self.body


class CredentialProviderTests(unittest.TestCase):
    def setUp(self):
        self.now = 1700000000
        self.token = new_bearer()
        self.raw = create_handover("session_1234", "http://127.0.0.1:16800/mcp", self.token, now=self.now)
        self.provider = CredentialProvider(clock=lambda: self.now)

    def test_requires_trusted_transport_and_redacts_repr(self):
        with self.assertRaises(CredentialError): self.provider.install(self.raw)
        self.provider.install(self.raw, authenticated=True)
        self.assertNotIn(self.token, repr(self.provider))

    def test_replay_rejected_and_rotation_supported(self):
        self.provider.install(self.raw, authenticated=True)
        with self.assertRaises(CredentialError): self.provider.install(self.raw, authenticated=True)
        replacement = create_handover("session_1234", "http://127.0.0.1:16800/mcp", new_bearer(), now=self.now)
        self.provider.install(replacement, authenticated=True)

    def test_short_lifetime_enforced(self):
        long = create_handover("session_1234", "http://127.0.0.1:16800/mcp", self.token, ttl=600, now=self.now)
        with self.assertRaises(CredentialError): self.provider.install(long, authenticated=True)

    def test_expired_lease_cleared(self):
        self.provider.install(self.raw, authenticated=True)
        self.now += 301
        with self.assertRaises(CredentialError): self.provider.current()


class SwitchClientTests(unittest.TestCase):
    def setUp(self):
        self.now = 1700000000
        self.provider = CredentialProvider(clock=lambda: self.now)
        raw = create_handover("session_1234", "http://127.0.0.1:16800/mcp", new_bearer(), now=self.now)
        self.provider.install(raw, authenticated=True)
        self.requests = []

    def opener(self, request, timeout):
        self.requests.append((request, timeout))
        payload = json.loads(request.data)
        if payload["method"] == "initialize":
            result = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}, "serverInfo": {"name": "test", "version": "1"}}
        elif payload["method"] == "tools/list": result = {"tools": [{"name": "x"}]}
        elif payload["method"] == "tools/call": result = {"content": [{"type": "text", "text": "ok"}]}
        else: return FakeResponse(b"", {"Content-Type": "application/json"})
        body = json.dumps({"jsonrpc": "2.0", "id": payload.get("id"), "result": result}).encode()
        return FakeResponse(body)

    def test_initialize_list_call_and_authorization_header(self):
        client = SwitchClient(self.provider, opener=self.opener)
        client.initialize()
        self.assertEqual(client.list_tools()[0]["name"], "x")
        self.assertEqual(client.call_tool("x", {})["content"][0]["text"], "ok")
        self.assertTrue(self.requests[0][0].get_header("Authorization").startswith("Bearer "))
        self.assertEqual(self.requests[1][0].get_header("Mcp-protocol-version"), "2025-03-26")

    def test_sse_response(self):
        body = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n\n"
        decoded = SwitchClient._decode_response(body, "text/event-stream")
        self.assertEqual(decoded["id"], 7)

    def test_missing_credential_fails_closed(self):
        with self.assertRaises(CredentialError): SwitchClient(CredentialProvider()).list_tools()

    def test_transport_timeout_is_sanitized(self):
        def fail(*args, **kwargs): raise TimeoutError("token=secret")
        with patch("switch_client.log_event"):
            client = SwitchClient(self.provider, opener=fail)
            with self.assertRaisesRegex(SwitchError, "unavailable") as caught: client.initialize()
        self.assertNotIn("secret", str(caught.exception))
