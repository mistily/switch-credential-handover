import json
import time
import unittest
from credential_handover import HandoverError, create_handover, new_bearer, parse_handover

class HandoverTests(unittest.TestCase):
    def setUp(self):
        self.now = 1700000000
        self.token = new_bearer()
        self.raw = create_handover('session_1234', 'http://127.0.0.1:16800/mcp', self.token, now=self.now)
    def test_round_trip(self):
        obj = parse_handover(self.raw, now=self.now)
        self.assertEqual(obj.bearer, self.token)
    def test_redaction(self):
        self.assertNotIn(self.token, repr(parse_handover(self.raw, now=self.now)))
    def test_reject_remote(self):
        x = json.loads(self.raw); x['endpoint'] = 'https://example.com/mcp'
        with self.assertRaises(HandoverError): parse_handover(json.dumps(x).encode(), now=self.now)
    def test_reject_loopback_trick(self):
        x = json.loads(self.raw); x['endpoint'] = 'http://127.0.0.1.evil.test:16800/mcp'
        with self.assertRaises(HandoverError): parse_handover(json.dumps(x).encode(), now=self.now)
    def test_reject_expired(self):
        with self.assertRaises(HandoverError): parse_handover(self.raw, now=self.now+301)
    def test_reject_extra_keys(self):
        x = json.loads(self.raw); x['debug'] = 'secret'
        with self.assertRaises(HandoverError): parse_handover(json.dumps(x).encode(), now=self.now)
    def test_reject_long(self):
        with self.assertRaises(HandoverError): parse_handover(b' '*8193, now=self.now)
    def test_reject_boolean_expiry(self):
        x = json.loads(self.raw); x['expires_at'] = True
        with self.assertRaises(HandoverError): parse_handover(json.dumps(x).encode(), now=self.now)
    def test_header_only_live(self):
        live = parse_handover(create_handover('session_1234', 'http://localhost:16800/mcp', self.token), now=int(time.time()))
        self.assertEqual(live.authorization_header()['Authorization'], 'Bearer '+self.token)
