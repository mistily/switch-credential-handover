"""Prototype: one-shot credential handover over inherited anonymous pipes.

The parent creates two pipes, launches the child with inherited FDs and writes a
single JSON envelope to the child's input. No token is passed in argv or env.
POSIX proof-of-concept; Windows requires an explicit inherited-handle transport.
"""
from __future__ import annotations
import json
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

MAX_MESSAGE_BYTES = 8192
SESSION_RE = re.compile(r"^[A-Za-z0-9_-]{8,128}$")

class HandoverError(ValueError):
    pass

@dataclass(frozen=True, repr=False)
class Handover:
    session_id: str
    endpoint: str
    bearer: str
    expires_at: int

    def __repr__(self) -> str:
        return f"Handover(session_id={self.session_id!r}, endpoint={self.endpoint!r}, bearer=<redacted>, expires_at={self.expires_at})"

    def authorization_header(self) -> dict[str, str]:
        if self.expires_at <= int(time.time()):
            raise HandoverError("Credential expired")
        return {"Authorization": "Bearer " + self.bearer}


def parse_handover(raw: bytes, *, now: int | None = None) -> Handover:
    if len(raw) > MAX_MESSAGE_BYTES:
        raise HandoverError("Oversized handover")
    try:
        obj: Any = json.loads(raw)
    except (ValueError, UnicodeError) as exc:
        raise HandoverError("Invalid JSON") from exc
    if not isinstance(obj, dict) or set(obj) != {"version", "session_id", "endpoint", "bearer", "expires_at"}:
        raise HandoverError("Unexpected handover schema")
    if obj["version"] != 1:
        raise HandoverError("Unsupported version")
    session = obj["session_id"]
    if not isinstance(session, str) or not SESSION_RE.fullmatch(session):
        raise HandoverError("Invalid session ID")
    endpoint = obj["endpoint"]
    if not isinstance(endpoint, str):
        raise HandoverError("Invalid endpoint")
    parsed = urlparse(endpoint)
    if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
        or parsed.username is not None or parsed.password is not None or parsed.fragment
        or parsed.path != "/mcp" or parsed.query or parsed.port is None):
        raise HandoverError("Only local HTTP /mcp endpoints are permitted")
    bearer = obj["bearer"]
    if not isinstance(bearer, str) or not (32 <= len(bearer) <= 512) or not bearer.isascii() or any(c.isspace() for c in bearer):
        raise HandoverError("Invalid bearer credential")
    expiry = obj["expires_at"]
    now = int(time.time()) if now is None else now
    if type(expiry) is not int or expiry <= now or expiry > now + 3600:
        raise HandoverError("Invalid credential expiry")
    return Handover(session, endpoint, bearer, expiry)


def create_handover(session_id: str, endpoint: str, bearer: str, *, ttl: int = 300, now: int | None = None) -> bytes:
    now = int(time.time()) if now is None else now
    if not 1 <= ttl <= 3600:
        raise HandoverError("TTL must be between 1 and 3600 seconds")
    raw = json.dumps({"version": 1, "session_id": session_id, "endpoint": endpoint,
                      "bearer": bearer, "expires_at": now + ttl}, separators=(",", ":")).encode()
    parse_handover(raw, now=now)
    return raw


def new_bearer() -> str:
    return secrets.token_hex(32)
