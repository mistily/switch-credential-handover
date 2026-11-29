"""In-memory credential lease store; transport authentication belongs to the host."""
from __future__ import annotations

import hashlib
import threading
import time
from typing import Callable

from credential_handover import Handover, HandoverError, parse_handover


class CredentialError(RuntimeError):
    pass


class CredentialProvider:
    """Accepts explicit, authenticated handovers and keeps credentials memory-only.

    `install` must only be called after the platform transport has authenticated
    the trusted SWITCH controller (for example, a restrictive Windows named pipe).
    The boolean is an intentional guard against accidental unauthenticated use;
    it is not itself an authentication mechanism.
    """
    def __init__(self, *, max_lifetime: int = 300,
                 clock: Callable[[], float] = time.time) -> None:
        if not 1 <= max_lifetime <= 3600:
            raise ValueError("max_lifetime must be between 1 and 3600 seconds")
        self.max_lifetime = max_lifetime
        self._clock = clock
        self._lock = threading.RLock()
        self._handover: Handover | None = None
        self._accepted: set[bytes] = set()

    def install(self, raw: bytes, *, authenticated: bool = False) -> Handover:
        if not authenticated:
            raise CredentialError("Authenticated controller required")
        try:
            handover = parse_handover(raw, now=int(self._clock()))
        except (HandoverError, TypeError) as exc:
            raise CredentialError("Invalid or expired credential handover") from None
        if handover.expires_at - int(self._clock()) > self.max_lifetime:
            raise CredentialError("Credential lifetime exceeds configured limit")
        fingerprint = hashlib.sha256(raw).digest()
        with self._lock:
            if fingerprint in self._accepted:
                raise CredentialError("Credential handover replay rejected")
            self._accepted.add(fingerprint)
            # Atomic replacement ensures callers see either the old or new lease.
            self._handover = handover
        return handover

    def current(self) -> Handover:
        with self._lock:
            handover = self._handover
            if handover is None:
                raise CredentialError("No credential handover installed")
            if handover.expires_at <= int(self._clock()):
                self._handover = None
                raise CredentialError("Credential lease expired")
            return handover

    def revoke(self) -> None:
        with self._lock:
            self._handover = None

    def __repr__(self) -> str:
        with self._lock:
            return f"CredentialProvider(installed={self._handover is not None})"
