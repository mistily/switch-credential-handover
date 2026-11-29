"""Safe diagnostics for a credential-bearing MCP bridge.

Only event names, status codes, and exception class names are logged. Never log
request/response bodies, authorization headers, handover envelopes, or exception
messages because these can contain credentials or user data.
"""
from __future__ import annotations

import logging
import re
import sys
from typing import Any


class _RedactionFilter(logging.Filter):
    _bearer = re.compile(r"(?i)(authorization\s*[:=]\s*bearer\s+)[^\s,;]+")

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
            record.msg = self._bearer.sub(r"\1<redacted>", rendered)
            record.args = ()
        except Exception:
            record.msg = "diagnostic formatting failed"
            record.args = ()
        return True


def configure_diagnostics(level: int = logging.WARNING) -> logging.Logger:
    logger = logging.getLogger("switch_mcp_bridge")
    logger.setLevel(level)
    logger.propagate = False
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.addFilter(_RedactionFilter())
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logger.addHandler(handler)
    return logger


def log_event(event: str, **fields: Any) -> None:
    logger = logging.getLogger("switch_mcp_bridge")
    # Values are restricted to primitive diagnostic metadata and never rendered
    # if they look like free-form text. Callers should supply only known-safe data.
    safe = []
    for key, value in fields.items():
        if key not in {"status", "error", "code"}:
            continue
        if isinstance(value, (int,)) or (isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,48}", value)):
            safe.append(f"{key}={value}")
    logger.warning("event=%s%s", re.sub(r"[^a-zA-Z0-9_-]", "_", event)[:48],
                   (" " + " ".join(safe)) if safe else "")
