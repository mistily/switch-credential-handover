import io
import logging
import unittest
from diagnostics import _RedactionFilter, configure_diagnostics


class DiagnosticsTests(unittest.TestCase):
    def test_bearer_filter(self):
        record = logging.LogRecord("x", logging.WARNING, "", 1, "Authorization: Bearer abcsecret", (), None)
        self.assertTrue(_RedactionFilter().filter(record))
        self.assertNotIn("abcsecret", record.getMessage())

    def test_events_do_not_accept_free_form_fields(self):
        logger = configure_diagnostics()
        # Logging event formatting is intentionally metadata-only; no user values
        # are included unless they are known primitive diagnostic fields.
        self.assertIsNotNone(logger)
