"""Gunicorn's access and error logs are written in UTC whatever zone the process runs in (#778).

Django sets TZ to TIME_ZONE and calls time.tzset() when settings load, so Gunicorn's own clock
(the access log's %(t)s and the error log's asctime) renders Bucharest time even on a UTC host.
"""

import logging
import os
import re
import time
from datetime import UTC, datetime

from django.test import SimpleTestCase

from apps.common.gunicorn_logging import RedactingLogger


class GunicornLogsInUtcTests(SimpleTestCase):
    def setUp(self) -> None:
        previous = os.environ.get("TZ")

        def restore() -> None:
            if previous is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = previous
            time.tzset()

        self.addCleanup(restore)
        os.environ["TZ"] = "Europe/Bucharest"
        time.tzset()

    def _logger(self) -> RedactingLogger:
        from gunicorn.config import Config  # noqa: PLC0415

        return RedactingLogger(Config())

    def test_access_log_time_is_utc(self) -> None:
        before = datetime.now(UTC).replace(microsecond=0)
        stamp = self._logger().now()
        after = datetime.now(UTC)

        self.assertRegex(stamp, r"^\[\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2} \+0000\]$")
        logged = datetime.strptime(stamp, "[%d/%b/%Y:%H:%M:%S %z]")
        self.assertTrue(before <= logged <= after, (before, logged, after))

    def test_error_log_time_is_utc(self) -> None:
        logger = self._logger()
        handlers = [handler for handler in logger.error_log.handlers if handler.formatter is not None]
        self.assertTrue(handlers)
        record = logging.LogRecord("gunicorn.error", logging.INFO, __file__, 1, "booting", (), None)
        record.created = datetime(2026, 12, 31, 22, 30, 5, tzinfo=UTC).timestamp()

        rendered = handlers[0].formatter.format(record)

        self.assertTrue(re.match(r"^\[2026-12-31 22:30:05 \+0000\] ", rendered), rendered)
