"""Access logging with bearer URL values removed before interpolation."""

import time
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast

from gunicorn.glogging import Logger

from apps.common.secret_urls import SecretURLFilter, redact_urls

if TYPE_CHECKING:
    from gunicorn.glogging import _AtomsDict


class RedactingLogger(Logger):
    def setup(self, cfg: Any) -> None:
        super().setup(cfg)
        for logger in (self.error_log, self.access_log):
            for handler in logger.handlers:
                handler.addFilter(SecretURLFilter())
                formatter = handler.formatter
                if formatter is not None:
                    # Django's settings set TZ and call tzset(), so the default converter would
                    # render the error log in TIME_ZONE. Logs are UTC (ADR-0071). %z would still
                    # print the process zone's offset beside a UTC time, so the offset is fixed.
                    formatter.converter = time.gmtime
                    if formatter.datefmt:
                        formatter.datefmt = formatter.datefmt.replace("%z", "+0000")

    def now(self) -> str:
        """The access log's %(t)s in UTC, in Gunicorn's own format (ADR-0071)."""
        return datetime.now(UTC).strftime("[%d/%b/%Y:%H:%M:%S +0000]")

    def atoms(self, resp: Any, req: Any, environ: Any, request_time: Any) -> "_AtomsDict":
        return cast("_AtomsDict", redact_urls(super().atoms(resp, req, environ, request_time)))
