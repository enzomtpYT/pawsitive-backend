import json
import logging
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Any

request_id_var: ContextVar[str] = ContextVar("request_id", default="")

_AUDIT_LOGGER_NAME = "pawsitive.audit"


class JsonLogFormatter(logging.Formatter):
    """Single-line structured JSON formatter with request-ID correlation."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        req_id = request_id_var.get()
        if req_id:
            payload["request_id"] = req_id
        extra_fields = getattr(record, "structured", None)
        if isinstance(extra_fields, dict):
            payload.update(extra_fields)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(level: int = logging.INFO) -> None:
    """Configure structured JSON logging for the Pawsitive backend."""
    root_logger = logging.getLogger("pawsitive")
    if not root_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(JsonLogFormatter())
        root_logger.addHandler(handler)
    root_logger.setLevel(level)
    root_logger.propagate = False


def log_security_audit(
    event: str,
    *,
    user_id: str | None = None,
    detail: dict[str, Any] | None = None,
) -> None:
    """Emit a structured security audit event (PAT, OAuth, E2EE reset, account/session actions)."""
    logger = logging.getLogger(_AUDIT_LOGGER_NAME)
    structured: dict[str, Any] = {"audit_event": event}
    if user_id is not None:
        structured["user_id"] = user_id
    if detail:
        structured["detail"] = detail
    logger.info(event, extra={"structured": structured})
