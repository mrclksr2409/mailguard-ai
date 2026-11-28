"""Logging setup: stderr (captured by journald) plus optional file, text or JSON."""

from __future__ import annotations

import json
import logging
import logging.handlers
import sys
import time


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        data = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(record.created)),
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        extra = getattr(record, "fields", None)
        if isinstance(extra, dict):
            data.update(extra)
        if record.exc_info:
            data["exc"] = self.formatException(record.exc_info)
        return json.dumps(data, ensure_ascii=False)


def setup_logging(level: str = "INFO", fmt: str = "text", log_file: str = "",
                  journald: bool = False) -> None:
    root = logging.getLogger()
    root.handlers.clear()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))

    if fmt == "json":
        formatter: logging.Formatter = JsonFormatter()
    elif journald:
        # journald adds its own timestamp
        formatter = logging.Formatter("%(levelname)s %(name)s: %(message)s")
    else:
        formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(formatter)
    root.addHandler(handler)

    if log_file:
        try:
            fh = logging.handlers.WatchedFileHandler(log_file, encoding="utf-8")
            fh.setFormatter(JsonFormatter() if fmt == "json" else
                            logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
            root.addHandler(fh)
        except OSError as exc:
            root.warning("Logdatei %s nicht nutzbar: %s", log_file, exc)

    for noisy in ("imapclient", "httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
