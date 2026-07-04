"""In-process monitoring buffers that power the SOC dashboard.

A logging handler captures recent structured log records into a ring buffer and
runs the SAME SIEM detection rules (siem/detection_rules.py) in-process, so the
dashboard shows a live log feed and live alerts without requiring the separate
syslog collector to be running. The standalone collector still exists to
demonstrate real centralized logging (see siem/).
"""
from __future__ import annotations

import json
import logging
from collections import deque

from siem import detection_rules

# Newest events are appended; the dashboard reads these (most-recent-first).
RECENT_LOGS: deque[dict] = deque(maxlen=400)
RECENT_ALERTS: deque[dict] = deque(maxlen=100)


class RingBufferHandler(logging.Handler):
    """Captures each rendered log line into RECENT_LOGS and derives alerts."""

    def emit(self, record: logging.LogRecord) -> None:
        try:
            raw = record.getMessage()
            entry = {"raw": raw, "source": "?", "event": raw[:120],
                     "level": record.levelname.lower(), "ts": ""}
            try:
                data = json.loads(raw)
                entry.update(
                    source=data.get("source", "?"),
                    event=data.get("event", ""),
                    level=data.get("level", entry["level"]),
                    ts=data.get("timestamp", ""),
                )
            except (ValueError, TypeError):
                pass
            RECENT_LOGS.append(entry)

            for alert in detection_rules.evaluate(raw):
                RECENT_ALERTS.append({"alert": alert, "ts": entry["ts"]})
        except Exception:      # noqa: BLE001 — monitoring must never break the app
            pass


def recent_logs(source: str | None = None, limit: int = 60) -> list[dict]:
    items = list(RECENT_LOGS)
    if source and source != "all":
        items = [e for e in items if e["source"] == source]
    return list(reversed(items[-limit:]))


def recent_alerts(limit: int = 40) -> list[dict]:
    return list(reversed(list(RECENT_ALERTS)[-limit:]))


def clear() -> None:
    RECENT_LOGS.clear()
    RECENT_ALERTS.clear()
