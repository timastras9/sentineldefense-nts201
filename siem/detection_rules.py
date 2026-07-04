"""SIEM detection rules — correlate log events into ALERTS.

A SIEM's value is turning raw, high-volume logs from many sources into a small
number of actionable alerts. These rules are intentionally simple and readable so
the class can see the logic: pattern matches (signature) and thresholds over a
time window (correlation). Each returns an alert string or None.

NIST SP 800-171: 3.3.5 (correlate audit records), 3.14.6/3.14.7 (monitor & identify).
"""
from __future__ import annotations

import re
from collections import defaultdict, deque
from time import time

# --- Signature rules (match a single event) ---
_SIGNATURES = [
    (re.compile(r"ioc_sql_injection", re.I), "SQL injection payload observed"),
    (re.compile(r"ioc_xss", re.I),           "Cross-site scripting payload observed"),
    (re.compile(r"cui_access_denied", re.I), "Unauthorized CUI access attempt (clearance)"),
    (re.compile(r"INTEGRITY_FAILURE", re.I), "CUI integrity check FAILED (possible tampering)"),
]

# --- Threshold/correlation state: failed logins per user in a rolling window ---
_FAILED_WINDOW_SEC = 60
_FAILED_THRESHOLD = 5
_failed_logins: dict[str, deque[float]] = defaultdict(deque)


def evaluate(raw: str) -> list[str]:
    """Run all rules against one raw syslog line. Returns a list of alert strings."""
    alerts: list[str] = []

    for pattern, label in _SIGNATURES:
        if pattern.search(raw):
            alerts.append(f"[SIGNATURE] {label} :: {raw.strip()[-160:]}")

    # Brute-force correlation: count 'login_failed' events per username.
    if "login_failed" in raw:
        user = _extract(raw, "username")
        now = time()
        window = _failed_logins[user]
        window.append(now)
        while window and now - window[0] > _FAILED_WINDOW_SEC:
            window.popleft()
        if len(window) >= _FAILED_THRESHOLD:
            alerts.append(
                f"[CORRELATION] Brute-force suspected: {len(window)} failed logins "
                f"for '{user}' within {_FAILED_WINDOW_SEC}s"
            )
    return alerts


def _extract(raw: str, key: str) -> str:
    """Pull a value out of a structlog JSON-ish line without full parsing."""
    m = re.search(rf'"{key}"\s*:\s*"([^"]*)"', raw)
    return m.group(1) if m else "unknown"
