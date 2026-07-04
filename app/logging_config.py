"""LOGGING & MONITORING — the three log sources, structured, and shipped to the SIEM.

The assignment asks us to explain operating-system, network, and application logs.
We model all three as named structured loggers so the demo can show what each
captures and why it matters:

  * os_log      — host/OS events: service start/stop, backups, config changes.
  * network_log — connection-level events: client IP, method, path, status, latency.
  * app_log     — application/security events: logins, CUI access, RBAC denials.

Real libraries: structlog (structured JSON) + stdlib logging.handlers.SysLogHandler
to forward every event to the centralized SIEM collector over syslog/UDP.

NIST SP 800-171: 3.3.1 (create audit logs), 3.3.2 (trace actions to users),
3.3.5/3.3.6 (correlate & review), 3.14.6 (monitor systems).
"""
from __future__ import annotations

import logging
import logging.handlers

import structlog

from .config import settings

_configured = False


def configure_logging() -> None:
    """Set up structlog → stdlib → console + syslog. Idempotent."""
    global _configured
    if _configured:
        return

    # Root stdlib logger: console output plus a syslog forwarder to the SIEM.
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.handlers.clear()

    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter("%(message)s"))
    root.addHandler(console)

    # In-process capture for the live SOC dashboard (log feed + derived alerts).
    from .monitoring import RingBufferHandler
    root.addHandler(RingBufferHandler())

    # Centralized logging: every record is also sent to the SIEM via syslog/UDP.
    # If the collector isn't up yet, the app must not crash (availability), so we
    # attach the handler defensively.
    try:
        syslog = logging.handlers.SysLogHandler(
            address=(settings.syslog_host, settings.syslog_port)
        )
        syslog.setFormatter(logging.Formatter("sentineldefense: %(message)s"))
        root.addHandler(syslog)
    except OSError:
        pass

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.INFO),
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )
    _configured = True


# Three distinct sources, each tagged so the SIEM can route/correlate by `source`.
def os_log():
    return structlog.get_logger("os").bind(source="os")


def network_log():
    return structlog.get_logger("network").bind(source="network")


def app_log():
    return structlog.get_logger("application").bind(source="application")
