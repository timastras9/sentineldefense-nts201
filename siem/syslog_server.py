"""Centralized SIEM collector — a UDP syslog server.

This is the "centralized logging" method the assignment asks about. The app ships
every log record here over syslog/UDP (see app/logging_config.py). The collector:
  1. receives events from all sources (OS / network / application),
  2. writes them to a single central store (siem_events.log) — one place to search,
  3. runs detection rules to raise ALERTS,
  4. optionally asks Grok to triage a burst of alerts into an analyst summary.

Run:  python -m siem.syslog_server
Uses only the Python standard library for the server (socketserver) so it runs
anywhere with no extra dependencies.

NIST SP 800-171: 3.3.1 (audit logs), 3.3.5 (correlate), 3.3.8 (protect audit info).
"""
from __future__ import annotations

import functools
import socketserver
import sys
from pathlib import Path

# Flush every print immediately so alerts appear live (important when piped/in Docker).
print = functools.partial(print, flush=True)  # noqa: A001

# Allow `python -m siem.syslog_server` and `python siem/syslog_server.py`.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import settings          # noqa: E402
from app import ai_analyst               # noqa: E402
from siem import detection_rules         # noqa: E402

CENTRAL_LOG = Path(__file__).resolve().parent / "siem_events.log"

# Buffer recent alerts so we can batch them to Grok for triage.
_alert_buffer: list[str] = []
_TRIAGE_BATCH = 3       # summarize once this many alerts accumulate


class SyslogHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data = self.request[0].strip().decode(errors="replace")
        source_ip = self.client_address[0]

        # 1) Centralize: append to the single searchable store.
        with CENTRAL_LOG.open("a") as fh:
            fh.write(f"{source_ip} {data}\n")

        # 2) Detect: run rules, surface alerts.
        for alert in detection_rules.evaluate(data):
            print(f"\033[91m[ALERT]\033[0m {alert}")
            _alert_buffer.append(alert)

        # 3) Triage: when enough alerts pile up, ask Grok for an analyst summary.
        if len(_alert_buffer) >= _TRIAGE_BATCH and ai_analyst.is_enabled():
            batch, _alert_buffer[:] = list(_alert_buffer), []
            summary = ai_analyst.triage_alerts(batch)
            if summary:
                print(f"\033[96m[GROK TRIAGE]\033[0m\n{summary}\n")


def main() -> None:
    CENTRAL_LOG.touch(exist_ok=True)
    host, port = settings.syslog_host, settings.syslog_port
    ai_state = "ENABLED" if ai_analyst.is_enabled() else "disabled (no GROK_API_KEY)"
    print(f"SentinelDefense SIEM collector listening on udp://{host}:{port}")
    print(f"Central store: {CENTRAL_LOG}")
    print(f"Grok AI triage: {ai_state}")
    print("Waiting for events (Ctrl-C to stop)...\n")
    with socketserver.UDPServer((host, port), SyslogHandler) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\nSIEM collector stopped.")


if __name__ == "__main__":
    main()
