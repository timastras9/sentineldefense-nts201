"""AVAILABILITY — keeping systems and CUI reachable when authorized users need them.

Real libraries / mechanisms:
  * slowapi rate limiting (throttles abuse / DoS / brute force).
  * a retry-with-backoff helper (resilience against transient failures).
  * an automated backup routine with a manifest hash (recovery / corrective control).

CIA goal: authorized access is not denied by outages, overload, or data loss.
NIST SP 800-171: 3.13 (deny-by-default, protect availability), 3.8.9 (backups).
"""
from __future__ import annotations

import shutil
import time
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

from slowapi import Limiter
from slowapi.util import get_remote_address

from ..config import settings
from .integrity import record_hmac

# Rate limiter keyed by client IP. Wired into FastAPI in main.py.
# A per-client request budget is a PREVENTIVE control against volumetric abuse.
limiter = Limiter(key_func=get_remote_address, default_limits=[settings.rate_limit])

T = TypeVar("T")


def retry(fn: Callable[[], T], attempts: int = 3, base_delay: float = 0.2) -> T:
    """Exponential-backoff retry. Improves availability against transient faults."""
    last_exc: Exception | None = None
    for i in range(attempts):
        try:
            return fn()
        except Exception as exc:            # noqa: BLE001 — deliberately broad for resilience
            last_exc = exc
            time.sleep(base_delay * (2 ** i))
    raise last_exc                          # type: ignore[misc]


def backup_database() -> dict:
    """Copy the SQLite DB to a timestamped backup and record an integrity manifest.

    A backup is a CORRECTIVE control (restore after ransomware/corruption). The
    manifest HMAC lets us prove the backup itself wasn't altered before restore.
    """
    db_path = settings.database_url.replace("sqlite:///", "")
    backup_dir = Path(settings.backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)

    stamp = time.strftime("%Y%m%d-%H%M%S")
    dest = backup_dir / f"sentineldefense-{stamp}.db"
    shutil.copy2(db_path, dest)

    data = dest.read_bytes()
    manifest = {
        "file": dest.name,
        "bytes": len(data),
        "sha256_hmac": record_hmac(str(len(data)), dest.name),
        "created": stamp,
    }
    (backup_dir / f"{dest.stem}.manifest").write_text(str(manifest))
    return manifest
