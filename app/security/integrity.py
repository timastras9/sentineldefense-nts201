"""INTEGRITY — detecting and preventing unauthorized data modification.

Real libraries used:
  * hashlib (SHA-256) for a tamper-evident, hash-chained audit log.
  * hmac for keyed record checksums (an attacker can't forge these without the key).

CIA goal: guarantee that CUI records and audit trails have not been altered.
NIST SP 800-171: 3.3 (Audit & Accountability — protected audit records),
3.14.1 (identify & correct flaws), 3.8.9 (protect backups).
"""
from __future__ import annotations

import hashlib
import hmac
import json

from sqlmodel import Session, select

from ..config import settings
from ..models import AuditLog, utcnow


# --- HMAC record checksum ---
def record_hmac(*parts: str) -> str:
    """Keyed SHA-256 over the concatenated sensitive fields of a record."""
    msg = "\x1f".join(parts).encode()            # unit-separator delimiter
    return hmac.new(settings.hmac_key_bytes(), msg, hashlib.sha256).hexdigest()


def verify_record(checksum: str, *parts: str) -> bool:
    """Constant-time comparison — avoids timing side channels."""
    return hmac.compare_digest(checksum, record_hmac(*parts))


# --- Hash-chained audit log (tamper-EVIDENT) ---
def _canonical(entry: AuditLog) -> str:
    """Deterministic serialization of the fields the hash commits to.

    The timestamp is normalized to a naive-UTC ISO string so the hash is stable
    across a database round-trip (SQLite stores datetimes without tzinfo). Without
    this, every reloaded row would falsely appear tampered.
    """
    return json.dumps(
        {
            "ts": entry.ts.replace(tzinfo=None).isoformat(),
            "actor": entry.actor,
            "action": entry.action,
            "target": entry.target,
            "outcome": entry.outcome,
            "details": entry.details,
            "prev_hash": entry.prev_hash,
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def _hash_entry(entry: AuditLog) -> str:
    return hashlib.sha256(_canonical(entry).encode()).hexdigest()


def append_audit(session: Session, actor: str, action: str,
                 target: str = "", outcome: str = "success", details: str = "") -> AuditLog:
    """Append an immutable, chained audit entry. Each links to the previous by hash."""
    last = session.exec(select(AuditLog).order_by(AuditLog.id.desc())).first()
    entry = AuditLog(
        ts=utcnow(), actor=actor, action=action, target=target,
        outcome=outcome, details=details,
        prev_hash=last.entry_hash if last else "GENESIS",
    )
    entry.entry_hash = _hash_entry(entry)
    session.add(entry)
    session.commit()
    session.refresh(entry)
    return entry


def verify_chain(session: Session) -> tuple[bool, str]:
    """Recompute the whole chain. Returns (ok, message). Detects any tampering."""
    rows = session.exec(select(AuditLog).order_by(AuditLog.id)).all()
    prev = "GENESIS"
    for row in rows:
        if row.prev_hash != prev:
            return False, f"Broken link at audit id={row.id}: prev_hash mismatch."
        if _hash_entry(row) != row.entry_hash:
            return False, f"Tampered content at audit id={row.id}: hash mismatch."
        prev = row.entry_hash
    return True, f"Audit chain intact across {len(rows)} entries."
