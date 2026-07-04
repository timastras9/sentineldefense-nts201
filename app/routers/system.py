"""System / operations endpoints: health, integrity verification, backup, AI triage.

These back the AVAILABILITY (health, backup) and INTEGRITY (chain verify) goals,
and expose the Grok-assisted SIEM triage as an on-demand management tool.
"""
from fastapi import APIRouter, Depends
from sqlmodel import Session

from .. import ai_analyst
from ..database import get_session
from ..logging_config import os_log
from ..models import User
from ..security import auth
from ..security.availability import backup_database
from ..security.integrity import verify_chain

router = APIRouter(prefix="/system", tags=["system"])


@router.get("/health")
def health():
    """Liveness probe (availability). Load balancers / k8s hit this."""
    return {"status": "ok", "service": "sentineldefense", "mascot": "Max the cat 🐾"}


@router.get("/audit/verify")
def verify_audit(user: User = Depends(auth.require_role("admin", "auditor")),
                 session: Session = Depends(get_session)):
    """Recompute the hash chain to prove the audit log is untampered (integrity)."""
    ok, message = verify_chain(session)
    return {"intact": ok, "message": message}


@router.post("/backup")
def run_backup(user: User = Depends(auth.require_role("admin")),
               session: Session = Depends(get_session)):
    """Trigger an on-demand backup with an integrity manifest (corrective control)."""
    manifest = backup_database()
    os_log().info("backup_created", actor=user.username, **manifest)
    return {"backup": manifest}


@router.post("/siem/triage")
def siem_triage(alerts: list[str],
                user: User = Depends(auth.require_role("admin", "auditor"))):
    """AI-assisted triage of SIEM alerts via Grok.

    Returns the analyst summary, or a clear 'disabled' note if no GROK_API_KEY is
    set — the endpoint never fails just because the optional AI layer is off.
    """
    if not ai_analyst.is_enabled():
        return {"ai_enabled": False,
                "note": "Set GROK_API_KEY to enable AI triage.", "summary": None}
    summary = ai_analyst.triage_alerts(alerts)
    return {"ai_enabled": True, "model": "grok", "summary": summary,
            "alerts_analyzed": len(alerts)}
