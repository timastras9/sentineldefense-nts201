"""Educational attack-demo endpoints — DEFENSIVE TEACHING USE ONLY.

================================ ACCEPTABLE USE ===============================
These routes exist to teach the NTS201 class how common web attacks work and,
more importantly, how the HARDENED implementation stops them. They:
  * are DISABLED by default (set SD_ENABLE_ATTACK_DEMOS=true to enable);
  * operate ONLY against SentinelDefense's own local demo database;
  * never touch, scan, or attack any external or third-party system.
This is authorized security education / defensive demonstration.
==============================================================================
"""
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlmodel import Session

from ..config import settings
from ..database import get_session
from ..logging_config import network_log
from ..security import attacks
from ..security.integrity import append_audit

router = APIRouter(prefix="/demo/attacks", tags=["attack-demos (education)"])


def _require_demo_enabled():
    if not settings.enable_attack_demos:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Attack demos are disabled. Set SD_ENABLE_ATTACK_DEMOS=true to enable "
            "them for an authorized classroom demonstration.",
        )


class Payload(BaseModel):
    value: str


@router.post("/sql-injection")
def sql_injection_demo(body: Payload, mode: str = "safe",
                       session: Session = Depends(get_session)):
    """Compare vulnerable vs. hardened SQL lookup. `mode=vulnerable|safe`.

    Emits the SQL-injection IOC to the SIEM either way so students see detection
    fire independently of prevention.
    """
    _require_demo_enabled()
    ioc = attacks.is_sqli(body.value)
    if ioc:
        network_log().warning("ioc_sql_injection", payload=body.value)
        append_audit(session, actor="anonymous", action="ATTACK_SQLI",
                     outcome="detected", details=body.value[:120])

    if mode == "vulnerable":
        rows = attacks.lookup_vulnerable(session, body.value)
        note = "UNSAFE string-formatted query — injection succeeds."
    else:
        rows = attacks.lookup_safe(session, body.value)
        note = "SAFE parameterized query — input treated as data, injection blocked."
    return {"mode": mode, "ioc_detected": ioc, "explanation": note,
            "rows_returned": [list(r) for r in rows]}


@router.post("/xss")
def xss_demo(body: Payload, mode: str = "safe",
             session: Session = Depends(get_session)):
    """Compare vulnerable vs. hardened HTML rendering. `mode=vulnerable|safe`."""
    _require_demo_enabled()
    ioc = attacks.is_xss(body.value)
    if ioc:
        network_log().warning("ioc_xss", payload=body.value)
        append_audit(session, actor="anonymous", action="ATTACK_XSS",
                     outcome="detected", details=body.value[:120])
    rendered = (attacks.render_vulnerable(body.value) if mode == "vulnerable"
                else attacks.render_safe(body.value))
    note = ("UNSAFE — raw reflection, script executes." if mode == "vulnerable"
            else "SAFE — output-encoded, markup neutralized.")
    return {"mode": mode, "ioc_detected": ioc, "explanation": note, "rendered_html": rendered}
