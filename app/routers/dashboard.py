"""SOC dashboard — a management-facing visualization of the whole security posture.

Serves an HTML page plus read-only JSON APIs the page polls. For this local
teaching demo the dashboard APIs are open (no token); in production they would sit
behind the same RBAC as the rest of the app. They only expose aggregates and
already-redacted data — never decrypted CUI.
"""
from pathlib import Path

from fastapi import APIRouter, Depends
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from starlette.requests import Request
from sqlmodel import Session, select

from .. import ai_analyst, monitoring
from ..database import get_session
from ..logging_config import app_log, network_log, os_log
from ..models import Control, CUIRecord, Risk
from ..security.availability import limiter
from ..security.integrity import verify_chain

router = APIRouter(tags=["dashboard"])
templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent.parent / "templates"))


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):
    return templates.TemplateResponse(request, "dashboard.html")


@router.get("/dashboard/api/overview")
def overview(session: Session = Depends(get_session)):
    intact, message = verify_chain(session)
    return {
        "health": "ok",
        "encryption": "AES-256-GCM",
        "integrity": {"intact": intact, "message": message},
        "ai_enabled": ai_analyst.is_enabled(),
        "counts": {
            "cui_records": len(session.exec(select(CUIRecord)).all()),
            "controls": len(session.exec(select(Control)).all()),
            "risks": len(session.exec(select(Risk)).all()),
            "alerts": len(monitoring.RECENT_ALERTS),
            "events": len(monitoring.RECENT_LOGS),
        },
    }


@router.get("/dashboard/api/risk")
def risk(session: Session = Depends(get_session)):
    controls = session.exec(select(Control)).all()
    cmap = {c.id: c for c in controls}
    by_cat: dict[str, int] = {}
    by_type: dict[str, int] = {}
    for c in controls:
        by_cat[c.category] = by_cat.get(c.category, 0) + 1
        by_type[c.ctype] = by_type.get(c.ctype, 0) + 1

    register = []
    for r in sorted(session.exec(select(Risk)).all(),
                    key=lambda x: x.inherent_risk, reverse=True):
        ctrl = cmap.get(r.control_id)
        register.append({
            "asset": r.asset, "threat": r.threat, "vulnerability": r.vulnerability,
            "likelihood": r.likelihood, "impact": r.impact,
            "score": r.inherent_risk, "treatment": r.treatment,
            "control": ctrl.name if ctrl else "—",
            "ref": ctrl.nist_ref if ctrl else "",
        })
    return {"register": register, "by_category": by_cat, "by_type": by_type,
            "total": len(controls),
            "implemented": sum(1 for c in controls if c.implemented)}


@router.get("/dashboard/api/logs")
def logs(source: str = "all"):
    return monitoring.recent_logs(source=source, limit=60)


@router.get("/dashboard/api/alerts")
def alerts():
    return monitoring.recent_alerts()


@router.post("/dashboard/api/simulate")
@limiter.limit("20/minute")     # public-demo abuse guard: cap how often anyone can spam it
def simulate(request: Request):
    """Generate representative attack traffic so the feeds & alerts light up live.

    Emits real structured log events through all three sources; the in-process
    detection rules then raise brute-force + signature alerts, exactly as the
    standalone SIEM would. Purely local, self-contained.
    """
    os_log().info("service_health_check", component="dashboard")
    for _ in range(5):
        app_log().warning("login_failed", username="auditor", client="203.0.113.7")
    network_log().warning("ioc_sql_injection", payload="admin' OR '1'='1", client="203.0.113.7")
    app_log().warning("cui_access_denied", actor="mallory", record_id=1, client="203.0.113.7")
    return {"generated": 8, "note": "Attack traffic simulated — watch the alerts panel."}


@router.post("/dashboard/api/triage")
@limiter.limit("6/minute")      # this calls a PAID API — throttle hard on a public URL
def triage(request: Request):
    """Send current alerts to Grok for an analyst summary (optional).

    Guarded because it spends money: rate-limited above, and we cap how many
    alert lines we forward so a burst can't run up a large Grok bill.
    """
    alert_lines = [a["alert"] for a in monitoring.recent_alerts()][:20]
    if not ai_analyst.is_enabled():
        return {"ai_enabled": False, "summary": None,
                "note": "Set GROK_API_KEY to enable AI triage."}
    if not alert_lines:
        return {"ai_enabled": True, "summary": None,
                "note": "No alerts to triage yet — click 'Simulate attack traffic'."}
    return {"ai_enabled": True, "summary": ai_analyst.triage_alerts(alert_lines),
            "alerts_analyzed": len(alert_lines)}
