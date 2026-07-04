"""Risk register + control catalog endpoints.

Backs the assignment's risk-management section: threats, vulnerabilities,
likelihood × impact scoring, treatment decisions, and a catalog of controls
tagged by CATEGORY (managerial/operational/technical/physical) and TYPE
(preventive/deterrent/detective/corrective), each cited to NIST SP 800-171.
"""
from fastapi import APIRouter, Depends
from sqlmodel import Session, select

from ..database import get_session
from ..models import Control, Risk, User
from ..security import auth

router = APIRouter(prefix="/risk", tags=["risk"])


@router.get("/controls")
def list_controls(category: str | None = None, ctype: str | None = None,
                  session: Session = Depends(get_session)):
    """Browse the control catalog, optionally filtered by category or type."""
    rows = session.exec(select(Control)).all()
    if category:
        rows = [c for c in rows if c.category == category]
    if ctype:
        rows = [c for c in rows if c.ctype == ctype]
    return [c.model_dump() for c in rows]


@router.get("/register")
def risk_register(session: Session = Depends(get_session)):
    """The scored risk register, highest inherent risk first."""
    risks = session.exec(select(Risk)).all()
    controls = {c.id: c for c in session.exec(select(Control)).all()}
    out = []
    for r in sorted(risks, key=lambda x: x.inherent_risk, reverse=True):
        ctrl = controls.get(r.control_id)
        out.append({
            "asset": r.asset, "threat": r.threat, "vulnerability": r.vulnerability,
            "likelihood": r.likelihood, "impact": r.impact,
            "inherent_risk": r.inherent_risk, "treatment": r.treatment,
            "control": ctrl.name if ctrl else None,
            "control_ref": ctrl.nist_ref if ctrl else None,
        })
    return out


@router.get("/summary")
def coverage_summary(user: User = Depends(auth.require_role("admin", "auditor")),
                     session: Session = Depends(get_session)):
    """Management view: control coverage across both taxonomies."""
    controls = session.exec(select(Control)).all()
    by_cat: dict[str, int] = {}
    by_type: dict[str, int] = {}
    for c in controls:
        by_cat[c.category] = by_cat.get(c.category, 0) + 1
        by_type[c.ctype] = by_type.get(c.ctype, 0) + 1
    implemented = sum(1 for c in controls if c.implemented)
    return {"total_controls": len(controls), "implemented": implemented,
            "by_category": by_cat, "by_type": by_type}
