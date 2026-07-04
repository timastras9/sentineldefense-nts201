"""Authentication endpoints — login issues a signed JWT.

Every attempt is logged (application source) and audited. Failed logins are the
classic Indicator of Compromise the SIEM counts for brute-force detection.
"""
from fastapi import APIRouter, Depends, Request
from fastapi.security import OAuth2PasswordRequestForm
from sqlmodel import Session

from ..database import get_session
from ..logging_config import app_log
from ..security import auth
from ..security.availability import limiter
from ..security.integrity import append_audit

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login")
@limiter.limit("10/minute")   # throttle brute force at the edge (availability + preventive)
def login(request: Request,
          form: OAuth2PasswordRequestForm = Depends(),
          session: Session = Depends(get_session)):
    log = app_log().bind(event="login", username=form.username,
                         client=request.client.host if request.client else "?")
    try:
        user = auth.authenticate(session, form.username, form.password)
    except Exception as exc:
        log.warning("login_failed", reason=str(getattr(exc, "detail", exc)))
        append_audit(session, actor=form.username, action="LOGIN",
                     outcome="denied", details="authentication failure")
        raise
    log.info("login_success", role=user.role, clearance=user.clearance)
    append_audit(session, actor=user.username, action="LOGIN", outcome="success")
    return {"access_token": auth.create_token(user), "token_type": "bearer",
            "role": user.role, "clearance": user.clearance}
