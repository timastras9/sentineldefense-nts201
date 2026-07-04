"""ACCESS CONTROL — authentication, authorization (RBAC), and brute-force lockout.

Supports CONFIDENTIALITY (only cleared users read CUI) and INTEGRITY (only
authorized roles modify data). Real library: PyJWT for signed session tokens.

NIST SP 800-171: 3.1.1 (limit access to authorized users), 3.1.2 (limit to
permitted transactions), 3.5.x (identification & authentication), 3.1.8
(limit unsuccessful logon attempts).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlmodel import Session, select

from ..config import settings
from ..database import get_session
from ..models import User
from .confidentiality import verify_password

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/login")

# Clearance ordering for access decisions (higher index == higher trust).
CLEARANCE_ORDER = {"NONE": 0, "SECRET": 1, "TS": 2}


def create_token(user: User) -> str:
    """Issue a short-lived signed JWT carrying identity, role, and clearance."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user.username,
        "role": user.role,
        "clearance": user.clearance,
        "iat": now,
        "exp": now + timedelta(minutes=settings.jwt_ttl_minutes),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def authenticate(session: Session, username: str, password: str) -> User:
    """Verify credentials with account-lockout enforcement.

    Lockout after N failures is BOTH preventive (stops the brute force) and
    detective (the counter/lock is a signal the SIEM alerts on).
    """
    user = session.exec(select(User).where(User.username == username)).first()
    now = datetime.now(timezone.utc)

    if user and user.locked_until and user.locked_until.replace(tzinfo=timezone.utc) > now:
        raise HTTPException(status.HTTP_423_LOCKED, "Account temporarily locked.")

    if not user or not verify_password(user.password_hash, password):
        if user:                                    # count failures against real accounts
            user.failed_attempts += 1
            if user.failed_attempts >= settings.max_failed_logins:
                user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
            session.add(user)
            session.commit()
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid credentials.")

    # Success — reset the failure counter.
    user.failed_attempts = 0
    user.locked_until = None
    session.add(user)
    session.commit()
    return user


def current_user(token: str = Depends(oauth2_scheme),
                 session: Session = Depends(get_session)) -> User:
    """Decode + validate the JWT and load the user. 401 on any failure."""
    cred_exc = HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token.")
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise cred_exc
    user = session.exec(select(User).where(User.username == payload.get("sub"))).first()
    if not user:
        raise cred_exc
    return user


def require_role(*roles: str):
    """Dependency factory: allow only the listed roles (RBAC preventive control)."""
    def checker(user: User = Depends(current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(status.HTTP_403_FORBIDDEN,
                                f"Requires role in {roles}; you are '{user.role}'.")
        return user
    return checker


def has_clearance(user: User, required: str) -> bool:
    return CLEARANCE_ORDER.get(user.clearance, 0) >= CLEARANCE_ORDER.get(required, 99)
