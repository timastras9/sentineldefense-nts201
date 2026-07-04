"""ATTACK DEMONSTRATIONS — vulnerable vs. hardened, side by side.

FOR EDUCATION ONLY. These endpoints exist so management can *see* an attack land
against the naive implementation and get blocked by the hardened one. This maps
to the assignment's "core cyberattack types, indicators (IOCs), and org security
elements" section.

Covered: SQL injection, reflected XSS, brute force (lockout lives in auth.py).
Each helper returns structured results plus the Indicators of Compromise (IOCs)
a SIEM would key on.
"""
from __future__ import annotations

import html
import re

from sqlalchemy import text
from sqlmodel import Session

# --- Signatures a detective control (SIEM) would match on ---
SQLI_PATTERN = re.compile(r"('|--|;|\bOR\b\s+\d+=\d+|\bUNION\b|\bDROP\b)", re.IGNORECASE)
XSS_PATTERN = re.compile(r"(<script|onerror=|onload=|javascript:)", re.IGNORECASE)


def is_sqli(payload: str) -> bool:
    return bool(SQLI_PATTERN.search(payload))


def is_xss(payload: str) -> bool:
    return bool(XSS_PATTERN.search(payload))


# --- SQL INJECTION ---
def lookup_vulnerable(session: Session, username: str) -> list:
    """UNSAFE: string-formatted SQL. `' OR '1'='1` returns every row. Never do this."""
    query = f"SELECT id, username, role FROM user WHERE username = '{username}'"
    return list(session.exec(text(query)))  # type: ignore[call-overload]


def lookup_safe(session: Session, username: str) -> list:
    """SAFE: parameterized query. The driver treats input as data, not code.

    This is the PREVENTIVE technical control (NIST 800-171 3.14 / OWASP A03).
    """
    stmt = text("SELECT id, username, role FROM user WHERE username = :u")
    return list(session.exec(stmt, params={"u": username}))  # type: ignore[call-overload]


# --- REFLECTED XSS ---
def render_vulnerable(comment: str) -> str:
    """UNSAFE: reflects raw user input into HTML; <script> executes in the browser."""
    return f"<div class='comment'>{comment}</div>"


def render_safe(comment: str) -> str:
    """SAFE: output encoding neutralizes markup (preventive control, OWASP A03)."""
    return f"<div class='comment'>{html.escape(comment)}</div>"
