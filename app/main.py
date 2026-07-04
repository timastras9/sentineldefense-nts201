"""SentinelDefense FastAPI application — the assembled security demo.

Run:  uvicorn app.main:app --reload
Then browse the interactive docs at http://127.0.0.1:8000/docs
"""
from __future__ import annotations

import time

from fastapi import FastAPI, Request
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from .config import settings
from .database import init_db
from .logging_config import configure_logging, network_log, os_log
from .routers import attacks, auth, dashboard, records, risk, system
from .security.availability import limiter

configure_logging()

app = FastAPI(
    title="SentinelDefense — NTS201 Security Demo",
    description="A DoD/NSA cyber contractor demonstrating the CIA triad, risk "
                "management, attacks & IOCs, logging, and SIEM. Mascot: Max 🐾",
    version="1.0.0",
)

# Availability: attach the rate limiter and its 429 handler.
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


@app.middleware("http")
async def network_logging(request: Request, call_next):
    """NETWORK log source: one structured record per request (IP, path, status, ms)."""
    start = time.perf_counter()
    response = await call_next(request)
    network_log().info(
        "http_request",
        client=request.client.host if request.client else "?",
        method=request.method,
        path=request.url.path,
        status=response.status_code,
        duration_ms=round((time.perf_counter() - start) * 1000, 1),
    )
    return response


@app.on_event("startup")
def on_startup():
    init_db()
    os_log().info("service_start", service="sentineldefense",
                  attack_demos=settings.enable_attack_demos)


app.include_router(auth.router)
app.include_router(records.router)
app.include_router(risk.router)
app.include_router(system.router)
app.include_router(attacks.router)
app.include_router(dashboard.router)


@app.get("/", tags=["root"])
def root():
    return {
        "service": "SentinelDefense LLC",
        "purpose": "NTS201 Chapter 1 information-security demonstration",
        "dashboard": "/dashboard",
        "docs": "/docs",
        "mascot": "Max the office cat 🐾 (badge #009)",
    }
