# SentinelDefense LLC — NTS201 Chapter 1 Security Demo

A small but **real, runnable** application that demonstrates every core
information-security concept from Chapter 1, built for a fictional company:

> **SentinelDefense LLC** — a Cyber/SIGINT contractor for the **DoD & NSA** that
> handles **Controlled Unclassified Information (CUI)**. Compliance target:
> **CMMC 2.0 Level 2 / NIST SP 800-171**. Office mascot: **Max the cat** 🐾 (badge #009).

Every concept is implemented with a real, industry-standard library — not slides.
See **[PRESENTATION.md](PRESENTATION.md)** for the concept → code → library map you
can present from.

## What it demonstrates

| Assignment topic | Where |
|---|---|
| **Confidentiality** — AES-256-GCM field encryption, Argon2 hashing, RBAC, clearance gating | `app/security/confidentiality.py`, `app/security/auth.py` |
| **Integrity** — HMAC record checksums, tamper-evident hash-chained audit log | `app/security/integrity.py` |
| **Availability** — rate limiting, health checks, retry/backoff, backups | `app/security/availability.py` |
| **Risk management** — risk register + control catalog (4 categories × 4 types, NIST-cited) | `app/data/seed.py`, `app/routers/risk.py` |
| **Attacks & IOCs** — SQL injection / XSS vulnerable-vs-hardened, brute-force lockout | `app/security/attacks.py`, `app/routers/attacks.py` |
| **Logging** — structured OS / network / application logs | `app/logging_config.py` |
| **SIEM & syslog** — centralized UDP syslog collector + detection rules + AI triage | `siem/` |

## Quick start (local)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env          # (optional) add a GROK_API_KEY for AI triage
python -m app.data.seed       # create + seed the database (users, controls, Max)

# Terminal 1 — the centralized SIEM collector:
python -m siem.syslog_server

# Terminal 2 — the application:
uvicorn app.main:app --reload
#   API docs:  http://127.0.0.1:8000/docs
```

Then run the narrated presentation walkthrough:

```bash
python scripts/demo_walkthrough.py
```

## Quick start (Docker — shows centralized logging across two services)

```bash
docker compose up --build
# app  -> http://localhost:8000/docs
# siem -> logs/alerts print in the compose output
```

## Demo accounts

| User | Password | Role | Clearance |
|---|---|---|---|
| `admin` | `SentinelAdmin!2026` | admin | TS |
| `analyst` | `Analyst!2026` | analyst | SECRET |
| `auditor` | `Auditor!2026` | auditor | SECRET |
| `max` 🐾 | `MaxTheCat!2026` | analyst | NONE |

*(Demo credentials only — never ship real secrets in source. See `.gitignore`.)*

## AI-assisted SIEM triage (Grok / xAI)

Optional. If `GROK_API_KEY` is set (`.env` or environment), the SIEM collector
sends bursts of alerts to Grok, which returns an analyst-grade severity call,
explanation, and containment recommendation. If no key is set, the app and SIEM
run exactly the same — AI triage is simply skipped (availability first).

## Acceptable use

This is authorized **security education / defensive** software for a college
course. The deliberately-vulnerable attack demonstrations are **disabled by
default**, run **only against this app's own local database**, and never touch any
external system. Enable them for an in-class demo with `SD_ENABLE_ATTACK_DEMOS=true`.
