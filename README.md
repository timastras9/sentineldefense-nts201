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

## Live demo — publish a public URL with Cloudflare Tunnel

Turn the local app into a public link (great for presenting or submitting):

```bash
brew install cloudflared          # one-time
chmod +x scripts/serve_public.sh  # one-time
./scripts/serve_public.sh
```

It prints a public `https://<random>.trycloudflare.com` URL — share
`.../dashboard` for the visual demo. Notes:
- The URL is **random and changes** each launch, and is live **only while the
  script runs** (keep the terminal open during your presentation).
- Secrets stay in your local `.env`; the paid Grok endpoint is rate-limited, and
  the attack demos remain disabled — safe to expose publicly.
- For a **permanent** URL on your own domain, use a *named* tunnel
  (`cloudflared tunnel login` → `cloudflared tunnel create`).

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

## Codebase tour (for students / anyone reading the code)

Every file has a plain-English header comment explaining *what it is* and *why it
exists*. Here's the map:

```
app/
  config.py           Loads settings & secrets from .env (keeps secrets out of code).
  database.py         Connects to the SQLite database.
  models.py           Defines the data tables (users, CUI records, audit log, controls, risks).
  main.py             Wires the whole FastAPI app together; the network request logger.
  logging_config.py   Sets up structured logging for the 3 sources (OS/network/application).
  monitoring.py       In-memory buffer that feeds the live dashboard with logs + alerts.
  ai_analyst.py       Optional: asks Grok (xAI) to triage security alerts.
  security/
    confidentiality.py  Encryption (AES-256-GCM) + password hashing (Argon2).  [CIA: C]
    integrity.py        HMAC checksums + tamper-evident hash-chained audit log. [CIA: I]
    availability.py     Rate limiting, retries, backups.                        [CIA: A]
    auth.py             Login, JWT tokens, roles (RBAC), clearance, lockout.
    attacks.py          Vulnerable-vs-hardened SQLi/XSS teaching code (off by default).
  routers/            The URL endpoints (auth, records, risk, system, attacks, dashboard).
  data/seed.py        Fills the database with demo data (users, controls, risks, Max).
  templates/dashboard.html   The visual Security Operations Center dashboard.
siem/
  syslog_server.py    Standalone central log collector (the "SIEM").
  detection_rules.py  Rules that turn raw logs into alerts.
scripts/
  demo_walkthrough.py A narrated tour you can present from.
```

### Mini-glossary
- **CIA triad** — Confidentiality (keep secret), Integrity (keep unaltered), Availability (keep reachable).
- **CUI** — Controlled Unclassified Information; sensitive government data we must protect.
- **RBAC** — Role-Based Access Control; permissions based on your role.
- **HMAC** — a keyed fingerprint of data; proves data wasn't changed.
- **IOC** — Indicator of Compromise; an observable sign of an attack (e.g., many failed logins).
- **SIEM** — Security Information and Event Management; central system that collects logs and raises alerts.
- **syslog** — the standard protocol for shipping log messages to a central collector.

## Acceptable use

This is authorized **security education / defensive** software for a college
course. The deliberately-vulnerable attack demonstrations are **disabled by
default**, run **only against this app's own local database**, and never touch any
external system. Enable them for an in-class demo with `SD_ENABLE_ATTACK_DEMOS=true`.

## License

Released under the **MIT License** — see [LICENSE](LICENSE). © 2026 Tim Astras.
