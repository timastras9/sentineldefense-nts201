# NTS201 Chapter 1 — SentinelDefense Security Demo

**Company:** SentinelDefense LLC — a Cyber/SIGINT contractor for DoD & NSA handling
Controlled Unclassified Information (CUI). Compliance target: **CMMC 2.0 Level 2 /
NIST SP 800-171**. Mascot & canonical test record: **Max the office cat** (badge #009 🐾).

**Stack:** Python 3.11 + FastAPI. SQLite. Full app + real syslog→SIEM pipeline. Docker.

## Assignment → deliverable mapping
1. CIA triad w/ examples ............ live code for C, I, A (`app/security/*`)
2. Risk concepts + controls ......... seeded risk register + control catalog (`app/routers/risk.py`)
3. Attack types / IOCs / org elements  vulnerable-vs-hardened demos (`app/security/attacks.py`)
4. Logging & monitoring (OS/net/app)  three log streams (`app/logging_config.py`)
5. SIEM & syslog (centralized) ...... UDP syslog collector + detection rules (`siem/`)

## Build plan
- [ ] Project scaffold, requirements, config, env
- [ ] Data models: User, CUIRecord, AuditLog (hash-chained), Risk, Control
- [ ] Confidentiality: AES-256-GCM field encryption, Argon2 hashing, JWT + RBAC, TLS notes
- [ ] Integrity: hash-chained tamper-evident audit log, HMAC record checksums, verify tool
- [ ] Availability: rate limiting, health checks, retry/backoff, automated backup w/ manifest
- [ ] Risk register + control catalog (managerial/operational/technical/physical ×
      preventive/deterrent/detective/corrective), all cited to NIST 800-171
- [ ] Attack demos: SQL injection, reflected XSS, brute force — vulnerable vs hardened
- [ ] Logging: structlog JSON across OS / network / application streams + syslog shipping
- [ ] SIEM: UDP syslog server, central store, detection rules → alerts
- [ ] Demo scripts (one per concept) + seed data (Max)
- [ ] Docker compose (app + SIEM), README, PRESENTATION.md (slide ↔ code map)
- [ ] git init + commit

## Review — COMPLETE ✅
Built and **verified running** (Python 3.12, venv):
- CIA: AES-256-GCM field encryption + Argon2 hashing + RBAC/clearance; HMAC + hash-
  chained audit log (tamper-detection proven); rate limiting + health + backups.
- Risk: seeded register (top risk scored 20) + control catalog spanning all 4
  categories × 4 types, each cited to NIST 800-171.
- Attacks: SQLi/XSS vulnerable-vs-hardened (verified: 4 rows vs 0; script escaped),
  disabled by default, brute-force lockout (401×5 → 423).
- Logging: structured JSON across os/network/application sources.
- SIEM: UDP syslog collector + detection rules + **live Grok triage** (rated a
  brute-force+SQLi burst HIGH with containment steps).
- Packaging: Dockerfile + compose (app+SIEM), README, PRESENTATION.md, demo script.

### Bug found & fixed during verification
- Audit hash-chain falsely reported tampering on every reloaded row: `utcnow()` is
  tz-aware but SQLite stores naive datetimes, so `isoformat()` differed at verify
  time. Fixed by normalizing to naive-UTC in `integrity._canonical`. Re-verified.

### Notes
- Grok key lives in `.env` (gitignored); model `grok-4.3` (verified via /v1/models).
  Default `grok-4` did not exist on the account, so default was corrected.
- AI triage is optional/best-effort — app + SIEM run identically without a key.
