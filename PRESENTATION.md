# Securing SentinelDefense LLC
### Management Briefing — Core Information Security Goals & Risk Management
**Presenter:** Security Manager, SentinelDefense LLC
**Company:** Cyber/SIGINT contractor for DoD & NSA · handles **CUI** · target **CMMC 2.0 L2 / NIST SP 800-171**
**Office mascot:** Max the cat 🐾 (badge #009) — our recurring example record

> This document doubles as speaker notes and as a map from each Chapter 1 concept
> to **working code** in this repository. Everything below is implemented and was
> verified to run. File references are clickable: `path:concept`.

---

## 0. The business problem (why management should care)

Management asked us to (1) protect customer/program information, (2) prevent data
corruption, and (3) keep systems online — **while balancing security cost against
business need**. Those three goals *are* the **CIA triad**: Confidentiality,
Integrity, Availability. Risk management is how we spend limited dollars on the
controls that buy down the most risk. The rest of this briefing walks each concept
and shows the control we actually built.

---

## 1. The CIA Triad — with what we implemented

### Confidentiality — *only authorized, cleared people can read CUI*
Real mechanisms in the app:
- **Encryption at rest (AES-256-GCM)** — every CUI field (POC name, SSN, contract
  value) is encrypted before it touches disk. `app/security/confidentiality.py`.
- **Strong password hashing (Argon2id)** — we store hashes, never plaintext.
- **Access control** — role-based access control (RBAC) **+ clearance level** gate
  every read. `app/security/auth.py`.
- **Data minimization** — SSNs are masked (`***-**-6789`) for non-admins.
- **Encryption in transit (TLS)** — deploy behind HTTPS (documented in §7).

> **Demo:** `admin` (TS) reads Max's record and sees the full SSN; user `max`
> (NONE clearance) is denied with HTTP 403 *before decryption ever happens*.

### Integrity — *data cannot be altered without detection*
- **HMAC-SHA256 record checksums** — recomputed on every read; a silent edit to the
  database fails verification. `app/security/integrity.py`.
- **Tamper-evident, hash-chained audit log** — each entry hashes the previous
  entry, blockchain-style. Altering or deleting any past event breaks the chain and
  is provable via `/system/audit/verify`.
- **Database schema constraints** — types, `NOT NULL`, uniqueness, foreign keys stop
  malformed data. `app/models.py`.

> **Demo:** we tampered with one audit row directly in SQLite; verification reported
> *“Tampered content at audit id=1: hash mismatch.”*

### Availability — *authorized users get access when they need it*
- **Rate limiting** (slowapi) — per-client request budgets blunt DoS and brute force.
- **Health checks** — `/system/health` for load balancers / orchestration.
- **Retry with backoff** — resilience against transient failures.
- **Automated backups with integrity manifests** — recover from ransomware/corruption.
  `app/security/availability.py`.

> **Cost/benefit note for management:** these three goals often trade off. Full
> availability (many replicas) costs money; maximum confidentiality (encrypt +
> multi-approval) adds friction. Risk management (§2) is how we choose.

---

## 2. Risk management — the vocabulary and our decisions

| Term | Plain definition | Example at SentinelDefense |
|---|---|---|
| **Asset** | Something valuable we protect | The CUI database; Max's program file |
| **Threat** | A potential cause of harm | Nation-state actor seeking CTI |
| **Threat actor** | Who/what initiates the threat | APT group, malicious insider |
| **Vulnerability** | A weakness a threat can exploit | Unencrypted data; no account lockout |
| **Risk** | Likelihood × Impact of a threat exploiting a vuln | "SQLi on the web app" = L3×I5 |
| **Risk mitigation** | Reducing risk with controls | Encrypt data, add lockout, parameterize SQL |
| **Security control** | A safeguard that reduces risk | AES-256-GCM, MFA, CCTV, backups |

**Risk treatment options:** *mitigate* (add controls), *transfer* (cyber-insurance),
*avoid* (don't offer the risky feature), *accept* (sign off on low residual risk).
Our seeded **risk register** (`GET /risk/register`) scores each risk L×I and links it
to a control; the top risk is *Nation-state exfiltration of the CUI database (20)*,
mitigated by field encryption.

### Controls by CATEGORY × TYPE (what management asked us to cover)

Every control in our catalog (`GET /risk/controls`, seeded in `app/data/seed.py`) is
tagged by **category** *and* **type** and cited to a NIST 800-171 control.

**Four categories** (who/what enforces it):
- **Managerial** (administrative): policy, risk assessments, IR plan, vendor review.
- **Operational** (people/process): security training, access reviews, 24×7 SOC.
- **Technical** (logical/system): encryption, MFA, RBAC, lockout, SIEM, rate limiting.
- **Physical**: badge/mantrap access, CCTV, guards & signage, fire suppression + UPS.

**Four types** (how it acts on an attack):
- **Preventive** — stops it (encryption, MFA, RBAC, account lockout, parameterized SQL).
- **Deterrent** — discourages it (warning login banner, visible guard & signage).
- **Detective** — spots it (hash-chained audit log, SIEM alerts, CCTV, access reviews).
- **Corrective** — recovers from it (backups, incident-response plan, UPS/fire suppression).

> A single event usually needs several: lockout is **preventive**, the failed-login
> count is **detective**, and the IR playbook is **corrective**. Defense in depth.

Verified catalog coverage: `by_category = {managerial:4, operational:4, technical:9,
physical:4}` and `by_type = {preventive:10, detective:6, corrective:3, deterrent:2}`.

---

## 3. Cyberattacks, indicators (IOCs), and organizational security elements

**Attack types we illustrate** (`app/security/attacks.py`, endpoints gated off by default):
- **SQL injection** — `' OR '1'='1` against a naive string-built query returns every
  row. **Prevented** by parameterized queries (input treated as data, not code).
- **Cross-site scripting (XSS)** — reflected `<script>` executes in a victim browser.
  **Prevented** by output encoding (`html.escape`).
- **Brute-force / credential stuffing** — repeated guesses. **Prevented** by account
  lockout + rate limiting (`app/security/auth.py`).

Other core categories to name in the talk: **phishing/social engineering**, **malware
& ransomware**, **DoS/DDoS**, **man-in-the-middle**, **insider threat**, **zero-day**.

**Indicators of Compromise (IOCs)** — the observable signals monitoring keys on:
spikes in failed logins, SQLi/XSS patterns in inputs, access from unusual IPs/times,
unexpected outbound traffic, integrity-check failures, new admin accounts. Our SIEM
rules (`siem/detection_rules.py`) match exactly these.

**Organizational security elements (the "who/what" of a security program):**
- **People** — cleared, trained staff; a 24×7 SOC; defined roles (analyst/auditor/admin).
- **Process** — policy, risk assessment, change management, incident response.
- **Technology** — the technical controls above.
- **Governance** — CMMC/NIST 800-171 compliance, audits, accountability (every action
  in our app is attributable to a user via the audit log).
- **AAA** — Authentication, Authorization, Accounting (login → RBAC/clearance → audit).

---

## 4. Logging & monitoring — the three log sources

You cannot detect or investigate what you do not record (NIST 800-171 §3.3). We emit
**structured JSON** logs (structlog) tagged by `source`, mirroring the three log types:

- **Operating-system logs** (`source: os`) — host/service events: service start/stop,
  backups created, config changes. *Example question they answer:* "Did the service
  restart at 2am? Was a backup taken?"
- **Network logs** (`source: network`) — connection-level: client IP, method, path,
  status, latency (emitted per request by middleware in `app/main.py`). *Answers:*
  "Who connected, from where, and what did they hit?"
- **Application logs** (`source: application`) — business/security events: logins,
  CUI reads, RBAC/clearance denials, detected attack payloads. *Answers:* "Who read
  Max's record, and was anyone denied?"

Good logging practice we follow: **structured** (machine-parseable), **attributable**
(every event names the actor), **time-stamped** (ISO-8601 UTC), and **protected**
(the audit trail is hash-chained so logs themselves can't be quietly edited).

Config: `app/logging_config.py`.

---

## 5. SIEM & syslog — centralized logging

Individual machines each holding their own logs is a dead end: an attacker who owns a
host can wipe its logs, and analysts can't correlate across systems. **Centralized
logging** fixes both.

- **syslog** — the long-standing standard protocol for shipping log messages over the
  network (UDP/TCP) to a central collector. Our app attaches a `SysLogHandler` that
  forwards **every** log record to the collector (`app/logging_config.py`).
- **SIEM (Security Information and Event Management)** — the central system that
  **aggregates** logs from many sources, **correlates** them, and raises **alerts**.
  Our collector (`siem/syslog_server.py`) receives syslog/UDP, writes one searchable
  central store (`siem_events.log`), and runs detection rules (`siem/detection_rules.py`):
  - *signature* rules — match a known-bad pattern (SQLi, XSS, integrity failure);
  - *correlation* rules — threshold over a time window (≥5 failed logins / 60s → brute
    force).

> **Verified live:** we fired 5 failed logins + a SQLi payload + a CUI-denied event at
> the collector. It raised three alerts and (with Grok enabled) produced an analyst
> summary: *“HIGH … block the source IP … disable the auditor account.”*

**Bonus — AI-assisted triage (Grok/xAI):** when a burst of alerts fires, the SIEM asks
Grok to summarize severity, likely cause, and a containment action — modeling where
modern SOCs are heading. It is strictly optional and best-effort: if the API is
unavailable, core monitoring is unaffected (availability first). `app/ai_analyst.py`.

Real-world SIEM/centralized-logging tools to name: **Splunk, Elastic/ELK, Graylog,
Microsoft Sentinel, Wazuh, rsyslog/syslog-ng**. Ours is a teaching-sized version of
the same pattern.

---

## 6. Cost vs. security — the recommendation to management

Prioritized by risk-reduction per dollar (from the risk register):
1. **Encrypt CUI at rest + enforce RBAC/clearance** (kills the #1 risk) — *done*.
2. **MFA on all remote/privileged access** — high impact, low cost.
3. **Account lockout + rate limiting** — near-zero cost, stops brute force.
4. **Centralized logging + 24×7 SOC monitoring** — detection you can't skip for CMMC.
5. **Tested, integrity-checked backups** — the ransomware insurance policy.
6. **Transfer residual risk** with cyber-insurance; **accept** only documented lows.

This buys down the most risk first and defers expensive, marginal controls — exactly
the cost/benefit balance management asked for.

---

## 7. Deployment hardening notes (beyond the demo)
- Terminate **TLS 1.2+** at the proxy; HSTS; redirect HTTP→HTTPS (confidentiality/integrity in transit).
- Keys in a **secrets manager / HSM**, rotated; never in source (`.gitignore` enforces this).
- Run as **non-root** (our Dockerfile does), least-privilege DB user, network segmentation.
- Ship logs off-host to the SIEM (we do) and **retain** per policy.

---

### Appendix — run it yourself
```bash
python -m app.data.seed
python -m siem.syslog_server        # terminal 1 (SIEM)
uvicorn app.main:app --reload       # terminal 2 (app)  -> http://127.0.0.1:8000/docs
python scripts/demo_walkthrough.py  # narrated tour
```
🐾 *Max approves this briefing.*
