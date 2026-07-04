"""Narrated end-to-end walkthrough for the NTS201 presentation.

Runs the whole CIA + risk + attacks + logging story against an in-process app
(no server needed) and prints a section-by-section narration you can talk over.

    python -m app.data.seed        # once, to create the DB
    python scripts/demo_walkthrough.py

For the SIEM/syslog portion, run the collector in another terminal first:
    python -m siem.syslog_server
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastapi.testclient import TestClient  # noqa: E402

from app.main import app  # noqa: E402

c = TestClient(app)


def hdr(title: str) -> None:
    print("\n" + "=" * 70 + f"\n  {title}\n" + "=" * 70)


def login(u: str, p: str) -> dict:
    r = c.post("/auth/login", data={"username": u, "password": p})
    if r.status_code != 200:
        return {}
    tok = r.json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def main() -> None:
    print("SentinelDefense LLC — NTS201 Chapter 1 live demo (mascot: Max 🐾)")

    hdr("CONFIDENTIALITY — encryption at rest + clearance-gated access")
    admin = login("admin", "SentinelAdmin!2026")
    body = {"program_name": "Project MAXWELL", "poc_name": "Dr. Maxine Feline",
            "poc_ssn": "123-45-6789", "contract_value": "$4,200,000",
            "min_clearance": "SECRET"}
    rid = c.post("/records", json=body, headers=admin).json()["id"]
    print(f"  Created CUI record #{rid}. On disk, PII is AES-256-GCM ciphertext.")
    admin_view = c.get(f"/records/{rid}", headers=admin).json()
    print(f"  Admin (TS) sees full SSN:      {admin_view['poc_ssn']}")
    max_hdr = login("max", "MaxTheCat!2026")
    denied = c.get(f"/records/{rid}", headers=max_hdr)
    print(f"  Max (NONE clearance) is DENIED: HTTP {denied.status_code} — {denied.json()['detail']}")

    hdr("INTEGRITY — HMAC record checksum + tamper-evident audit chain")
    print(f"  Record integrity on read:      {admin_view['integrity_verified']}")
    chain = c.get("/system/audit/verify", headers=admin).json()
    print(f"  Audit hash-chain:              {chain['message']}")

    hdr("AVAILABILITY — rate limiting, health, backups")
    print(f"  Health probe:                  {c.get('/system/health').json()['status']}")
    bk = c.post("/system/backup", headers=admin).json()
    print(f"  On-demand backup created:      {bk['backup']['file']} "
          f"({bk['backup']['bytes']} bytes, HMAC manifest)")

    hdr("RISK MANAGEMENT — register + control catalog (4 categories × 4 types)")
    reg = c.get("/risk/register").json()
    top = reg[0]
    print(f"  Highest risk: {top['asset']} — {top['threat']} "
          f"(L{top['likelihood']}×I{top['impact']}={top['inherent_risk']}) "
          f"-> control: {top['control']} [{top['control_ref']}]")
    cov = c.get("/risk/summary", headers=admin).json()
    print(f"  Control coverage by category:  {cov['by_category']}")
    print(f"  Control coverage by type:      {cov['by_type']}")

    hdr("ATTACKS & IOCs — brute-force lockout (always-on defensive control)")
    codes = [c.post("/auth/login", data={"username": "analyst", "password": "x"}).status_code
             for _ in range(6)]
    print(f"  6 bad logins for 'analyst':    {codes}  (423 = account locked)")
    print("  (SQLi/XSS vulnerable-vs-hardened demos live under /demo/attacks,")
    print("   disabled unless SD_ENABLE_ATTACK_DEMOS=true — see PRESENTATION.md.)")

    hdr("LOGGING & SIEM")
    print("  Every action above emitted structured JSON logs from three sources")
    print("  (os / network / application) and shipped them via syslog/UDP to the")
    print("  SIEM collector, which runs detection rules + optional Grok AI triage.")
    print("  Start it with:  python -m siem.syslog_server\n")
    print("Demo complete. 🐾")


if __name__ == "__main__":
    main()
