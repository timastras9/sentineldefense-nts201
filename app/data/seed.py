"""Seed data: users (incl. Max), the control catalog, the risk register, sample CUI.

Run via `python -m app.data.seed`. Idempotent-ish: skips if users already exist.
The control catalog is the centerpiece of the risk section — it deliberately
spans all four CATEGORIES × the four control TYPES the assignment requires.
"""
from __future__ import annotations

from sqlmodel import Session, select

from ..database import engine, init_db
from ..models import CUIRecord, Control, Risk, User
from ..security.confidentiality import encrypt_field, hash_password
from ..security.integrity import append_audit, record_hmac

# (name, category, ctype, nist_ref, description, implemented)
CONTROLS = [
    # --- MANAGERIAL (administrative: policy, planning, risk decisions) ---
    ("Information Security Policy",        "managerial", "preventive", "3.15.1",
     "Board-approved policy defining acceptable use and data handling for CUI.", True),
    ("Annual Risk Assessment",             "managerial", "detective",  "3.11.1",
     "Yearly assessment scoring threats × vulnerabilities to prioritize spend.", True),
    ("Incident Response Plan",             "managerial", "corrective", "3.6.1",
     "Documented playbook to contain, eradicate, and recover from incidents.", True),
    ("Vendor/Supply-Chain Review",         "managerial", "preventive", "3.11.1",
     "Vet subcontractors handling CUI before granting data access.", False),

    # --- OPERATIONAL (people & process, day-to-day execution) ---
    ("Security Awareness Training",        "operational", "preventive", "3.2.1",
     "Quarterly phishing & CUI-handling training for all cleared staff.", True),
    ("Least-Privilege Access Reviews",     "operational", "detective",  "3.1.5",
     "Quarterly recertification that each account still needs its access.", True),
    ("Change Management Process",          "operational", "preventive", "3.4.3",
     "Approvals & testing before production changes to reduce outages.", True),
    ("24x7 SOC Monitoring",                "operational", "detective",  "3.14.6",
     "Analysts watch the SIEM and triage alerts around the clock.", True),

    # --- TECHNICAL (logical controls enforced by systems) ---
    ("AES-256-GCM Field Encryption",       "technical", "preventive", "3.13.16",
     "CUI fields encrypted at rest; keys held separately.", True),
    ("Multi-Factor Authentication",        "technical", "preventive", "3.5.3",
     "MFA required for all remote and privileged access.", True),
    ("Role-Based Access Control",          "technical", "preventive", "3.1.2",
     "Roles + clearance gate every CUI transaction.", True),
    ("Account Lockout",                    "technical", "preventive", "3.1.8",
     "Locks accounts after repeated failed logins to blunt brute force.", True),
    ("Hash-Chained Audit Log",             "technical", "detective",  "3.3.1",
     "Tamper-evident SHA-256 chain over all security events.", True),
    ("SIEM Correlation & Alerting",        "technical", "detective",  "3.3.5",
     "Centralized syslog collection with detection rules + AI triage.", True),
    ("Rate Limiting / Anti-DoS",           "technical", "preventive", "3.13.1",
     "Per-client request budgets protect availability.", True),
    ("Automated Encrypted Backups",        "technical", "corrective", "3.8.9",
     "Scheduled backups with integrity manifests for recovery.", True),

    # --- PHYSICAL (protect the facility & hardware) ---
    ("Badge Access / Mantrap",             "physical", "preventive", "3.10.1",
     "Badge + PIN entry to the SCIF; escorts for visitors.", True),
    ("Security Cameras (CCTV)",            "physical", "detective",  "3.10.2",
     "Recorded surveillance of entrances and server room.", True),
    ("Visible Guard & Warning Signage",    "physical", "deterrent",  "3.10.1",
     "On-site guard and 'restricted area / monitored' signage deter intrusion.", True),
    ("Fire Suppression & UPS",             "physical", "corrective", "3.10.2",
     "Clean-agent suppression + battery/generator keep systems available.", True),
    ("Warning Login Banner",               "technical", "deterrent",  "3.1.9",
     "'Authorized use only, activity monitored' banner deters misuse.", True),
]

# (asset, threat, vulnerability, likelihood, impact, control_name, treatment)
RISKS = [
    ("CUI database", "Nation-state exfiltration", "Unencrypted PII at rest",
     4, 5, "AES-256-GCM Field Encryption", "mitigate"),
    ("Employee accounts", "Credential brute force", "Weak/no lockout policy",
     4, 4, "Account Lockout", "mitigate"),
    ("Web application", "SQL injection", "Unparameterized queries",
     3, 5, "SIEM Correlation & Alerting", "mitigate"),
    ("Audit records", "Insider tampering", "Mutable logs",
     2, 5, "Hash-Chained Audit Log", "mitigate"),
    ("Production services", "DDoS / overload", "No request throttling",
     3, 3, "Rate Limiting / Anti-DoS", "mitigate"),
    ("Data center", "Ransomware", "No tested backups",
     3, 5, "Automated Encrypted Backups", "mitigate"),
    ("Facility", "Physical break-in", "Unsecured entry",
     2, 4, "Badge Access / Mantrap", "mitigate"),
    ("Cyber-insurance gap", "Residual financial loss", "Unavoidable residual risk",
     2, 3, None, "transfer"),
]

USERS = [
    # username, password, role, clearance
    ("admin",   "SentinelAdmin!2026", "admin",   "TS"),
    ("analyst", "Analyst!2026",       "analyst", "SECRET"),
    ("auditor", "Auditor!2026",       "auditor", "SECRET"),
    ("max",     "MaxTheCat!2026",     "analyst", "NONE"),  # mascot / low-clearance test acct
]


def seed() -> None:
    init_db()
    with Session(engine) as s:
        if s.exec(select(User)).first():
            print("Database already seeded — skipping.")
            return

        for username, pw, role, clr in USERS:
            s.add(User(username=username, password_hash=hash_password(pw),
                       role=role, clearance=clr))
        s.commit()

        name_to_id: dict[str, int] = {}
        for (name, cat, ctype, ref, desc, impl) in CONTROLS:
            c = Control(name=name, category=cat, ctype=ctype, nist_ref=ref,
                        description=desc, implemented=impl)
            s.add(c)
            s.commit()
            s.refresh(c)
            name_to_id[name] = c.id

        for (asset, threat, vuln, like, imp, cname, treat) in RISKS:
            s.add(Risk(asset=asset, threat=threat, vulnerability=vuln,
                       likelihood=like, impact=imp, treatment=treat,
                       control_id=name_to_id.get(cname) if cname else None))
        s.commit()

        # Sample CUI record — Max's clearance-gated program file.
        name, ssn, val = "Dr. Maxine Feline", "123-45-6789", "$4,200,000"
        s.add(CUIRecord(
            program_name="Project MAXWELL",
            classification="CUI//SP-CTI", min_clearance="SECRET",
            poc_name_enc=encrypt_field(name),
            poc_ssn_enc=encrypt_field(ssn),
            contract_value_enc=encrypt_field(val),
            hmac_checksum=record_hmac(name, ssn, val),
        ))
        s.commit()

        append_audit(s, actor="system", action="SEED",
                     details="Initial catalog, risk register, and CUI seeded.")
        print("Seeded users, controls, risks, and a sample CUI record. 🐾 Max is ready.")


if __name__ == "__main__":
    seed()
