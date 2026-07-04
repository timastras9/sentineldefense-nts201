"""Data models.

The schema itself enforces INTEGRITY: typed columns, NOT NULL / unique constraints,
and foreign keys are database-level *preventive technical controls* that stop
malformed or contradictory data from ever being stored (NIST 800-171 3.1 / 3.14).
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Optional

from sqlmodel import Field, SQLModel


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(SQLModel, table=True):
    """A cleared employee of SentinelDefense."""
    id: Optional[int] = Field(default=None, primary_key=True)
    username: str = Field(index=True, unique=True)
    password_hash: str                      # Argon2id — never store plaintext
    role: str = "analyst"                   # admin | analyst | auditor (RBAC)
    clearance: str = "SECRET"               # NONE | SECRET | TS  (access decisions)
    failed_attempts: int = 0                # brute-force detective counter
    locked_until: Optional[datetime] = None # account-lockout preventive control
    created_at: datetime = Field(default_factory=utcnow)


class CUIRecord(SQLModel, table=True):
    """A Controlled Unclassified Information record — our 'sensitive customer data'.

    Represents a government program/contact. PII/CUI fields are stored ENCRYPTED
    (see security/confidentiality.py); only non-sensitive metadata is plaintext.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    program_name: str = Field(index=True)          # e.g. "Project MAXWELL"
    classification: str = "CUI//SP-CTI"            # marking (confidentiality label)
    min_clearance: str = "SECRET"                  # clearance required to read

    # Encrypted-at-rest blobs (base64 of nonce+ciphertext). Confidentiality.
    poc_name_enc: str
    poc_ssn_enc: str
    contract_value_enc: str

    # Integrity: HMAC-SHA256 over the decrypted contents; recomputed & compared on read.
    hmac_checksum: str

    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class AuditLog(SQLModel, table=True):
    """Tamper-EVIDENT audit trail (integrity).

    Each row's `entry_hash` = SHA256(prev_hash + canonical(fields)), forming a
    blockchain-style hash chain. Altering or deleting any past row breaks the
    chain and is detectable — a *detective technical control* (NIST 800-171 3.3).
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    ts: datetime = Field(default_factory=utcnow)
    actor: str                              # who
    action: str                             # what (LOGIN, READ_CUI, DELETE, ...)
    target: str = ""                        # on what
    outcome: str = "success"                # success | denied | error
    details: str = ""
    prev_hash: str = ""
    entry_hash: str = ""


class Control(SQLModel, table=True):
    """A security control in SentinelDefense's catalog.

    Tagged by CATEGORY (managerial/operational/technical/physical) and TYPE
    (preventive/deterrent/detective/corrective) — the two taxonomies the
    assignment asks us to cover — plus its NIST 800-171 reference.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    name: str
    category: str                           # managerial|operational|technical|physical
    ctype: str                              # preventive|deterrent|detective|corrective
    nist_ref: str                           # e.g. "3.1.1"
    description: str
    implemented: bool = False


class Risk(SQLModel, table=True):
    """A risk-register entry: asset + threat + vulnerability, scored, with a control."""
    id: Optional[int] = Field(default=None, primary_key=True)
    asset: str
    threat: str
    vulnerability: str
    likelihood: int                         # 1..5
    impact: int                             # 1..5
    control_id: Optional[int] = Field(default=None, foreign_key="control.id")
    treatment: str = "mitigate"             # mitigate|transfer|avoid|accept
    notes: str = ""

    @property
    def inherent_risk(self) -> int:
        return self.likelihood * self.impact
