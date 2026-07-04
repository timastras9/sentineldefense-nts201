"""CUI record endpoints — the heart of the CIA demonstration.

CREATE  encrypts PII fields (confidentiality) and stamps an HMAC (integrity).
READ    enforces clearance (access control), decrypts, verifies the HMAC, and
        AUDITS the access (accountability). SSN is masked in the response
        (data minimization) unless the caller is an admin.
"""
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlmodel import Session, select

from ..database import get_session
from ..logging_config import app_log
from ..models import CUIRecord, User
from ..security import auth
from ..security.confidentiality import decrypt_field, encrypt_field, mask
from ..security.integrity import append_audit, record_hmac, verify_record

router = APIRouter(prefix="/records", tags=["cui"])


class RecordIn(BaseModel):
    program_name: str
    classification: str = "CUI//SP-CTI"
    min_clearance: str = "SECRET"
    poc_name: str
    poc_ssn: str
    contract_value: str


@router.post("", status_code=status.HTTP_201_CREATED)
def create_record(body: RecordIn,
                  user: User = Depends(auth.require_role("admin", "analyst")),
                  session: Session = Depends(get_session)):
    rec = CUIRecord(
        program_name=body.program_name,
        classification=body.classification,
        min_clearance=body.min_clearance,
        poc_name_enc=encrypt_field(body.poc_name),
        poc_ssn_enc=encrypt_field(body.poc_ssn),
        contract_value_enc=encrypt_field(body.contract_value),
        hmac_checksum=record_hmac(body.poc_name, body.poc_ssn, body.contract_value),
    )
    session.add(rec)
    session.commit()
    session.refresh(rec)
    app_log().info("cui_created", record_id=rec.id, actor=user.username,
                   classification=rec.classification)
    append_audit(session, actor=user.username, action="CREATE_CUI",
                 target=f"record:{rec.id}", details=body.program_name)
    return {"id": rec.id, "program_name": rec.program_name}


@router.get("/{record_id}")
def read_record(record_id: int, request: Request,
                user: User = Depends(auth.current_user),
                session: Session = Depends(get_session)):
    rec = session.get(CUIRecord, record_id)
    if not rec:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No such record.")

    # ACCESS CONTROL: clearance check before any decryption happens.
    if not auth.has_clearance(user, rec.min_clearance):
        app_log().warning("cui_access_denied", record_id=record_id,
                          actor=user.username, needed=rec.min_clearance,
                          have=user.clearance)
        append_audit(session, actor=user.username, action="READ_CUI",
                     target=f"record:{record_id}", outcome="denied",
                     details=f"insufficient clearance ({user.clearance}<{rec.min_clearance})")
        raise HTTPException(status.HTTP_403_FORBIDDEN,
                            f"Requires {rec.min_clearance} clearance.")

    # CONFIDENTIALITY: decrypt only after authorization succeeds.
    name = decrypt_field(rec.poc_name_enc)
    ssn = decrypt_field(rec.poc_ssn_enc)
    value = decrypt_field(rec.contract_value_enc)

    # INTEGRITY: recompute HMAC and compare; flag tampering.
    intact = verify_record(rec.hmac_checksum, name, ssn, value)

    app_log().info("cui_read", record_id=record_id, actor=user.username, integrity=intact)
    append_audit(session, actor=user.username, action="READ_CUI",
                 target=f"record:{record_id}",
                 details="integrity_ok" if intact else "INTEGRITY_FAILURE")

    return {
        "id": rec.id,
        "program_name": rec.program_name,
        "classification": rec.classification,
        "poc_name": name,
        "poc_ssn": ssn if user.role == "admin" else mask(ssn),  # data minimization
        "contract_value": value,
        "integrity_verified": intact,
    }


@router.get("")
def list_records(user: User = Depends(auth.current_user),
                 session: Session = Depends(get_session)):
    """Metadata only — no encrypted fields are decrypted for a list view."""
    rows = session.exec(select(CUIRecord)).all()
    return [{"id": r.id, "program_name": r.program_name,
             "classification": r.classification, "min_clearance": r.min_clearance}
            for r in rows]
