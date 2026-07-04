"""CONFIDENTIALITY — keeping CUI secret from unauthorized eyes.

Real libraries used:
  * cryptography (AES-256-GCM) for field-level encryption at rest.
  * argon2-cffi for memory-hard password hashing.

CIA goal: only authorized, cleared personnel can read customer/program data.
NIST SP 800-171: 3.13.11 (FIPS-validated crypto), 3.13.16 (protect CUI at rest),
3.5.10 (store only cryptographically-protected passwords).
"""
from __future__ import annotations

import base64
import os

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..config import settings

# --- Field-level encryption (data at rest) ---
# AES-256-GCM is authenticated encryption: it provides confidentiality AND
# integrity (the GCM tag detects tampering), so it supports two CIA goals at once.


def encrypt_field(plaintext: str) -> str:
    """Encrypt a single sensitive field. Returns base64(nonce || ciphertext||tag)."""
    aes = AESGCM(settings.field_key_bytes())
    nonce = os.urandom(12)                       # 96-bit nonce, unique per encryption
    ct = aes.encrypt(nonce, plaintext.encode(), None)
    return base64.b64encode(nonce + ct).decode()


def decrypt_field(token: str) -> str:
    """Reverse encrypt_field. Raises if the ciphertext was tampered with (GCM tag)."""
    raw = base64.b64decode(token)
    nonce, ct = raw[:12], raw[12:]
    aes = AESGCM(settings.field_key_bytes())
    return aes.decrypt(nonce, ct, None).decode()


# --- Password hashing (credentials at rest) ---
# Argon2id won the Password Hashing Competition; it is memory-hard, which makes
# GPU/ASIC brute force expensive. We NEVER store or log plaintext passwords.
_ph = PasswordHasher()


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _ph.verify(stored_hash, password)
    except VerifyMismatchError:
        return False


def mask(value: str, keep: int = 4) -> str:
    """Redact a value for display/logging (e.g. SSN ***-**-6789). Data minimization."""
    if len(value) <= keep:
        return "*" * len(value)
    return "*" * (len(value) - keep) + value[-keep:]
