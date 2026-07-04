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
    """Turn readable text (like an SSN) into scrambled ciphertext for storage.

    Step by step:
      1. Load the secret 256-bit key (kept in .env, never in the code).
      2. Make a fresh random 12-byte "nonce" — a number used once. Reusing a nonce
         with the same key is unsafe, so we generate a new one every single time.
      3. Encrypt. AES-GCM also produces an authentication tag (appended to the
         ciphertext) that will later prove the data wasn't tampered with.
      4. Glue nonce + ciphertext together and base64-encode so it stores as text.
    """
    aes = AESGCM(settings.field_key_bytes())     # 1. the cipher, keyed with our secret
    nonce = os.urandom(12)                        # 2. unique 96-bit random nonce
    ct = aes.encrypt(nonce, plaintext.encode(), None)  # 3. encrypt (ciphertext + tag)
    return base64.b64encode(nonce + ct).decode()  # 4. store nonce alongside ciphertext


def decrypt_field(token: str) -> str:
    """Reverse encrypt_field: scrambled text back into readable text.

    We split the stored blob back into the nonce (first 12 bytes) and the
    ciphertext (the rest), then decrypt. If even one byte was altered in the
    database, AES-GCM's tag check fails and this RAISES — so tampering can't pass
    silently. That is confidentiality AND integrity from one primitive.
    """
    raw = base64.b64decode(token)                 # undo the base64 text encoding
    nonce, ct = raw[:12], raw[12:]                # first 12 bytes = nonce, rest = ciphertext
    aes = AESGCM(settings.field_key_bytes())      # same key as encryption
    return aes.decrypt(nonce, ct, None).decode()  # decrypt (or raise if tampered)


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
