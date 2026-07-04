"""Central configuration.

Keeping secrets and tunables OUT of source code is itself a security control
(NIST SP 800-171 3.4 Configuration Management; 3.13 System & Comms Protection).
Values load from environment / a .env file via pydantic-settings.
"""
from __future__ import annotations

import base64
import os

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="SD_", extra="ignore")

    # --- Confidentiality ---
    field_key: str = base64.b64encode(b"0" * 32).decode()   # AES-256-GCM (dev default)
    hmac_key: str = base64.b64encode(b"1" * 32).decode()    # integrity checksums
    jwt_secret: str = "dev-only-change-me"                  # session signing
    jwt_ttl_minutes: int = 30

    # --- Educational attack demos ---
    # The deliberately-VULNERABLE teaching endpoints (SQL injection / XSS) are
    # OFF by default. A student sets SD_ENABLE_ATTACK_DEMOS=true only for an
    # in-class demonstration. They operate solely on this app's own demo DB.
    enable_attack_demos: bool = False

    # --- Availability / brute-force controls ---
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    rate_limit: str = "60/minute"          # default request budget per client

    # --- Logging / SIEM ---
    syslog_host: str = "127.0.0.1"
    syslog_port: int = 5514

    # --- AI-assisted SIEM triage (Grok / xAI) ---
    # Optional: if grok_api_key is empty, AI triage is skipped and the app runs
    # normally. The key is read from the GROK_API_KEY env var (note: no SD_ prefix).
    grok_api_key: str = ""
    grok_base_url: str = "https://api.x.ai/v1"
    grok_model: str = "grok-4.3"   # verified available via GET /v1/models on this key

    # --- Storage ---
    database_url: str = "sqlite:///./sentineldefense.db"
    backup_dir: str = "./backups"

    def field_key_bytes(self) -> bytes:
        return base64.b64decode(self.field_key)

    def hmac_key_bytes(self) -> bytes:
        return base64.b64decode(self.hmac_key)


settings = Settings()

# Grok/xAI key conventionally lives in GROK_API_KEY (or XAI_API_KEY), without our
# SD_ prefix — pick it up directly so users don't have to rename their env var.
if not settings.grok_api_key:
    settings.grok_api_key = os.getenv("GROK_API_KEY") or os.getenv("XAI_API_KEY") or ""

# Fail loudly in production if dev defaults leaked through.
if os.getenv("SD_ENV") == "production" and settings.jwt_secret == "dev-only-change-me":
    raise RuntimeError("Refusing to start in production with default secrets.")
