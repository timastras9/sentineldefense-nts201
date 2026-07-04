"""AI-assisted SIEM triage using Grok (xAI).

Where this fits in the assignment: this augments *logging & monitoring* and the
*SIEM* section. Detection rules produce raw alerts; Grok turns a batch of alerts
into an analyst-grade summary with a severity call and a recommended action.

Design principle (defense in depth): this is an OPTIONAL enrichment layer. If no
GROK_API_KEY is configured, or the API call fails, the SIEM still works — we never
let an external dependency reduce AVAILABILITY of core security functions.

The xAI API is OpenAI-compatible, so we POST to /chat/completions with `requests`.
"""
from __future__ import annotations

from typing import Optional

import requests

from .config import settings

SYSTEM_PROMPT = (
    "You are a Tier-1 SOC analyst for SentinelDefense LLC, a DoD/NSA cyber "
    "contractor handling CUI (Controlled Unclassified Information). You receive "
    "raw SIEM alerts. Respond with: (1) one-line severity [LOW/MED/HIGH/CRITICAL], "
    "(2) a two-sentence plain-English explanation of what likely happened, and "
    "(3) a single recommended containment action. Be concise and specific. "
    "SentinelDefense's mascot is Max the office cat; 'max' may appear as a test "
    "user account."
)


def is_enabled() -> bool:
    """True when a Grok API key is configured. Callers should check this first."""
    return bool(settings.grok_api_key)


def triage_alerts(alerts: list[str], timeout: float = 20.0) -> Optional[str]:
    """Ask Grok to triage a batch of SIEM alert lines.

    Returns the analyst summary text, or None if AI triage is unavailable
    (no key, network error, or API error). Never raises — availability first.
    """
    if not is_enabled() or not alerts:
        return None

    payload = {
        "model": settings.grok_model,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": "Triage these SIEM alerts:\n" + "\n".join(alerts)},
        ],
        "temperature": 0.2,
        "stream": False,
    }
    headers = {
        "Authorization": f"Bearer {settings.grok_api_key}",
        "Content-Type": "application/json",
    }
    try:
        resp = requests.post(
            f"{settings.grok_base_url}/chat/completions",
            json=payload,
            headers=headers,
            timeout=timeout,
        )
        resp.raise_for_status()
        return resp.json()["choices"][0]["message"]["content"].strip()
    except (requests.RequestException, KeyError, ValueError):
        # Log-and-continue: enrichment is best-effort, core monitoring is unaffected.
        return None
