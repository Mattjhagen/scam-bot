"""Carrier / line-type lookup adapter (optional Twilio Lookup).

Returns available=False when Twilio credentials are not configured. Never
invents a carrier or line type.
"""

import logging

import httpx

from ..config import settings

logger = logging.getLogger("scambot.integrations.phone")

TYPE_MAP = {
    "mobile": "mobile",
    "landline": "landline",
    "fixedVoip": "voip",
    "nonFixedVoip": "voip",
    "voip": "voip",
    "tollFree": "unknown",
    "premium": "unknown",
    "sharedCost": "unknown",
    "uan": "unknown",
    "voicemail": "unknown",
    "personal": "unknown",
    "unknown": "unknown",
}


def lookup_phone(e164: str) -> dict:
    if not (settings.TWILIO_ACCOUNT_SID and settings.TWILIO_AUTH_TOKEN):
        return {"available": False, "provider": "twilio_lookup", "reason": "Twilio credentials are not configured"}
    url = f"https://lookups.twilio.com/v2/PhoneNumbers/{e164}"
    try:
        response = httpx.get(
            url,
            params={"Fields": "line_type_intelligence"},
            auth=(settings.TWILIO_ACCOUNT_SID, settings.TWILIO_AUTH_TOKEN),
            timeout=settings.INTEL_FETCH_TIMEOUT,
        )
        if response.status_code != 200:
            return {"available": False, "provider": "twilio_lookup", "reason": f"HTTP {response.status_code}"}
        data = response.json()
        line = data.get("line_type_intelligence") or {}
        raw_type = line.get("type")
        return {
            "available": True,
            "provider": "twilio_lookup",
            "carrier": line.get("carrier_name"),
            "number_type": TYPE_MAP.get(raw_type, "unknown"),
            "raw_type": raw_type,
            "valid": data.get("valid"),
        }
    except Exception as exc:  # provider outage or timeout
        logger.warning("Twilio lookup failed: %s", exc)
        return {"available": False, "provider": "twilio_lookup", "reason": "lookup failed"}
