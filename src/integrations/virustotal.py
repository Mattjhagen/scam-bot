"""VirusTotal domain reputation adapter (optional, needs VIRUSTOTAL_API_KEY)."""

import logging

import httpx

from ..config import settings

logger = logging.getLogger("scambot.integrations.virustotal")


def lookup_domain(domain: str) -> dict:
    if not settings.VIRUSTOTAL_API_KEY:
        return {"available": False, "provider": "virustotal", "reason": "VIRUSTOTAL_API_KEY is not set"}
    try:
        response = httpx.get(
            f"https://www.virustotal.com/api/v3/domains/{domain}",
            headers={"x-apikey": settings.VIRUSTOTAL_API_KEY},
            timeout=settings.INTEL_FETCH_TIMEOUT,
        )
        if response.status_code == 404:
            return {"available": True, "provider": "virustotal", "malicious": 0, "suspicious": 0, "harmless": 0, "note": "not found in VirusTotal"}
        if response.status_code != 200:
            return {"available": False, "provider": "virustotal", "reason": f"HTTP {response.status_code}"}
        attrs = (response.json().get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        return {
            "available": True,
            "provider": "virustotal",
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": attrs.get("reputation"),
            "registrar": attrs.get("registrar"),
            "creation_date": attrs.get("creation_date"),
            "categories": attrs.get("categories") or {},
        }
    except Exception as exc:
        logger.warning("VirusTotal lookup failed: %s", exc)
        return {"available": False, "provider": "virustotal", "reason": "lookup failed"}
