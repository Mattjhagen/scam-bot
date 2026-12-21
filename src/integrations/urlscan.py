"""urlscan.io domain search adapter (optional, needs URLSCAN_API_KEY)."""

import logging

import httpx

from ..config import settings

logger = logging.getLogger("scambot.integrations.urlscan")


def lookup_domain(domain: str) -> dict:
    if not settings.URLSCAN_API_KEY:
        return {"available": False, "provider": "urlscan", "reason": "URLSCAN_API_KEY is not set"}
    try:
        response = httpx.get(
            "https://urlscan.io/api/v1/search/",
            params={"q": f"domain:{domain}", "size": 5},
            headers={"API-Key": settings.URLSCAN_API_KEY},
            timeout=settings.INTEL_FETCH_TIMEOUT,
        )
        if response.status_code != 200:
            return {"available": False, "provider": "urlscan", "reason": f"HTTP {response.status_code}"}
        results = response.json().get("results") or []
        malicious = sum(1 for r in results if (r.get("verdicts") or {}).get("overall", {}).get("malicious"))
        return {
            "available": True,
            "provider": "urlscan",
            "result_count": len(results),
            "malicious_results": malicious,
            "top_result": (results[0].get("task") or {}).get("url") if results else None,
        }
    except Exception as exc:
        logger.warning("urlscan lookup failed: %s", exc)
        return {"available": False, "provider": "urlscan", "reason": "lookup failed"}
