"""URLhaus public URL lookup adapter (no API key needed; optional URLHAUS_ENABLED)."""

import logging

import httpx

from ..config import settings

logger = logging.getLogger("scambot.integrations.urlhaus")


def lookup_url(url: str) -> dict:
    if not settings.URLHAUS_ENABLED:
        return {"available": False, "provider": "urlhaus", "reason": "URLHAUS_ENABLED=false"}
    try:
        response = httpx.post(
            "https://urlhaus-api.abuse.ch/v1/url/",
            data={"url": url},
            timeout=settings.INTEL_FETCH_TIMEOUT,
        )
        if response.status_code != 200:
            return {"available": False, "provider": "urlhaus", "reason": f"HTTP {response.status_code}"}
        data = response.json()
        status = data.get("query_status")
        if status == "no_results":
            return {"available": True, "provider": "urlhaus", "listed": False, "query_status": status}
        if status != "ok":
            return {"available": False, "provider": "urlhaus", "reason": f"query_status={status}"}
        return {
            "available": True,
            "provider": "urlhaus",
            "listed": True,
            "query_status": status,
            "threat": data.get("threat"),
            "url_status": data.get("url_status"),
            "tags": data.get("tags") or [],
            "date_added": data.get("date_added"),
        }
    except Exception as exc:
        logger.warning("URLhaus lookup failed: %s", exc)
        return {"available": False, "provider": "urlhaus", "reason": "lookup failed"}
