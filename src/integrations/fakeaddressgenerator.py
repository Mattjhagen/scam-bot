"""FakeAddressGenerator.com synthetic testing-data adapter (optional).

Documented endpoint (https://www.fakeaddressgenerator.com/api):
    GET /api/testing/address
    {"type": "synthetic_testing_data", "country": "United States", "usage": "testing_only"}

Verification on 2026-12-21:
- The documentation page shows the request only. It does not publish a response
  schema and does not document any authentication.
- A live request from this server returned HTTP 403 with a Cloudflare managed
  challenge (header cf-mitigated: challenge, HTML "Just a moment...").

Because the response schema is not verified, this adapter never invents fields:
it stores the raw JSON when one is returned and maps only key names that are
actually present. Failures are reported as failures. All data is SYNTHETIC test
data and must never be used for KYC, financial applications, account registration
or identity verification.
"""

import copy
import logging
import time
from typing import Optional

import httpx

from ..config import settings

logger = logging.getLogger("scambot.integrations.fakeaddressgenerator")

PROVIDER_NAME = "fakeaddressgenerator.com"
DOCUMENTED_PATH = "/api/testing/address"
VERIFICATION = {
    "checked_on": "2026-12-21",
    "docs_url": "https://www.fakeaddressgenerator.com/api",
    "endpoint": DOCUMENTED_PATH,
    "documented_request": {"type": "synthetic_testing_data", "country": "United States", "usage": "testing_only"},
    "documented_auth": "none documented",
    "documented_response_schema": False,
    "live_result": "HTTP 403 Cloudflare managed challenge (cf-mitigated: challenge); no JSON returned from this server",
    "notes": [
        "Documentation page lists the request only, not the response fields.",
        "Adapter stores the raw JSON response and maps common address key names only when present.",
        "No undocumented fields or credentials are assumed or sent.",
    ],
}

# Common key names found in synthetic-address style JSON. Used only if present.
FIELD_ALIASES = {
    "display_name": ("full_name", "fullname", "name"),
    "first_name": ("first_name", "firstname", "given_name"),
    "last_name": ("last_name", "lastname", "family_name", "surname"),
    "street": ("street", "address", "address1", "address_line_1", "address_line", "street_address", "line1"),
    "city": ("city", "town"),
    "state": ("state", "province", "region", "state_code"),
    "zip": ("zip", "zip_code", "zipcode", "postal_code", "postcode"),
    "country": ("country", "country_name", "country_code"),
    "email": ("email",),
}
CORE_FIELDS = ("display_name", "street", "city", "state", "zip", "country")

_CACHE: dict[tuple[str, str], tuple[float, dict]] = {}


def clear_cache() -> None:
    _CACHE.clear()


def endpoint_url() -> str:
    base = (settings.FAKEADDRESSGENERATOR_BASE_URL or "https://www.fakeaddressgenerator.com").rstrip("/")
    if base.endswith(DOCUMENTED_PATH):
        return base
    return base + DOCUMENTED_PATH


def provider_status() -> dict:
    return {
        "provider": PROVIDER_NAME,
        "enabled": bool(settings.FAKEADDRESSGENERATOR_ENABLED),
        "base_url": settings.FAKEADDRESSGENERATOR_BASE_URL,
        "endpoint": endpoint_url(),
        "method": "GET",
        "request_payload": VERIFICATION["documented_request"],
        "auth": VERIFICATION["documented_auth"],
        "response_schema_verified": VERIFICATION["documented_response_schema"],
        "verification": VERIFICATION,
        "timeout_seconds": settings.FAKEADDRESSGENERATOR_TIMEOUT,
        "cache_ttl_seconds": settings.FAKEADDRESSGENERATOR_CACHE_TTL,
    }


def _flatten(obj, prefix: str = "", depth: int = 0) -> list[tuple[str, str]]:
    """Return (key_path, string_value) pairs. Never executes or evaluates data."""
    out: list[tuple[str, str]] = []
    if depth > 4:
        return out
    if isinstance(obj, dict):
        for key, value in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            out.extend(_flatten(value, path, depth + 1))
    elif isinstance(obj, list):
        for i, item in enumerate(obj[:5]):
            out.extend(_flatten(item, f"{prefix}[{i}]", depth + 1))
    elif isinstance(obj, (str, int, float)) and not isinstance(obj, bool):
        text = str(obj).strip()
        if text:
            out.append((prefix, text[:300]))
    return out


def _tail(key: str) -> str:
    return key.split(".")[-1].split("[")[0].strip().lower()


def parse_provider_fields(data) -> tuple[dict, list[str], bool]:
    """Map only key names present in the response. Returns (fields, missing_fields, recognized)."""
    pairs = _flatten(data)
    if not pairs:
        return {}, list(CORE_FIELDS), False
    fields: dict[str, str] = {}
    for canonical, aliases in FIELD_ALIASES.items():
        for key, value in pairs:
            if _tail(key) in aliases and value:
                fields[canonical] = value
                break
    if "display_name" not in fields and ("first_name" in fields or "last_name" in fields):
        fields["display_name"] = " ".join(filter(None, [fields.get("first_name"), fields.get("last_name")]))
    recognized = bool(fields)
    missing = [f for f in CORE_FIELDS if not fields.get(f)]
    return fields, missing, recognized


def generate_synthetic_address(country: str = "United States", use_cache: bool = True) -> dict:
    """Call the documented endpoint once. Never fabricates a result on failure."""
    country = (country or "United States").strip()[:80]
    fetched_marker = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    base_result = {
        "ok": False, "status": "unavailable", "http_status": None, "provider": PROVIDER_NAME,
        "endpoint": endpoint_url(), "country": country, "fields": {}, "missing_fields": list(CORE_FIELDS),
        "raw": None, "note": "", "fetched_at": fetched_marker, "cached": False,
        "synthetic": True, "label": "SYNTHETIC - NOT REAL DATA",
    }
    if not settings.FAKEADDRESSGENERATOR_ENABLED:
        base_result["status"] = "disabled"
        base_result["note"] = "Provider disabled (FAKEADDRESSGENERATOR_ENABLED=false)"
        return base_result

    cache_key = (endpoint_url(), country.lower())
    now = time.monotonic()
    if use_cache and settings.FAKEADDRESSGENERATOR_CACHE_TTL > 0 and cache_key in _CACHE:
        expires, cached_result = _CACHE[cache_key]
        if expires > now:
            result = copy.deepcopy(cached_result)
            result["cached"] = True
            return result
        _CACHE.pop(cache_key, None)

    payload = {"type": "synthetic_testing_data", "country": country, "usage": "testing_only"}
    try:
        response = httpx.request(
            "GET", endpoint_url(), json=payload,
            headers={"Accept": "application/json", "Content-Type": "application/json", "User-Agent": "PackieAI-SyntheticData/1.0"},
            timeout=settings.FAKEADDRESSGENERATOR_TIMEOUT,
        )
    except httpx.TimeoutException:
        base_result["status"] = "unavailable"
        base_result["note"] = "Provider timeout. No synthetic address returned."
        return base_result
    except Exception as exc:
        logger.info("FakeAddressGenerator request failed: %s", exc)
        base_result["status"] = "unavailable"
        base_result["note"] = "Provider could not be reached. No synthetic address returned."
        return base_result

    base_result["http_status"] = response.status_code
    headers_lower = {str(k).lower(): str(v).lower() for k, v in response.headers.items()}
    content_type = headers_lower.get("content-type", "")
    body_text = response.text or ""
    is_challenge = (
        "cf-mitigated" in headers_lower
        or "just a moment" in body_text[:3000].lower()
        or "<html" in body_text[:500].lower()
    )
    if response.status_code == 403 and is_challenge:
        base_result["status"] = "blocked_by_cloudflare_challenge"
        base_result["note"] = "Provider returned a Cloudflare challenge (HTTP 403). No data returned."
        return base_result
    if response.status_code != 200:
        base_result["status"] = "error"
        base_result["note"] = f"Provider answered HTTP {response.status_code}. No data returned."
        return base_result
    if "json" not in content_type and not body_text.lstrip().startswith(("{", "[")):
        base_result["status"] = "invalid_response"
        base_result["note"] = "Provider did not return JSON. No data returned."
        return base_result
    try:
        data = response.json()
    except Exception:
        base_result["status"] = "invalid_response"
        base_result["note"] = "Provider response was not valid JSON. No data returned."
        return base_result

    fields, missing, recognized = parse_provider_fields(data)
    result = dict(base_result)
    result.update({
        "ok": True,
        "status": "ok" if recognized else "ok_schema_unrecognized",
        "fields": fields,
        "missing_fields": missing,
        "raw": data,
        "note": (
            "Synthetic test data returned by provider. Response schema is not officially documented; fields are mapped only when key names match and raw JSON is preserved."
            if recognized else
            "Provider returned JSON, but no known address key names were found. Raw JSON is preserved; no fields were guessed."
        ),
    })
    if use_cache and settings.FAKEADDRESSGENERATOR_CACHE_TTL > 0:
        _CACHE[cache_key] = (now + settings.FAKEADDRESSGENERATOR_CACHE_TTL, copy.deepcopy(result))
    return result
