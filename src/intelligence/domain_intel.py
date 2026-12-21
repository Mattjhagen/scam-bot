"""Domain / URL intelligence with SSRF-safe inspection and optional providers.

We never load a suspicious URL in a user's browser, never execute downloads,
and refuse private, loopback and link-local targets. The URL is stored exactly
as received (original_url) and separately normalized.
"""

import ipaddress
import logging
import socket
import ssl
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse, urlunparse

import httpx
from sqlalchemy.orm import Session

from ..config import settings
from ..core.models import DomainIntel, IntelligenceLookup, IntelEntity
from ..integrations import urlhaus, urlscan, virustotal
from ..core.security import log_event

logger = logging.getLogger("scambot.intelligence.domain")

MAX_REDIRECTS = 3


class UnsafeURLError(ValueError):
    """Raised when a URL points at a private or non-public address (SSRF guard)."""


def parse_url(url: str) -> dict:
    raw = (url or "").strip()
    parsed = urlparse(raw if "://" in raw else "http://" + raw)
    host = (parsed.hostname or "").lower().rstrip(".")
    parts = host.split(".") if host else []
    tld = parts[-1] if len(parts) > 1 else ""
    domain = ".".join(parts[-2:]) if len(parts) > 1 else host
    subdomain = ".".join(parts[:-2]) if len(parts) > 2 else ""
    normalized = urlunparse((parsed.scheme or "http", host, parsed.path or "/", parsed.params, parsed.query, ""))
    return {
        "original_url": raw,
        "normalized_url": normalized,
        "domain": domain,
        "subdomain": subdomain,
        "tld": tld,
        "scheme": parsed.scheme or "http",
        "host": host,
    }


BLOCKED_HOSTNAMES = {
    "metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal",
    "localhost", "localhost.localdomain", "ip6-localhost", "host.docker.internal", "gateway.docker.internal",
}


def _is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip).split("%")[0])
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    # is_global excludes private, loopback, link-local, CGNAT 100.64/10, reserved, unspecified, multicast.
    return bool(addr.is_global) and not (
        addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
        or addr.is_reserved or addr.is_unspecified
    )


def assert_public_url(url: str) -> str:
    """SSRF guard: only http(s), public hostnames and public IP addresses on every resolved record."""
    if len(url or "") > 2048:
        raise UnsafeURLError("URL is too long")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise UnsafeURLError("Only http and https URLs are allowed")
    if parsed.username or parsed.password:
        raise UnsafeURLError("URLs with embedded credentials are not allowed")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or host in BLOCKED_HOSTNAMES or host.endswith((".local", ".internal", ".localhost", ".home.arpa")):
        raise UnsafeURLError("Local or metadata hostnames are not allowed")
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise UnsafeURLError("Invalid port") from exc
    if port < 1 or port > 65535:
        raise UnsafeURLError("Invalid port")
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise UnsafeURLError("Host does not resolve") from exc
    if not infos:
        raise UnsafeURLError("Host does not resolve")
    for info in infos:
        ip = info[4][0]
        if not _is_public_ip(ip):
            raise UnsafeURLError("URL resolves to a non-public address")
    return host


def _ssl_info(host: str, timeout: float) -> dict:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
        issuer = {k: v for pair in cert.get("issuer", ()) for k, v in pair}
        return {"ssl_issuer": issuer.get("organizationName") or issuer.get("commonName"), "ssl_expires": cert.get("notAfter")}
    except Exception:
        return {"ssl_issuer": None, "ssl_expires": None}


def safe_inspect_url(db: Session, url: str, fetch: bool = True) -> dict:
    """Inspect a URL server-side with SSRF checks, redirect limit, timeout and byte cap."""
    info = parse_url(url)
    result = {
        "url": info, "http_status": None, "redirect_chain": [], "server": None,
        "ip_address": None, "ssl_issuer": None, "ssl_expires": None,
        "fetched": False, "note": None,
    }
    if not info["host"]:
        result["note"] = "Invalid URL"
        return result
    if not fetch:
        result["note"] = "Network inspection not requested"
        return result
    try:
        host = assert_public_url(info["normalized_url"])
    except UnsafeURLError as exc:
        result["note"] = f"Blocked by SSRF guard: {exc}"
        log_event("ssrf_blocked", "warning", detail=f"reason={exc}", actor="url_inspect")
        return result
    if not settings.INTEL_SAFE_FETCH:
        result["note"] = "Network inspection disabled (INTEL_SAFE_FETCH=false)"
        return result
    try:
        try:
            result["ip_address"] = socket.gethostbyname(host)
        except OSError:
            pass
        if info["scheme"] == "https":
            result.update(_ssl_info(host, settings.INTEL_FETCH_TIMEOUT))
        current = info["normalized_url"]
        with httpx.Client(timeout=settings.INTEL_FETCH_TIMEOUT, follow_redirects=False, headers={"User-Agent": "PackieAI-Intel/1.0"}) as client:
            for _ in range(MAX_REDIRECTS + 1):
                assert_public_url(current)  # re-check every hop (redirect SSRF)
                with client.stream("GET", current) as response:
                    result["http_status"] = response.status_code
                    result["server"] = response.headers.get("server")
                    if response.status_code in (301, 302, 303, 307, 308):
                        location = response.headers.get("location")
                        if not location:
                            break
                        current = str(httpx.URL(current).join(location))
                        result["redirect_chain"].append(current)
                        continue
                    result["fetched"] = True
                    # Read only a small capped amount of headers/body metadata; never save or execute.
                    total = 0
                    for chunk in response.iter_bytes():
                        total += len(chunk)
                        if total >= settings.INTEL_FETCH_MAX_BYTES:
                            break
                    break
    except UnsafeURLError as exc:
        result["note"] = f"Blocked by SSRF guard: {exc}"
        result["fetched"] = False
        result["http_status"] = None
        log_event("ssrf_blocked", "warning", detail=f"reason={exc}", actor="url_inspect")
    except Exception as exc:
        logger.info("Safe URL inspection failed for %s: %s", info["host"], exc)
        result["note"] = "Inspection failed (timeout or network error)"
    return result


def sync_domain(db: Session, url: str) -> DomainIntel:
    info = parse_url(url)
    domain = info["domain"]
    row = db.query(DomainIntel).filter_by(domain=domain).first()
    if row is None:
        row = DomainIntel(domain=domain)
        db.add(row)
    if not row.original_url_sample:
        row.original_url_sample = info["original_url"]
    now = datetime.now(timezone.utc)
    if row.first_seen is None:
        row.first_seen = now
    row.last_seen = now
    row.meta_json = {**(row.meta_json or {}), "last_original_url": info["original_url"], "last_normalized_url": info["normalized_url"]}
    db.flush()
    return row


def serialize_domain(row: DomainIntel) -> dict:
    return {
        "id": row.id,
        "domain": row.domain,
        "original_url_sample": row.original_url_sample,
        "registrar": row.registrar,
        "created_date": row.created_date,
        "domain_age_days": row.domain_age_days,
        "nameservers": row.nameservers,
        "ip_address": row.ip_address,
        "asn": row.asn,
        "hosting": row.hosting,
        "ssl_issuer": row.ssl_issuer,
        "ssl_expires": row.ssl_expires,
        "redirect_chain": row.redirect_chain_json or [],
        "http_status": row.http_status,
        "risk_indicators": row.risk_indicators_json or {},
        "first_seen": row.first_seen.isoformat() if row.first_seen else None,
        "last_seen": row.last_seen.isoformat() if row.last_seen else None,
        "last_lookup_at": row.last_lookup_at.isoformat() if row.last_lookup_at else None,
        "meta": row.meta_json or {},
    }


def enrich_domain(db: Session, url: str, fetch: bool = True) -> dict:
    row = sync_domain(db, url)
    info = parse_url(url)
    inspected = safe_inspect_url(db, info["normalized_url"], fetch=fetch)
    now = datetime.now(timezone.utc)
    if inspected.get("fetched") or inspected.get("http_status"):
        row.http_status = inspected.get("http_status")
        row.ip_address = inspected.get("ip_address") or row.ip_address
        row.ssl_issuer = inspected.get("ssl_issuer") or row.ssl_issuer
        row.ssl_expires = inspected.get("ssl_expires") or row.ssl_expires
        row.redirect_chain_json = inspected.get("redirect_chain") or []
    risk = dict(row.risk_indicators_json or {})
    lookups = []
    for name, fn in (
        ("urlhaus", lambda: urlhaus.lookup_url(info["normalized_url"])),
        ("virustotal", lambda: virustotal.lookup_domain(row.domain)),
        ("urlscan", lambda: urlscan.lookup_domain(row.domain)),
    ):
        res = fn()
        db.add(IntelligenceLookup(
            kind="domain", value=row.domain, provider=res.get("provider", name),
            status="ok" if res.get("available") else "unavailable", result_json=res,
        ))
        risk[name] = res
        lookups.append(res)
        if res.get("available"):
            if name == "virustotal":
                row.registrar = res.get("registrar") or row.registrar
                if res.get("creation_date"):
                    try:
                        created = datetime.fromtimestamp(int(res["creation_date"]), tz=timezone.utc)
                        row.created_date = created.date().isoformat()
                        row.domain_age_days = (now - created).days
                    except Exception:
                        pass
            if name == "urlscan" and res.get("top_result") and not row.original_url_sample:
                row.original_url_sample = res["top_result"]
    row.risk_indicators_json = risk
    row.last_lookup_at = now
    row.meta_json = {**(row.meta_json or {}), "inspection": {k: v for k, v in inspected.items() if k != "url"}, "dns_note": inspected.get("note")}
    db.commit()
    data = serialize_domain(row)
    data["inspection"] = inspected
    data["lookups"] = lookups
    return data


def list_domains(db: Session, q: Optional[str] = None, limit: int = 100, offset: int = 0) -> list[dict]:
    for (value,) in db.query(IntelEntity.value).filter(IntelEntity.kind == "url").distinct().all():
        if value:
            sync_domain(db, value)
    db.commit()
    query = db.query(DomainIntel)
    if q:
        query = query.filter(DomainIntel.domain.ilike(f"%{q}%"))
    rows = query.order_by(DomainIntel.last_seen.desc().nullslast(), DomainIntel.id.desc()).offset(offset).limit(limit).all()
    return [serialize_domain(r) for r in rows]


def recent_lookups(db: Session, kind: Optional[str] = None, limit: int = 50) -> list[dict]:
    query = db.query(IntelligenceLookup)
    if kind:
        query = query.filter_by(kind=kind)
    rows = query.order_by(IntelligenceLookup.id.desc()).limit(limit).all()
    return [{
        "id": r.id, "kind": r.kind, "value": r.value, "provider": r.provider,
        "status": r.status, "result": r.result_json or {},
        "looked_up_at": r.looked_up_at.isoformat() if r.looked_up_at else None,
    } for r in rows]
