"""Public routes for Photon webhooks and tracked evidence links."""

import base64
import ipaddress
import json
import logging
from datetime import datetime, timezone
from typing import Optional

import httpx
from fastapi import APIRouter, BackgroundTasks, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from ..config import settings
from ..core.database import SessionLocal
from ..core.models import TrackedHit, TrackedLink, WebhookEvent
from ..messaging.agent import process_webhook_event_async
from ..messaging.photon import verify_photon_webhook

logger = logging.getLogger("scambot.tracking")

router = APIRouter()

# 1x1 transparent PNG
PIXEL_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
)

BOT_UA_RE = (
    "bot", "crawler", "spider", "preview", "facebookexternalhit", "telegrambot",
    "whatsapp", "applebot", "skype", "curl/", "wget", "python-requests", "httpx",
    "headless", "slackbot", "discordbot", "linkpreview", "embedly", "bingpreview",
    "google-inspectiontool", "lighthouse",
)

STORED_HEADER_KEYS = (
    "user-agent", "accept-language", "referer", "origin",
    "x-forwarded-for", "x-real-ip", "cf-ipcountry", "cf-region", "cf-ipcity",
    "cf-connecting-ip", "x-vercel-ip-country", "x-vercel-ip-city", "x-vercel-ip-country-region",
    "sec-ch-ua", "sec-ch-ua-platform", "sec-ch-ua-mobile",
)


def is_bot_agent(user_agent: str) -> bool:
    ua = (user_agent or "").lower()
    return any(token in ua for token in BOT_UA_RE)


def _client_ip(request: Request) -> Optional[str]:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return (
        request.headers.get("cf-connecting-ip")
        or request.headers.get("x-real-ip")
        or (request.client.host if request.client else None)
    )


def _is_public_ip(ip: Optional[str]) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_global and not addr.is_private and not addr.is_loopback
    except ValueError:
        return False


def _geo_lookup_sync(ip: str) -> dict:
    """Coarse IP geolocation via the free ip-api.com endpoint (no key). Best effort."""
    try:
        with httpx.Client(timeout=2.5) as client:
            resp = client.get(
                f"http://ip-api.com/json/{ip}",
                params={"fields": "status,country,regionName,city,isp,org,as,lat,lon,timezone"},
            )
        data = resp.json()
        if data.get("status") == "success":
            return {
                "country": data.get("country"),
                "region": data.get("regionName"),
                "city": data.get("city"),
                "isp": data.get("isp") or data.get("org"),
                "asn": data.get("as"),
                "latitude": data.get("lat"),
                "longitude": data.get("lon"),
                "timezone": data.get("timezone"),
            }
    except Exception as exc:
        logger.debug("[TRACK] GeoIP lookup failed for %s: %s", ip, exc)
    return {}


def record_hit(db, link: TrackedLink, request: Request, hit_type: str = "link") -> TrackedHit:
    headers = request.headers
    user_agent = headers.get("user-agent") or ""
    ip = _client_ip(request)
    is_bot = is_bot_agent(user_agent)
    geo = {
        "country": headers.get("cf-ipcountry") or headers.get("x-vercel-ip-country"),
        "region": headers.get("cf-region") or headers.get("x-vercel-ip-country-region"),
        "city": headers.get("cf-ipcity") or headers.get("x-vercel-ip-city"),
        "isp": None, "asn": None, "latitude": None, "longitude": None, "timezone": None,
    }
    if not is_bot and settings.GEOIP_ENABLED and getattr(settings, "ENV", "") != "testing" and _is_public_ip(ip):
        fetched = _geo_lookup_sync(ip)
        for key, value in fetched.items():
            if value is not None:
                geo[key] = value
    stored_headers = {k: headers.get(k) for k in STORED_HEADER_KEYS if headers.get(k)}
    hit = TrackedHit(
        link_id=link.id,
        hit_type=hit_type,
        ip=ip,
        user_agent=user_agent[:1000] if user_agent else None,
        accept_language=headers.get("accept-language"),
        referer=headers.get("referer"),
        country=geo.get("country"),
        region=geo.get("region"),
        city=geo.get("city"),
        isp=geo.get("isp"),
        asn=geo.get("asn"),
        latitude=geo.get("latitude"),
        longitude=geo.get("longitude"),
        timezone=geo.get("timezone"),
        is_bot=is_bot,
        headers_json=stored_headers,
        created_at=datetime.now(timezone.utc),
    )
    db.add(hit)
    link.hit_count = (link.hit_count or 0) + 1
    db.commit()
    logger.info("[TRACK] %s hit link=%s type=%s bot=%s ip=%s", hit_type, link.token, hit_type, is_bot, ip)
    return hit


def _photo_page_html(token: str, label: str) -> str:
    """Mock 'photo of my card' page. Logs the open and embeds a tracking pixel."""
    label_safe = (label or "IMG_2041.jpg").replace("<", "").replace(">", "")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>{label_safe}</title>
<style>
 body {{ margin:0; background:#0b0f17; color:#e5e7eb; font-family:-apple-system,Segoe UI,Roboto,sans-serif; }}
 header {{ padding:14px 18px; background:#111827; border-bottom:1px solid #1f2937; font-size:14px; color:#9ca3af; }}
 main {{ max-width:640px; margin:24px auto; padding:0 16px; }}
 .photo {{ background:#fff; border-radius:12px; padding:10px; box-shadow:0 10px 40px rgba(0,0,0,.5); }}
 .caption {{ margin-top:14px; color:#9ca3af; font-size:13px; text-align:center; }}
</style></head>
<body>
<header>Shared photo &middot; {label_safe}</header>
<main>
  <div class="photo">
    <svg viewBox="0 0 640 404" width="100%" role="img" aria-label="Photo">
      <defs>
        <linearGradient id="card" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stop-color="#1e3a8a"/><stop offset="1" stop-color="#0f172a"/>
        </linearGradient>
        <filter id="blur"><feGaussianBlur stdDeviation="2.2"/></filter>
      </defs>
      <rect width="640" height="404" fill="#c8b89a"/>
      <rect x="90" y="60" width="460" height="284" rx="22" fill="url(#card)"/>
      <rect x="122" y="100" width="72" height="52" rx="8" fill="#fbbf24"/>
      <g filter="url(#blur)" fill="#e2e8f0" opacity="0.9">
        <rect x="122" y="190" width="300" height="18" rx="6"/>
        <rect x="122" y="222" width="240" height="18" rx="6"/>
        <rect x="122" y="282" width="140" height="16" rx="6"/>
        <rect x="470" y="278" width="48" height="24" rx="6"/>
      </g>
      <text x="320" y="388" text-anchor="middle" font-family="sans-serif" font-size="16" fill="#6b5b45">IMG_2041 &middot; shared photo</text>
    </svg>
  </div>
  <div class="caption">Opened from a secure share link.</div>
</main>
<img src="/t/{token}.png" width="1" height="1" alt="" style="position:absolute;left:-9999px">
</body></html>"""


@router.post("/webhooks/photon")
async def photon_webhook(request: Request, background_tasks: BackgroundTasks):
    raw_body = await request.body()
    secret = settings.PHOTON_WEBHOOK_SECRET
    if secret:
        if not verify_photon_webhook(raw_body, request.headers, secret):
            logger.warning("[WEBHOOK] Photon signature verification failed")
            return JSONResponse({"ok": False, "error": "invalid signature"}, status_code=400)
    else:
        logger.warning("[WEBHOOK] PHOTON_WEBHOOK_SECRET is not set; accepting unsigned webhook (development only)")

    try:
        event = json.loads(raw_body.decode("utf-8") or "{}")
    except (ValueError, UnicodeDecodeError):
        return JSONResponse({"ok": False, "error": "invalid json"}, status_code=400)
    if not isinstance(event, dict):
        return JSONResponse({"ok": False, "error": "invalid event"}, status_code=400)

    event_id = request.headers.get("webhook-id") or event.get("id") or ""
    event_type = event.get("type") or ""
    if not event_id:
        return JSONResponse({"ok": False, "error": "missing event id"}, status_code=400)

    db = SessionLocal()
    try:
        existing = db.query(WebhookEvent).filter_by(event_id=event_id).first()
        if existing:
            return JSONResponse({"ok": True, "duplicate": True})
        stored = WebhookEvent(
            event_id=event_id,
            event_type=event_type,
            payload_json=event,
            processed=not event_type.startswith("message."),
            received_at=datetime.now(timezone.utc),
        )
        db.add(stored)
        try:
            db.commit()
        except Exception:
            db.rollback()
            return JSONResponse({"ok": True, "duplicate": True})
    finally:
        db.close()

    if event_type.startswith("message."):
        background_tasks.add_task(process_webhook_event_async, event_id)

    return JSONResponse({"ok": True, "event": event_type}, status_code=200)


@router.get("/t/{token}.png")
async def tracked_pixel(token: str, request: Request):
    db = SessionLocal()
    try:
        link = db.query(TrackedLink).filter_by(token=token).first()
        if link:
            record_hit(db, link, request, hit_type="pixel")
    finally:
        db.close()
    return Response(content=PIXEL_PNG, media_type="image/png", headers={"Cache-Control": "no-store"})


@router.get("/t/{token}")
async def tracked_link(token: str, request: Request):
    db = SessionLocal()
    try:
        link = db.query(TrackedLink).filter_by(token=token).first()
        if not link:
            return Response(content="Not found", status_code=404, media_type="text/plain")
        record_hit(db, link, request, hit_type="link")
        kind = link.kind or "photo"
        if kind == "redirect" and link.target_url:
            return RedirectResponse(url=link.target_url, status_code=302)
        if kind == "page":
            html = (
                "<!DOCTYPE html><html><head><meta charset='utf-8'><title>Shared link</title></head>"
                f"<body><p>Loading shared content...</p><img src='/t/{token}.png' width='1' height='1' alt=''></body></html>"
            )
            return HTMLResponse(html, headers={"Cache-Control": "no-store"})
        return HTMLResponse(_photo_page_html(token, link.label or "Shared photo"), headers={"Cache-Control": "no-store"})
    finally:
        db.close()
