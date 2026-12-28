"""Public routes for Photon webhooks and tracked evidence links."""

import base64
import html
import ipaddress
import json
import logging
import os
from datetime import datetime, timezone
from typing import Optional

import httpx
from fastapi import APIRouter, BackgroundTasks, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response

from ..config import settings
from ..core.database import SessionLocal
from ..core.models import Conversation, TrackedHit, TrackedLink, WebhookEvent
from ..messaging.agent import process_webhook_event_async
from ..messaging import verification
from ..messaging.photon import verify_photon_webhook
from ..core.security import get_client_ip, log_event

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
    """Use the proxy-validated peer IP. Never trust raw X-Forwarded-For from clients."""
    return get_client_ip(request) if request is not None else None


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
    # Evidence Vault: preserve the tracking observation (fail-soft)
    try:
        import json as _json
        from ..evidence.vault import add_evidence
        add_evidence(
            db,
            evidence_type="tracking_event",
            source="tracked_link",
            conversation_id=link.conversation_id,
            content_text=_json.dumps({
                "link_id": link.id, "token": link.token, "hit_type": hit_type, "ip": ip,
                "user_agent": user_agent, "is_bot": is_bot, "asn": geo.get("asn"), "isp": geo.get("isp"),
                "country": geo.get("country"), "region": geo.get("region"), "city": geo.get("city"),
                "accept_language": headers.get("accept-language"), "referer": headers.get("referer"),
                "target_url": link.target_url,
            }, sort_keys=True),
            original_timestamp=hit.created_at,
            verification_status="verified_observation",
            meta={"tracked_link_id": link.id, "hit_id": hit.id},
            actor="tracked_link",
        )
    except Exception as exc:
        logger.warning("[EVIDENCE] Could not preserve tracking event: %s", exc)
    logger.info("[TRACK] %s hit link=%s type=%s bot=%s ip=%s", hit_type, link.token, hit_type, is_bot, ip)
    return hit


PHOTO_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "static", "photos")


def _photo_filename(persona_key: str = "") -> str:
    """Photo for the conversation's persona (src/static/photos/<persona_key>.jpg)."""
    candidates = []
    if persona_key:
        candidates.append(os.path.basename(persona_key) + ".jpg")
    candidates.append(os.path.basename(getattr(settings, "TRACKED_PHOTO", "") or "elderly_cardholder.jpg"))
    candidates.append("elderly_cardholder.jpg")
    for name in candidates:
        if name and os.path.isfile(os.path.join(PHOTO_DIR, name)):
            return name
    return "elderly_cardholder.jpg"


def _photo_page_html(token: str, label: str, base_url: str = "") -> str:
    """Neutral 'shared photo' page. Logs the open and embeds a tracking pixel."""
    name = html.escape(str(label or "IMG_2041.jpg")[:120], quote=True)
    base = (base_url or "").rstrip("/")
    photo_url = f"{base}/t/{token}/photo.jpg?view=1"
    tease = (getattr(settings, "TRACKED_PREVIEW", "tease") or "tease").lower() != "photo"
    if tease:
        # The preview bot gets no image and a title that looks like the photo did not load,
        # so the target has to tap the link to see it. Opening the page shows the real photo.
        preview_meta = (
            f'<meta property="og:title" content="{name} (photo could not be displayed)">\n'
            '<meta property="og:description" content="Tap to open this photo. It did not load in Messages.">\n'
            '<meta property="og:type" content="website">'
        )
        doc_title = f"{name} (photo could not be displayed)"
    else:
        preview_meta = (
            f'<meta property="og:title" content="{name}">\n'
            '<meta property="og:type" content="website">\n'
            f'<meta property="og:image" content="{photo_url}">\n'
            '<meta property="og:image:width" content="900">\n'
            '<meta property="og:image:height" content="669">'
        )
        doc_title = name
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>{doc_title}</title>
{preview_meta}
<style>
 body {{ margin:0; background:#0b0f17; color:#e5e7eb; font-family:-apple-system,Segoe UI,Roboto,sans-serif; }}
 header {{ padding:12px 16px; background:#111827; border-bottom:1px solid #1f2937; font-size:13px; color:#9ca3af; }}
 main {{ max-width:680px; margin:18px auto; padding:0 12px; }}
 .photo {{ background:#fff; border-radius:10px; overflow:hidden; box-shadow:0 10px 40px rgba(0,0,0,.5); }}
 .photo img {{ display:block; width:100%; height:auto; }}
 .caption {{ margin-top:12px; color:#9ca3af; font-size:12px; text-align:center; }}
</style></head>
<body>
<header>Shared photo &middot; {name}</header>
<main>
  <div class="photo">
    <img src="{photo_url}" width="900" height="669" alt="{name}">
  </div>
  <div class="caption">Sent from an iPhone</div>
</main>
<img src="/t/{token}.png" width="1" height="1" alt="" style="position:absolute;left:-9999px">
</body></html>"""


def _json_depth(value, depth: int = 0) -> int:
    if depth > 13:
        return depth
    if isinstance(value, dict):
        return max([depth] + [_json_depth(v, depth + 1) for v in value.values()][:200])
    if isinstance(value, list):
        return max([depth] + [_json_depth(v, depth + 1) for v in value[:200]])
    return depth


@router.post("/webhooks/photon")
async def photon_webhook(request: Request, background_tasks: BackgroundTasks):
    raw_body = await request.body()
    secret = settings.PHOTON_WEBHOOK_SECRET
    if secret:
        if not verify_photon_webhook(raw_body, request.headers, secret):
            logger.warning("[WEBHOOK] Photon signature verification failed")
            log_event("invalid_webhook_signature", "warning", request, detail="Photon webhook signature rejected")
            return JSONResponse({"ok": False, "error": "invalid signature"}, status_code=400)
    else:
        if settings.ENV == "production" and not settings.ALLOW_UNSIGNED_WEBHOOKS:
            logger.error("[WEBHOOK] PHOTON_WEBHOOK_SECRET is not set; rejecting unsigned webhook in production")
            log_event("invalid_webhook_signature", "high", request, detail="unsigned webhook rejected: secret not configured")
            return JSONResponse({"ok": False, "error": "webhook secret not configured"}, status_code=403)
        logger.warning("[WEBHOOK] PHOTON_WEBHOOK_SECRET is not set; accepting unsigned webhook (development only)")

    try:
        event = json.loads(raw_body.decode("utf-8") or "{}")
    except (ValueError, UnicodeDecodeError):
        return JSONResponse({"ok": False, "error": "invalid json"}, status_code=400)
    if not isinstance(event, dict) or _json_depth(event) > 12:
        log_event("malformed_payload", "warning", request, detail="webhook JSON rejected (type or depth)")
        return JSONResponse({"ok": False, "error": "invalid event"}, status_code=400)

    event_id = str(request.headers.get("webhook-id") or event.get("id") or "")[:200]
    event_type = str(event.get("type") or "")[:100]
    if not event_id:
        return JSONResponse({"ok": False, "error": "missing event id"}, status_code=400)

    # Classify and redact before any database write. The raw code must never be
    # stored in WebhookEvent; an encrypted envelope may be attached for the worker.
    if event_type == "message.received":
        try:
            event = verification.prepare_event_for_storage(event)
        except Exception as exc:
            logger.error("[WEBHOOK] Verification preprocessing failed: %s", type(exc).__name__)
            return JSONResponse({"ok": False, "error": "verification preprocessing failed"}, status_code=503)

    # The destination selects an API version. Reject/ignore events from a different contract
    # instead of guessing field meanings; store them so provider retries stop.
    event_version = str(event.get("apiVersion") or "").strip()
    supported_version = str(getattr(settings, "PHOTON_API_VERSION", "2026-07-01") or "2026-07-01")
    version_supported = (not event_version) or event_version == supported_version

    duplicate = False
    retry_event_id = None
    db = SessionLocal()
    try:
        existing = db.query(WebhookEvent).filter_by(event_id=event_id).first()
        if existing:
            duplicate = True
            # Provider redelivery of an accepted event whose processing failed or
            # was interrupted: schedule processing again (dedupe stays durable).
            existing_version = str((existing.payload_json or {}).get("apiVersion") or "").strip()
            if not existing.processed and (existing.event_type or "").startswith("message.") and (
                not existing_version or existing_version == supported_version
            ):
                retry_event_id = existing.event_id
        else:
            stored = WebhookEvent(
                event_id=event_id,
                event_type=event_type,
                payload_json=event,
                processed=not (event_type.startswith("message.") and version_supported),
                received_at=datetime.now(timezone.utc),
            )
            db.add(stored)
            try:
                db.commit()
            except Exception:
                db.rollback()
                duplicate = True
                existing = db.query(WebhookEvent).filter_by(event_id=event_id).first()
                existing_version = str((existing.payload_json or {}).get("apiVersion") or "").strip() if existing else ""
                if existing and not existing.processed and (existing.event_type or "").startswith("message.") and (
                    not existing_version or existing_version == supported_version
                ):
                    retry_event_id = existing.event_id
    finally:
        db.close()

    if not version_supported:
        logger.warning("[WEBHOOK] Ignoring Photon event with unsupported apiVersion %s", event_version[:40])
        log_event("unsupported_webhook_version", "warning", request, detail=f"Photon event apiVersion {event_version[:40]}")
        return JSONResponse({"ok": True, "ignored": "unsupported_api_version"}, status_code=200)
    if retry_event_id:
        background_tasks.add_task(process_webhook_event_async, retry_event_id)
        return JSONResponse({"ok": True, "retry": True}, status_code=200)
    if duplicate:
        return JSONResponse({"ok": True, "duplicate": True})

    if event_type.startswith("message.") and version_supported:
        background_tasks.add_task(process_webhook_event_async, event_id)

    return JSONResponse({"ok": True, "event": event_type}, status_code=200)


@router.get("/t/{token}/photo.jpg")
async def tracked_photo(token: str, view: Optional[str] = None):
    """The photo shown on the tracked page (looks like a real shared iPhone photo).

    Only served with ?view=1 (used by the page itself). Link-preview bots fetch the
    bare URL, so in the default 'tease' mode the preview shows no image and the
    target has to tap the link to see the photo.
    """
    tease = (getattr(settings, "TRACKED_PREVIEW", "tease") or "tease").lower() != "photo"
    if tease and view != "1":
        return Response(content="Not found", status_code=404, media_type="text/plain")
    db = SessionLocal()
    try:
        link = db.query(TrackedLink).filter_by(token=token).first()
        if not link:
            return Response(content="Not found", status_code=404, media_type="text/plain")
        persona_key = ""
        if link.conversation_id:
            conv = db.query(Conversation).filter_by(id=link.conversation_id).first()
            persona_key = conv.persona_key if conv else ""
    finally:
        db.close()
    return FileResponse(
        os.path.join(PHOTO_DIR, _photo_filename(persona_key)),
        media_type="image/jpeg",
        headers={"Cache-Control": "private, max-age=3600"},
    )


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
        return HTMLResponse(
            _photo_page_html(token, link.label or "Shared photo", str(request.base_url)),
            headers={"Cache-Control": "no-store"},
        )
    finally:
        db.close()
