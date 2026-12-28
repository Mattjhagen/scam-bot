"""Authenticated notification controls: private Web Push subscriptions, alerts, silence.

Uses the same dashboard authentication as every other sensitive API: a valid API key or
a verified Cloudflare Access browser session with CSRF protection for state changes.
No push endpoint, encryption key, VAPID private key or message content is returned.
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy.orm import Session

from ..core.database import get_db
from ..notifications import push
from .routes import API_KEY_HEADER, _require_api_key

router = APIRouter()


def _auth(api_key: Optional[str] = Depends(API_KEY_HEADER)) -> None:
    _require_api_key(api_key)


class SettingsRequest(BaseModel):
    master_enabled: Optional[bool] = None
    event_preferences: Optional[dict] = None
    quiet_hours_enabled: Optional[bool] = None
    quiet_start: Optional[str] = None
    quiet_end: Optional[str] = None
    timezone: Optional[str] = None


class SilenceRequest(BaseModel):
    minutes: Optional[int] = None
    until: Optional[str] = None
    indefinite: Optional[bool] = None
    clear: Optional[bool] = None
    action: Optional[str] = None


class SubscriptionRequest(BaseModel):
    subscription: Optional[dict] = None
    endpoint: Optional[str] = None
    keys: Optional[dict] = None
    p256dh: Optional[str] = None
    auth: Optional[str] = None
    label: Optional[str] = None


class ReadRequest(BaseModel):
    alert_ids: Optional[list[str]] = None
    all: Optional[bool] = False


def _actor(request: Request, fallback: str = "dashboard-operator") -> str:
    owner = push.owner_from_request(request)
    return owner or fallback


def _status_payload(db: Session, request: Request, alerts_limit: int = 20) -> dict:
    owner = push.owner_from_request(request)
    settings_payload = push.serialize_settings(db, owner=owner)
    try:
        # Persist a new per-owner settings row so this owner is known for system alerts.
        db.commit()
    except Exception:
        db.rollback()
    return {
        "owner_scope": settings_payload.get("owner_scope"),
        "settings": settings_payload,
        "subscriptions": push.list_subscriptions(db, owner),
        "alerts": push.list_alerts(db, limit=alerts_limit, owner=owner),
        "server": {
            "push_configured": push.push_configured(),
            "vapid_public_key": push.vapid_public_key() if push.push_configured() else "",
            "vapid_validation": {
                "ok": push.push_configured(),
                "pair_match": push.validate_vapid_configuration()["pair_match"],
                "subject_valid": push.validate_vapid_configuration()["subject_valid"],
                "errors": push.validate_vapid_configuration()["errors"],
            },
            "encryption_key": push.push_secret_status(),
            "delivery_guaranteed": False,
            "delivery_acknowledgement_note": push.DELIVERY_ACK_NOTE,
            "permission_note": "Browser permission and device registration are separate. Permission granted does not guarantee display.",
            "privacy_note": push.PRIVATE_PUSH_NOTE,
        },
        "delivery_guaranteed": False,
    }


@router.get("/api/notifications", dependencies=[Depends(_auth)])
def get_notification_status(request: Request, db: Session = Depends(get_db)):
    return _status_payload(db, request, alerts_limit=20)


@router.get("/api/notifications/alerts", dependencies=[Depends(_auth)])
def get_notification_alerts(
    request: Request,
    limit: int = Query(50, ge=1, le=200),
    unread_only: bool = False,
    event_type: Optional[str] = None,
    db: Session = Depends(get_db),
):
    if event_type and event_type not in push.EVENT_TYPES:
        raise HTTPException(status_code=422, detail="Unknown notification event type")
    return push.list_alerts(
        db, limit=limit, unread_only=unread_only, event_type=event_type,
        owner=push.owner_from_request(request),
    )


@router.post("/api/notifications/alerts/read", dependencies=[Depends(_auth)])
def read_notification_alerts(payload: ReadRequest, request: Request, db: Session = Depends(get_db)):
    owner = push.owner_from_request(request)
    updated = push.mark_alerts_read(db, payload.alert_ids, all_alerts=bool(payload.all), owner=owner)
    return {"updated": updated, "unread": push.list_alerts(db, limit=1, owner=owner)["unread"]}


@router.patch("/api/notifications/settings", dependencies=[Depends(_auth)])
def update_notification_settings(payload: SettingsRequest, request: Request, db: Session = Depends(get_db)):
    try:
        return push.update_settings(
            db, payload.model_dump(exclude_unset=True), actor=_actor(request),
            owner=push.owner_from_request(request),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/api/notifications/silence", dependencies=[Depends(_auth)])
def change_notification_silence(payload: SilenceRequest, request: Request, db: Session = Depends(get_db)):
    try:
        return push.set_silence(
            db, payload.model_dump(exclude_unset=True), actor=_actor(request),
            owner=push.owner_from_request(request),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@router.post("/api/notifications/subscriptions", status_code=201, dependencies=[Depends(_auth)])
def register_notification_device(payload: SubscriptionRequest, request: Request, db: Session = Depends(get_db)):
    if not push.push_configured() or not push.push_secret_status()["configured"]:
        raise HTTPException(
            status_code=503,
            detail=(
                "Push notifications are not configured safely on the server. Check the VAPID pair, "
                "VAPID contact subject and the dedicated SETTINGS_SECRET_KEY."
            ),
        )
    body = payload.model_dump(exclude_none=True)
    if body.get("subscription") is None and (body.get("endpoint") or body.get("keys")):
        body["subscription"] = {
            "endpoint": body.get("endpoint"),
            "keys": body.get("keys") or {"p256dh": body.get("p256dh"), "auth": body.get("auth")},
        }
    try:
        serialized, error = push.register_subscription(
            db, body, push.owner_from_request(request),
            user_agent=request.headers.get("user-agent"),
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if error == "device_owned_by_other_operator":
        raise HTTPException(status_code=409, detail="This device is registered to another operator. Remove it from that account first.")
    if error == "too_many_registered_devices":
        raise HTTPException(status_code=409, detail="This operator already has the maximum of 10 registered devices.")
    if error == "encryption_key_unavailable":
        raise HTTPException(status_code=503, detail="Push subscription encryption is not configured on the server.")
    if error:
        raise HTTPException(status_code=409, detail="Device registration conflicted. Try again.")
    return serialized


@router.delete("/api/notifications/subscriptions/{subscription_id}", dependencies=[Depends(_auth)])
def remove_notification_device(subscription_id: str, request: Request, db: Session = Depends(get_db)):
    removed = push.remove_subscription(db, subscription_id, push.owner_from_request(request))
    if removed is None:
        raise HTTPException(status_code=404, detail="Registered device not found")
    return {"removed": True, "device": removed}


@router.post("/api/notifications/test", dependencies=[Depends(_auth)])
def send_test_notification(request: Request, db: Session = Depends(get_db)):
    """Create a private test alert. It still follows master, silence and quiet hours."""
    alert = push.create_test_alert(
        db, actor=_actor(request), owner=push.owner_from_request(request),
    )
    return {
        "alert": push.serialize_alert(alert) if alert is not None else None,
        "delivery_guaranteed": False,
        "note": "A test alert was recorded. Push is sent only when notifications are not disabled, silenced or in quiet hours, and a device is registered.",
    }
