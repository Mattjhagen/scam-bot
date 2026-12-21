"""Settings API: Cloudflare Access identity, AI provider keys (OpenAI-compatible) and connection tests."""

from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from ..config import settings
from ..core import ai_config, cf_access
from ..core.database import get_db
from ..core.models import AIConfig
from .routes import API_KEY_HEADER, _require_api_key

router = APIRouter()


def _auth(api_key: Optional[str] = Depends(API_KEY_HEADER)) -> None:
    _require_api_key(api_key)


@router.get("/api/auth/me")
def auth_me(request: Request):
    """Who is signed in through Cloudflare Access (or that the email gate is off)."""
    return cf_access.access_identity(request)


@router.get("/api/settings/ai", dependencies=[Depends(_auth)])
def get_ai_settings(db: Session = Depends(get_db)):
    rows = ai_config.list_configs(db)
    active = next((ai_config.serialize_config(r) for r in rows if r.is_active), None)
    return {
        "active": active,
        "providers": [ai_config.serialize_config(r) for r in rows],
        "presets": ai_config.PROVIDER_PRESETS,
        "env_fallback": ai_config.env_fallback_summary(),
        "note": "API keys are stored encrypted and never shown again. Leave the key blank for Ollama or a local server.",
    }


@router.post("/api/settings/ai", status_code=201, dependencies=[Depends(_auth)])
def add_ai_provider(payload: dict, db: Session = Depends(get_db)):
    try:
        row = ai_config.create_config(
            db,
            name=str(payload.get("name") or ""),
            provider=str(payload.get("provider") or "custom"),
            base_url=str(payload.get("base_url") or ""),
            model=str(payload.get("model") or ""),
            api_key=(str(payload.get("api_key")) if payload.get("api_key") is not None else None),
            activate=bool(payload.get("activate", True)),
        )
    except ai_config.AIConfigError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return ai_config.serialize_config(row)


@router.patch("/api/settings/ai/{config_id}", dependencies=[Depends(_auth)])
def update_ai_provider(config_id: int, payload: dict, db: Session = Depends(get_db)):
    row = db.query(AIConfig).filter_by(id=config_id).first()
    if not row:
        raise HTTPException(status_code=404, detail="AI provider not found")
    try:
        if payload.get("name") is not None:
            name = str(payload["name"]).strip()
            if not name:
                raise ai_config.AIConfigError("Name is required")
            row.name = name[:120]
        if payload.get("base_url") is not None:
            row.base_url = ai_config.validate_base_url(str(payload["base_url"]), row.provider)
        if payload.get("model") is not None:
            model = str(payload["model"]).strip()
            if not model:
                raise ai_config.AIConfigError("Model name is required")
            row.model = model[:200]
        if payload.get("api_key"):
            key = str(payload["api_key"]).strip()
            if len(key) > 500:
                raise ai_config.AIConfigError("API key is too long")
            row.api_key_encrypted = ai_config.encrypt_key(key)
        row.updated_at = datetime.now(timezone.utc)
        if payload.get("activate"):
            db.query(AIConfig).filter(AIConfig.id != row.id).update({AIConfig.is_active: False})
            row.is_active = True
        db.commit()
        db.refresh(row)
    except ai_config.AIConfigError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    return ai_config.serialize_config(row)


@router.post("/api/settings/ai/{config_id}/activate", dependencies=[Depends(_auth)])
def activate_ai_provider(config_id: int, db: Session = Depends(get_db)):
    row = ai_config.activate_config(db, config_id)
    if not row:
        raise HTTPException(status_code=404, detail="AI provider not found")
    return ai_config.serialize_config(row)


@router.delete("/api/settings/ai/{config_id}", dependencies=[Depends(_auth)])
def delete_ai_provider(config_id: int, db: Session = Depends(get_db)):
    if not ai_config.delete_config(db, config_id):
        raise HTTPException(status_code=404, detail="AI provider not found")
    remaining = db.query(AIConfig).filter_by(is_active=True).first()
    return {"deleted": True, "active": ai_config.serialize_config(remaining) if remaining else None}


def _pick_url(base_url: str) -> str:
    base = base_url.strip().rstrip("/")
    if base.endswith("/models"):
        return base
    return base + "/models"


@router.post("/api/settings/ai/test", dependencies=[Depends(_auth)])
def test_ai_provider(payload: dict = None, db: Session = Depends(get_db)):
    """Call the OpenAI-compatible GET /models endpoint to check URL, key and reachability."""
    payload = payload or {}
    config_id = payload.get("id")
    base_url = payload.get("base_url")
    provider = str(payload.get("provider") or "custom").lower()
    api_key = payload.get("api_key")
    row = None
    if config_id is not None:
        row = db.query(AIConfig).filter_by(id=config_id).first()
        if not row:
            raise HTTPException(status_code=404, detail="AI provider not found")
        base_url = base_url or row.base_url
        provider = row.provider
        if not api_key:
            api_key = ai_config.decrypt_key(row.api_key_encrypted)
    try:
        url = _pick_url(ai_config.validate_base_url(str(base_url or ""), provider))
    except ai_config.AIConfigError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    key = ai_config.solve_api_key(provider, api_key)
    try:
        response = httpx.get(
            url,
            headers={"Authorization": f"Bearer {key}"} if key else {},
            timeout=min(10.0, settings.INTEL_FETCH_TIMEOUT + 2),
            follow_redirects=False,  # no redirect SSRF: a provider must answer directly
        )
        status_code = response.status_code
        ok = status_code == 200
        models = []
        if ok:
            content = response.content or b""
            if len(content) > settings.INTEL_FETCH_MAX_BYTES:
                ok = False
                result_error = "Server response is too large"
            else:
                result_error = None
                try:
                    data = response.json()
                    items = data.get("data") if isinstance(data, dict) else data
                    if isinstance(items, list):
                        models = [str(m.get("id")) for m in items if isinstance(m, dict) and m.get("id")][:80]
                except Exception:
                    models = []
        else:
            result_error = None
        result = {
            "ok": ok,
            "status_code": status_code,
            "url": url,
            "models": models,
            "error": None if ok else (
                result_error or (
                    "Server returned a redirect, which is not followed (SSRF guard)." if 300 <= status_code < 400
                    else f"Server answered HTTP {status_code}"
                )
            ),
        }
    except Exception as exc:
        result = {"ok": False, "status_code": None, "url": url, "models": [], "error": "Could not reach the server: " + str(exc)[:160]}
    if row is not None:
        row.last_test_ok = bool(result["ok"])
        row.last_tested_at = datetime.now(timezone.utc)
        db.commit()
    return result
