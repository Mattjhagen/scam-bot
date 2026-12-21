"""AI provider settings (OpenAI-compatible endpoints) with encrypted API keys.

Active provider stored in the database overrides the .env AI settings for reply
generation. When no active provider exists, the .env values are used.
"""

import base64
import hashlib
import ipaddress
import logging
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlparse

from cryptography.fernet import Fernet, InvalidToken
from sqlalchemy.orm import Session

from ..config import settings
from .models import AIConfig

logger = logging.getLogger("scambot.ai_config")

PROVIDER_PRESETS = [
    {"provider": "groq", "label": "Groq", "base_url": "https://api.groq.com/openai/v1", "model": "openai/gpt-oss-120b", "key_required": True},
    {"provider": "openai", "label": "OpenAI", "base_url": "https://api.openai.com/v1", "model": "gpt-4o-mini", "key_required": True},
    {"provider": "openrouter", "label": "OpenRouter", "base_url": "https://openrouter.ai/api/v1", "model": "openai/gpt-4o-mini", "key_required": True},
    {"provider": "together", "label": "Together AI", "base_url": "https://api.together.xyz/v1", "model": "meta-llama/Meta-Llama-3.1-8B-Instruct-Turbo", "key_required": True},
    {"provider": "ollama", "label": "Ollama (local OpenAI-compatible server)", "base_url": "http://host.docker.internal:11434/v1", "model": "llama3.1", "key_required": False},
    {"provider": "custom", "label": "Custom OpenAI-compatible server", "base_url": "http://localhost:11434/v1", "model": "", "key_required": False},
]
ALLOWED_PROVIDERS = {p["provider"] for p in PROVIDER_PRESETS}


class AIConfigError(ValueError):
    pass


def _fernet() -> Fernet:
    secret = getattr(settings, "SETTINGS_SECRET_KEY", "") or settings.API_KEY or "packieai-local-settings"
    digest = hashlib.sha256(("packieai-ai-settings:" + secret).encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt_key(value: Optional[str]) -> Optional[str]:
    if value is None or value == "":
        return None
    return _fernet().encrypt(value.encode("utf-8")).decode("utf-8")


def decrypt_key(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    try:
        return _fernet().decrypt(value.encode("utf-8")).decode("utf-8")
    except InvalidToken:
        logger.warning("Stored AI key could not be decrypted (did API_KEY or SETTINGS_SECRET_KEY change?)")
        return None


def mask_key(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    if len(value) <= 4:
        return "*" * len(value)
    return "*" * min(8, len(value) - 4) + value[-4:]


METADATA_HOSTNAMES = {"metadata", "metadata.google.internal", "metadata.goog", "instance-data"}
LOCAL_PROVIDERS = {"ollama", "custom"}


def _host_is_local_or_private(host: str) -> bool:
    host = host.lower().rstrip(".")
    if host in ("localhost", "host.docker.internal", "gateway.docker.internal") or host.endswith((".local", ".internal", ".localhost")):
        return True
    try:
        addr = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return (not addr.is_global) or addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_unspecified


def _host_is_metadata_or_link_local(host: str) -> bool:
    host = host.lower().rstrip(".")
    if host in METADATA_HOSTNAMES:
        return True
    try:
        addr = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    # AWS IPv6 instance metadata endpoint.
    if addr == ipaddress.ip_address("fd00:ec2::254"):
        return True
    return addr.is_link_local or addr.is_unspecified or addr.is_multicast


def validate_base_url(url: str, provider: Optional[str] = None) -> str:
    url = (url or "").strip().rstrip("/")
    if not url:
        raise AIConfigError("Base URL is required (for example https://api.groq.com/openai/v1)")
    if len(url) > 500:
        raise AIConfigError("Base URL is too long")
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise AIConfigError("Base URL must start with http:// or https:// and include a host")
    if parsed.username or parsed.password:
        raise AIConfigError("Do not put credentials in the Base URL. Use the API key field.")
    host = parsed.hostname.lower().rstrip(".")
    # SSRF guard: never allow cloud metadata or link-local targets, for any provider.
    if _host_is_metadata_or_link_local(host):
        raise AIConfigError("Metadata, link-local and private network hostnames are not allowed as a Base URL")
    # Local/private targets are only for a local model server (Ollama or custom).
    prov = (provider or "").strip().lower()
    if prov not in LOCAL_PROVIDERS and _host_is_local_or_private(host):
        raise AIConfigError("Localhost and private network Base URLs are only allowed for the ollama or custom provider")
    if parsed.scheme == "http" and prov not in LOCAL_PROVIDERS and prov:
        raise AIConfigError("Remote AI providers must use https://")
    return url


def serialize_config(row: AIConfig) -> dict:
    key = decrypt_key(row.api_key_encrypted)
    return {
        "id": row.id,
        "name": row.name,
        "provider": row.provider,
        "base_url": row.base_url,
        "model": row.model,
        "api_key_masked": mask_key(key),
        "has_api_key": bool(row.api_key_encrypted),
        "is_active": bool(row.is_active),
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "updated_at": row.updated_at.isoformat() if row.updated_at else None,
        "last_test_ok": row.last_test_ok,
        "last_tested_at": row.last_tested_at.isoformat() if row.last_tested_at else None,
    }


def list_configs(db: Session) -> list[AIConfig]:
    return db.query(AIConfig).order_by(AIConfig.is_active.desc(), AIConfig.id.asc()).all()


def solve_api_key(provider: str, api_key: Optional[str]) -> Optional[str]:
    """Ollama and local OpenAI-compatible servers accept a placeholder key."""
    key = (api_key or "").strip()
    if key:
        return key
    if provider in ("ollama", "custom"):
        return "ollama"
    return None


def create_config(
    db: Session, *, name: str, provider: str, base_url: str, model: str,
    api_key: Optional[str] = None, activate: bool = True,
) -> AIConfig:
    provider = (provider or "custom").strip().lower()
    if provider not in ALLOWED_PROVIDERS:
        raise AIConfigError(f"provider must be one of: {', '.join(sorted(ALLOWED_PROVIDERS))}")
    name = (name or "").strip()
    if not name:
        name = provider.title()
    if len(name) > 120:
        raise AIConfigError("Name is too long")
    base_url = validate_base_url(base_url, provider)
    model = (model or "").strip()
    if not model:
        raise AIConfigError("Model name is required")
    if len(model) > 200:
        raise AIConfigError("Model name is too long")
    key = solve_api_key(provider, api_key)
    if key is None:
        raise AIConfigError("API key is required for this provider")
    if len(key) > 500:
        raise AIConfigError("API key is too long")
    if activate:
        db.query(AIConfig).update({AIConfig.is_active: False})
    row = AIConfig(
        name=name, provider=provider, base_url=base_url, model=model,
        api_key_encrypted=encrypt_key(key), is_active=bool(activate),
        created_at=datetime.now(timezone.utc), updated_at=datetime.now(timezone.utc),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def activate_config(db: Session, config_id: int) -> Optional[AIConfig]:
    row = db.query(AIConfig).filter_by(id=config_id).first()
    if not row:
        return None
    db.query(AIConfig).filter(AIConfig.id != row.id).update({AIConfig.is_active: False})
    row.is_active = True
    row.updated_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(row)
    return row


def delete_config(db: Session, config_id: int) -> bool:
    row = db.query(AIConfig).filter_by(id=config_id).first()
    if not row:
        return False
    db.delete(row)
    db.commit()
    return True


def resolve_ai_config(db: Optional[Session] = None) -> Optional[dict]:
    """Return the active provider config, or None to use the .env values."""
    own_session = False
    if db is None:
        try:
            from .database import SessionLocal
            db = SessionLocal()
            own_session = True
        except Exception:
            return None
    try:
        row = db.query(AIConfig).filter_by(is_active=True).first()
        if not row:
            return None
        key = decrypt_key(row.api_key_encrypted)
        if not key:
            return None
        return {
            "id": row.id, "provider": row.provider, "base_url": row.base_url,
            "api_key": key, "model": row.model,
        }
    except Exception as exc:
        logger.debug("Could not load AI config: %s", exc)
        return None
    finally:
        if own_session and db is not None:
            db.close()


def env_fallback_summary() -> dict:
    return {
        "base_url": settings.OPENAI_BASE_URL,
        "model": settings.OPENAI_MODEL,
        "api_key_configured": bool(settings.OPENAI_API_KEY),
        "api_key_masked": mask_key(settings.OPENAI_API_KEY),
    }
