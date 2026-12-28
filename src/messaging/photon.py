"""Small async client for the Photon messaging API (2026-07-01) + webhook verification.

Docs: https://photon.codes/docs/beta
Base URL: https://api.photon.codes
"""

import base64
import hashlib
import hmac
import logging
import time
import uuid
from typing import Any, Mapping, Optional

import httpx

from ..config import settings

logger = logging.getLogger("scambot.photon")

API_VERSION = "2026-07-01"

# Photon 2026-07-01 outbound content support. WhatsApp Business can receive media but
# can only send text. Personal WhatsApp can send media inside its allowed context.
ATTACHMENT_CHANNELS = frozenset({"imessage", "sms", "telegram", "whatsapp", "email"})
TYPING_CHANNELS = frozenset({"imessage", "telegram"})
# Photon problem codes that mean the request may have taken effect. Never auto-retry these.
OUTCOME_UNKNOWN_CODES = frozenset({"OPERATION_OUTCOME_UNKNOWN", "IDEMPOTENCY_REQUEST_IN_PROGRESS"})
SAFE_RETRY_CODES = frozenset({"RATE_LIMITED"})


def channel_supports_attachments(channel: Optional[str]) -> bool:
    return str(channel or "").strip().lower() in ATTACHMENT_CHANNELS


def channel_supports_typing(channel: Optional[str]) -> bool:
    return str(channel or "").strip().lower() in TYPING_CHANNELS


def _parse_problem(body: Any) -> dict:
    if isinstance(body, dict):
        return body
    if isinstance(body, (bytes, bytearray)):
        try:
            body = body.decode("utf-8", errors="replace")
        except Exception:
            return {}
    if isinstance(body, str) and body.strip().startswith("{"):
        try:
            import json
            parsed = json.loads(body)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}
    return {}


class PhotonError(Exception):
    def __init__(
        self,
        message: str,
        status_code: Optional[int] = None,
        body: Any = None,
        code: Optional[str] = None,
        title: Optional[str] = None,
    ):
        super().__init__(message)
        self.status_code = status_code
        self.body = body
        problem = _parse_problem(body)
        self.code = code or (str(problem.get("code")) if problem.get("code") else None)
        self.title = title or (str(problem.get("title")) if problem.get("title") else None)
        self.detail = str(problem.get("detail"))[:500] if problem.get("detail") else None
        self.request_id = problem.get("requestId")

    @property
    def outcome_unknown(self) -> bool:
        """True when the provider may have accepted the request and the result is uncertain."""
        if self.code in OUTCOME_UNKNOWN_CODES:
            return True
        if self.status_code is None:
            return True  # transport timeout/connection failure after the request could be sent
        return self.status_code == 408 or self.status_code >= 500

    @property
    def safe_retryable(self) -> bool:
        """True only when the provider clearly rejected the request without creating a message."""
        if self.outcome_unknown:
            return False
        return self.status_code == 429 or self.code in SAFE_RETRY_CODES


def _header(headers: Mapping[str, Any], name: str) -> Optional[str]:
    """Case-insensitive header lookup that works for Starlette Headers and plain dicts."""
    try:
        value = headers.get(name)  # type: ignore[union-attr]
        if value is not None:
            return str(value)
    except Exception:
        pass
    lower = name.lower()
    for key, value in dict(headers).items():
        if str(key).lower() == lower:
            return str(value)
    return None


def _secret_key(secret: str) -> bytes:
    """Standard Webhooks secrets are 'whsec_' + base64 key."""
    secret = (secret or "").strip()
    if secret.startswith("whsec_"):
        secret = secret[len("whsec_"):]
    try:
        return base64.b64decode(secret)
    except Exception:
        return secret.encode("utf-8")


def compute_webhook_signature(secret: str, webhook_id: str, webhook_timestamp: str, raw_body: bytes) -> str:
    signed = f"{webhook_id}.{webhook_timestamp}.".encode("utf-8") + raw_body
    digest = hmac.new(_secret_key(secret), signed, hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def verify_photon_webhook(
    raw_body: bytes,
    headers: Mapping[str, Any],
    secret: str,
    tolerance_seconds: int = 300,
    now: Optional[float] = None,
) -> bool:
    """Verify a Photon webhook (Standard Webhooks: HMAC-SHA256 over id.timestamp.body)."""
    if not secret:
        return False
    webhook_id = _header(headers, "webhook-id")
    webhook_timestamp = _header(headers, "webhook-timestamp")
    webhook_signature = _header(headers, "webhook-signature")
    if not webhook_id or not webhook_timestamp or not webhook_signature:
        return False
    try:
        ts_value = int(webhook_timestamp)
    except (TypeError, ValueError):
        return False
    current = time.time() if now is None else now
    if tolerance_seconds and abs(current - ts_value) > tolerance_seconds:
        return False

    expected = compute_webhook_signature(secret, webhook_id, webhook_timestamp, raw_body)
    for entry in webhook_signature.split():
        if "," not in entry:
            continue
        version, candidate = entry.split(",", 1)
        if version.strip() == "v1" and hmac.compare_digest(candidate.strip(), expected):
            return True
    return False


def build_multipart_related(data: bytes, filename: str, content_type: str, metadata: Optional[dict] = None) -> tuple[bytes, str]:
    """Build the 'multipart/related' body for Photon attachment upload.

    Photon wants exactly two parts: a JSON part (contentType, sizeBytes, filename, metadata)
    followed by the raw file bytes. Returns (body_bytes, content_type_header).
    """
    boundary = "photon-part-" + uuid.uuid4().hex
    meta = {
        "contentType": content_type,
        "sizeBytes": len(data),
        "filename": filename,
    }
    if metadata:
        meta["metadata"] = metadata
    meta_json = __import__("json").dumps(meta).encode("utf-8")

    parts = [
        f"--{boundary}\r\n".encode(),
        b"Content-Type: application/json\r\n\r\n",
        meta_json,
        b"\r\n",
        f"--{boundary}\r\n".encode(),
        f"Content-Type: {content_type}\r\n".encode(),
        f'Content-Disposition: attachment; filename="{filename}"\r\n\r\n'.encode(),
        data,
        b"\r\n",
        f"--{boundary}--\r\n".encode(),
    ]
    return b"".join(parts), f'multipart/related; boundary="{boundary}"'


class PhotonClient:
    def __init__(
        self,
        api_key: Optional[str] = None,
        project_id: Optional[str] = None,
        base_url: Optional[str] = None,
        version: Optional[str] = None,
        timeout: float = 20.0,
    ):
        self.api_key = api_key if api_key is not None else settings.PHOTON_API_KEY
        self.project_id = project_id if project_id is not None else settings.PHOTON_PROJECT_ID
        self.base_url = (base_url or settings.PHOTON_API_BASE).rstrip("/")
        self.version = version or getattr(settings, "PHOTON_API_VERSION", API_VERSION)
        self.timeout = timeout

    @property
    def configured(self) -> bool:
        return bool(self.api_key and self.project_id)

    def _require_configured(self):
        if not self.configured:
            raise PhotonError("Photon is not configured (set PHOTON_API_KEY and PHOTON_PROJECT_ID)")

    def _headers(self, idempotency_key: Optional[str] = None, extra: Optional[dict] = None) -> dict:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Photon-Version": self.version,
        }
        if idempotency_key:
            headers["Idempotency-Key"] = idempotency_key
        if extra:
            headers.update(extra)
        return headers

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        headers: Optional[dict] = None,
        content: Any = None,
    ) -> Any:
        url = f"{self.base_url}{path}"
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.request(method, url, json=json_body, headers=headers, content=content)
        except httpx.HTTPError as exc:
            raise PhotonError(f"Photon request failed: {exc}") from exc
        if response.status_code >= 400:
            problem = _parse_problem(response.text)
            raise PhotonError(
                f"Photon API error {response.status_code}: {response.text[:500]}",
                status_code=response.status_code,
                body=problem or response.text,
                code=(str(problem.get("code")) if problem.get("code") else None),
                title=(str(problem.get("title")) if problem.get("title") else None),
            )
        content_type = response.headers.get("content-type", "")
        if content_type.startswith("application/json"):
            try:
                return response.json()
            except ValueError:
                return {}
        return response.content

    async def send_text(self, space_id: str, sender_id: str, text: str, idempotency_key: Optional[str] = None) -> dict:
        self._require_configured()
        body = {
            "spaceId": space_id,
            "senderId": sender_id,
            "content": {"type": "text", "format": "plain", "text": text},
        }
        result = await self._request(
            "POST",
            f"/v1/projects/{self.project_id}/messages",
            json_body=body,
            headers=self._headers(idempotency_key),
        )
        return result if isinstance(result, dict) else {"raw": result}

    async def send_typing(
        self, space_id: str, sender_id: str, active: bool = True, idempotency_key: Optional[str] = None
    ) -> dict:
        """Start/refresh or stop a typing indicator (Photon 2.0 message content).

        Official Beta schema: content={type:"typing", active:true|false}. Supported only on
        documented channels; callers must gate by channel and handle 422 unsupported errors.
        """
        self._require_configured()
        body = {
            "spaceId": space_id,
            "senderId": sender_id,
            "content": {"type": "typing", "active": bool(active)},
        }
        result = await self._request(
            "POST",
            f"/v1/projects/{self.project_id}/messages",
            json_body=body,
            headers=self._headers(idempotency_key),
        )
        return result if isinstance(result, dict) else {"raw": result}

    async def upload_attachment(
        self, data: bytes, filename: str, content_type: str, metadata: Optional[dict] = None
    ) -> str:
        """Upload a file. Returns the Photon attachment id (pho_att_...)."""
        self._require_configured()
        body, content_type_header = build_multipart_related(data, filename, content_type, metadata)
        headers = self._headers(extra={"Content-Type": content_type_header})
        result = await self._request(
            "POST",
            f"/v1/projects/{self.project_id}/attachments",
            headers=headers,
            content=body,
        )
        if not isinstance(result, dict) or "id" not in result:
            raise PhotonError(f"Unexpected attachment upload response: {result!r}")
        return result["id"]

    async def send_attachment(
        self, space_id: str, sender_id: str, attachment_id: str, idempotency_key: Optional[str] = None
    ) -> dict:
        self._require_configured()
        body = {
            "spaceId": space_id,
            "senderId": sender_id,
            "content": {"type": "attachment", "attachmentId": attachment_id},
        }
        result = await self._request(
            "POST",
            f"/v1/projects/{self.project_id}/messages",
            json_body=body,
            headers=self._headers(idempotency_key),
        )
        return result if isinstance(result, dict) else {"raw": result}

    async def download_attachment(self, attachment_id: str) -> tuple[bytes, str]:
        self._require_configured()
        url = f"{self.base_url}/v1/projects/{self.project_id}/attachments/{attachment_id}/content"
        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                response = await client.get(url, headers=self._headers())
        except httpx.HTTPError as exc:
            raise PhotonError(f"Photon download failed: {exc}") from exc
        if response.status_code >= 400:
            problem = _parse_problem(response.text)
            raise PhotonError(
                f"Photon API error {response.status_code}: {response.text[:500]}",
                status_code=response.status_code,
                body=problem or response.text,
                code=(str(problem.get("code")) if problem.get("code") else None),
                title=(str(problem.get("title")) if problem.get("title") else None),
            )
        return response.content, response.headers.get("content-type", "application/octet-stream")
