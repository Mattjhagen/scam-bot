"""Modal OpenAI-compatible HTTP client for the RC4 AI provider manager.

Credentials are read from server-side settings only. They are sent as three headers:
Authorization: Bearer <vLLM key>, Modal-Key: <proxy token id> and
Modal-Secret: <proxy token secret>. No credential or message content is logged,
stored on the job, or returned by health endpoints.

A Modal 303 response is a continuation of the original request. The client follows
it with GET (never a fresh POST) only when the target is HTTPS and its host is allowed
by configuration. Credentials are never forwarded to any other host.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

import httpx

from ..config import settings
from ..core.ai_config import _host_is_local_or_private, _host_is_metadata_or_link_local

MODAL = "modal"
MAX_ERROR_TEXT = 300


@dataclass
class ProviderCallResult:
    ok: bool
    text: Optional[str] = None
    confirmed_failure: bool = False
    unknown: bool = False
    retryable: bool = False
    deadline_exceeded: bool = False
    provider: str = MODAL
    model: Optional[str] = None
    status_code: Optional[int] = None
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    latency_ms: int = 0
    usage: dict = field(default_factory=dict)
    response_meta: dict = field(default_factory=dict)


def _cfg(name: str, default: Any = "") -> Any:
    return getattr(settings, name, default)


def _number(value: Any) -> Optional[float]:
    try:
        if value is None or isinstance(value, bool):
            return None
        return float(value)
    except (TypeError, ValueError):
        return None


def modal_config_values() -> tuple[str, str, str, str, str]:
    return (
        str(_cfg("AI_MODAL_BASE_URL", "") or "").strip(),
        str(_cfg("AI_MODAL_MODEL", "") or "").strip(),
        str(_cfg("AI_MODAL_VLLM_API_KEY", "") or "").strip(),
        str(_cfg("AI_MODAL_PROXY_TOKEN_ID", "") or "").strip(),
        str(_cfg("AI_MODAL_PROXY_TOKEN_SECRET", "") or "").strip(),
    )


def modal_any_config() -> bool:
    """True when any Modal setting is present. A partial configuration fails closed."""
    return any(modal_config_values())


def modal_config_complete() -> bool:
    return all(modal_config_values())


def modal_missing_fields() -> list[str]:
    names = (
        "AI_MODAL_BASE_URL",
        "AI_MODAL_MODEL",
        "AI_MODAL_VLLM_API_KEY",
        "AI_MODAL_PROXY_TOKEN_ID",
        "AI_MODAL_PROXY_TOKEN_SECRET",
    )
    return [name for name, value in zip(names, modal_config_values()) if not value]


def modal_endpoint() -> str:
    base = str(_cfg("AI_MODAL_BASE_URL", "") or "").strip().rstrip("/")
    if not base:
        return ""
    if base.endswith("/chat/completions"):
        return base
    return base + "/chat/completions"


def _allowed_redirect_hosts(base_host: str) -> set[str]:
    hosts = {base_host.lower().rstrip(".")}
    raw = str(_cfg("AI_MODAL_ALLOWED_REDIRECT_HOSTS", "") or "")
    for item in raw.split(","):
        host = item.strip().lower().rstrip(".")
        if host:
            hosts.add(host)
    return hosts


def _host_allowed(host: str, allowed: set[str]) -> bool:
    host = (host or "").lower().rstrip(".")
    if not host:
        return False
    for entry in allowed:
        if entry.startswith("*."):
            suffix = entry[2:]
            if suffix and host.endswith("." + suffix) and host != suffix:
                return True
        elif host == entry:
            return True
    return False


def validate_modal_base_url(url: str) -> Optional[str]:
    """Return a safe error code when the endpoint URL is not acceptable."""
    if not url:
        return "modal_not_configured"
    if len(url) > 1000:
        return "modal_url_invalid"
    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        return "modal_url_invalid"
    if parsed.scheme != "https" or not parsed.hostname:
        return "modal_url_insecure"
    if parsed.username or parsed.password:
        return "modal_url_invalid"
    host = parsed.hostname.lower().rstrip(".")
    if _host_is_metadata_or_link_local(host) or _host_is_local_or_private(host):
        return "modal_url_invalid"
    if port not in (None, 443):
        return "modal_url_invalid"
    return None


def validate_redirect_target(current_url: str, location: Optional[str], allowed_hosts: set[str]) -> Optional[str]:
    """Return an error code when a 303 Location is not an allowed HTTPS target.

    The caller must not send credentials or a follow-up request when this returns
    anything other than None.
    """
    target = (location or "").strip()
    if not target:
        return "redirect_missing_location"
    if len(target) > 1500:
        return "redirect_invalid"
    absolute = urljoin(current_url, target)
    try:
        parsed = urlparse(absolute)
        port = parsed.port
    except ValueError:
        return "redirect_invalid"
    if parsed.scheme != "https":
        return "redirect_insecure_scheme"
    if not parsed.hostname or parsed.username or parsed.password:
        return "redirect_invalid"
    if port not in (None, 443):
        return "redirect_invalid"
    host = parsed.hostname.lower().rstrip(".")
    if _host_is_metadata_or_link_local(host) or _host_is_local_or_private(host):
        return "redirect_untrusted_host"
    if not _host_allowed(host, allowed_hosts):
        return "redirect_untrusted_host"
    return None


def extract_usage(payload: dict, headers: Optional[dict] = None) -> dict:
    """Extract token and Modal runtime usage fields when the provider reports them."""
    headers = headers or {}
    usage = payload.get("usage") if isinstance(payload, dict) else None
    usage = usage if isinstance(usage, dict) else {}
    modal_usage = payload.get("modal_usage") if isinstance(payload, dict) else None
    if not isinstance(modal_usage, dict):
        modal_usage = payload.get("modal") if isinstance(payload, dict) and isinstance(payload.get("modal"), dict) else {}
    out: dict = {}
    for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
        value = _number(usage.get(key))
        if value is not None:
            out[key] = int(value)
    for key in ("gpu_seconds", "cpu_seconds", "memory_gb_seconds", "startup_seconds", "queue_seconds"):
        value = _number(usage.get(key))
        if value is None:
            value = _number(modal_usage.get(key))
        if value is None:
            header_name = "x-modal-" + key.replace("_", "-")
            value = _number(headers.get(header_name))
        if value is not None:
            out[key] = max(0.0, value)
    return out


def estimate_modal_cost(usage: Optional[dict], latency_ms: int) -> dict:
    """Estimate one Modal call from configured rates. Modal billing is authoritative."""
    usage = usage or {}
    duration_seconds = max(0.0, float(latency_ms or 0) / 1000.0)
    rates = {
        "gpu_usd_per_second": float(_cfg("AI_MODAL_GPU_USD_PER_SECOND", 0) or 0),
        "cpu_usd_per_second": float(_cfg("AI_MODAL_CPU_USD_PER_SECOND", 0) or 0),
        "memory_usd_per_gb_second": float(_cfg("AI_MODAL_MEMORY_USD_PER_GB_SECOND", 0) or 0),
        "startup_usd_per_second": float(_cfg("AI_MODAL_STARTUP_USD_PER_SECOND", 0) or 0),
        "queue_usd_per_second": float(_cfg("AI_MODAL_QUEUE_USD_PER_SECOND", 0) or 0),
        "input_usd_per_1m_tokens": float(_cfg("AI_MODAL_INPUT_USD_PER_1M_TOKENS", 0) or 0),
        "output_usd_per_1m_tokens": float(_cfg("AI_MODAL_OUTPUT_USD_PER_1M_TOKENS", 0) or 0),
    }
    gpu_seconds = _number(usage.get("gpu_seconds"))
    gpu_source = "provider"
    if gpu_seconds is None and rates["gpu_usd_per_second"] > 0 and duration_seconds > 0:
        # No GPU telemetry: wall-clock time is an upper-bound estimate, clearly labelled.
        gpu_seconds = duration_seconds
        gpu_source = "wall_clock_estimate"
    cpu_seconds = _number(usage.get("cpu_seconds"))
    memory_gb_seconds = _number(usage.get("memory_gb_seconds"))
    startup_seconds = _number(usage.get("startup_seconds"))
    queue_seconds = _number(usage.get("queue_seconds"))
    prompt_tokens = _number(usage.get("prompt_tokens"))
    completion_tokens = _number(usage.get("completion_tokens"))

    cost = 0.0
    if gpu_seconds is not None:
        cost += gpu_seconds * rates["gpu_usd_per_second"]
    if cpu_seconds is not None:
        cost += cpu_seconds * rates["cpu_usd_per_second"]
    if memory_gb_seconds is not None:
        cost += memory_gb_seconds * rates["memory_usd_per_gb_second"]
    if startup_seconds is not None:
        cost += startup_seconds * rates["startup_usd_per_second"]
    if queue_seconds is not None:
        cost += queue_seconds * rates["queue_usd_per_second"]
    if prompt_tokens is not None:
        cost += prompt_tokens / 1_000_000.0 * rates["input_usd_per_1m_tokens"]
    if completion_tokens is not None:
        cost += completion_tokens / 1_000_000.0 * rates["output_usd_per_1m_tokens"]

    rates_configured = any(value > 0 for value in rates.values())
    return {
        "estimated_cost_usd": round(cost, 8),
        "is_estimate": True,
        "authoritative_source": "Modal billing",
        "note": (
            "Application cost estimate only. Modal billing is authoritative. "
            "GPU, CPU, memory and startup are included only when reported or configured."
        ),
        "rates_configured": rates_configured,
        "rates": rates,
        "components": {
            "duration_seconds": round(duration_seconds, 3),
            "gpu_seconds": gpu_seconds,
            "gpu_seconds_source": gpu_source if gpu_seconds is not None else "not_available",
            "cpu_seconds": cpu_seconds,
            "memory_gb_seconds": memory_gb_seconds,
            "startup_seconds": startup_seconds,
            "queue_seconds": queue_seconds,
            "prompt_tokens": int(prompt_tokens) if prompt_tokens is not None else None,
            "completion_tokens": int(completion_tokens) if completion_tokens is not None else None,
        },
    }


def _error(code: str, message: str) -> str:
    # Messages are fixed templates. Never include credentials, headers or body text.
    return f"{message}"[:MAX_ERROR_TEXT]


class ModalAdapter:
    """OpenAI-compatible Modal endpoint adapter. One call = one logical attempt."""

    name = MODAL
    approved = True

    def __init__(self, transport: Optional[httpx.AsyncBaseTransport] = None):
        # Tests inject httpx.MockTransport here; tests still exercise the real AsyncClient flow.
        self.transport = transport

    def headers(self) -> dict:
        base, model, vllm_key, token_id, token_secret = modal_config_values()
        return {
            "Authorization": f"Bearer {vllm_key}",
            "Modal-Key": token_id,
            "Modal-Secret": token_secret,
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    async def generate(self, messages: list, *, deadline_seconds: Optional[float] = None, max_tokens: int = 160) -> ProviderCallResult:
        started = time.perf_counter()
        base_url, model, vllm_key, token_id, token_secret = modal_config_values()
        endpoint = modal_endpoint()
        error = validate_modal_base_url(base_url)
        if error is None and endpoint != base_url:
            # The full endpoint must use the same safe host as the base URL.
            error = validate_modal_base_url(endpoint)
        if error is None and not all((model, vllm_key, token_id, token_secret)):
            error = "modal_not_configured"
        if error:
            return ProviderCallResult(
                ok=False, confirmed_failure=True, retryable=False, provider=self.name, model=model or None,
                error_code=error, error_message=_error(error, "Modal provider configuration is missing or invalid. Check server-side settings."),
                latency_ms=int((time.perf_counter() - started) * 1000),
            )

        deadline = float(deadline_seconds if deadline_seconds is not None else _cfg("AI_MODAL_DEADLINE_SECONDS", 300))
        deadline = max(0.05, deadline)
        max_redirects = max(0, int(_cfg("AI_MODAL_MAX_REDIRECTS", 3)))
        parsed_base = urlparse(base_url)
        base_host = (parsed_base.hostname or "").lower().rstrip(".")
        allowed_hosts = _allowed_redirect_hosts(base_host)
        headers = self.headers()
        payload = {
            "model": model,
            "messages": messages,
            "temperature": 0.8,
            "max_tokens": max_tokens,
            "stream": False,
        }
        timeout = httpx.Timeout(
            connect=min(10.0, deadline),
            read=deadline + 5.0,
            write=deadline + 5.0,
            pool=min(5.0, deadline),
        )
        result: Optional[ProviderCallResult] = None
        try:
            async with asyncio.timeout(deadline):
                client_kwargs = {
                    "timeout": timeout,
                    "follow_redirects": False,
                    "trust_env": False,
                }
                if self.transport is not None:
                    client_kwargs["transport"] = self.transport
                async with httpx.AsyncClient(**client_kwargs) as client:
                    response = await client.post(endpoint, headers=headers, json=payload, timeout=timeout)
                    hops = 0
                    while response.status_code == 303:
                        current_url = str(response.url)
                        target_error = validate_redirect_target(
                            current_url, response.headers.get("location"), allowed_hosts,
                        )
                        if target_error:
                            result = ProviderCallResult(
                                ok=False, unknown=True, provider=self.name, model=model,
                                status_code=303, error_code=target_error,
                                error_message=_error(target_error, "Modal returned a 303 redirect that is not an allowed HTTPS continuation target. It was not followed."),
                            )
                            break
                        if hops >= max_redirects:
                            result = ProviderCallResult(
                                ok=False, unknown=True, provider=self.name, model=model,
                                status_code=303, error_code="redirect_limit_exceeded",
                                error_message=_error("redirect_limit_exceeded", "Modal returned too many continuation redirects. The request outcome is unknown."),
                            )
                            break
                        hops += 1
                        # 303 is continuation of the SAME generation: GET only. Never send a new POST.
                        target = urljoin(current_url, response.headers.get("location") or "")
                        response = await client.get(target, headers=headers, timeout=timeout)
                    if result is not None:
                        pass
                    elif response.status_code == 200:
                        try:
                            data = response.json()
                        except ValueError:
                            data = None
                        text = None
                        if isinstance(data, dict):
                            choices = data.get("choices")
                            if isinstance(choices, list) and choices and isinstance(choices[0], dict):
                                message = choices[0].get("message")
                                if isinstance(message, dict):
                                    content = message.get("content")
                                    if isinstance(content, str):
                                        text = content.strip()
                        if text:
                            usage = extract_usage(data or {}, dict(response.headers))
                            request_id = response.headers.get("x-request-id") or response.headers.get("modal-request-id")
                            result = ProviderCallResult(
                                ok=True, text=text, provider=self.name, model=model,
                                status_code=200, usage=usage,
                                response_meta={"request_id": request_id, "redirect_hops": hops},
                            )
                        else:
                            result = ProviderCallResult(
                                ok=False, confirmed_failure=True, retryable=True, provider=self.name, model=model,
                                status_code=200, error_code="empty_or_invalid_response",
                                error_message=_error("empty_or_invalid_response", "Modal returned HTTP 200 without a usable generated reply."),
                            )
                    elif response.status_code in (401, 403):
                        result = ProviderCallResult(
                            ok=False, confirmed_failure=True, retryable=False, provider=self.name, model=model,
                            status_code=response.status_code, error_code="invalid_credentials",
                            error_message=_error("invalid_credentials", f"Modal rejected the server credentials (HTTP {response.status_code})."),
                        )
                    elif response.status_code == 429:
                        result = ProviderCallResult(
                            ok=False, confirmed_failure=True, retryable=True, provider=self.name, model=model,
                            status_code=429, error_code="rate_limited",
                            error_message=_error("rate_limited", "Modal rate-limited the generation request (HTTP 429)."),
                        )
                    elif response.status_code == 408:
                        result = ProviderCallResult(
                            ok=False, confirmed_failure=True, retryable=True, provider=self.name, model=model,
                            status_code=408, error_code="provider_request_timeout",
                            error_message=_error("provider_request_timeout", "Modal reported a request timeout (HTTP 408). No reply was generated."),
                        )
                    elif 500 <= response.status_code <= 599:
                        result = ProviderCallResult(
                            ok=False, confirmed_failure=True, retryable=True, provider=self.name, model=model,
                            status_code=response.status_code, error_code="provider_unavailable",
                            error_message=_error("provider_unavailable", f"Modal is unavailable (HTTP {response.status_code})."),
                        )
                    elif 400 <= response.status_code <= 499:
                        result = ProviderCallResult(
                            ok=False, confirmed_failure=True, retryable=False, provider=self.name, model=model,
                            status_code=response.status_code, error_code="provider_rejected_request",
                            error_message=_error("provider_rejected_request", f"Modal rejected the generation request (HTTP {response.status_code})."),
                        )
                    elif 300 <= response.status_code <= 399:
                        result = ProviderCallResult(
                            ok=False, unknown=True, provider=self.name, model=model,
                            status_code=response.status_code, error_code="unexpected_redirect",
                            error_message=_error("unexpected_redirect", f"Modal returned an unsupported redirect (HTTP {response.status_code}). It was not followed."),
                        )
                    else:
                        result = ProviderCallResult(
                            ok=False, unknown=True, provider=self.name, model=model,
                            status_code=response.status_code, error_code="unexpected_status",
                            error_message=_error("unexpected_status", f"Modal returned an unexpected status (HTTP {response.status_code}). The outcome is unknown."),
                        )
        except (asyncio.TimeoutError, TimeoutError):
            result = ProviderCallResult(
                ok=False, unknown=True, deadline_exceeded=True, provider=self.name, model=model,
                error_code="deadline_exceeded",
                error_message=_error("deadline_exceeded", "The Modal client deadline expired. The GPU may still finish; the outcome is unknown and is not retried automatically."),
            )
        except (httpx.ConnectTimeout, httpx.ConnectError) as exc:
            result = ProviderCallResult(
                ok=False, confirmed_failure=True, retryable=True, provider=self.name, model=model,
                error_code="connect_failed",
                error_message=_error("connect_failed", f"Could not connect to Modal ({type(exc).__name__}). No request was sent."),
            )
        except httpx.TimeoutException as exc:
            result = ProviderCallResult(
                ok=False, unknown=True, provider=self.name, model=model,
                error_code="transport_timeout",
                error_message=_error("transport_timeout", f"Modal transport timed out ({type(exc).__name__}). The request may have been accepted; the outcome is unknown."),
            )
        except (httpx.HTTPError, OSError) as exc:
            result = ProviderCallResult(
                ok=False, unknown=True, provider=self.name, model=model,
                error_code="transport_error",
                error_message=_error("transport_error", f"Modal transport failed ({type(exc).__name__}). The request may have been accepted; the outcome is unknown."),
            )
        if result is None:
            result = ProviderCallResult(
                ok=False, unknown=True, provider=self.name, model=model,
                error_code="unknown_outcome",
                error_message=_error("unknown_outcome", "The Modal call ended without a confirmed result."),
            )
        result.latency_ms = int((time.perf_counter() - started) * 1000)
        return result


class DisabledAdapter:
    """Unverified fallback adapter. It never makes a network call."""

    approved = False

    def __init__(self, name: str, reason: str):
        self.name = name
        self.reason = reason

    def status(self) -> dict:
        return {
            "provider": self.name,
            "enabled": False,
            "approved": False,
            "status": "disabled",
            "live_probe": False,
            "note": self.reason,
        }

    async def generate(self, messages: list, *, deadline_seconds: Optional[float] = None, max_tokens: int = 160) -> ProviderCallResult:
        return ProviderCallResult(
            ok=False, confirmed_failure=True, retryable=False, provider=self.name,
            error_code="adapter_disabled", error_message=self.reason,
        )


def disabled_fallback_adapters() -> list[DisabledAdapter]:
    groq_enabled = bool(_cfg("AI_FALLBACK_GROQ_ENABLED", False))
    ollama_enabled = bool(_cfg("AI_FALLBACK_OLLAMA_ENABLED", False))
    groq_note = (
        "Disabled. Groq availability, configuration, privacy terms and tests are not verified for RC4. "
        + ("The enable flag is ignored until verification is complete." if groq_enabled else "")
    ).strip()
    ollama_note = (
        "Disabled. Ollama availability, configuration, privacy terms and tests are not verified for RC4. "
        + ("The enable flag is ignored until verification is complete." if ollama_enabled else "")
    ).strip()
    return [
        DisabledAdapter("groq", groq_note),
        DisabledAdapter("ollama", ollama_note),
    ]
