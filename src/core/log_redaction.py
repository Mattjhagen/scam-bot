"""Mask personal phone numbers in routine application logs.

Stored records keep the original data. Only log output is masked so routine
logs are safe to share for debugging.
"""

import logging
import re
from typing import Optional

from ..config import settings

PHONE_RE = re.compile(
    r"(?<![\w])(\+?\d{1,3}[\s().-]?)?(\(?\d{3}\)?[\s.-]?)(\d{3}[\s.-]?\d{4})(?![\w])"
)

_VERIFICATION_LOG_CONTEXT_RE = re.compile(
    r"(?i)\b(?:verification|security|login|log-in|sign-in|authentication|confirmation|one[- ]time|"
    r"temporary|password\s+reset|reset)\s+"
    r"(?:code|pin|passcode|otp|password)\b|\b(?:otp|passcode)\b"
)
_VERIFICATION_LOG_CODE_RE = re.compile(
    r"(?<![\w+])(?:[A-Za-z]-)?(?:\d{3}[ -]\d{3}|\d{3,8}|[A-Za-z0-9]{4,10})(?![\w])"
)


def mask_verification_codes(text: Optional[str]) -> str:
    """Mask verification-code tokens in log text.

    Uses the same classifier as inbound handling, so unfamiliar sign-in wording
    is covered too. If a message is verification-like but no code can be
    extracted, the whole line is hidden rather than guessed at.
    """
    if not text:
        return text or ""
    try:
        from ..messaging.verification import (
            VERIFICATION_TEXT_PLACEHOLDER, classify_text, redact_free_text,
        )
        info = classify_text(text)
        if info["classification"] == "none":
            return text
        if not info["primary_code"]:
            return redact_free_text(text) or VERIFICATION_TEXT_PLACEHOLDER
        masked = text
        code = info["primary_code"]
        terms = [code]
        compact = re.sub(r"[\s-]", "", code)
        if compact and compact != code:
            terms.append(compact)
        for term in sorted(set(terms), key=len, reverse=True):
            pattern = r"(?<![\w])" + re.escape(term) + r"(?![\w])"
            masked = re.sub(pattern, "[verification code masked]", masked, flags=re.IGNORECASE)
        return masked
    except Exception:
        if not _VERIFICATION_LOG_CONTEXT_RE.search(text):
            return text
        return _VERIFICATION_LOG_CODE_RE.sub("[verification code masked]", text)


def mask_phone(value: Optional[str]) -> str:
    """Mask a single phone number or handle. Keeps only the last 4 digits."""
    raw = (value or "").strip()
    if not raw:
        return ""
    digits = re.sub(r"\D", "", raw)
    if len(digits) < 7:
        return raw[:2] + "***" if len(raw) > 2 else "***"
    return ("+" if raw.startswith("+") else "") + "*" * max(3, len(digits) - 4) + digits[-4:]


def mask_phone_numbers(text: Optional[str]) -> str:
    """Replace phone-number-like sequences in free text with masked forms."""
    if not text:
        return text or ""
    if not getattr(settings, "LOG_MASK_PHONE_NUMBERS", True):
        return text

    def _replace(match: re.Match) -> str:
        candidate = match.group(0)
        digits = re.sub(r"\D", "", candidate)
        # Avoid masking plain short years or amounts; phone numbers have >= 10 digits.
        if len(digits) < 10:
            return candidate
        return mask_phone(candidate)

    return PHONE_RE.sub(_replace, text)


class PhoneRedactionFilter(logging.Filter):
    """Logging filter that masks phone numbers in the final log message."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
            masked = mask_verification_codes(mask_phone_numbers(message))
            if masked != message:
                record.msg = masked
                record.args = ()
        except Exception:
            pass
        return True


def install_log_redaction() -> None:
    """Attach the phone masking filter to existing log handlers (idempotent)."""
    log_filter = PhoneRedactionFilter()
    for name in ("", "scambot"):
        logger = logging.getLogger(name)
        if not any(isinstance(f, PhoneRedactionFilter) for f in logger.filters):
            logger.addFilter(log_filter)
        for handler in logger.handlers:
            if not any(isinstance(f, PhoneRedactionFilter) for f in handler.filters):
                handler.addFilter(log_filter)
