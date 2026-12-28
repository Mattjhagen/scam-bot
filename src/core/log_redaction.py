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
    r"(?i)\b(?:verification|security|login|log-in|sign-in|authentication|confirmation|one[- ]time)\s+"
    r"(?:code|pin|passcode|otp)\b|\b(?:otp|passcode)\b"
)
_VERIFICATION_LOG_CODE_RE = re.compile(r"(?<![\w+])(?:[A-Za-z]-)?(?:\d{3}[ -]\d{3}|\d{4,8})(?![\w])")


def mask_verification_codes(text: Optional[str]) -> str:
    """Mask code-like tokens in log text when verification wording is present."""
    if not text:
        return text or ""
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
