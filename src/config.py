import logging
import os
import sys
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

logger = logging.getLogger("scambot")

_BASE_DIR = Path(__file__).resolve().parent.parent
BASE_DIR_STR = str(_BASE_DIR)

load_dotenv(_BASE_DIR / ".env")

@lru_cache()
def get_settings():
    return _Settings()


class _Settings:
    def __init__(self):
        self.BASE_DIR = BASE_DIR_STR

        # Twilio
        self.TWILIO_ACCOUNT_SID = os.getenv("TWILIO_ACCOUNT_SID", "")
        self.TWILIO_AUTH_TOKEN = os.getenv("TWILIO_AUTH_TOKEN", "")
        self.TWILIO_PHONE_NUMBER = os.getenv("TWILIO_PHONE_NUMBER", "")
        self.PUBLIC_HOST = os.getenv("PUBLIC_HOST", "")

        # OpenAI
        self.OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
        self.OPENAI_BASE_URL = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
        self.OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o-mini")

        # AWS (for Polly TTS and S3 recording storage)
        self.AWS_ACCESS_KEY_ID = os.getenv("AWS_ACCESS_KEY_ID", "")
        self.AWS_SECRET_ACCESS_KEY = os.getenv("AWS_SECRET_ACCESS_KEY", "")
        self.AWS_REGION = os.getenv("AWS_REGION", "us-east-1")
        self.POLLY_VOICE_ID = os.getenv("POLLY_VOICE_ID", "Joanna")
        self.S3_RECORDING_BUCKET = os.getenv("S3_RECORDING_BUCKET", "")

        # Database
        self.DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{_BASE_DIR / 'data' / 'scam_bot.db'}")

        # Redis (for background tasks / task queue)
        self.REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379/0")

        # Speech-to-text (voice API): "local" = faster-whisper on this server, "openai" = hosted Whisper API
        self.STT_PROVIDER = os.getenv("STT_PROVIDER", "local")
        self.OPENAI_TRANSCRIBE_MODEL = os.getenv("OPENAI_TRANSCRIBE_MODEL", "whisper-1")

        # Call transfer: where /telephony/transfer sends a call (honeypot line or human)
        self.TRANSFER_NUMBER = os.getenv("TRANSFER_NUMBER", "")

        # TTS
        self.TTS_PROVIDER = os.getenv("TTS_PROVIDER", "kokoro")
        self.ELEVENLABS_API_KEY = os.getenv("ELEVENLABS_API_KEY", "")
        self.ELEVENLABS_VOICE_ID = os.getenv("ELEVENLABS_VOICE_ID", "")
        self.KOKORO_VOICE = os.getenv("KOKORO_VOICE", "bm_george")
        self.ENABLE_LOCAL_TTS = os.getenv("ENABLE_LOCAL_TTS", "false").lower() == "true"

        # Test mode (lab only, off by default)
        self.SCAMBOT_TEST_MODE = os.getenv("SCAMBOT_TEST_MODE", "victim")

        # Recording
        self.RECORD_CALLS = os.getenv("RECORD_CALLS", "true").lower() == "true"
        self.RECORDING_DIR = os.getenv("RECORDING_DIR", str(_BASE_DIR / "data" / "recordings"))

        # Notification
        self.SEND_SMS_NOTES = os.getenv("SEND_SMS_NOTES", "true").lower() == "true"
        self.NOTIFICATION_FROM = os.getenv("NOTIFICATION_FROM", "")
        self.OWNER_PHONE = os.getenv("OWNER_PHONE", "")

        # API auth
        self.API_KEY = os.getenv("API_KEY", "")

        # Scam detection
        self.MIN_SCAM_CONFIDENCE = float(os.getenv("MIN_SCAM_CONFIDENCE", "0.7"))
        self.SCAM_REPORT_THRESHOLD = int(os.getenv("SCAM_REPORT_THRESHOLD", "3"))

        # Persona
        self.DEFAULT_PERSONA = os.getenv("DEFAULT_PERSONA", "elderly_cardholder")
        self.MESSAGING_PERSONA = os.getenv("MESSAGING_PERSONA", "") or self.DEFAULT_PERSONA
        # Pick a random active persona for each new number (stays the same for that number)
        self.RANDOM_PERSONA = os.getenv("RANDOM_PERSONA", "true").lower() == "true"

        # Photon messaging (iMessage, WhatsApp, SMS)
        self.PHOTON_API_KEY = os.getenv("PHOTON_API_KEY", "")
        self.PHOTON_PROJECT_ID = os.getenv("PHOTON_PROJECT_ID", "")
        self.PHOTON_WEBHOOK_SECRET = os.getenv("PHOTON_WEBHOOK_SECRET", "")
        self.PHOTON_API_BASE = os.getenv("PHOTON_API_BASE", "https://api.photon.codes")
        self.PHOTON_API_VERSION = os.getenv("PHOTON_API_VERSION", "2026-07-01")
        # Comma-separated handles (phone or email) that get a plain reply, not a persona
        self.PHOTON_TRUSTED_HANDLES = os.getenv("PHOTON_TRUSTED_HANDLES", "")

        # Honeypot behaviour
        self.HONEYPOT_ENABLED = os.getenv("HONEYPOT_ENABLED", "true").lower() == "true"
        self.HONEYPOT_SCORE_THRESHOLD = float(os.getenv("HONEYPOT_SCORE_THRESHOLD", "0.4"))
        self.MAX_TRACKERS_PER_CONVERSATION = int(os.getenv("MAX_TRACKERS_PER_CONVERSATION", "2"))
        # Human-like reply pacing: wait before sending so replies do not look instant
        self.REPLY_DELAY_MIN = float(os.getenv("REPLY_DELAY_MIN", "3"))
        self.REPLY_DELAY_MAX = float(os.getenv("REPLY_DELAY_MAX", "20"))
        self.REPLY_TYPING_CPS = float(os.getenv("REPLY_TYPING_CPS", "14"))
        # Optional occasional longer pause. Default 0 keeps normal typing-delay bounds.
        self.REPLY_LONG_BREAK_CHANCE = float(os.getenv("REPLY_LONG_BREAK_CHANCE", "0"))
        self.REPLY_LONG_BREAK_MIN = float(os.getenv("REPLY_LONG_BREAK_MIN", "240"))
        self.REPLY_LONG_BREAK_MAX = float(os.getenv("REPLY_LONG_BREAK_MAX", "600"))
        # Operator-configurable availability window for scheduled follow-ups (and pacing).
        # Default disabled preserves existing immediate reply behaviour. Days use Monday=0.
        self.REPLY_AVAILABILITY_ENABLED = os.getenv("REPLY_AVAILABILITY_ENABLED", "false").lower() == "true"
        self.REPLY_AVAILABILITY_START = os.getenv("REPLY_AVAILABILITY_START", "08:00")
        self.REPLY_AVAILABILITY_END = os.getenv("REPLY_AVAILABILITY_END", "22:00")
        self.REPLY_AVAILABILITY_TIMEZONE = os.getenv("REPLY_AVAILABILITY_TIMEZONE", "UTC")
        self.REPLY_AVAILABILITY_DAYS = os.getenv("REPLY_AVAILABILITY_DAYS", "0,1,2,3,4,5,6")
        # Durable scheduled follow-ups use the existing outbox. Operators can disable them.
        self.FOLLOWUPS_ENABLED = os.getenv("FOLLOWUPS_ENABLED", "true").lower() == "true"
        self.FOLLOWUP_WORKER_ENABLED = os.getenv("FOLLOWUP_WORKER_ENABLED", "true").lower() == "true"
        self.FOLLOWUP_POLL_SECONDS = float(os.getenv("FOLLOWUP_POLL_SECONDS", "10"))
        self.FOLLOWUP_BATCH_SIZE = int(os.getenv("FOLLOWUP_BATCH_SIZE", "25"))
        # Opt-in private Web Push notifications. VAPID private key stays server-side only.
        self.PUSH_NOTIFICATIONS_ENABLED = os.getenv("PUSH_NOTIFICATIONS_ENABLED", "true").lower() == "true"
        self.PUSH_VAPID_PUBLIC_KEY = os.getenv("PUSH_VAPID_PUBLIC_KEY", "").strip()
        self.PUSH_VAPID_PRIVATE_KEY = os.getenv("PUSH_VAPID_PRIVATE_KEY", "").strip()
        self.PUSH_VAPID_SUBJECT = os.getenv("PUSH_VAPID_SUBJECT", "mailto:admin@packieai.local").strip()
        self.PUSH_WORKER_ENABLED = os.getenv("PUSH_WORKER_ENABLED", "true").lower() == "true"
        self.PUSH_POLL_SECONDS = float(os.getenv("PUSH_POLL_SECONDS", "10"))
        self.PUSH_BATCH_SIZE = int(os.getenv("PUSH_BATCH_SIZE", "25"))
        # Bounded push delivery: per-device timeout, connect timeout, worker threads and
        # the database claim lease for an alert being dispatched.
        self.PUSH_SEND_TIMEOUT_SECONDS = float(os.getenv("PUSH_SEND_TIMEOUT_SECONDS", "10"))
        self.PUSH_CONNECT_TIMEOUT_SECONDS = float(os.getenv("PUSH_CONNECT_TIMEOUT_SECONDS", "5"))
        self.PUSH_MAX_CONCURRENCY = int(os.getenv("PUSH_MAX_CONCURRENCY", "4"))
        self.PUSH_CLAIM_SECONDS = int(os.getenv("PUSH_CLAIM_SECONDS", "120"))
        # Production requires a dedicated SETTINGS_SECRET_KEY of at least this length.
        self.PUSH_SECRET_MIN_LENGTH = int(os.getenv("PUSH_SECRET_MIN_LENGTH", "32"))
        # Verification-message codes use SETTINGS_SECRET_KEY at rest and expire after
        # this short window (clamped to 30-3600 seconds in verification.py).
        self.VERIFICATION_CODE_RETENTION_SECONDS = int(os.getenv("VERIFICATION_CODE_RETENTION_SECONDS", "300"))
        # Public base URL for tracked links (falls back to https://PUBLIC_HOST).
        # Set this to a separate neutral domain so links do not expose the PackieAI host.
        self.TRACKED_LINK_BASE = os.getenv("TRACKED_LINK_BASE", "")
        # Photo shown on the tracked page (file in src/static/photos/)
        self.TRACKED_PHOTO = os.getenv("TRACKED_PHOTO", "elderly_cardholder.jpg")
        # Link preview in iMessage/WhatsApp: "tease" = broken-looking preview that asks
        # the target to tap to open the photo; "photo" = show the photo in the preview.
        self.TRACKED_PREVIEW = os.getenv("TRACKED_PREVIEW", "tease").lower()
        self.GEOIP_ENABLED = os.getenv("GEOIP_ENABLED", "true").lower() == "true"
        self.EXPORT_DIR = os.getenv("EXPORT_DIR", str(_BASE_DIR / "data" / "exports"))
        self.ATTACHMENT_DIR = os.getenv("ATTACHMENT_DIR", str(_BASE_DIR / "data" / "attachments"))

        # Evidence vault + intelligence platform
        self.EVIDENCE_DIR = os.getenv("EVIDENCE_DIR", str(_BASE_DIR / "data" / "evidence"))
        self.REPORT_DIR = os.getenv("REPORT_DIR", str(_BASE_DIR / "data" / "reports"))
        self.INTEL_SAFE_FETCH = os.getenv("INTEL_SAFE_FETCH", "true").lower() == "true"
        self.INTEL_FETCH_TIMEOUT = float(os.getenv("INTEL_FETCH_TIMEOUT", "8"))
        self.INTEL_FETCH_MAX_BYTES = int(os.getenv("INTEL_FETCH_MAX_BYTES", "262144"))
        self.VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
        self.URLSCAN_API_KEY = os.getenv("URLSCAN_API_KEY", "")
        self.URLHAUS_ENABLED = os.getenv("URLHAUS_ENABLED", "true").lower() == "true"
        self.COMMUNITY_SUBMISSIONS_ENABLED = os.getenv("COMMUNITY_SUBMISSIONS_ENABLED", "true").lower() == "true"

        # Conversational memory and classification
        self.MEMORY_ENABLED = os.getenv("MEMORY_ENABLED", "true").lower() == "true"
        self.MEMORY_RECENT_MESSAGES = int(os.getenv("MEMORY_RECENT_MESSAGES", "12"))
        self.MEMORY_HISTORY_SCAN = int(os.getenv("MEMORY_HISTORY_SCAN", "400"))
        self.MEMORY_MAX_FACTS = int(os.getenv("MEMORY_MAX_FACTS", "80"))
        # 0 keeps all facts; set a positive hard cap only if the operator accepts destructive trimming.
        self.MEMORY_FACT_HARD_CAP = int(os.getenv("MEMORY_FACT_HARD_CAP", "0"))
        # 0 keeps all rolling summary segments; positive values opt into destructive capping.
        self.MEMORY_SEGMENT_HARD_CAP = int(os.getenv("MEMORY_SEGMENT_HARD_CAP", "0"))
        self.MEMORY_SUMMARY_ITEMS = int(os.getenv("MEMORY_SUMMARY_ITEMS", "8"))
        self.MEMORY_SEGMENT_MESSAGES = int(os.getenv("MEMORY_SEGMENT_MESSAGES", "20"))
        self.MEMORY_ROLLING_SEGMENTS = int(os.getenv("MEMORY_ROLLING_SEGMENTS", "8"))
        # Memory data retention (0 = keep forever). Can be overridden from the dashboard.
        self.MEMORY_MESSAGE_RETENTION_DAYS = int(os.getenv("MEMORY_MESSAGE_RETENTION_DAYS", "0"))
        self.MEMORY_FACT_RETENTION_DAYS = int(os.getenv("MEMORY_FACT_RETENTION_DAYS", "0"))
        self.HONEYPOT_DUPLICATE_WINDOW_SECONDS = int(os.getenv("HONEYPOT_DUPLICATE_WINDOW_SECONDS", "90"))
        self.REPLY_MAX_TRIES = int(os.getenv("REPLY_MAX_TRIES", "2"))
        # --- Persistent transactional outbox for authorized outbound messages (RC4) ---
        self.OUTBOX_ENABLED = os.getenv("OUTBOX_ENABLED", "true").lower() == "true"
        # When true, new replies wait in pending_approval until an operator approves them.
        self.OUTBOX_REQUIRE_APPROVAL = os.getenv("OUTBOX_REQUIRE_APPROVAL", "false").lower() == "true"
        self.OUTBOX_MAX_ATTEMPTS = int(os.getenv("OUTBOX_MAX_ATTEMPTS", "5"))
        self.OUTBOX_BASE_BACKOFF_SECONDS = float(os.getenv("OUTBOX_BASE_BACKOFF_SECONDS", "5"))
        self.OUTBOX_MAX_BACKOFF_SECONDS = float(os.getenv("OUTBOX_MAX_BACKOFF_SECONDS", "300"))
        self.OUTBOX_LEASE_SECONDS = int(os.getenv("OUTBOX_LEASE_SECONDS", "60"))
        self.OUTBOX_WORKER_ENABLED = os.getenv("OUTBOX_WORKER_ENABLED", "true").lower() == "true"
        self.OUTBOX_POLL_SECONDS = float(os.getenv("OUTBOX_POLL_SECONDS", "5"))
        self.OUTBOX_BATCH_SIZE = int(os.getenv("OUTBOX_BATCH_SIZE", "25"))
        # A submitted message without a receipt after this many seconds becomes 'unknown'.
        # 0 disables the stale check. Unknown messages are never retried automatically.
        self.OUTBOX_STALE_SUBMITTED_SECONDS = int(os.getenv("OUTBOX_STALE_SUBMITTED_SECONDS", "3600"))
        # Inbox manual intervention: WhatsApp Business free-form window and text limit.
        self.INBOX_WHATSAPP_WINDOW_SECONDS = int(os.getenv("INBOX_WHATSAPP_WINDOW_SECONDS", "86400"))
        self.INBOX_MANUAL_MAX_LENGTH = int(os.getenv("INBOX_MANUAL_MAX_LENGTH", "4000"))
        # Image delivery: auto = native Photon attachment when the client supports it,
        # link = tracked link text, native = native attachment only.
        self.PHOTON_IMAGE_DELIVERY = os.getenv("PHOTON_IMAGE_DELIVERY", "auto").strip().lower()
        # Unsolicited outbound images are disabled by default. Live outbound attachments
        # also require explicit attachment intent and this operator switch.
        self.LIVE_OUTBOUND_ATTACHMENTS_ENABLED = os.getenv("LIVE_OUTBOUND_ATTACHMENTS_ENABLED", "false").lower() == "true"
        # Optional Photon typing indicator (Beta supports content.type="typing" on some channels).
        self.PHOTON_TYPING_INDICATORS_ENABLED = os.getenv("PHOTON_TYPING_INDICATORS_ENABLED", "false").lower() == "true"
        # Documented Photon typing channels only: iMessage and Telegram. SMS/email/WhatsApp
        # Business are not documented as supporting typing indicators.
        self.PHOTON_TYPING_CHANNELS = os.getenv("PHOTON_TYPING_CHANNELS", "imessage,telegram").strip().lower()
        self.PHOTON_TYPING_TIMEOUT_SECONDS = float(os.getenv("PHOTON_TYPING_TIMEOUT_SECONDS", "5"))
        self.LOG_MASK_PHONE_NUMBERS = os.getenv("LOG_MASK_PHONE_NUMBERS", "true").lower() == "true"

        # Cloudflare Access (email one-time code gate for the dashboard / API)
        self.CF_ACCESS_TEAM_DOMAIN = os.getenv("CF_ACCESS_TEAM_DOMAIN", "").strip().rstrip("/")
        self.CF_ACCESS_AUD = os.getenv("CF_ACCESS_AUD", "").strip()
        # Optional extra secret used to encrypt AI provider keys stored in the database.
        # When empty, a key is derived from API_KEY.
        self.SETTINGS_SECRET_KEY = os.getenv("SETTINGS_SECRET_KEY", "")

        # Synthetic persona data provider (FakeAddressGenerator.com) - optional
        self.FAKEADDRESSGENERATOR_ENABLED = os.getenv("FAKEADDRESSGENERATOR_ENABLED", "true").lower() == "true"
        self.FAKEADDRESSGENERATOR_BASE_URL = os.getenv("FAKEADDRESSGENERATOR_BASE_URL", "https://www.fakeaddressgenerator.com").strip().rstrip("/")
        self.FAKEADDRESSGENERATOR_TIMEOUT = float(os.getenv("FAKEADDRESSGENERATOR_TIMEOUT", "10"))
        self.FAKEADDRESSGENERATOR_CACHE_TTL = int(os.getenv("FAKEADDRESSGENERATOR_CACHE_TTL", "600"))

        # Recording retention (days: 0 = never delete)
        self.RECORDING_RETENTION_DAYS = int(os.getenv("RECORDING_RETENTION_DAYS", "30"))

        # --- Honeypot Distribution Center ---
        # Dedicated public research/honeypot number used in generated scripts. Keep it separate from personal numbers.
        self.HONEYPOT_CONTACT_NUMBER = os.getenv("HONEYPOT_CONTACT_NUMBER", "").strip()
        self.DISTRIBUTION_AI_ENABLED = os.getenv("DISTRIBUTION_AI_ENABLED", "true").lower() == "true"

        # --- Security hardening ---
        self.MAX_REQUEST_BYTES = int(os.getenv("MAX_REQUEST_BYTES", "1000000"))
        self.MAX_UPLOAD_REQUEST_BYTES = int(os.getenv("MAX_UPLOAD_REQUEST_BYTES", "12000000"))
        self.RATE_LIMIT_ENABLED = os.getenv("RATE_LIMIT_ENABLED", "true").lower() == "true"
        self.RATE_LIMIT_PUBLIC_PER_MINUTE = int(os.getenv("RATE_LIMIT_PUBLIC_PER_MINUTE", "600"))
        self.RATE_LIMIT_API_PER_MINUTE = int(os.getenv("RATE_LIMIT_API_PER_MINUTE", "1200"))
        self.RATE_LIMIT_WEBHOOK_PER_MINUTE = int(os.getenv("RATE_LIMIT_WEBHOOK_PER_MINUTE", "120"))
        self.RATE_LIMIT_TELEPHONY_PER_MINUTE = int(os.getenv("RATE_LIMIT_TELEPHONY_PER_MINUTE", "240"))
        self.RATE_LIMIT_UPLOAD_PER_MINUTE = int(os.getenv("RATE_LIMIT_UPLOAD_PER_MINUTE", "20"))
        self.SECURITY_EVENT_RETENTION_DAYS = int(os.getenv("SECURITY_EVENT_RETENTION_DAYS", "90"))
        self.BACKUP_DIR = os.getenv("BACKUP_DIR", str(_BASE_DIR / "backups"))
        self.BACKUP_RETENTION_DAYS = int(os.getenv("BACKUP_RETENTION_DAYS", "30"))
        # In production, unsigned Photon webhooks are rejected unless this is set true.
        self.ALLOW_UNSIGNED_WEBHOOKS = os.getenv("ALLOW_UNSIGNED_WEBHOOKS", "false").lower() == "true"
        # Set true only when the app is reached through a trusted reverse proxy that sets client IP headers.
        self.TRUST_PROXY_HEADERS = os.getenv("TRUST_PROXY_HEADERS", "false").lower() == "true"

        # --- Human-in-the-loop voice console (synthetic prototype; live answer/forwarding off by default) ---
        self.VOICE_CONSOLE_ENABLED = os.getenv("VOICE_CONSOLE_ENABLED", "true").lower() == "true"
        # Live browser audio and forwarding require explicit opt-in after staging verification.
        self.VOICE_CONSOLE_LIVE_ANSWER_ENABLED = os.getenv("VOICE_CONSOLE_LIVE_ANSWER_ENABLED", "false").lower() == "true"
        self.VOICE_FORWARDING_ENABLED = os.getenv("VOICE_FORWARDING_ENABLED", "false").lower() == "true"
        # Synthetic incoming-call injection is allowed in non-production; production requires explicit opt-in.
        self.VOICE_CONSOLE_SYNTHETIC_ENABLED = os.getenv("VOICE_CONSOLE_SYNTHETIC_ENABLED", "false").lower() == "true"
        self.VOICE_CONSOLE_TOKEN_TTL_SECONDS = int(os.getenv("VOICE_CONSOLE_TOKEN_TTL_SECONDS", "300"))
        self.VOICE_CONSOLE_OPERATOR_ID = os.getenv("VOICE_CONSOLE_OPERATOR_ID", "operator").strip() or "operator"
        # Twilio Voice SDK browser credentials. Use a Twilio API Key/Secret, not the account auth token in the browser.
        self.TWILIO_API_KEY_SID = os.getenv("TWILIO_API_KEY_SID", "").strip()
        self.TWILIO_API_KEY_SECRET = os.getenv("TWILIO_API_KEY_SECRET", "").strip()
        self.TWILIO_TWIML_APP_SID = os.getenv("TWILIO_TWIML_APP_SID", "").strip()

        # --- RC4 AI provider manager (Modal OpenAI-compatible primary provider) ---
        # Endpoint and model are server-side settings. Copy their values from Addendum 9
        # into the deployment secret/config store; never put credentials in the dashboard.
        self.AI_MODAL_BASE_URL = os.getenv("AI_MODAL_BASE_URL", "").strip()
        self.AI_MODAL_MODEL = os.getenv("AI_MODAL_MODEL", "").strip()
        self.AI_MODAL_VLLM_API_KEY = os.getenv("AI_MODAL_VLLM_API_KEY", "").strip()
        self.AI_MODAL_PROXY_TOKEN_ID = os.getenv("AI_MODAL_PROXY_TOKEN_ID", "").strip()
        self.AI_MODAL_PROXY_TOKEN_SECRET = os.getenv("AI_MODAL_PROXY_TOKEN_SECRET", "").strip()
        # Comma-separated extra HTTPS hosts allowed for 303 continuation redirects.
        # The initial endpoint host is always allowed. Wildcards like *.modal.run are accepted.
        self.AI_MODAL_ALLOWED_REDIRECT_HOSTS = os.getenv("AI_MODAL_ALLOWED_REDIRECT_HOSTS", "").strip()
        self.AI_MODAL_MAX_REDIRECTS = int(os.getenv("AI_MODAL_MAX_REDIRECTS", "3"))
        # Client deadline for one continuation attempt. 300 seconds is the testing start; it
        # does not cover a 25-minute GPU scheduling delay. A timeout is an unknown outcome.
        self.AI_MODAL_DEADLINE_SECONDS = float(os.getenv("AI_MODAL_DEADLINE_SECONDS", "300"))
        self.AI_MODAL_MAX_ATTEMPTS = int(os.getenv("AI_MODAL_MAX_ATTEMPTS", "3"))
        self.AI_MODAL_BACKOFF_BASE_SECONDS = float(os.getenv("AI_MODAL_BACKOFF_BASE_SECONDS", "2"))
        self.AI_MODAL_BACKOFF_MAX_SECONDS = float(os.getenv("AI_MODAL_BACKOFF_MAX_SECONDS", "30"))
        self.AI_MODAL_CIRCUIT_FAILURE_THRESHOLD = int(os.getenv("AI_MODAL_CIRCUIT_FAILURE_THRESHOLD", "3"))
        self.AI_MODAL_CIRCUIT_OPEN_SECONDS = float(os.getenv("AI_MODAL_CIRCUIT_OPEN_SECONDS", "60"))
        # Soft spending threshold in USD. 0 disables the check. Modal billing is authoritative;
        # application cost values are estimates only.
        self.AI_MODAL_SOFT_BUDGET_USD = float(os.getenv("AI_MODAL_SOFT_BUDGET_USD", "0"))
        self.AI_MODAL_GPU_USD_PER_SECOND = float(os.getenv("AI_MODAL_GPU_USD_PER_SECOND", "0"))
        self.AI_MODAL_CPU_USD_PER_SECOND = float(os.getenv("AI_MODAL_CPU_USD_PER_SECOND", "0"))
        self.AI_MODAL_MEMORY_USD_PER_GB_SECOND = float(os.getenv("AI_MODAL_MEMORY_USD_PER_GB_SECOND", "0"))
        self.AI_MODAL_STARTUP_USD_PER_SECOND = float(os.getenv("AI_MODAL_STARTUP_USD_PER_SECOND", "0"))
        self.AI_MODAL_INPUT_USD_PER_1M_TOKENS = float(os.getenv("AI_MODAL_INPUT_USD_PER_1M_TOKENS", "0"))
        self.AI_MODAL_OUTPUT_USD_PER_1M_TOKENS = float(os.getenv("AI_MODAL_OUTPUT_USD_PER_1M_TOKENS", "0"))
        self.AI_MODAL_QUEUE_USD_PER_SECOND = float(os.getenv("AI_MODAL_QUEUE_USD_PER_SECOND", "0"))
        # Groq and Ollama adapters are defined but disabled until verified.
        self.AI_FALLBACK_GROQ_ENABLED = os.getenv("AI_FALLBACK_GROQ_ENABLED", "false").lower() == "true"
        self.AI_FALLBACK_OLLAMA_ENABLED = os.getenv("AI_FALLBACK_OLLAMA_ENABLED", "false").lower() == "true"
        self.AI_GENERATION_WORKER_ENABLED = os.getenv("AI_GENERATION_WORKER_ENABLED", "true").lower() == "true"
        self.AI_GENERATION_POLL_SECONDS = float(os.getenv("AI_GENERATION_POLL_SECONDS", "5"))
        self.AI_GENERATION_BATCH_SIZE = int(os.getenv("AI_GENERATION_BATCH_SIZE", "10"))
        # When Modal is not configured at all, development/testing keeps the old generation path.
        # Production defaults to strict Modal-only and holds jobs for operator review.
        self.ENV = os.getenv("ENV", "development")
        _legacy = os.getenv("AI_LEGACY_GENERATION_ENABLED", "").strip().lower()
        self.AI_LEGACY_GENERATION_ENABLED = (
            _legacy == "true" if _legacy else self.ENV in ("testing", "test", "development")
        )
        self.DEBUG = os.getenv("DEBUG", "false").lower() == "true"


settings = get_settings()


def validate_startup():
    errors = []
    missing_twilio = [
        name for name, value in (
            ("TWILIO_ACCOUNT_SID", settings.TWILIO_ACCOUNT_SID),
            ("TWILIO_AUTH_TOKEN", settings.TWILIO_AUTH_TOKEN),
            ("TWILIO_PHONE_NUMBER", settings.TWILIO_PHONE_NUMBER),
        )
        if not (value or "").strip()
    ]
    if settings.ENV == "production":
        if missing_twilio:
            errors.append("Production requires complete Twilio telephony credentials (missing: " + ", ".join(missing_twilio) + ")")
        if not (settings.PUBLIC_HOST or "").strip():
            errors.append("PUBLIC_HOST must be set in production for Twilio callbacks and Media Streams URLs")
    elif missing_twilio:
        # Development can run without Twilio; telephony endpoints fail closed in production.
        logger.warning("TWILIO_ACCOUNT_SID/TWILIO_AUTH_TOKEN/TWILIO_PHONE_NUMBER not complete — phone call features are disabled")
    if not settings.OPENAI_API_KEY:
        errors.append("OPENAI_API_KEY must be set in .env")
    if not settings.PUBLIC_HOST and settings.RECORD_CALLS and settings.ENV != "production":
        errors.append("PUBLIC_HOST must be set when RECORD_CALLS=true")
    if not settings.API_KEY:
        errors.append("API_KEY must be set in production (long random value) to protect admin API routes")
    elif len(settings.API_KEY) < 24:
        logger.warning("API_KEY is shorter than 24 characters — use a longer random value")
    if not (settings.CF_ACCESS_TEAM_DOMAIN and settings.CF_ACCESS_AUD):
        logger.warning("Cloudflare Access gate is not configured — the dashboard is blocked in production until CF_ACCESS_TEAM_DOMAIN and CF_ACCESS_AUD are set (API routes still need API_KEY)")
    if not settings.PHOTON_WEBHOOK_SECRET:
        logger.warning("PHOTON_WEBHOOK_SECRET is not set — unsigned Photon webhooks will be rejected in production")
    modal_required = (
        settings.AI_MODAL_BASE_URL, settings.AI_MODAL_MODEL,
        settings.AI_MODAL_VLLM_API_KEY, settings.AI_MODAL_PROXY_TOKEN_ID,
        settings.AI_MODAL_PROXY_TOKEN_SECRET,
    )
    if any(modal_required) and not all(modal_required):
        logger.warning("Modal AI provider configuration is incomplete — jobs wait for operator review")
    if not settings.OWNER_PHONE:
        logger.warning("OWNER_PHONE is not set — call notifications will be skipped")
    push_keys_partial = any((settings.PUSH_VAPID_PUBLIC_KEY, settings.PUSH_VAPID_PRIVATE_KEY)) and not (
        settings.PUSH_VAPID_PUBLIC_KEY and settings.PUSH_VAPID_PRIVATE_KEY and settings.PUSH_VAPID_SUBJECT
    )
    if push_keys_partial:
        logger.warning("PUSH_VAPID_PUBLIC_KEY/PUSH_VAPID_PRIVATE_KEY/PUSH_VAPID_SUBJECT are incomplete — device push registration is disabled")
    if settings.ENV == "production" and settings.PUSH_NOTIFICATIONS_ENABLED:
        push_keys_present = bool(
            (settings.PUSH_VAPID_PRIVATE_KEY or "").strip()
            or (settings.PUSH_VAPID_PUBLIC_KEY or "").strip()
        )
        if push_keys_present:
            try:
                from .notifications import push as push_config_check

                for code in push_config_check.validate_startup_configuration(require_database=False):
                    errors.append(f"Push notification configuration error: {code}")
                secret_info = push_config_check.push_secret_status()
                if not secret_info["configured"] or secret_info.get("insecure_fallback"):
                    errors.append(
                        "Production push encryption requires a dedicated SETTINGS_SECRET_KEY "
                        f"of at least {settings.PUSH_SECRET_MIN_LENGTH} characters"
                    )
            except Exception as exc:
                errors.append(f"Push notification configuration check failed: {type(exc).__name__}")
    if settings.VOICE_CONSOLE_LIVE_ANSWER_ENABLED or settings.VOICE_FORWARDING_ENABLED:
        missing_voice = [
            name for name, value in (
                ("TWILIO_API_KEY_SID", settings.TWILIO_API_KEY_SID),
                ("TWILIO_API_KEY_SECRET", settings.TWILIO_API_KEY_SECRET),
                ("TWILIO_TWIML_APP_SID", settings.TWILIO_TWIML_APP_SID),
            ) if not (value or "").strip()
        ]
        if missing_voice:
            logger.warning("Live voice console/forwarding enabled without Twilio browser voice configuration: %s", ", ".join(missing_voice))
    try:
        float(settings.MIN_SCAM_CONFIDENCE)
    except (TypeError, ValueError):
        errors.append("MIN_SCAM_CONFIDENCE must be a valid float")
    try:
        int(settings.SCAM_REPORT_THRESHOLD)
    except (TypeError, ValueError):
        errors.append("SCAM_REPORT_THRESHOLD must be a valid integer")
    try:
        int(settings.RECORDING_RETENTION_DAYS)
    except (TypeError, ValueError):
        errors.append("RECORDING_RETENTION_DAYS must be a valid integer")
    if errors:
        for error in errors:
            logger.error("[STARTUP] %s", error)
        sys.exit(1)
