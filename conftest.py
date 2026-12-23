import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("DATABASE_URL", "sqlite:///./data/test_scam_bot.db")
os.environ.setdefault("ENV", "testing")
os.environ.setdefault("DEBUG", "false")
os.environ.setdefault("SEND_SMS_NOTES", "false")
os.environ.setdefault("RECORD_CALLS", "false")
os.environ.setdefault("API_KEY", "test-api-key")
os.environ.setdefault("TWILIO_AUTH_TOKEN", "test_twilio_token")
os.environ.setdefault("CF_ACCESS_TEAM_DOMAIN", "")
os.environ.setdefault("CF_ACCESS_AUD", "")


def _ensure_test_dirs():
    data_dir = Path(os.environ["DATABASE_URL"].replace("sqlite:///", ""))
    data_dir.parent.mkdir(parents=True, exist_ok=True)


_ensure_test_dirs()

from src.core.database import init_db, SessionLocal, engine, Base
from src.core import scam_database


def pytest_configure(config):
    init_db()
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        scam_database.seed_database(db)
    finally:
        db.close()


def pytest_runtest_teardown(item, nextitem):
    from src.core.models import (
        User, CallRecord, ScamReport, ScamNumber, Notification, UserNote,
        Persona, Conversation, ConversationMessage, IntelEntity, TrackedLink, TrackedHit, WebhookEvent, SecurityEvent,
        DistributionAttribution, DistributionScript, DistributionCampaign, DistributionOpportunity,
        PublicShowcase, ProcessedMessage, TrustedSender, MemoryRetentionPolicy, SyntheticSessionMemory,
        MemorySummarySegment,
    )
    from src.core.security import reset_rate_limits
    reset_rate_limits()
    from src.messaging.personas import seed_personas
    db = SessionLocal()
    try:
        db.query(ProcessedMessage).delete()
        db.query(TrustedSender).delete()
        db.query(MemoryRetentionPolicy).delete()
        db.query(SyntheticSessionMemory).delete()
        db.query(MemorySummarySegment).delete()
        db.query(PublicShowcase).delete()
        db.query(DistributionAttribution).delete()
        db.query(DistributionScript).delete()
        db.query(DistributionCampaign).delete()
        db.query(DistributionOpportunity).delete()
        db.query(TrackedHit).delete()
        db.query(TrackedLink).delete()
        db.query(IntelEntity).delete()
        db.query(ConversationMessage).delete()
        db.query(Conversation).delete()
        db.query(WebhookEvent).delete()
        db.query(SecurityEvent).delete()
        db.query(Persona).delete()
        db.query(UserNote).delete()
        db.query(Notification).delete()
        db.query(CallRecord).delete()
        db.query(ScamReport).delete()
        db.query(User).delete()
        db.query(ScamNumber).delete()
        db.commit()
        scam_database.seed_database(db)
        seed_personas(db)
        db.commit()
    finally:
        db.close()
