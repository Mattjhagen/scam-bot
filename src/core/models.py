from datetime import datetime, timezone
from enum import Enum as PyEnum

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.ext.mutable import MutableDict
from sqlalchemy.orm import declarative_base, relationship


Base = declarative_base()


def _utcnow():
    return datetime.now(timezone.utc)


class ScamType(str, PyEnum):
    TECH_SUPPORT = "tech_support"
    LOTTERY = "lottery"
    BANK_FRAUD = "bank_fraud"
    ROMANCE = "romance"
    GOVERNMENT = "government"
    BUSINESS_EMAIL = "business_email"
    INVESTMENT = "investment"
    GENERAL = "general"


class CallStatus(str, PyEnum):
    INCOMING = "incoming"
    HANDLED = "handled"
    COMPLETED = "completed"
    FAILED = "failed"


class NotificationStatus(str, PyEnum):
    PENDING = "pending"
    SENT = "sent"
    FAILED = "failed"


class ScamNumber(Base):
    __tablename__ = "scam_numbers"

    id = Column(Integer, primary_key=True, index=True)
    phone_number = Column(String(30), unique=True, index=True, nullable=False)
    scam_type = Column(Enum(ScamType), default=ScamType.GENERAL)
    caller_name = Column(String(200), nullable=True)
    notes = Column(Text, nullable=True)
    confidence = Column(Float, default=1.0)
    is_blocked = Column(Boolean, default=True)
    first_seen = Column(DateTime, default=_utcnow)
    last_seen = Column(DateTime, default=_utcnow)
    report_count = Column(Integer, default=0)
    metadata_json = Column(MutableDict.as_mutable(JSON), default=dict)

    reports = relationship("ScamReport", back_populates="scam_number_rel", cascade="all, delete-orphan")
    call_records = relationship("CallRecord", back_populates="scam_number_rel", cascade="all, delete-orphan")


class ScamReport(Base):
    __tablename__ = "scam_reports"

    id = Column(Integer, primary_key=True, index=True)
    phone_number = Column(String(30), index=True, nullable=False)
    reported_by = Column(String(200), nullable=True)
    scam_type = Column(Enum(ScamType), default=ScamType.GENERAL)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=_utcnow)
    is_verified = Column(Boolean, default=False)

    scam_number_rel_id = Column(Integer, ForeignKey("scam_numbers.id"), nullable=True)
    scam_number_rel = relationship("ScamNumber", back_populates="reports")


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    phone_number = Column(String(30), unique=True, index=True, nullable=False)
    email = Column(String(200), nullable=True)
    name = Column(String(200), nullable=True)
    notification_enabled = Column(Boolean, default=True)
    created_at = Column(DateTime, default=_utcnow)


class CallRecord(Base):
    __tablename__ = "call_records"

    id = Column(Integer, primary_key=True, index=True)
    call_sid = Column(String(100), unique=True, index=True, nullable=False)
    from_number = Column(String(30), index=True, nullable=False)
    to_number = Column(String(30), nullable=True)
    status = Column(Enum(CallStatus), default=CallStatus.INCOMING)
    started_at = Column(DateTime, default=_utcnow)
    ended_at = Column(DateTime, nullable=True)
    recording_url = Column(String(500), nullable=True)
    recording_sid = Column(String(100), nullable=True)
    transcript = Column(Text, nullable=True)
    scam_detected = Column(Boolean, default=False)
    scam_confidence = Column(Float, default=0.0)
    metadata_json = Column(MutableDict.as_mutable(JSON), default=dict)

    scam_number_rel = relationship("ScamNumber", back_populates="call_records")
    scam_number_rel_id = Column(Integer, ForeignKey("scam_numbers.id"), nullable=True)

    user_notes = relationship("UserNote", back_populates="call_record", cascade="all, delete-orphan")


class UserNote(Base):
    __tablename__ = "user_notes"

    id = Column(Integer, primary_key=True, index=True)
    call_record_id = Column(Integer, ForeignKey("call_records.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    content = Column(Text, nullable=False)
    created_at = Column(DateTime, default=_utcnow)

    call_record = relationship("CallRecord", back_populates="user_notes")


class Notification(Base):
    __tablename__ = "notifications"

    id = Column(Integer, primary_key=True, index=True)
    call_record_id = Column(Integer, ForeignKey("call_records.id"), nullable=False)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    phone_number = Column(String(30), nullable=True)
    channel = Column(String(20), default="sms")
    status = Column(Enum(NotificationStatus), default=NotificationStatus.PENDING)
    content = Column(Text, nullable=True)
    error_message = Column(Text, nullable=True)
    sent_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=_utcnow)


# --- Messaging honeypot (iMessage / WhatsApp / SMS via Photon) ---


class Persona(Base):
    """Admin-editable scam-bait persona used for text conversations."""
    __tablename__ = "personas"

    id = Column(Integer, primary_key=True, index=True)
    key = Column(String(100), unique=True, index=True, nullable=False)
    name = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    system_prompt = Column(Text, nullable=False)
    greeting = Column(Text, nullable=True)
    voice_id = Column(String(100), nullable=True)
    is_active = Column(Boolean, default=True)
    is_default = Column(Boolean, default=False)
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class Conversation(Base):
    """One ongoing chat with a suspected scammer on one channel/space."""
    __tablename__ = "conversations"

    id = Column(Integer, primary_key=True, index=True)
    channel = Column(String(30), default="imessage", index=True)
    space_id = Column(String(120), index=True, nullable=False)
    agent_id = Column(String(120), nullable=True)
    peer_handle = Column(String(200), index=True, nullable=False)
    peer_user_id = Column(String(120), nullable=True)
    peer_display_name = Column(String(200), nullable=True)
    persona_key = Column(String(100), nullable=True)
    mode = Column(String(30), default="honeypot")  # honeypot | trusted
    status = Column(String(30), default="active")  # active | closed
    is_scam = Column(Boolean, default=False)
    scam_score = Column(Float, default=0.0)
    scam_type = Column(String(50), nullable=True)
    message_count = Column(Integer, default=0)
    first_message_at = Column(DateTime, default=_utcnow)
    last_message_at = Column(DateTime, default=_utcnow)
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)
    metadata_json = Column(MutableDict.as_mutable(JSON), default=dict)

    messages = relationship(
        "ConversationMessage", back_populates="conversation", cascade="all, delete-orphan",
        order_by="ConversationMessage.id",
    )
    intel = relationship(
        "IntelEntity", back_populates="conversation", cascade="all, delete-orphan",
        order_by="IntelEntity.id",
    )
    tracked_links = relationship(
        "TrackedLink", back_populates="conversation", cascade="all, delete-orphan",
        order_by="TrackedLink.id",
    )


class ConversationMessage(Base):
    __tablename__ = "conversation_messages"

    id = Column(Integer, primary_key=True, index=True)
    conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=False, index=True)
    direction = Column(String(10), nullable=False)  # inbound | outbound
    sender_handle = Column(String(200), nullable=True)
    text = Column(Text, nullable=True)
    content_type = Column(String(30), default="text")
    external_id = Column(String(120), index=True, nullable=True)
    meta = Column(MutableDict.as_mutable(JSON), default=dict)
    created_at = Column(DateTime, default=_utcnow)

    conversation = relationship("Conversation", back_populates="messages")


class IntelEntity(Base):
    """A single evidence item pulled from a conversation (number, link, wallet...)."""
    __tablename__ = "intel_entities"
    __table_args__ = (
        UniqueConstraint("conversation_id", "kind", "value", name="uq_intel_conv_kind_value"),
    )

    id = Column(Integer, primary_key=True, index=True)
    conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=False, index=True)
    kind = Column(String(40), index=True, nullable=False)
    value = Column(String(500), index=True, nullable=False)
    raw_value = Column(String(500), nullable=True)
    source = Column(String(40), default="inbound_message")
    confidence = Column(Float, default=0.8)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=_utcnow)

    conversation = relationship("Conversation", back_populates="intel")


class TrackedLink(Base):
    """Short evidence link sent to a scammer. Every open is logged."""
    __tablename__ = "tracked_links"

    id = Column(Integer, primary_key=True, index=True)
    token = Column(String(64), unique=True, index=True, nullable=False)
    conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=True, index=True)
    kind = Column(String(20), default="photo")  # photo | page | redirect
    label = Column(String(200), nullable=True)
    target_url = Column(String(1000), nullable=True)
    hit_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=_utcnow)

    conversation = relationship("Conversation", back_populates="tracked_links")
    hits = relationship("TrackedHit", back_populates="link", cascade="all, delete-orphan")


class TrackedHit(Base):
    __tablename__ = "tracked_hits"

    id = Column(Integer, primary_key=True, index=True)
    link_id = Column(Integer, ForeignKey("tracked_links.id"), nullable=False, index=True)
    hit_type = Column(String(20), default="link")  # link | pixel
    ip = Column(String(64), nullable=True)
    user_agent = Column(Text, nullable=True)
    accept_language = Column(String(200), nullable=True)
    referer = Column(Text, nullable=True)
    country = Column(String(100), nullable=True)
    region = Column(String(100), nullable=True)
    city = Column(String(100), nullable=True)
    isp = Column(String(200), nullable=True)
    asn = Column(String(100), nullable=True)
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)
    timezone = Column(String(100), nullable=True)
    is_bot = Column(Boolean, default=False)
    headers_json = Column(MutableDict.as_mutable(JSON), default=dict)
    created_at = Column(DateTime, default=_utcnow)

    link = relationship("TrackedLink", back_populates="hits")


class WebhookEvent(Base):
    """Inbound Photon events, kept for dedupe and replay protection."""
    __tablename__ = "webhook_events"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(String(200), unique=True, index=True, nullable=False)
    event_type = Column(String(100), nullable=True)
    payload_json = Column(MutableDict.as_mutable(JSON), default=dict)
    processed = Column(Boolean, default=False)
    error = Column(Text, nullable=True)
    received_at = Column(DateTime, default=_utcnow)
