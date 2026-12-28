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


# --- Evidence intelligence platform (Phase 1: vault, cases, intel, reports) ---

class Case(Base):
    """Investigation case that groups conversations, evidence and indicators."""
    __tablename__ = "cases"

    id = Column(Integer, primary_key=True, index=True)
    case_number = Column(String(40), unique=True, index=True, nullable=False)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=True)
    status = Column(String(40), default="new", index=True)  # new|reviewing|active|awaiting_evidence|ready_for_reporting|reported|closed
    priority = Column(String(20), default="normal")  # low|normal|high|urgent
    opened_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)
    reported_to = Column(Text, nullable=True)
    metadata_json = Column(MutableDict.as_mutable(JSON), default=dict)


class CaseNote(Base):
    __tablename__ = "case_notes"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False, index=True)
    author = Column(String(120), default="owner")
    text = Column(Text, nullable=False)
    created_at = Column(DateTime, default=_utcnow)


class CaseConversation(Base):
    __tablename__ = "case_conversations"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False, index=True)
    conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=False, index=True)
    added_at = Column(DateTime, default=_utcnow)


class EvidenceItem(Base):
    """Original evidence record. Files are stored by SHA-256 and never overwritten."""
    __tablename__ = "evidence_items"

    id = Column(Integer, primary_key=True, index=True)
    evidence_uid = Column(String(40), unique=True, index=True, nullable=False)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=True, index=True)
    conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=True, index=True)
    evidence_type = Column(String(40), nullable=False, index=True)  # text_message|voice_recording|transcript|image|attachment|url|tracking_event|phone_intel|domain_intel|crypto_intel|payment|report|other
    source = Column(String(60), default="honeypot")  # photon|twilio|manual|tracked_link|provider
    channel = Column(String(40), nullable=True)
    original_timestamp = Column(DateTime, nullable=True)
    collected_at = Column(DateTime, default=_utcnow, index=True)
    provider_message_id = Column(String(200), nullable=True)
    content_text = Column(Text, nullable=True)
    file_path = Column(String(500), nullable=True)
    file_type = Column(String(100), nullable=True)
    file_size = Column(Integer, nullable=True)
    sha256 = Column(String(64), nullable=True, index=True)
    phone = Column(String(40), nullable=True, index=True)
    url = Column(String(2000), nullable=True)
    wallet = Column(String(200), nullable=True, index=True)
    email = Column(String(200), nullable=True)
    payment_id = Column(String(200), nullable=True)
    ai_analysis = Column(Text, nullable=True)  # clearly marked AI-generated interpretation
    confidence = Column(Float, default=1.0)
    verification_status = Column(String(40), default="verified_observation")  # verified_observation|third_party_intel|ai_assessment|unconfirmed_lead
    is_original = Column(Boolean, default=True)
    meta_json = Column(MutableDict.as_mutable(JSON), default=dict)


class EvidenceAccessLog(Base):
    __tablename__ = "evidence_access_logs"

    id = Column(Integer, primary_key=True, index=True)
    evidence_id = Column(Integer, ForeignKey("evidence_items.id"), nullable=False, index=True)
    action = Column(String(40), nullable=False)  # viewed|downloaded|exported|verified
    actor = Column(String(120), default="api")
    detail = Column(Text, nullable=True)
    created_at = Column(DateTime, default=_utcnow)


class ChainOfCustodyEvent(Base):
    __tablename__ = "chain_of_custody_events"

    id = Column(Integer, primary_key=True, index=True)
    evidence_id = Column(Integer, ForeignKey("evidence_items.id"), nullable=False, index=True)
    event_type = Column(String(40), nullable=False)  # collected|accessed|exported|verified|updated|linked_case
    description = Column(Text, nullable=True)
    actor = Column(String(120), default="system")
    created_at = Column(DateTime, default=_utcnow)


class IntelligenceLookup(Base):
    __tablename__ = "intelligence_lookups"

    id = Column(Integer, primary_key=True, index=True)
    kind = Column(String(30), nullable=False, index=True)  # phone|domain|wallet
    value = Column(String(500), nullable=False, index=True)
    provider = Column(String(60), nullable=False)
    status = Column(String(30), default="ok")  # ok|unavailable|error
    result_json = Column(MutableDict.as_mutable(JSON), default=dict)
    looked_up_at = Column(DateTime, default=_utcnow, index=True)


class PhoneIntel(Base):
    __tablename__ = "phone_intel"

    id = Column(Integer, primary_key=True, index=True)
    phone_number = Column(String(40), unique=True, index=True, nullable=False)
    e164 = Column(String(40), nullable=True)
    country_code = Column(String(10), nullable=True)
    region_hint = Column(String(120), nullable=True)
    carrier = Column(String(200), nullable=True)
    number_type = Column(String(30), nullable=True)  # mobile|landline|voip|unknown
    provider = Column(String(60), nullable=True)
    looked_up_at = Column(DateTime, nullable=True)
    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    conversation_count = Column(Integer, default=0)
    message_count = Column(Integer, default=0)
    report_count = Column(Integer, default=0)
    meta_json = Column(MutableDict.as_mutable(JSON), default=dict)


class DomainIntel(Base):
    __tablename__ = "domain_intel"

    id = Column(Integer, primary_key=True, index=True)
    domain = Column(String(300), unique=True, index=True, nullable=False)
    original_url_sample = Column(String(2000), nullable=True)
    registrar = Column(String(200), nullable=True)
    created_date = Column(String(40), nullable=True)
    domain_age_days = Column(Integer, nullable=True)
    nameservers = Column(Text, nullable=True)
    ip_address = Column(String(80), nullable=True)
    asn = Column(String(80), nullable=True)
    hosting = Column(String(200), nullable=True)
    ssl_issuer = Column(String(200), nullable=True)
    ssl_expires = Column(String(60), nullable=True)
    redirect_chain_json = Column(JSON, default=list)
    http_status = Column(Integer, nullable=True)
    risk_indicators_json = Column(JSON, default=dict)  # provider flags (VirusTotal, URLhaus, urlscan)
    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    last_lookup_at = Column(DateTime, nullable=True)
    meta_json = Column(MutableDict.as_mutable(JSON), default=dict)


class WalletIntel(Base):
    __tablename__ = "wallet_intel"

    id = Column(Integer, primary_key=True, index=True)
    address = Column(String(200), unique=True, index=True, nullable=False)
    network = Column(String(20), nullable=False)  # btc|eth|trx
    explorer_url = Column(String(300), nullable=True)
    first_seen = Column(DateTime, nullable=True)
    last_seen = Column(DateTime, nullable=True)
    observation_count = Column(Integer, default=0)
    transaction_hashes_json = Column(JSON, default=list)
    associations_json = Column(JSON, default=list)
    provider_json = Column(JSON, default=dict)
    meta_json = Column(MutableDict.as_mutable(JSON), default=dict)


class CommunityIndicator(Base):
    __tablename__ = "community_indicators"

    id = Column(Integer, primary_key=True, index=True)
    indicator_type = Column(String(30), nullable=False, index=True)  # phone|url|domain|wallet|email|handle|template
    indicator_value = Column(String(1000), nullable=False, index=True)
    normalized_value = Column(String(1000), nullable=True, index=True)
    note = Column(Text, nullable=True)
    reporter_hash = Column(String(64), nullable=True, index=True)
    confidence = Column(Float, default=0.3)
    status = Column(String(20), default="reported", index=True)  # reported|reviewing|confirmed|rejected|removed
    report_count = Column(Integer, default=1)
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)
    moderation_note = Column(Text, nullable=True)


class CaseReport(Base):
    __tablename__ = "case_reports"

    id = Column(Integer, primary_key=True, index=True)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=False, index=True)
    kind = Column(String(20), default="pdf")  # pdf|bundle
    filename = Column(String(300), nullable=False)
    file_path = Column(String(500), nullable=False)
    sha256 = Column(String(64), nullable=True)
    size_bytes = Column(Integer, nullable=True)
    generated_at = Column(DateTime, default=_utcnow)
    submitted_to = Column(Text, nullable=True)
    submitted_at = Column(DateTime, nullable=True)


# --- Persistent contact memory + scam classification (conversational intelligence) ---

class Contact(Base):
    """One persistent investigation identity per contact (phone/handle + platform)."""
    __tablename__ = "contacts"

    id = Column(Integer, primary_key=True, index=True)
    contact_uid = Column(String(40), unique=True, index=True, nullable=False)
    phone_number = Column(String(200), nullable=True)
    normalized_phone = Column(String(200), nullable=False, index=True)
    platform = Column(String(30), default="imessage", index=True)
    display_name = Column(String(200), nullable=True)
    first_seen_at = Column(DateTime, default=_utcnow)
    last_seen_at = Column(DateTime, default=_utcnow)
    case_id = Column(Integer, ForeignKey("cases.id"), nullable=True, index=True)
    metadata_json = Column(MutableDict.as_mutable(JSON), default=dict)


class ContactMemory(Base):
    """Persistent memory for exactly one contact. Never shared between contacts."""
    __tablename__ = "contact_memories"

    id = Column(Integer, primary_key=True, index=True)
    contact_id = Column(Integer, ForeignKey("contacts.id"), unique=True, nullable=False, index=True)
    short_term_context = Column(MutableDict.as_mutable(JSON), default=dict)
    long_term_summary = Column(Text, nullable=True)
    established_facts = Column(JSON, default=list)
    unresolved_topics = Column(JSON, default=list)
    summary_message_count = Column(Integer, default=0)
    last_updated = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class MemoryFact(Base):
    """One remembered fact, statement (contact or PackieAI), claim or summary note."""
    __tablename__ = "memory_facts"

    id = Column(Integer, primary_key=True, index=True)
    contact_id = Column(Integer, ForeignKey("contacts.id"), nullable=False, index=True)
    fact = Column(Text, nullable=False)
    fact_type = Column(String(40), default="contact_statement", index=True)  # contact_statement|packieai_statement|verified_fact|unverified_claim|shared_indicator|ai_summary
    source_message_id = Column(Integer, ForeignKey("conversation_messages.id"), nullable=True)
    source_type = Column(String(40), default="inbound_message")
    confidence = Column(Float, default=0.6)
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class MemorySummarySegment(Base):
    """Rolling summary segment. Older messages are summarised into compact segments."""
    __tablename__ = "memory_summary_segments"

    id = Column(Integer, primary_key=True, index=True)
    contact_id = Column(Integer, ForeignKey("contacts.id"), nullable=False, index=True)
    start_message_id = Column(Integer, nullable=True)
    end_message_id = Column(Integer, nullable=True)
    message_count = Column(Integer, default=0)
    summary = Column(Text, nullable=False)
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class ScamClassification(Base):
    """One classification snapshot for a contact. Older rows stay for history."""
    __tablename__ = "scam_classifications"

    id = Column(Integer, primary_key=True, index=True)
    contact_id = Column(Integer, ForeignKey("contacts.id"), nullable=False, index=True)
    category = Column(String(60), nullable=False, index=True)
    confidence = Column(Float, default=0.0)
    supporting_message_ids = Column(JSON, default=list)
    is_primary = Column(Boolean, default=False)
    is_current = Column(Boolean, default=True, index=True)
    label = Column(String(40), default="unclassified")
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class ProcessedMessage(Base):
    """Durable inbound message dedupe key (concurrency-safe across workers and restarts)."""
    __tablename__ = "processed_messages"
    __table_args__ = (
        UniqueConstraint("channel", "project_id", "external_id", name="uq_processed_message_identity"),
    )

    id = Column(Integer, primary_key=True, index=True)
    channel = Column(String(30), nullable=False, default="imessage")
    project_id = Column(String(120), nullable=False, default="")
    external_id = Column(String(200), nullable=False, index=True)
    conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=True, index=True)
    message_id = Column(Integer, ForeignKey("conversation_messages.id"), nullable=True)
    created_at = Column(DateTime, default=_utcnow)


class TrustedSender(Base):
    """Configurable trusted sender identifiers managed from the authenticated dashboard."""
    __tablename__ = "trusted_senders"
    __table_args__ = (
        UniqueConstraint("normalized_identifier", "platform", "project_id", name="uq_trusted_sender"),
    )

    id = Column(Integer, primary_key=True, index=True)
    identifier = Column(String(200), nullable=False)
    normalized_identifier = Column(String(200), nullable=False, index=True)
    platform = Column(String(30), nullable=False, default="*")
    project_id = Column(String(120), nullable=False, default="")
    label = Column(String(200), nullable=True)
    enabled = Column(Boolean, default=True)
    created_by = Column(String(120), default="dashboard")
    created_at = Column(DateTime, default=_utcnow)


class MemoryRetentionPolicy(Base):
    """Single-row runtime override for configurable memory retention (0 days = keep forever)."""
    __tablename__ = "memory_retention_policies"

    id = Column(Integer, primary_key=True, index=True)
    message_retention_days = Column(Integer, default=0)
    fact_retention_days = Column(Integer, default=0)
    deletion_enabled = Column(Boolean, default=True)
    updated_by = Column(String(120), default="dashboard")
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class SyntheticSessionMemory(Base):
    """Durable persona state and remembered facts for an authorized simulation session."""
    __tablename__ = "synthetic_session_memories"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(Integer, ForeignKey("synthetic_test_sessions.id"), unique=True, nullable=False, index=True)
    persona_id = Column(Integer, ForeignKey("synthetic_personas.id"), nullable=False, index=True)
    persona_key = Column(String(120), nullable=True)
    summary = Column(Text, nullable=True)
    facts_json = Column(JSON, default=list)
    state_json = Column(JSON, default=dict)
    turn_count = Column(Integer, default=0)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class AIConfig(Base):
    """AI provider endpoint + encrypted API key, editable from Settings (OpenAI-compatible format)."""
    __tablename__ = "ai_configs"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(120), nullable=False)
    provider = Column(String(40), default="custom")  # groq|openai|openrouter|together|ollama|custom
    base_url = Column(String(500), nullable=False)
    model = Column(String(200), nullable=False)
    api_key_encrypted = Column(Text, nullable=True)
    is_active = Column(Boolean, default=False, index=True)
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)
    last_test_ok = Column(Boolean, nullable=True)
    last_tested_at = Column(DateTime, nullable=True)


# --- Synthetic test personas (development / QA only; never linked to real contacts or cases) ---

class SyntheticPersona(Base):
    """Fictional test identity. Separated from Contact, Conversation and Case records on purpose."""
    __tablename__ = "synthetic_personas"

    id = Column(Integer, primary_key=True, index=True)
    persona_uid = Column(String(40), unique=True, index=True, nullable=False)
    display_name = Column(String(200), nullable=False)
    country = Column(String(80), nullable=True)
    address_json = Column(JSON, default=dict)
    background = Column(Text, nullable=True)
    interests_json = Column(JSON, default=list)
    conversation_style = Column(String(240), nullable=True)
    config_json = Column(JSON, default=dict)
    provider = Column(String(80), default="fakeaddressgenerator.com")
    provider_status = Column(String(40), default="unknown")
    provider_raw_json = Column(JSON, default=dict)
    synthetic_label = Column(String(80), default="SYNTHETIC - NOT REAL DATA")
    is_synthetic = Column(Boolean, default=True)
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class SyntheticTestSession(Base):
    """Test conversation thread used only for demo/QA persona checks."""
    __tablename__ = "synthetic_test_sessions"

    id = Column(Integer, primary_key=True, index=True)
    session_uid = Column(String(40), unique=True, index=True, nullable=False)
    persona_id = Column(Integer, ForeignKey("synthetic_personas.id"), nullable=False, index=True)
    title = Column(String(200), nullable=True)
    messages_json = Column(JSON, default=list)
    synthetic_label = Column(String(80), default="SYNTHETIC TEST CONVERSATION")
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class SecurityEvent(Base):
    """Security audit log: failed auth, blocked requests, rejected uploads, prompt-injection alerts."""
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    created_at = Column(DateTime, default=_utcnow, index=True)
    kind = Column(String(60), index=True, nullable=False)
    severity = Column(String(20), default="info")
    ip = Column(String(80), nullable=True)
    method = Column(String(10), nullable=True)
    path = Column(String(300), nullable=True)
    status_code = Column(Integer, nullable=True)
    actor = Column(String(120), nullable=True)
    detail = Column(String(500), nullable=True)


# --- Honeypot Distribution Center (research placements, scripts, campaigns, attribution) ---

class DistributionOpportunity(Base):
    """A researched channel where a honeypot research number might be published."""
    __tablename__ = "distribution_opportunities"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(200), nullable=False)
    url = Column(String(500), nullable=False, index=True)
    category = Column(String(60), index=True, default="Other")
    description = Column(Text, nullable=True)
    geography = Column(String(120), nullable=True)
    audience_type = Column(String(200), nullable=True)
    publication_requirements = Column(Text, nullable=True)
    phone_numbers_permitted = Column(Boolean, default=False)
    outreach_permitted = Column(Boolean, default=False)
    submission_method = Column(String(300), nullable=True)
    registration_required = Column(Boolean, default=False)
    audience_relevance = Column(Text, nullable=True)
    intelligence_value = Column(Text, nullable=True)
    tos_considerations = Column(Text, nullable=True)
    privacy_considerations = Column(Text, nullable=True)
    source_urls = Column(JSON, default=list)
    source_note = Column(Text, nullable=True)
    source = Column(String(40), default="catalog")  # catalog | manual | ai_suggestion
    verification_status = Column(String(40), default="needs_review", index=True)  # verified | verified_policy | needs_review
    verified_at = Column(String(40), nullable=True)
    checked_at = Column(DateTime, nullable=True)
    reachable = Column(Boolean, nullable=True)
    reachability_note = Column(String(300), nullable=True)
    score = Column(Float, default=0.0, index=True)
    rating = Column(String(30), default="Not recommended", index=True)
    score_factors = Column(JSON, default=dict)
    why_recommended = Column(Text, nullable=True)
    disadvantages = Column(Text, nullable=True)
    recommended_action = Column(Text, nullable=True)
    status = Column(String(30), default="discovered", index=True)  # discovered | saved | contacted | published | rejected
    status_note = Column(Text, nullable=True)
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class DistributionScript(Base):
    """Generated or edited publication copy for one opportunity and format."""
    __tablename__ = "distribution_scripts"

    id = Column(Integer, primary_key=True, index=True)
    opportunity_id = Column(Integer, ForeignKey("distribution_opportunities.id"), nullable=True, index=True)
    campaign_id = Column(Integer, ForeignKey("distribution_campaigns.id"), nullable=True, index=True)
    format = Column(String(40), nullable=False, index=True)
    content = Column(Text, nullable=False)
    honeypot_number = Column(String(40), nullable=True)
    generated_by = Column(String(20), default="template")  # ai | template
    is_edited = Column(Boolean, default=False)
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class DistributionCampaign(Base):
    """A manual record of where the honeypot number was published (never auto-published)."""
    __tablename__ = "distribution_campaigns"

    id = Column(Integer, primary_key=True, index=True)
    campaign_uid = Column(String(40), unique=True, index=True, nullable=False)
    opportunity_id = Column(Integer, ForeignKey("distribution_opportunities.id"), nullable=True, index=True)
    name = Column(String(200), nullable=True)
    platform = Column(String(200), nullable=False)
    publication_url = Column(String(500), nullable=True)
    contact_number = Column(String(40), nullable=True, index=True)
    published_at = Column(DateTime, nullable=True)
    status = Column(String(30), default="planned", index=True)  # planned | active | paused | removed
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class DistributionAttribution(Base):
    """Reliable link between an incoming contact/conversation/call and a distribution campaign."""
    __tablename__ = "distribution_attributions"

    id = Column(Integer, primary_key=True, index=True)
    campaign_id = Column(Integer, ForeignKey("distribution_campaigns.id"), nullable=False, index=True)
    contact_id = Column(Integer, ForeignKey("contacts.id"), nullable=True, index=True)
    conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=True, index=True)
    call_sid = Column(String(120), nullable=True, index=True)
    method = Column(String(40), default="manual")  # dedicated_number | reference_code | manual
    confidence = Column(String(20), default="reliable")  # reliable | manual | weak (never used for IP)
    outcome = Column(String(30), default="unclassified")  # unclassified | suspicious | confirmed_scam | false_positive
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class OutboxMessage(Base):
    """Persistent transactional outbox for authorized outbound messages.

    One row is inserted in the same database transaction as the inbound message that
    caused it. A dispatcher claims queued rows with a lease, sends them with a stable
    idempotency key, and tracks provider acceptance and delivery receipts. Uncertain
    delivery outcomes are recorded as 'unknown' and are never retried automatically.
    """
    __tablename__ = "outbox_messages"
    __table_args__ = (
        # Photon Idempotency-Key is scoped to the Project, so the same key may exist once per project.
        UniqueConstraint("project_id", "idempotency_key", name="uq_outbox_idempotency_key"),
    )

    id = Column(Integer, primary_key=True, index=True)
    project_id = Column(String(120), nullable=False, default="", index=True)
    provider = Column(String(30), nullable=False, default="photon", index=True)
    channel = Column(String(30), nullable=False, default="imessage", index=True)
    conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=True, index=True)
    contact_id = Column(Integer, ForeignKey("contacts.id"), nullable=True, index=True)
    inbound_message_id = Column(Integer, ForeignKey("conversation_messages.id"), nullable=True, index=True)
    idempotency_key = Column(String(255), nullable=False, index=True)
    content_type = Column(String(30), nullable=False, default="text")  # text | attachment
    payload_json = Column(MutableDict.as_mutable(JSON), default=dict)
    # queued | pending_approval | submitted | accepted | delivered | failed | cancelled | unknown
    state = Column(String(30), nullable=False, default="queued", index=True)
    attempt_count = Column(Integer, default=0, nullable=False)
    max_attempts = Column(Integer, default=5, nullable=False)
    next_attempt_at = Column(DateTime, nullable=True, index=True)
    lease_until = Column(DateTime, nullable=True)
    provider_message_id = Column(String(200), nullable=True, index=True)
    response_json = Column(MutableDict.as_mutable(JSON), default=dict)
    last_error_code = Column(String(80), nullable=True)
    last_error = Column(Text, nullable=True)
    explanation = Column(Text, nullable=True)
    cancelled_at = Column(DateTime, nullable=True)
    cancelled_by = Column(String(120), nullable=True)
    approved_by = Column(String(120), nullable=True)
    approved_at = Column(DateTime, nullable=True)
    submitted_at = Column(DateTime, nullable=True)
    accepted_at = Column(DateTime, nullable=True)
    delivered_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=_utcnow, index=True)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)
    metadata_json = Column(MutableDict.as_mutable(JSON), default=dict)


class AIGenerationJob(Base):
    """Durable AI reply-generation job, persisted before any provider call.

    One row exists per inbound source message. It is the single owner of provider
    retries, deadline/unknown outcomes, fallback choice and the safe handoff of the
    generated draft to the existing outbox. It never sends messages itself.
    """
    __tablename__ = "ai_generation_jobs"
    __table_args__ = (
        UniqueConstraint("conversation_id", "source_message_id", name="uq_ai_generation_source"),
    )

    id = Column(Integer, primary_key=True, index=True)
    job_id = Column(String(80), unique=True, index=True, nullable=False)
    conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=False, index=True)
    source_message_id = Column(Integer, ForeignKey("conversation_messages.id"), nullable=False, index=True)
    # Primary provider requested for this job: modal | legacy | static.
    provider = Column(String(30), nullable=False, default="modal", index=True)
    # Provider that actually returned the draft (for example modal, or a verified fallback).
    actual_provider = Column(String(40), nullable=True)
    model = Column(String(200), nullable=True)
    # queued | running | retry_wait | drafted | submitted | operator_review | cancelled | stale
    state = Column(String(30), nullable=False, default="queued", index=True)
    # success | confirmed_failure | unknown (None while still in progress)
    outcome = Column(String(30), nullable=True, index=True)
    attempt_count = Column(Integer, nullable=False, default=0)
    max_attempts = Column(Integer, nullable=False, default=3)
    lease_until = Column(DateTime, nullable=True)
    next_attempt_at = Column(DateTime, nullable=True, index=True)
    attempt_started_at = Column(DateTime, nullable=True)
    # Set immediately before the HTTP request. A restart after this point is an unknown outcome.
    request_started_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=_utcnow, index=True)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)
    drafted_at = Column(DateTime, nullable=True)
    validated_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)
    draft_text = Column(Text, nullable=True)
    draft_source = Column(String(30), nullable=True)  # provider | validation_fallback | static
    used_fallback = Column(Boolean, nullable=False, default=False)
    last_error_code = Column(String(80), nullable=True)
    last_error = Column(Text, nullable=True)
    operator_reason = Column(String(120), nullable=True)
    latency_ms = Column(Integer, nullable=True)
    prompt_tokens = Column(Integer, nullable=True)
    completion_tokens = Column(Integer, nullable=True)
    estimated_cost_usd = Column(Float, nullable=True)
    cost_breakdown_json = Column(MutableDict.as_mutable(JSON), default=dict)
    metadata_json = Column(MutableDict.as_mutable(JSON), default=dict)


class AIProviderState(Base):
    """Persistent provider circuit-breaker state and operator budget policy."""
    __tablename__ = "ai_provider_states"

    id = Column(Integer, primary_key=True, index=True)
    provider = Column(String(40), unique=True, index=True, nullable=False)
    # closed | open | half_open
    circuit_state = Column(String(20), nullable=False, default="closed")
    consecutive_failures = Column(Integer, nullable=False, default=0)
    last_success_at = Column(DateTime, nullable=True)
    last_failure_at = Column(DateTime, nullable=True)
    last_error_code = Column(String(80), nullable=True)
    last_latency_ms = Column(Integer, nullable=True)
    opened_at = Column(DateTime, nullable=True)
    open_until = Column(DateTime, nullable=True)
    # Operator override for the Modal soft budget. NULL uses AI_MODAL_SOFT_BUDGET_USD.
    soft_budget_usd = Column(Float, nullable=True)
    budget_reset_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class ConversationMemoryFact(Base):
    """Durable, conversation- and project-scoped continuity fact.

    Extends the existing contact-scoped memory without changing existing tables. Every
    row is tied to exactly one conversation and project so memory cannot cross either
    boundary. Claims and inferred notes are stored with explicit status labels.
    """
    __tablename__ = "conversation_memory_facts"
    __table_args__ = (
        UniqueConstraint(
            "conversation_id", "fact_key", "fact_text_hash", name="uq_conversation_memory_fact"
        ),
    )

    id = Column(Integer, primary_key=True, index=True)
    project_id = Column(String(120), nullable=False, default="", index=True)
    conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=False, index=True)
    contact_id = Column(Integer, ForeignKey("contacts.id"), nullable=True, index=True)
    category = Column(String(40), nullable=False, default="other", index=True)
    fact_key = Column(String(160), nullable=False, default="other", index=True)
    fact_text = Column(Text, nullable=False)
    fact_text_hash = Column(String(64), nullable=False)
    normalized_text = Column(String(400), nullable=False, default="")
    # contact_stated | bot_stated | operator_stated | inferred
    attribution = Column(String(30), nullable=False, default="contact_stated", index=True)
    # stated | claim | operator_confirmed | inferred | superseded
    status = Column(String(30), nullable=False, default="stated", index=True)
    confidence = Column(Float, nullable=False, default=0.6)
    source_message_id = Column(Integer, ForeignKey("conversation_messages.id"), nullable=True, index=True)
    source_type = Column(String(40), nullable=False, default="inbound_message")
    source_timestamp = Column(DateTime, nullable=True, index=True)
    # Delivery state for outbound/operator facts. NULL for inbound contact statements.
    delivery_status = Column(String(30), nullable=True)
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class ConversationScheduledAction(Base):
    """Persistent scheduled follow-up or paced action for one conversation/project.

    The existing outbox remains the only delivery path. This row stores why the action
    exists, when it is due, the source conversation version and its current status.
    """
    __tablename__ = "conversation_scheduled_actions"
    __table_args__ = (
        UniqueConstraint("project_id", "idempotency_key", name="uq_scheduled_action_idempotency"),
    )

    id = Column(Integer, primary_key=True, index=True)
    action_id = Column(String(80), unique=True, index=True, nullable=False)
    project_id = Column(String(120), nullable=False, default="", index=True)
    conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=False, index=True)
    contact_id = Column(Integer, ForeignKey("contacts.id"), nullable=True, index=True)
    action_type = Column(String(30), nullable=False, default="follow_up", index=True)
    reason = Column(Text, nullable=True)
    message_text = Column(Text, nullable=True)
    due_at = Column(DateTime, nullable=False, index=True)
    source_conversation_version = Column(Integer, nullable=False, default=0)
    source_inbound_message_id = Column(Integer, nullable=True)
    source_latest_message_id = Column(Integer, nullable=True)
    # scheduled | queued | submitted | accepted | delivered | failed | unknown |
    # cancelled | stale | expired
    status = Column(String(30), nullable=False, default="scheduled", index=True)
    idempotency_key = Column(String(255), nullable=False, index=True)
    outbox_id = Column(Integer, ForeignKey("outbox_messages.id"), nullable=True, index=True)
    cancelled_reason = Column(String(120), nullable=True)
    cancelled_at = Column(DateTime, nullable=True)
    created_by = Column(String(120), nullable=True, default="dashboard-operator")
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)
    metadata_json = Column(MutableDict.as_mutable(JSON), default=dict)


class RuntimeLease(Base):
    """Database-backed lease for cross-process coordination and worker leadership.

    Rows are short-lived: a lease is held only while expires_at is in the future and
    the owner token matches. No in-process lock is relied on for safety.
    """
    __tablename__ = "runtime_leases"

    name = Column(String(200), primary_key=True)
    owner = Column(String(120), nullable=False)
    expires_at = Column(DateTime, nullable=False, index=True)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class PushSubscription(Base):
    """One opt-in browser/device Web Push subscription for an operator.

    The endpoint and encryption keys are secrets: they are encrypted at rest and never
    returned by the API. subscription_id is the opaque public identifier.
    """
    __tablename__ = "push_subscriptions"

    id = Column(Integer, primary_key=True, index=True)
    subscription_id = Column(String(80), unique=True, index=True, nullable=False)
    owner = Column(String(200), nullable=False, default="", index=True)
    endpoint_hash = Column(String(64), unique=True, index=True, nullable=False)
    endpoint_encrypted = Column(Text, nullable=True)
    p256dh_encrypted = Column(Text, nullable=True)
    auth_encrypted = Column(Text, nullable=True)
    label = Column(String(120), nullable=False, default="Browser device")
    user_agent = Column(String(300), nullable=True)
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)
    last_seen_at = Column(DateTime, default=_utcnow)
    last_success_at = Column(DateTime, nullable=True)
    last_failure_at = Column(DateTime, nullable=True)
    failure_count = Column(Integer, nullable=False, default=0)
    disabled_at = Column(DateTime, nullable=True)
    disabled_reason = Column(String(80), nullable=True)


class NotificationSettings(Base):
    """Notification controls for one verified owner. Owner is derived on the server."""
    __tablename__ = "notification_settings"

    id = Column(Integer, primary_key=True)
    owner = Column(String(200), nullable=False, default="", unique=True, index=True)
    master_enabled = Column(Boolean, nullable=False, default=True)
    event_preferences = Column(MutableDict.as_mutable(JSON), default=dict)
    silenced_until = Column(DateTime, nullable=True)
    silenced_indefinitely = Column(Boolean, nullable=False, default=False)
    silence_started_at = Column(DateTime, nullable=True)
    silence_reason = Column(String(120), nullable=True)
    quiet_hours_enabled = Column(Boolean, nullable=False, default=False)
    quiet_start = Column(String(5), nullable=False, default="22:00")
    quiet_end = Column(String(5), nullable=False, default="07:00")
    timezone = Column(String(80), nullable=False, default="UTC")
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)
    updated_by = Column(String(120), nullable=True)


class OperatorAlert(Base):
    """Owner-scoped dashboard alert history. Alerts are recorded even while silenced."""
    __tablename__ = "operator_alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String(80), unique=True, index=True, nullable=False)
    owner = Column(String(200), nullable=False, default="", index=True)
    event_type = Column(String(40), nullable=False, index=True)
    title = Column(String(160), nullable=False)
    body = Column(String(300), nullable=False)
    url = Column(String(200), nullable=False, default="/dashboard/")
    conversation_id = Column(Integer, nullable=True, index=True)
    project_id = Column(String(120), nullable=False, default="", index=True)
    dedupe_key = Column(String(200), unique=True, nullable=True)
    push_status = Column(String(40), nullable=False, default="pending", index=True)
    push_reason = Column(String(120), nullable=True)
    push_attempted_at = Column(DateTime, nullable=True)
    push_claim_token = Column(String(80), nullable=True)
    push_claim_until = Column(DateTime, nullable=True, index=True)
    push_success_count = Column(Integer, nullable=False, default=0)
    push_failure_count = Column(Integer, nullable=False, default=0)
    created_at = Column(DateTime, default=_utcnow, index=True)
    read_at = Column(DateTime, nullable=True, index=True)
    metadata_json = Column(MutableDict.as_mutable(JSON), default=dict)


class VerificationMessage(Base):
    """One inbound message classified as verification-like, kept apart from memory/AI.

    The message text stored in ConversationMessage is redacted. Any extracted code is
    encrypted at rest in this row, with a short retention window and explicit owner
    access rows. The code is never included in alerts, logs or analytics.
    """
    __tablename__ = "verification_messages"
    __table_args__ = (
        UniqueConstraint("project_id", "channel", "source_message_id", name="uq_verification_source_message"),
    )

    id = Column(Integer, primary_key=True, index=True)
    verification_uid = Column(String(80), unique=True, index=True, nullable=False)
    project_id = Column(String(120), nullable=False, default="", index=True)
    conversation_id = Column(Integer, ForeignKey("conversations.id"), nullable=True, index=True)
    inbound_message_id = Column(Integer, ForeignKey("conversation_messages.id"), nullable=True, index=True)
    source_message_id = Column(String(200), nullable=True)
    channel = Column(String(30), nullable=True)
    # confirmed | suspected | ambiguous
    classification = Column(String(30), nullable=False, default="suspected", index=True)
    reason_codes_json = Column(JSON, default=list)
    review_required = Column(Boolean, nullable=False, default=False, index=True)
    # pending | reviewed | not_required
    review_status = Column(String(30), nullable=False, default="not_required")
    reviewed_by = Column(String(200), nullable=True)
    reviewed_at = Column(DateTime, nullable=True)
    code_encrypted = Column(Text, nullable=True)
    # available | expired | no_code | encryption_unavailable
    code_status = Column(String(30), nullable=False, default="no_code", index=True)
    code_error = Column(String(80), nullable=True)
    code_purged_at = Column(DateTime, nullable=True)
    expires_at = Column(DateTime, nullable=False, index=True)
    created_at = Column(DateTime, default=_utcnow, index=True)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)


class VerificationMessageOwner(Base):
    """Owners authorized to read/reveal one verification record (snapshotted at capture)."""
    __tablename__ = "verification_message_owners"
    __table_args__ = (
        UniqueConstraint("verification_id", "owner", name="uq_verification_owner"),
    )

    id = Column(Integer, primary_key=True, index=True)
    verification_id = Column(Integer, ForeignKey("verification_messages.id"), nullable=False, index=True)
    owner = Column(String(200), nullable=False, index=True)
    project_id = Column(String(120), nullable=False, default="", index=True)
    created_at = Column(DateTime, default=_utcnow)


class VerificationAccessLog(Base):
    """Audit trail for verification capture, denied access, reveal/copy, review and expiry.

    Details never include the code. Rows remain after the code is purged.
    """
    __tablename__ = "verification_access_logs"

    id = Column(Integer, primary_key=True, index=True)
    verification_id = Column(Integer, ForeignKey("verification_messages.id"), nullable=True, index=True)
    verification_uid = Column(String(80), nullable=False, default="", index=True)
    project_id = Column(String(120), nullable=False, default="", index=True)
    owner = Column(String(200), nullable=False, default="system", index=True)
    actor = Column(String(200), nullable=False, default="system")
    # captured | expired | revealed | copied | reviewed | access_denied | reveal_expired |
    # code_unavailable | decrypt_failed
    action = Column(String(40), nullable=False, index=True)
    detail = Column(String(300), nullable=True)
    created_at = Column(DateTime, default=_utcnow, index=True)


class PublicShowcase(Base):
    """Administrator-approved public snapshot of a conversation for the live feed.

    Stores a sanitized copy at approval time so later private changes never leak.
    Phone numbers are scrubbed before storage and again before public serialization.
    """
    __tablename__ = "public_showcase"

    id = Column(Integer, primary_key=True, index=True)
    showcase_uid = Column(String(40), unique=True, index=True, nullable=False)
    conversation_id = Column(Integer, ForeignKey("conversations.id"), unique=True, nullable=False, index=True)
    status = Column(String(20), default="published", index=True)  # published | removed
    title = Column(String(200), nullable=False)
    summary = Column(Text, nullable=True)
    channel = Column(String(30), nullable=True)
    persona_name = Column(String(120), nullable=True)
    classification_label = Column(String(60), nullable=True)
    scam_category = Column(String(80), nullable=True)
    messages_json = Column(JSON, default=list)
    indicators_json = Column(JSON, default=list)
    message_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=_utcnow)
    updated_at = Column(DateTime, default=_utcnow, onupdate=_utcnow)
    published_at = Column(DateTime, nullable=True)
    removed_at = Column(DateTime, nullable=True)
