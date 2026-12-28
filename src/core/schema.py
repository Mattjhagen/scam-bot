"""Schema compatibility helpers for the existing create_all() SQLite deployment.

Startup uses ``Base.metadata.create_all()``. That creates missing tables and their
indexes/constraints, but it does not alter existing tables. The only old-shaped tables
that this hardening changes are the RC4 push tables (owner/claim columns). RC4 has not
been deployed to production; these steps still upgrade a local RC4 database in place
without dropping rows.

This is not Alembic and does not stamp any database. A failure is reported loudly.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

# The 43-table RC3 table set recorded in CHATGPT-HANDOFF-PACKIEAI-RC3-FINAL.md.
RC3_TABLES = (
    "ai_configs", "call_records", "case_conversations", "case_notes", "case_reports",
    "cases", "chain_of_custody_events", "community_indicators", "contact_memories",
    "contacts", "conversation_messages", "conversations", "distribution_attributions",
    "distribution_campaigns", "distribution_opportunities", "distribution_scripts",
    "domain_intel", "evidence_access_logs", "evidence_items", "intel_entities",
    "intelligence_lookups", "memory_facts", "memory_retention_policies",
    "memory_summary_segments", "notifications", "personas", "phone_intel",
    "processed_messages", "public_showcase", "scam_classifications", "scam_numbers",
    "scam_reports", "security_events", "synthetic_personas", "synthetic_session_memories",
    "synthetic_test_sessions", "tracked_hits", "tracked_links", "trusted_senders",
    "user_notes", "users", "wallet_intel", "webhook_events",
)

# Tables added after RC3 by RC4 work (one outbox table plus four AI/continuity plus
# three push tables) and the hardening lease table.
RC4_ADDED_TABLES = (
    "outbox_messages",
    "ai_generation_jobs",
    "ai_provider_states",
    "conversation_memory_facts",
    "conversation_scheduled_actions",
    "push_subscriptions",
    "notification_settings",
    "operator_alerts",
)
HARDENING_ADDED_TABLES = ("runtime_leases",)
VERIFICATION_ADDED_TABLES = (
    "verification_messages",
    "verification_message_owners",
    "verification_access_logs",
)


def _columns(conn, table: str) -> set[str]:
    return {col["name"] for col in inspect(conn).get_columns(table)}


def _indexes(conn, table: str) -> set[str]:
    return {idx["name"] for idx in inspect(conn).get_indexes(table)}


def ensure_schema_compatibility(engine: Engine) -> dict[str, Any]:
    """Apply additive column/index upgrades to the RC4 push tables. Idempotent."""
    report: dict[str, Any] = {"upgraded": [], "notes": []}
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    with engine.begin() as conn:
        if "notification_settings" in tables:
            cols = _columns(conn, "notification_settings")
            if "owner" not in cols:
                conn.execute(text(
                    "ALTER TABLE notification_settings ADD COLUMN owner VARCHAR(200) NOT NULL DEFAULT ''"
                ))
                conn.execute(text(
                    "UPDATE notification_settings SET owner = 'api-key-operator' WHERE owner = '' OR owner IS NULL"
                ))
                report["upgraded"].append("notification_settings.owner")
            indexes = _indexes(conn, "notification_settings")
            if "ix_notification_settings_owner" not in indexes:
                conn.execute(text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS ix_notification_settings_owner "
                    "ON notification_settings (owner)"
                ))
                report["upgraded"].append("notification_settings.owner_index")
        if "operator_alerts" in tables:
            cols = _columns(conn, "operator_alerts")
            for name, ddl in (
                ("owner", "ALTER TABLE operator_alerts ADD COLUMN owner VARCHAR(200) NOT NULL DEFAULT ''"),
                ("push_claim_token", "ALTER TABLE operator_alerts ADD COLUMN push_claim_token VARCHAR(80)"),
                ("push_claim_until", "ALTER TABLE operator_alerts ADD COLUMN push_claim_until DATETIME"),
            ):
                if name not in cols:
                    conn.execute(text(ddl))
                    report["upgraded"].append(f"operator_alerts.{name}")
            if "owner" not in cols:
                conn.execute(text(
                    "UPDATE operator_alerts SET owner = 'api-key-operator' WHERE owner = '' OR owner IS NULL"
                ))
            indexes = _indexes(conn, "operator_alerts")
            if "ix_operator_alerts_owner" not in indexes:
                conn.execute(text(
                    "CREATE INDEX IF NOT EXISTS ix_operator_alerts_owner ON operator_alerts (owner)"
                ))
                report["upgraded"].append("operator_alerts.owner_index")
            if "ix_operator_alerts_push_claim_until" not in indexes:
                conn.execute(text(
                    "CREATE INDEX IF NOT EXISTS ix_operator_alerts_push_claim_until "
                    "ON operator_alerts (push_claim_until)"
                ))
                report["upgraded"].append("operator_alerts.push_claim_until_index")
    if report["upgraded"]:
        report["notes"].append(
            "Legacy single-row notification settings and global alert rows were assigned "
            "to the shared API-key owner 'api-key-operator'. Existing rows were not deleted."
        )
    return report


def schema_report(engine: Engine) -> dict[str, Any]:
    """Read-only table/column report used by tests and diagnostics."""
    inspector = inspect(engine)
    tables = sorted(inspector.get_table_names())
    report: dict[str, Any] = {
        "table_count": len(tables),
        "tables": tables,
        "missing_rc3_tables": [t for t in RC3_TABLES if t not in tables],
        "missing_rc4_tables": [t for t in RC4_ADDED_TABLES if t not in tables],
        "missing_verification_tables": [t for t in VERIFICATION_ADDED_TABLES if t not in tables],
        "has_alembic_version": "alembic_version" in tables,
        "columns": {},
    }
    for table in (
        "notification_settings", "operator_alerts", "push_subscriptions", "runtime_leases",
        "verification_messages", "verification_message_owners", "verification_access_logs",
    ):
        if table in tables:
            report["columns"][table] = sorted(col["name"] for col in inspector.get_columns(table))
    return report
