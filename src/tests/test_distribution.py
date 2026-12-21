"""Tests for the Honeypot Distribution Center (research, scoring, scripts, campaigns, attribution)."""

import importlib
import re
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from src.config import settings
from src.core.database import SessionLocal
from src.core.models import (
    CaseNote,
    Contact,
    Conversation,
    DistributionAttribution,
    DistributionCampaign,
    DistributionOpportunity,
    DistributionScript,
    EvidenceItem,
    IntelEntity,
    ScamClassification,
)
from src.distribution import analytics as analytics_mod
from src.distribution import attribution as attribution_mod
from src.distribution import catalog, discovery, manager, scoring, scripts as script_mod
from src.main import app
from src.memory import contact_memory
from src.intelligence import scam_classifier
GEN_REPLY_MOD = importlib.import_module("src.nlp.generate_reply")

from src.tests.test_honeypot import API_HEADERS, WEBHOOK_SECRET, _event, _make_fake_photon, _post_webhook

HEADERS = API_HEADERS
NUMBER = "+15557650199"


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def clean_distribution(client):
    def wipe():
        db = SessionLocal()
        try:
            for model in (DistributionAttribution, DistributionScript, DistributionCampaign, DistributionOpportunity):
                db.query(model).delete()
            db.commit()
        finally:
            db.close()
    wipe()
    yield
    wipe()


def _seed(db):
    catalog.refresh_catalog(db)


def _owned_opp(db):
    return db.query(DistributionOpportunity).filter(DistributionOpportunity.phone_numbers_permitted == True).first()  # noqa: E712


# --- Auth & overview ---

def test_distribution_endpoints_require_auth(client):
    for method, path in [
        ("get", "/api/distribution/overview"), ("get", "/api/distribution/opportunities"),
        ("post", "/api/distribution/discover"), ("get", "/api/distribution/scripts"),
        ("get", "/api/distribution/campaigns"), ("get", "/api/distribution/analytics"),
    ]:
        assert getattr(client, method)(path).status_code == 403
    assert client.get("/api/distribution/overview", headers=HEADERS).status_code == 200


def test_overview_reports_honest_research_and_config(client, monkeypatch):
    monkeypatch.setattr(settings, "HONEYPOT_CONTACT_NUMBER", "")
    data = client.get("/api/distribution/overview", headers=HEADERS).json()
    assert data["honeypot_number_configured"] is False
    assert "no external public forum or scam directory was found" in data["research_note"].lower()
    assert "never publishes or submits" in data["publishing_note"]
    assert len(data["formats"]) == 7
    assert "short_listing" in [f["id"] for f in data["formats"]]


# --- Discovery & catalog ---

def test_discover_creates_verified_catalog_with_sources_and_honest_ratings(client):
    resp = client.post("/api/distribution/discover", json={"use_ai": False}, headers=HEADERS)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["catalog"]["created"] >= 14
    assert body["ai"] is None
    items = client.get("/api/distribution/opportunities?limit=100", headers=HEADERS).json()["items"]
    assert len(items) >= 14
    for item in items:
        assert item["source_urls"], item["name"]
        assert all(u.startswith("https://") for u in item["source_urls"])
        assert item["why_recommended"] and item["disadvantages"] and item["recommended_action"]
        assert item["rating"] in ("Excellent", "Good", "Moderate", "Poor", "Not recommended")

    owned = next(i for i in items if i["name"].startswith("Own PackieAI research page"))
    assert owned["phone_numbers_permitted"] is True
    assert owned["rating"] in ("Excellent", "Good") and owned["score"] >= 65
    assert owned["verification_status"] == "verified"

    # Prohibited / unverified platforms must be capped regardless of audience size.
    for bad_name in ("ScamAdviser", "Should I Answer", "Reddit r/ScamNumbers", "419eater forum", "WhoCalledMe UK"):
        bad = next(i for i in items if bad_name in i["name"])
        assert bad["phone_numbers_permitted"] is False
        assert bad["rating"] == "Not recommended"
        assert bad["score"] <= 25, (bad["name"], bad["score"])
        assert "NOT permitted" in bad["disadvantages"] or "not permitted" in bad["disadvantages"].lower()

    # Filters and sort
    by_cat = client.get("/api/distribution/opportunities", params={"category": "Scam-report directory"}, headers=HEADERS).json()
    assert by_cat["total"] >= 4 and all(i["category"] == "Scam-report directory" for i in by_cat["items"])
    by_geo = client.get("/api/distribution/opportunities", params={"geography": "United Kingdom"}, headers=HEADERS).json()
    assert any("WhoCalledMe" in i["name"] for i in by_geo["items"])
    top = client.get("/api/distribution/opportunities", params={"sort": "score"}, headers=HEADERS).json()["items"]
    assert top[0]["score"] >= top[-1]["score"]
    by_vol = client.get("/api/distribution/opportunities", params={"sort": "volume_likelihood"}, headers=HEADERS).json()["items"]
    assert by_vol[0]["rating"] == "Not recommended"  # high potential volume never outranks safety
    low = client.get("/api/distribution/opportunities", params={"min_score": 60}, headers=HEADERS).json()
    assert all(i["score"] >= 60 for i in low["items"])
    search = client.get("/api/distribution/opportunities", params={"q": "GitHub"}, headers=HEADERS).json()
    assert search["total"] >= 2


def test_discover_is_idempotent_and_preserves_admin_status(client):
    client.post("/api/distribution/discover", json={}, headers=HEADERS)
    items = client.get("/api/distribution/opportunities", headers=HEADERS).json()["items"]
    owned = next(i for i in items if i["name"].startswith("Own PackieAI research page"))
    patched = client.patch(f"/api/distribution/opportunities/{owned['id']}", json={"status": "saved", "status_note": "will add to site"}, headers=HEADERS)
    assert patched.status_code == 200 and patched.json()["status"] == "saved"
    again = client.post("/api/distribution/discover", json={}, headers=HEADERS).json()
    assert again["catalog"]["created"] == 0
    refreshed = client.get(f"/api/distribution/opportunities/{owned['id']}", headers=HEADERS).json()
    assert refreshed["status"] == "saved" and refreshed["status_note"] == "will add to site"

    for status in ("contacted", "published", "rejected"):
        r = client.patch(f"/api/distribution/opportunities/{owned['id']}", json={"status": status}, headers=HEADERS)
        assert r.status_code == 200 and r.json()["status"] == status


def test_manual_lead_requires_source_and_verified_needs_policy(client):
    bad = {"name": "No Source", "url": "https://example.org/research", "category": "Other"}
    assert client.post("/api/distribution/opportunities", json=bad, headers=HEADERS).status_code == 422
    bad2 = {"name": "Bad URL", "url": "javascript:alert(1)", "source_url": "https://example.org/"}
    assert client.post("/api/distribution/opportunities", json=bad2, headers=HEADERS).status_code == 422
    bad3 = {"name": "Verified no TOS", "url": "https://example.org/research", "source_url": "https://example.org/rules", "verification_status": "verified"}
    assert client.post("/api/distribution/opportunities", json=bad3, headers=HEADERS).status_code == 422

    good = {
        "name": "Example opt-in research listing", "url": "https://example.org/research",
        "source_urls": ["https://example.org/research", "https://example.org/rules"],
        "category": "Owned research page", "phone_numbers_permitted": True, "outreach_permitted": True,
        "verification_status": "verified_policy", "source_note": "Admin checked rules page on 2026-12-21",
        "tos_considerations": "Rules page allows research contact listings.",
        "score_factors": {"relevance": 9, "volume_likelihood": 5, "legitimacy": 9, "audience_quality": 7, "reputation": 7, "privacy_safety": 9, "false_positive_resistance": 8, "cost_efficiency": 9, "ease": 8},
    }
    created = client.post("/api/distribution/opportunities", json=good, headers=HEADERS)
    assert created.status_code == 201, created.text
    row = created.json()
    assert row["score"] >= 65 and row["rating"] in ("Good", "Excellent") and row["verification_status"] == "verified_policy"

    # Rejecting a lead keeps the record and its source
    rej = client.patch(f"/api/distribution/opportunities/{row['id']}", json={"status": "rejected", "status_note": "not a fit"}, headers=HEADERS)
    assert rej.json()["status"] == "rejected" and rej.json()["source_urls"] == good["source_urls"]


def test_scoring_caps_volume_and_unverified_policy():
    high_volume_bad = {
        "phone_numbers_permitted": False, "verification_status": "verified_policy", "category": "Scambait community",
        "tos_considerations": "Own-number listings are prohibited.",
        "score_factors": {"relevance": 10, "volume_likelihood": 10, "legitimacy": 10, "audience_quality": 10, "reputation": 10, "privacy_safety": 10, "false_positive_resistance": 10, "cost_efficiency": 10, "ease": 10},
    }
    res = scoring.score_opportunity(high_volume_bad)
    assert res["score"] <= 25 and res["rating"] == "Not recommended"
    assert res["safety_cap_applied"] is True
    assert "Safety cap applied" in res["why_recommended"]
    assert "NOT permitted" in res["disadvantages"]

    unverified = dict(high_volume_bad, phone_numbers_permitted=True, verification_status="needs_review", category="Other")
    res2 = scoring.score_opportunity(unverified)
    assert res2["score"] <= 25 and res2["rating"] == "Not recommended"
    assert "not verified" in res2["disadvantages"].lower()

    excellent = dict(high_volume_bad, phone_numbers_permitted=True, verification_status="verified", category="Owned research page")
    res3 = scoring.score_opportunity(excellent)
    assert res3["rating"] == "Excellent" and res3["score"] >= 80


# --- AI discovery (mocked) ---

def test_ai_discovery_saves_only_unverified_candidates_with_urls_and_never_fabricates(client, monkeypatch):
    class FakeClient:
        class chat:
            class completions:
                @staticmethod
                def create(**kwargs):
                    content = (
                        '[{"name":"Possible Research Forum","url":"https://forum.example.org/research","category":"Public research community",'
                        '"geography":"Global","description":"A forum.","source_url":"https://forum.example.org/rules","why":"Maybe allows research posts"},'
                        '{"name":"No Source Lead","url":"https://nope.example.org","category":"Other","source_url":""},'
                        '{"name":"Bad URL","url":"javascript:alert(1)","source_url":"https://x.example.org"}]'
                    )
                    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=content))])
    monkeypatch.setattr(GEN_REPLY_MOD, "_runtime_client", lambda sync=False: (FakeClient(), "test-model"))
    monkeypatch.setattr("src.core.ai_config.resolve_ai_config", lambda *a, **k: {"base_url": "https://ai.example/v1", "api_key": "x", "model": "m"})
    monkeypatch.setattr("src.intelligence.domain_intel.safe_inspect_url", lambda db, url, fetch=True: {"fetched": True, "http_status": 200, "note": None})

    resp = client.post("/api/distribution/discover", json={"use_ai": True, "refresh_catalog": False}, headers=HEADERS)
    assert resp.status_code == 200, resp.text
    ai = resp.json()["ai"]
    assert ai["created"] == 1 and ai["skipped"] == 2
    item = ai["items"][0]
    assert item["source"] == "ai_suggestion"
    assert item["verification_status"] == "needs_review"
    assert item["phone_numbers_permitted"] is False
    assert item["rating"] == "Not recommended" and item["score"] <= 25
    assert item["source_urls"] == ["https://forum.example.org/rules"]
    assert item["reachable"] is True
    assert "NOT verified" in item["tos_considerations"]


def test_ai_discovery_without_provider_adds_nothing(client, monkeypatch):
    monkeypatch.setattr(settings, "OPENAI_API_KEY", "")
    monkeypatch.setattr("src.core.ai_config.resolve_ai_config", lambda *a, **k: None)
    resp = client.post("/api/distribution/discover", json={"use_ai": True, "refresh_catalog": False}, headers=HEADERS)
    body = resp.json()
    assert body["ai"]["created"] == 0
    assert "No AI provider" in body["ai"]["note"]


# --- Scripts ---

def test_scripts_require_number_and_contain_it_in_all_formats(client, monkeypatch):
    monkeypatch.setattr(settings, "HONEYPOT_CONTACT_NUMBER", "")
    client.post("/api/distribution/discover", json={}, headers=HEADERS)
    db = SessionLocal()
    try:
        opp = _owned_opp(db)
        opp_id = opp.id
    finally:
        db.close()
    missing = client.post(f"/api/distribution/opportunities/{opp_id}/scripts", json={}, headers=HEADERS)
    assert missing.status_code == 422 and "HONEYPOT_CONTACT_NUMBER" in missing.text

    monkeypatch.setattr(settings, "HONEYPOT_CONTACT_NUMBER", NUMBER)
    monkeypatch.setattr(settings, "OPENAI_API_KEY", "")
    monkeypatch.setattr(settings, "DISTRIBUTION_AI_ENABLED", False)
    resp = client.post(f"/api/distribution/opportunities/{opp_id}/scripts", json={}, headers=HEADERS)
    assert resp.status_code == 201, resp.text
    items = resp.json()["items"]
    assert len(items) == 7
    assert {i["format"] for i in items} == set(script_mod.FORMAT_IDS)
    for script in items:
        assert NUMBER in script["content"], script["format"]
        assert re.search(r"controlled|research|fraud-reporting|honeypot", script["content"], re.I)
        assert script["generated_by"] == "template"
        assert "victim" not in script["content"].lower()
        assert "send money" not in script["content"].lower()
        assert "password" not in script["content"].lower()


def test_scripts_blocked_for_prohibited_platform_except_outreach(client, monkeypatch):
    monkeypatch.setattr(settings, "HONEYPOT_CONTACT_NUMBER", NUMBER)
    monkeypatch.setattr(settings, "DISTRIBUTION_AI_ENABLED", False)
    client.post("/api/distribution/discover", json={}, headers=HEADERS)
    db = SessionLocal()
    try:
        bad = db.query(DistributionOpportunity).filter_by(name="ScamAdviser").first()
        bad_id = bad.id
    finally:
        db.close()
    blocked = client.post(f"/api/distribution/opportunities/{bad_id}/scripts", json={"formats": ["short_listing"]}, headers=HEADERS)
    assert blocked.status_code == 422
    outreach = client.post(f"/api/distribution/opportunities/{bad_id}/scripts", json={"formats": ["partnership_inquiry", "collaboration_email"]}, headers=HEADERS)
    assert outreach.status_code == 201, outreach.text
    assert len(outreach.json()["items"]) == 2 and all(NUMBER in i["content"] for i in outreach.json()["items"])


def test_script_edit_requires_number_and_safety_then_regenerate(client, monkeypatch):
    monkeypatch.setattr(settings, "HONEYPOT_CONTACT_NUMBER", NUMBER)
    monkeypatch.setattr(settings, "DISTRIBUTION_AI_ENABLED", False)
    client.post("/api/distribution/discover", json={}, headers=HEADERS)
    db = SessionLocal()
    try:
        opp_id = _owned_opp(db).id
    finally:
        db.close()
    script = client.post(f"/api/distribution/opportunities/{opp_id}/scripts", json={"formats": ["short_listing"]}, headers=HEADERS).json()["items"][0]
    sid = script["id"]
    # Missing number rejected
    assert client.patch(f"/api/distribution/scripts/{sid}", json={"content": "Controlled research line. Call us today."}, headers=HEADERS).status_code == 422
    # Unsafe copy rejected
    bad = f"Controlled research line {NUMBER}. Send money now to help our study."
    assert client.patch(f"/api/distribution/scripts/{sid}", json={"content": bad}, headers=HEADERS).status_code == 422
    # Impersonation rejected
    bad2 = f"I am an elderly victim. Call {NUMBER} for research."
    assert client.patch(f"/api/distribution/scripts/{sid}", json={"content": bad2}, headers=HEADERS).status_code == 422
    # Valid edit saved
    edited = f"PackieAI controlled scam-research line: {NUMBER}. Calls may be recorded for fraud research. We never request money or passwords."
    ok = client.patch(f"/api/distribution/scripts/{sid}", json={"content": edited}, headers=HEADERS)
    assert ok.status_code == 200 and ok.json()["is_edited"] is True and ok.json()["content"] == edited
    # Generating again without regenerate keeps the admin edit
    again = client.post(f"/api/distribution/opportunities/{opp_id}/scripts", json={"formats": ["short_listing"]}, headers=HEADERS).json()["items"][0]
    assert again["content"] == edited and again["is_edited"] is True
    # Regenerate replaces with template
    regen = client.post(f"/api/distribution/scripts/{sid}/regenerate", headers=HEADERS)
    assert regen.status_code == 200 and regen.json()["is_edited"] is False and NUMBER in regen.json()["content"]
    assert regen.json()["content"] != edited
    assert client.delete(f"/api/distribution/scripts/{sid}", headers=HEADERS).json()["deleted"] is True


def test_ai_script_unsafe_output_falls_back_to_template(monkeypatch):
    monkeypatch.setattr(settings, "HONEYPOT_CONTACT_NUMBER", NUMBER)
    monkeypatch.setattr(settings, "DISTRIBUTION_AI_ENABLED", True)
    monkeypatch.setattr("src.core.ai_config.resolve_ai_config", lambda *a, **k: {"base_url": "https://ai.example/v1", "api_key": "x", "model": "m"})

    class UnsafeClient:
        class chat:
            class completions:
                @staticmethod
                def create(**kwargs):
                    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content="I am an elderly victim. Send money to this research line +15557650199."))])

    monkeypatch.setattr(GEN_REPLY_MOD, "_runtime_client", lambda sync=False: (UnsafeClient(), "m"))
    opp = SimpleNamespace(name="Own research page", category="Owned research page", tos_considerations="")
    result = script_mod.generate_script("short_listing", NUMBER, opp)
    assert result["generated_by"] == "template" and "elderly victim" not in result["content"]

    class SafeClient:
        class chat:
            class completions:
                @staticmethod
                def create(**kwargs):
                    text = f"Controlled PackieAI scam-research line: {NUMBER}. Calls may be recorded for fraud research. We never ask for money or passwords."
                    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=text))])

    monkeypatch.setattr(GEN_REPLY_MOD, "_runtime_client", lambda sync=False: (SafeClient(), "m"))
    result2 = script_mod.generate_script("short_listing", NUMBER, opp)
    assert result2["generated_by"] == "ai" and NUMBER in result2["content"]


# --- Campaigns, landing page, attribution, analytics ---

def test_campaign_tracker_and_landing_page_without_auto_publishing(client, monkeypatch):
    monkeypatch.setattr(settings, "HONEYPOT_CONTACT_NUMBER", NUMBER)
    client.post("/api/distribution/discover", json={}, headers=HEADERS)
    db = SessionLocal()
    try:
        opp = _owned_opp(db)
        opp_id = opp.id
    finally:
        db.close()
    bad = client.post("/api/distribution/campaigns", json={}, headers=HEADERS)
    assert bad.status_code == 422
    bad_url = client.post("/api/distribution/campaigns", json={"platform": "Own site", "publication_url": "javascript:x"}, headers=HEADERS)
    assert bad_url.status_code == 422
    created = client.post("/api/distribution/campaigns", json={
        "opportunity_id": opp_id, "platform": "Own site", "name": "Research page launch",
        "publication_url": "https://scam.example.com/research", "status": "active", "published_at": "2026-12-01T00:00:00Z",
        "notes": "Published manually after review",
    }, headers=HEADERS)
    assert created.status_code == 201, created.text
    camp = created.json()
    assert camp["campaign_uid"].startswith("DC-") and camp["contact_number"] == NUMBER
    assert camp["status"] == "active" and camp["published_at"]
    uid = camp["campaign_uid"]

    landing = client.get(f"/d/{uid}")
    assert landing.status_code == 200
    assert NUMBER in landing.text and uid in landing.text
    assert "controlled fraud-research honeypot" in landing.text.lower()
    assert "set-cookie" not in {k.lower() for k in landing.headers.keys()}
    assert client.get("/d/DC-NOPE00").status_code == 404

    patched = client.patch(f"/api/distribution/campaigns/{camp['id']}", json={"status": "removed", "notes": "outdated listing removed"}, headers=HEADERS)
    assert patched.status_code == 200 and patched.json()["status"] == "removed"
    assert client.get(f"/d/{uid}").status_code == 404
    # Landing/create/update never created a contact, conversation or case
    db = SessionLocal()
    try:
        assert db.query(DistributionAttribution).count() == 0
    finally:
        db.close()
    assert client.delete(f"/api/distribution/campaigns/{camp['id']}", headers=HEADERS).json()["deleted"] is True


def _make_campaign(db, platform="QA channel", number=NUMBER, status="active", published_at=None, uid=None):
    row = DistributionCampaign(
        campaign_uid=uid or ("DC-" + platform[:3].upper().replace(" ", "X") + "01"),
        platform=platform, name=platform, contact_number=number, status=status,
        published_at=published_at,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def test_inbound_message_attributed_by_dedicated_number_and_connected_to_case(client, monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    fake = _make_fake_photon()
    reply_mock = AsyncMock(return_value="Oh dear, what did you say?")
    db = SessionLocal()
    try:
        camp = _make_campaign(db, "Imessage line", NUMBER, published_at=datetime(2026, 12, 1))
        camp_id, camp_uid = camp.id, camp.campaign_uid
    finally:
        db.close()
    event = _event(
        message_id="pho_dist_1", event_id="pho_dist_evt_1", handle="+15557650901",
        agent_handle=NUMBER, space_id="pho_spc_dist_1",
        content={"type": "text", "format": "plain", "text": "Hello, your bank account is frozen. Buy gift cards now."},
    )
    with patch("src.messaging.agent.photon_client", fake), patch("src.messaging.agent.generate_reply_with_prompt", reply_mock):
        assert _post_webhook(client, event).status_code == 200

    db = SessionLocal()
    try:
        attrs = db.query(DistributionAttribution).all()
        assert len(attrs) == 1
        attr = attrs[0]
        assert attr.campaign_id == camp_id and attr.method == "dedicated_number"
        assert attr.contact_id and attr.conversation_id
        contact = db.query(Contact).filter_by(id=attr.contact_id).first()
        conv = db.query(Conversation).filter_by(id=attr.conversation_id).first()
        assert contact is not None and conv is not None
        assert contact.case_id is not None
        assert contact.metadata_json.get("distribution_campaign_uid") == camp_uid
        assert conv.metadata_json.get("distribution_campaign_uid") == camp_uid
        assert (contact.metadata_json.get("distribution_campaign_id")) == camp_id
        notes = db.query(CaseNote).filter_by(case_id=contact.case_id).all()
        assert any(camp_uid in (n.text or "") for n in notes)
        # Case detail exposes the campaign link for investigators
        detail = client.get(f"/api/cases/{contact.case_id}", headers=HEADERS).json()
        assert any(d["campaign_uid"] == camp_uid for d in detail["distribution_attributions"])
        # Contact, case, conversation, messages, memory, classification all exist from the normal pipeline
        assert conv.message_count and conv.message_count >= 2
        assert db.query(ScamClassification).filter_by(contact_id=contact.id, is_current=True).count() >= 1
        # Evidence preserved
        assert db.query(EvidenceItem).filter_by(conversation_id=conv.id).count() >= 2
        # Analytics picks it up
        stats = analytics_mod.analytics(db)
        assert stats["totals"]["total_campaigns"] == 1 and stats["totals"]["active_placements"] == 1
        assert stats["totals"]["incoming_contacts"] == 1
        assert stats["totals"]["suspicious_contacts"] >= 1
        assert stats["by_source"][0]["source"] == "Imessage line"
        assert stats["campaigns"][0]["incoming_contacts"] == 1
        assert stats["totals"]["avg_time_to_first_contact_hours"] is not None
        assert stats["totals"]["intelligence_generated"] >= 1
        contact_id, conv_id = contact.id, conv.id
    finally:
        db.close()

    # Inventory API exposes attribution; manual outcome update works
    listed = client.get("/api/distribution/attributions", headers=HEADERS).json()["items"]
    assert len(listed) == 1 and listed[0]["contact_id"] == contact_id
    out = client.patch(f"/api/distribution/attributions/{listed[0]['id']}", json={"outcome": "false_positive"}, headers=HEADERS)
    assert out.status_code == 200 and out.json()["outcome"] == "false_positive"
    db = SessionLocal()
    try:
        assert analytics_mod.analytics(db)["totals"]["false_positive_contacts"] == 1
    finally:
        db.close()


def test_inbound_attributed_by_reference_code_and_never_by_ip_or_weak_signal(client, monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    fake = _make_fake_photon()
    reply_mock = AsyncMock(return_value="Oh dear, who is this?")
    db = SessionLocal()
    try:
        camp = _make_campaign(db, "Single number campaign", number="+15550009999", status="active", uid="DC-REF123")
        camp_id = camp.id
    finally:
        db.close()

    # Message without the reference code and to a different number: no attribution (weak signals ignored)
    event_a = _event(
        message_id="pho_dist_ref_a", event_id="pho_dist_ref_evt_a", handle="+15557650902",
        agent_handle="+15550001111", space_id="pho_spc_dist_ref_a",
        content={"type": "text", "format": "plain", "text": "Hi there"},
    )
    with patch("src.messaging.agent.photon_client", fake), patch("src.messaging.agent.generate_reply_with_prompt", reply_mock):
        assert _post_webhook(client, event_a).status_code == 200
    db = SessionLocal()
    try:
        assert db.query(DistributionAttribution).count() == 0
    finally:
        db.close()

    # Message with explicit reference code: reliable attribution
    event_b = _event(
        message_id="pho_dist_ref_b", event_id="pho_dist_ref_evt_b", handle="+15557650903",
        agent_handle="+15550001111", space_id="pho_spc_dist_ref_b",
        content={"type": "text", "format": "plain", "text": "I saw your research listing, reference DC-REF123. Is this the research line?"},
    )
    with patch("src.messaging.agent.photon_client", fake), patch("src.messaging.agent.generate_reply_with_prompt", reply_mock):
        assert _post_webhook(client, event_b).status_code == 200
    db = SessionLocal()
    try:
        attrs = db.query(DistributionAttribution).all()
        assert len(attrs) == 1
        assert attrs[0].campaign_id == camp_id and attrs[0].method == "reference_code" and attrs[0].confidence == "reliable"
    finally:
        db.close()


def test_call_attribution_and_manual_attribution_with_case_link(client, monkeypatch):
    monkeypatch.setattr(settings, "PHOTON_WEBHOOK_SECRET", WEBHOOK_SECRET)
    db = SessionLocal()
    try:
        call_camp = _make_campaign(db, "Phone line", "+15550002222", uid="DC-CALL01")
        manual_camp = _make_campaign(db, "Manual placement", "+15550003333", uid="DC-MAN001")
        call_camp_id, manual_camp_id = call_camp.id, manual_camp.id
        # Call attribution by dialed number
        attr = attribution_mod.attribute_call(db, "CA_DIST_TEST_1", "+15550002222")
        assert attr is not None and attr.method == "dedicated_number" and attr.call_sid == "CA_DIST_TEST_1"
        db.commit()

        # Contact with case created through the normal memory pipeline
        conv = Conversation(channel="imessage", space_id="pho_spc_manual_1", peer_handle="+15557650904", mode="honeypot", metadata_json={})
        db.add(conv)
        db.commit()
        contact = contact_memory.get_or_create_contact(db, "imessage", "+15557650904", conv, commit=True)
        assert contact.case_id is not None
        contact_id, conv_id = contact.id, conv.id
    finally:
        db.close()

    linked = client.post("/api/distribution/attributions", json={
        "campaign_id": manual_camp_id, "contact_id": contact_id, "conversation_id": conv_id, "notes": "Caller mentioned the directory listing",
    }, headers=HEADERS)
    assert linked.status_code == 201, linked.text
    body = linked.json()
    assert body["method"] == "manual" and body["confidence"] == "manual" and body["contact_case_id"]
    # Duplicate link rejected
    dup = client.post("/api/distribution/attributions", json={"campaign_id": manual_camp_id, "contact_id": contact_id}, headers=HEADERS)
    assert dup.status_code == 409
    # Invalid input rejected
    assert client.post("/api/distribution/attributions", json={"campaign_id": manual_camp_id}, headers=HEADERS).status_code == 422
    assert client.post("/api/distribution/attributions", json={"campaign_id": 999999, "contact_id": contact_id}, headers=HEADERS).status_code == 404

    db = SessionLocal()
    try:
        stats = analytics_mod.analytics(db)
        assert stats["totals"]["total_campaigns"] == 2
        assert stats["totals"]["incoming_contacts"] == 2  # one call + one manual contact
        by_source = {s["source"]: s for s in stats["by_source"]}
        assert by_source["Phone line"]["incoming_contacts"] == 1
        assert by_source["Manual placement"]["incoming_contacts"] == 1
        assert any(c["campaign_uid"] == "DC-MAN001" and c["incoming_contacts"] == 1 for c in stats["campaigns"])
    finally:
        db.close()


def test_analytics_tracks_false_positives_and_categories(client):
    db = SessionLocal()
    try:
        camp = _make_campaign(db, "Analytics line", NUMBER, uid="DC-ANA001", published_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(hours=2))
        conv = Conversation(channel="imessage", space_id="pho_spc_ana_1", peer_handle="+15557650905", mode="honeypot", metadata_json={})
        db.add(conv)
        db.commit()
        contact = contact_memory.get_or_create_contact(db, "imessage", "+15557650905", conv, commit=True)
        from src.core.models import ConversationMessage
        db.add(ConversationMessage(
            conversation_id=conv.id, direction="inbound", sender_handle="+15557650905", content_type="text",
            text="This is the IRS. You owe taxes. Pay with gift cards immediately or police will arrest you.",
        ))
        db.commit()
        scam_classifier.classify_contact(db, contact, commit=True)
        db.add(IntelEntity(conversation_id=conv.id, kind="phone", value="+15557650905", raw_value="+15557650905", source="inbound_message", confidence=0.9))
        db.add(EvidenceItem(evidence_uid="EV-ANATEST", case_id=contact.case_id, conversation_id=conv.id, evidence_type="text_message", source="test", content_text="test"))
        db.commit()
        attribution_mod.manual_attribute(db, {"campaign_id": camp.id, "contact_id": contact.id, "conversation_id": conv.id})
        stats = analytics_mod.analytics(db)
        assert stats["totals"]["incoming_contacts"] == 1
        assert stats["totals"]["suspicious_contacts"] == 1
        assert stats["scam_category_distribution"]
        assert stats["campaigns"][0]["intel_generated"] >= 1
        assert stats["campaigns"][0]["avg_time_to_first_contact_hours"] is not None
        assert "never used as attribution" in stats["disclaimer"]
        # Administrator confirms the scam; analytics counts the confirmed indicator
        row = db.query(DistributionAttribution).first()
        attribution_mod.update_outcome(db, row, {"outcome": "confirmed_scam"})
        assert analytics_mod.analytics(db)["totals"]["confirmed_scam_indicators"] == 1
        # Mark as false positive
        attribution_mod.update_outcome(db, row, {"outcome": "false_positive"})
        stats2 = analytics_mod.analytics(db)
        assert stats2["totals"]["false_positive_contacts"] == 1
        assert stats2["campaigns"][0]["false_positive_contacts"] == 1
    finally:
        db.close()


def test_no_automatic_publication_endpoints_exist(client, monkeypatch):
    # The only way a campaign exists is explicit admin POST /campaigns. Scripts/discover/refresh create none.
    monkeypatch.setattr(settings, "HONEYPOT_CONTACT_NUMBER", NUMBER)
    monkeypatch.setattr(settings, "DISTRIBUTION_AI_ENABLED", False)
    client.post("/api/distribution/discover", json={}, headers=HEADERS)
    db = SessionLocal()
    try:
        opp_id = _owned_opp(db).id
    finally:
        db.close()
    client.post(f"/api/distribution/opportunities/{opp_id}/scripts", json={}, headers=HEADERS)
    client.post(f"/api/distribution/opportunities/{opp_id}/refresh", headers=HEADERS)
    assert client.get("/api/distribution/campaigns", headers=HEADERS).json()["items"] == []
    for path in ("/api/distribution/publish", "/api/distribution/submit", f"/api/distribution/opportunities/{opp_id}/publish"):
        assert client.post(path, headers=HEADERS).status_code in (404, 405)
