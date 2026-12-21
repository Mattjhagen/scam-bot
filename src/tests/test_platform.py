"""Tests for the evidence vault, intelligence, graph, cases, reports and community APIs."""

import io
import os
import uuid
import zipfile
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from src.cases import case_manager
from src.config import settings
from src.core.database import SessionLocal
from src.core.models import Case, Conversation, ConversationMessage, EvidenceItem, IntelEntity
from src.evidence import vault
from src.evidence.hashing import sha256_bytes
from src.evidence.evidence_export import export_evidence_bundle
from src.intelligence import crypto_intel, domain_intel, relationship_graph
from src.main import app

HEADERS = {"X-API-Key": settings.API_KEY or "test-api-key"}


@pytest.fixture(autouse=True)
def isolated_dirs(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setattr(settings, "REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setattr(settings, "INTEL_SAFE_FETCH", False)
    yield


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


@pytest.fixture
def db():
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def _uid():
    return uuid.uuid4().hex[:8]


# --- Vault ---

def test_evidence_hash_and_tamper_detection(db):
    data = b"original voice note bytes " + _uid().encode()
    item = vault.add_evidence(db, evidence_type="voice_recording", source="manual", file_bytes=data, file_name="note.ogg")
    assert item.sha256 == sha256_bytes(data)
    assert os.path.isfile(item.file_path)
    result = vault.verify_evidence(db, item)
    assert result["verified"] is True
    # Tamper with stored file: verification must fail
    with open(item.file_path, "ab") as handle:
        handle.write(b"x")
    assert vault.verify_evidence(db, item)["verified"] is False
    # Original bytes must not have been overwritten by the vault
    assert item.is_original is True


def test_evidence_content_and_export_manifest(db):
    text = "Your account is locked, call " + _uid()
    item = vault.add_evidence(db, evidence_type="text_message", source="manual", content_text=text, phone="+14025550123")
    assert item.sha256 == sha256_bytes(text.encode())
    assert vault.verify_evidence(db, item)["verified"] is True
    bundle = export_evidence_bundle(db, [item])
    zf = zipfile.ZipFile(io.BytesIO(bundle))
    names = zf.namelist()
    assert "manifest.json" in names and "chain_of_custody.json" in names
    import json
    manifest = json.loads(zf.read("manifest.json"))
    entry = next(i for i in manifest["items"] if i["evidence_uid"] == item.evidence_uid)
    assert entry["sha256"] == item.sha256


# --- Auth ---

def test_platform_requires_api_key(client):
    if not settings.API_KEY:
        pytest.skip("API_KEY not set in this environment")
    resp = client.get("/api/cases")
    assert resp.status_code == 403
    assert client.get("/api/cases", headers={"X-API-Key": "wrong"}).status_code == 403
    assert client.get("/api/cases", headers=HEADERS).status_code == 200


# --- Phone intel ---

def test_phone_normalization_and_region_hint():
    info = domain_intel  # noqa: F841
    from src.intelligence.phone_intel import normalize_phone
    parsed = normalize_phone("(402) 555-0123")
    assert parsed["e164"] == "+14025550123"
    assert parsed["country_code"] == "1"
    assert parsed["region_hint"] == "US"
    assert normalize_phone("not a number")["e164"] is None


def test_phone_enrich_unavailable_without_credentials(db, monkeypatch):
    from src.intelligence import phone_intel
    monkeypatch.setattr(settings, "TWILIO_ACCOUNT_SID", "")
    monkeypatch.setattr(settings, "TWILIO_AUTH_TOKEN", "")
    data = phone_intel.enrich_phone(db, "+14025550199")
    assert data["e164"] == "+14025550199"
    assert data["lookup"]["available"] is False
    assert data["carrier"] is None
    assert "region_hint" in data


# --- Domain intel / SSRF ---

def test_url_parse():
    info = domain_intel.parse_url("https://Login.Example.co.uk/path?x=1#frag")
    assert info["domain"] == "co.uk"
    assert info["subdomain"] == "login.example"
    assert info["tld"] == "uk"
    assert "#frag" not in info["normalized_url"]


@pytest.mark.parametrize("url", [
    "http://127.0.0.1/admin", "http://localhost:8000/", "http://169.254.169.254/latest/meta-data",
    "http://10.0.0.5/", "http://192.168.1.1/", "file:///etc/passwd", "ftp://example.com/x",
    "http://[::1]/", "http://foo.local/",
])
def test_ssrf_guard_blocks_private_targets(url):
    with pytest.raises(domain_intel.UnsafeURLError):
        domain_intel.assert_public_url(url)


def test_safe_inspect_blocks_and_fetch_disabled(db):
    result = domain_intel.safe_inspect_url(db, "http://127.0.0.1/secret", fetch=True)
    assert result["fetched"] is False
    assert "SSRF" in (result["note"] or "")
    disabled = domain_intel.safe_inspect_url(db, "http://example.com/", fetch=True)
    assert disabled["fetched"] is False and "disabled" in disabled["note"]


def test_domain_enrich_reports_unavailable_providers(db, monkeypatch):
    monkeypatch.setattr(settings, "URLHAUS_ENABLED", False)
    monkeypatch.setattr(settings, "VIRUSTOTAL_API_KEY", "")
    monkeypatch.setattr(settings, "URLSCAN_API_KEY", "")
    data = domain_intel.enrich_domain(db, "http://scam-" + _uid() + ".example/x", fetch=False)
    for name in ("urlhaus", "virustotal", "urlscan"):
        assert data["risk_indicators"][name]["available"] is False
    assert data["registrar"] is None  # never fabricated


# --- Crypto ---

def test_crypto_explorer_and_tx_extraction():
    assert crypto_intel.explorer_url("btc", "abc").startswith("https://mempool.space/address/")
    assert crypto_intel.explorer_url("eth", "0xabc").startswith("https://etherscan.io/address/")
    tx = "0x" + "a" * 64
    assert tx in crypto_intel.extract_tx_hashes(f"send to 0x123 tx {tx}", "eth")


# --- Graph ---

def test_graph_shared_indicators_and_confidence(db):
    tag = _uid()
    phone = f"+1402555{tag[:4]}" if tag[:4].isdigit() else "+14025550177"
    conv = Conversation(space_id=f"space-{tag}", peer_handle=f"+1402{tag}", channel="imessage")
    db.add(conv)
    db.flush()
    db.add(IntelEntity(conversation_id=conv.id, kind="phone", value=phone))
    db.add(IntelEntity(conversation_id=conv.id, kind="url", value=f"https://scam-{tag}.example/pay"))
    db.add(IntelEntity(conversation_id=conv.id, kind="wallet_eth", value="0x" + tag + "1" * 32))
    db.commit()
    graph = relationship_graph.build_graph(db)
    ids = {n["id"] for n in graph["nodes"]}
    assert f"phone:{phone}" in ids
    co = [e for e in graph["edges"] if e["relationship"] == "co_observed" and e["target"] == f"phone:{phone}" or e["source"] == f"phone:{phone}" and e["relationship"] == "co_observed"]
    assert co and all(e["confidence"] <= 0.7 for e in co)
    observed = [e for e in graph["edges"] if e["relationship"] == "observed_in" and e["target"] == f"phone:{phone}"]
    assert observed and observed[0]["confidence"] == 1.0
    assert "do not prove" in graph["disclaimer"]


# --- Cases / timeline / report / export ---

def test_case_flow_report_and_export(client, db):
    title = "Test case " + _uid()
    resp = client.post("/api/cases", json={"title": title, "description": "CEO gift card scam"}, headers=HEADERS)
    assert resp.status_code == 201, resp.text
    case_id = resp.json()["id"]

    conv = Conversation(space_id=f"space-{_uid()}", peer_handle="+1402555" + str(uuid.uuid4().int)[:4], channel="imessage", scam_type="gift_card", is_scam=True)
    db.add(conv)
    db.flush()
    base = datetime.now(timezone.utc) - timedelta(hours=2)
    m1 = ConversationMessage(conversation_id=conv.id, direction="inbound", text="Buy gift cards now", created_at=base)
    m2 = ConversationMessage(conversation_id=conv.id, direction="outbound", text="Who is this?", created_at=base + timedelta(minutes=1))
    db.add_all([m1, m2])
    db.flush()
    vault.record_message_evidence(db, conv, m1)
    vault.record_message_evidence(db, conv, m2)
    db.add(IntelEntity(conversation_id=conv.id, kind="phone", value=conv.peer_handle))
    db.add(IntelEntity(conversation_id=conv.id, kind="url", value="https://evil.example/claim"))
    db.commit()

    assert client.post(f"/api/cases/{case_id}/conversations", json={"conversation_id": conv.id}, headers=HEADERS).status_code == 201
    assert client.post(f"/api/cases/{case_id}/notes", json={"text": "Called carrier"}, headers=HEADERS).status_code == 201

    # Evidence created through API and attached to case
    ev = client.post("/api/evidence", data={"evidence_type": "text_message", "content_text": "Buy gift cards now", "case_id": str(case_id)}, headers=HEADERS)
    assert ev.status_code == 201, ev.text
    ev_id = ev.json()["id"]
    assert client.post(f"/api/evidence/{ev_id}/verify", headers=HEADERS).json()["verified"] is True
    history = client.get(f"/api/evidence/{ev_id}/history", headers=HEADERS).json()
    assert any(c["event_type"] == "verified" for c in history["chain_of_custody"])

    detail = client.get(f"/api/cases/{case_id}", headers=HEADERS).json()
    assert detail["case_number"].startswith("CASE-")
    assert len(detail["conversations"]) == 1
    assert len(detail["evidence"]) >= 3  # 2 messages + manual record
    times = [e["at"] for e in detail["timeline"]]
    assert times == sorted(times)

    pdf_resp = client.post(f"/api/cases/{case_id}/report", headers=HEADERS)
    assert pdf_resp.status_code == 200, pdf_resp.text
    report_id = pdf_resp.json()["report_id"]
    pdf = client.get(f"/api/reports/{report_id}/download", headers=HEADERS)
    assert pdf.status_code == 200 and pdf.content[:4] == b"%PDF"
    assert len(pdf.content) > 2000

    export = client.get(f"/api/cases/{case_id}/export", headers=HEADERS)
    assert export.status_code == 200
    zf = zipfile.ZipFile(io.BytesIO(export.content))
    assert "manifest.json" in zf.namelist() and "case.json" in zf.namelist()
    assert any(n.startswith("report/") and n.endswith(".pdf") for n in zf.namelist())

    # Reporting log is manual only
    logged = client.post(f"/api/cases/{case_id}/reporting-log", json={"submitted_to": "IC3 complaint 123"}, headers=HEADERS)
    assert logged.status_code == 200 and logged.json()["status"] == "reported"


def test_case_validation_and_upload_guards(client):
    assert client.post("/api/cases", json={"title": ""}, headers=HEADERS).status_code == 422
    assert client.post("/api/cases", json={"title": "x", "status": "bogus"}, headers=HEADERS).status_code == 422
    bad_type = client.post("/api/evidence", data={"evidence_type": "nonsense", "content_text": "x"}, headers=HEADERS)
    assert bad_type.status_code == 422
    bad_file = client.post("/api/evidence", data={"evidence_type": "attachment"}, files={"file": ("virus.exe", b"MZbin", "application/octet-stream")}, headers=HEADERS)
    assert bad_file.status_code == 415
    empty = client.post("/api/evidence", data={"evidence_type": "text_message"}, headers=HEADERS)
    assert empty.status_code == 422


def test_csv_export(client):
    resp = client.get("/api/intel/export.csv?kind=phones", headers=HEADERS)
    assert resp.status_code == 200 and "phone_number" in resp.text.splitlines()[0]
    assert client.get("/api/intel/export.csv?kind=bad", headers=HEADERS).status_code == 422


# --- Community ---

def test_community_submit_dedupe_moderation(client):
    phone = "+1402555" + str(uuid.uuid4().int)[:4]
    r1 = client.post("/api/community/submit", json={"indicator_type": "phone", "value": phone, "note": "called me"}, headers=HEADERS)
    assert r1.status_code == 201, r1.text
    first = r1.json()
    assert first["status"] == "reported" and first["report_count"] == 1
    assert "unverified" in first["disclaimer"]
    r2 = client.post("/api/community/submit", json={"indicator_type": "phone", "value": phone}, headers=HEADERS)
    assert r2.json()["duplicate"] is True and r2.json()["report_count"] == 2
    lookup = client.get("/api/community/lookup", params={"indicator_type": "phone", "value": phone}, headers=HEADERS).json()
    assert lookup["normalized"] == phone
    mod = client.patch(f"/api/community/{first['id']}", json={"status": "removed", "moderation_note": "spam"}, headers=HEADERS)
    assert mod.json()["status"] == "removed"
    again = client.post("/api/community/submit", json={"indicator_type": "phone", "value": phone}, headers=HEADERS)
    assert again.status_code == 409
    assert client.post("/api/community/submit", json={"indicator_type": "bad", "value": "x"}, headers=HEADERS).status_code == 422
