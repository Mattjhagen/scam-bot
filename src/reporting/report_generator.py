"""PDF evidence report generator (16 sections) using reportlab.

Each section labels its data source: verified observations, third-party
intelligence, AI assessments or unconfirmed leads.
"""

import io
import os
import re
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy.orm import Session

from ..config import settings
from ..core.models import (
    CaseConversation,
    CaseNote,
    CaseReport,
    Conversation,
    ConversationMessage,
    EvidenceItem,
    IntelEntity,
    TrackedHit,
    TrackedLink,
)
from ..evidence.hashing import sha256_bytes
from ..intelligence.relationship_graph import build_graph
from .authority_templates import CLASSIFICATION_LABELS, REPORTING_DESTINATIONS

MAGENTA = colors.HexColor("#e11d74")
DARK = colors.HexColor("#1f2937")
GREY = colors.HexColor("#6b7280")


def _safe(text) -> str:
    text = "" if text is None else str(text)
    text = re.sub(r"[^\x09\x0a\x0d\x20-\x7e\u00a0-\u024f\u2000-\u206f\u20ac]", "?", text)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _styles():
    ss = getSampleStyleSheet()
    return {
        "title": ParagraphStyle("T", parent=ss["Title"], textColor=MAGENTA, fontSize=24, leading=30),
        "h1": ParagraphStyle("H1", parent=ss["Heading1"], textColor=DARK, fontSize=15, spaceBefore=12, spaceAfter=6),
        "h2": ParagraphStyle("H2", parent=ss["Heading2"], textColor=MAGENTA, fontSize=11.5, spaceBefore=8, spaceAfter=4),
        "body": ParagraphStyle("B", parent=ss["BodyText"], fontSize=9.5, leading=13),
        "small": ParagraphStyle("S", parent=ss["BodyText"], fontSize=8, leading=10.5, textColor=GREY),
        "cell": ParagraphStyle("C", parent=ss["BodyText"], fontSize=8, leading=10),
    }


def _table(rows, styles, widths=None):
    data = [[Paragraph(_safe(c), styles["cell"]) for c in row] for row in rows]
    tbl = Table(data, colWidths=widths, repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#fce7f3")),
        ("TEXTCOLOR", (0, 0), (-1, 0), DARK),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#e5e7eb")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return tbl


def _iso(dt):
    return dt.isoformat() if dt else "unknown"


def build_case_story(db: Session, case) -> tuple[list, dict]:
    """Assemble reportlab flowables and structured case data."""
    st = _styles()
    story = []
    conv_links = db.query(CaseConversation).filter_by(case_id=case.id).all()
    conv_ids = [l.conversation_id for l in conv_links]
    conversations = db.query(Conversation).filter(Conversation.id.in_(conv_ids)).all() if conv_ids else []
    messages = []
    if conv_ids:
        messages = db.query(ConversationMessage).filter(
            ConversationMessage.conversation_id.in_(conv_ids)
        ).order_by(ConversationMessage.created_at.asc()).all()
    evidence = db.query(EvidenceItem).filter(
        (EvidenceItem.case_id == case.id) | (EvidenceItem.conversation_id.in_(conv_ids) if conv_ids else False)
    ).order_by(EvidenceItem.collected_at.asc()).all()
    for item in evidence:
        if item.case_id is None:
            item.case_id = case.id
    notes = db.query(CaseNote).filter_by(case_id=case.id).order_by(CaseNote.created_at.asc()).all()
    intel = db.query(IntelEntity).filter(IntelEntity.conversation_id.in_(conv_ids)).all() if conv_ids else []
    link_ids = [l.id for l in db.query(TrackedLink).filter(TrackedLink.conversation_id.in_(conv_ids)).all()] if conv_ids else []
    hits = db.query(TrackedHit).filter(TrackedHit.link_id.in_(link_ids)).order_by(TrackedHit.created_at.asc()).all() if link_ids else []
    prior_reports = db.query(CaseReport).filter_by(case_id=case.id).order_by(CaseReport.generated_at.asc()).all()
    graph = build_graph(db)

    def by_kinds(*kinds):
        return [e for e in intel if e.kind in kinds]

    phones = sorted({e.value for e in by_kinds("phone")})
    urls = sorted({e.value for e in by_kinds("url")})
    domains = sorted({(u.split("//")[-1].split("/")[0].lower()) for u in urls if u})
    wallets = sorted({(e.kind.replace("wallet_", "").upper(), e.value) for e in by_kinds("wallet_btc", "wallet_eth", "wallet_trx")})
    payments = [(e.kind, e.value) for e in by_kinds("cashapp", "bank_account", "routing_number", "payment_method", "gift_card_brand")]

    # --- 1. Cover page ---
    story.append(Paragraph("PackieAI Evidence Report", st["title"]))
    story.append(Spacer(1, 18))
    story.append(Paragraph(f"Case {_safe(case.case_number)}: {_safe(case.title)}", st["h1"]))
    story.append(Paragraph(
        "Prepared for review by law enforcement, carriers, registrars, hosting providers or financial institutions. "
        "This report was generated automatically from preserved evidence. A human must review it before submission.",
        st["body"]))
    story.append(Spacer(1, 12))
    story.append(Paragraph("Evidence classification used in this report:", st["h2"]))
    for key, label in CLASSIFICATION_LABELS.items():
        story.append(Paragraph(f"<b>{_safe(key.upper())}</b>: {_safe(label)}", st["small"]))
    story.append(Spacer(1, 10))
    story.append(Paragraph(
        "Integrity note: SHA-256 hashes show that files are unchanged since collection. A hash does not by itself prove who created the content.",
        st["small"]))
    story.append(PageBreak())

    # --- 2. Case identification ---
    story.append(Paragraph("1. Case identification", st["h1"]))
    story.append(_table([
        ["Field", "Value"],
        ["Case number", case.case_number],
        ["Title", case.title],
        ["Status", case.status],
        ["Priority", case.priority],
        ["Opened", _iso(case.opened_at)],
        ["Last updated", _iso(case.updated_at)],
        ["Report generated", datetime.now(timezone.utc).isoformat()],
    ], st, [1.6 * inch, 5.0 * inch]))

    # --- 3. Executive summary ---
    story.append(Paragraph("2. Executive summary", st["h1"]))
    story.append(Paragraph(_safe(case.description or "No case description was entered."), st["body"]))
    story.append(Paragraph(
        f"This case contains {len(conversations)} conversation(s), {len(messages)} preserved message(s), "
        f"{len(evidence)} evidence record(s), {len(phones)} phone indicator(s), {len(domains)} domain(s) and "
        f"{len(wallets)} wallet indicator(s). All counts are verified observations unless marked otherwise.",
        st["body"]))

    # --- 4. Nature of suspected scam ---
    story.append(Paragraph("3. Nature of suspected scam", st["h1"]))
    scam_types = sorted({c.scam_type for c in conversations if c.scam_type})
    if scam_types:
        story.append(Paragraph("Observed scam category from conversation records: " + _safe(", ".join(scam_types)), st["body"]))
    else:
        story.append(Paragraph("No scam category was recorded by the system. Human review is required to classify the scam.", st["body"]))
    ai_notes = [e for e in evidence if e.ai_analysis]
    if ai_notes:
        story.append(Paragraph("<b>AI-GENERATED ASSESSMENT</b> (needs human verification):", st["h2"]))
        for item in ai_notes[:20]:
            story.append(Paragraph(_safe(f"[{item.evidence_uid}] {item.ai_analysis}"), st["small"]))
    else:
        story.append(Paragraph("No AI assessment is stored for this case.", st["small"]))

    # --- 5. Timeline ---
    story.append(Paragraph("4. Timeline of events", st["h1"]))
    timeline = []
    for m in messages:
        timeline.append((m.created_at, f"MESSAGE ({m.direction}) conversation #{m.conversation_id}: {(m.text or '')[:220]}"))
    for item in evidence:
        timeline.append((item.collected_at, f"EVIDENCE COLLECTED {item.evidence_uid} ({item.evidence_type}, {item.source}) sha256={(item.sha256 or '')[:16]}..."))
    for hit in hits:
        timeline.append((hit.created_at, f"TRACKING EVENT link #{hit.link_id} ip={hit.ip or 'unknown'} bot={bool(hit.is_bot)} type={hit.hit_type}"))
    for n in notes:
        timeline.append((n.created_at, f"NOTE ({n.author}): {n.text[:220]}"))
    timeline.sort(key=lambda x: (x[0].isoformat() if x[0] else ""))
    if timeline:
        for ts, text in timeline[:400]:
            story.append(Paragraph(f"<b>{_safe(_iso(ts))}</b> - {_safe(text)}", st["small"]))
    else:
        story.append(Paragraph("No timeline events are recorded for this case.", st["body"]))

    # --- 6. Original communications ---
    story.append(Paragraph("5. Original communications (VERIFIED OBSERVATIONS)", st["h1"]))
    if messages:
        for m in messages[:300]:
            label = "SUSPECT" if m.direction == "inbound" else "HONEYPOT AI (AI-GENERATED)"
            story.append(Paragraph(
                f"<b>{_safe(_iso(m.created_at))} - {label}</b> [conv #{m.conversation_id}]<br/>{_safe(m.text or '[non-text content]')}",
                st["small"]))
    else:
        story.append(Paragraph("No messages are attached to this case.", st["body"]))

    # --- 7. Phone numbers ---
    story.append(Paragraph("6. Extracted phone numbers", st["h1"]))
    if phones:
        story.append(_table([["Phone number", "Source"]] + [[p, "verified observation from communications"] for p in phones],
                            st, [2.2 * inch, 4.4 * inch]))
        story.append(Paragraph("A phone number is an indicator. It does not prove the identity or location of its user.", st["small"]))
    else:
        story.append(Paragraph("No phone numbers were extracted.", st["body"]))

    # --- 8. URLs and domains ---
    story.append(Paragraph("7. Extracted URLs and domains", st["h1"]))
    if urls:
        rows = [["Original URL", "Domain"]] + [[u, (u.split("//")[-1].split("/")[0].lower() if "//" in u else u.split("/")[0])] for u in urls[:60]]
        story.append(_table(rows, st, [4.6 * inch, 2.0 * inch]))
        story.append(Paragraph("Original URLs are preserved exactly as received. Do not open suspicious URLs in a normal browser.", st["small"]))
    else:
        story.append(Paragraph("No URLs were extracted.", st["body"]))

    # --- 9. Crypto / payment indicators ---
    story.append(Paragraph("8. Cryptocurrency and payment indicators", st["h1"]))
    if wallets or payments:
        rows = [["Type", "Value"]] + [[f"wallet ({net})", addr] for net, addr in wallets] + [[kind, val] for kind, val in payments]
        story.append(_table(rows, st, [1.6 * inch, 5.0 * inch]))
        story.append(Paragraph("Wallet and payment links are investigative leads. They do not prove ownership.", st["small"]))
    else:
        story.append(Paragraph("No cryptocurrency or payment indicators were extracted.", st["body"]))

    # --- 10. Technical observations ---
    story.append(Paragraph("9. Relevant technical observations", st["h1"]))
    if hits:
        rows = [["Time", "Link", "IP", "ASN / ISP", "Location (approx.)", "Bot?", "User agent"]]
        for h in hits[:80]:
            rows.append([_iso(h.created_at), str(h.link_id), h.ip or "unavailable", f"{h.asn or ''} {h.isp or ''}".strip() or "unavailable",
                         ", ".join(filter(None, [h.city, h.region, h.country])) or "unavailable", "yes" if h.is_bot else "no", (h.user_agent or "")[:90]])
        story.append(_table(rows, st, [0.9 * inch, 0.4 * inch, 0.8 * inch, 1.0 * inch, 1.0 * inch, 0.4 * inch, 1.7 * inch]))
        story.append(Paragraph(
            "IP-derived location is approximate and is not proof of physical presence. Automated requests (previews, scanners) are marked as bot.",
            st["small"]))
    else:
        story.append(Paragraph("No tracked-link events are recorded for this case.", st["body"]))

    # --- 11. Relationship graph ---
    story.append(Paragraph("10. Relationship graph", st["h1"]))
    case_conv_nodes = {f"#{cid} " for cid in conv_ids}
    related = [e for e in graph["edges"] if any(e["source"].startswith(f"conversation:{p}") or e["target"].startswith(f"conversation:{p}") for p in case_conv_nodes)]
    if related:
        rows = [["From", "To", "Relationship", "Confidence", "Evidence"]]
        for e in related[:80]:
            rows.append([e["source"], e["target"], e["relationship"], e["confidence_label"], ", ".join(e["evidence"][:5])])
        story.append(_table(rows, st, [1.5 * inch, 1.5 * inch, 1.0 * inch, 1.3 * inch, 1.3 * inch]))
        story.append(Paragraph("UNCONFIRMED LEADS: these links show shared indicators or wording. They do not prove common ownership or identity.", st["small"]))
    else:
        story.append(Paragraph("No graph relationships were found for the conversations in this case.", st["body"]))

    # --- 12. Evidence inventory ---
    story.append(Paragraph("11. Evidence inventory", st["h1"]))
    if evidence:
        rows = [["Evidence ID", "Type", "Source", "Status", "Original time", "Collected", "Size"]]
        for item in evidence[:200]:
            rows.append([item.evidence_uid, item.evidence_type, item.source, item.verification_status,
                         _iso(item.original_timestamp), _iso(item.collected_at), str(item.file_size or "")])
        story.append(_table(rows, st, [0.9 * inch, 0.9 * inch, 0.7 * inch, 1.1 * inch, 1.2 * inch, 1.2 * inch, 0.6 * inch]))
    else:
        story.append(Paragraph("No evidence records are attached to this case.", st["body"]))

    # --- 13. SHA-256 manifest ---
    story.append(Paragraph("12. SHA-256 hash manifest", st["h1"]))
    if evidence:
        rows = [["Evidence ID", "SHA-256", "File"]]
        for item in evidence[:200]:
            rows.append([item.evidence_uid, item.sha256 or "none", os.path.basename(item.file_path) if item.file_path else "content record"])
        story.append(_table(rows, st, [0.9 * inch, 3.9 * inch, 1.8 * inch]))
    else:
        story.append(Paragraph("No hashes to list.", st["body"]))

    # --- 14. Methodology ---
    story.append(Paragraph("13. Collection methodology", st["h1"]))
    story.append(Paragraph(
        "Evidence was collected by the PackieAI honeypot platform. Inbound messages arrive through supported messaging "
        "providers with signature verification where configured. Original content and files are stored once, addressed by "
        "their SHA-256 hash, and are not overwritten. AI persona replies are generated automatically and are labeled as "
        "AI-GENERATED above. Tracked links record request metadata (IP, user agent, headers) for evidence purposes only. "
        "URL inspection is server-side, limited to public addresses, with redirect, timeout and size limits. No suspicious "
        "files or scripts are executed.", st["body"]))

    # --- 15. Limitations ---
    story.append(Paragraph("14. Known limitations", st["h1"]))
    for text in [
        "AI-generated replies and assessments can be wrong and must be verified by a human.",
        "Phone numbering-plan region is a hint, not a physical location.",
        "IP-derived location is approximate and can be affected by VPNs, proxies or carrier NAT.",
        "Third-party provider results (VirusTotal, URLhaus, urlscan, carrier lookup) are unavailable when not configured or during outages.",
        "Shared indicators do not prove that two communications come from the same person.",
        "SHA-256 hashes show integrity after collection, not authorship or authenticity.",
        "Blockchain and exchange associations are leads only and are not proof of ownership or criminal activity.",
    ]:
        story.append(Paragraph("- " + _safe(text), st["small"]))

    # --- 16. Reporting history ---
    story.append(Paragraph("15. Reporting history", st["h1"]))
    if prior_reports:
        rows = [["Generated", "Kind", "File", "SHA-256", "Submitted to"]]
        for r in prior_reports:
            rows.append([_iso(r.generated_at), r.kind, r.filename, (r.sha256 or "")[:24] + "...",
                         (r.submitted_to or "not submitted") + (f" at {_iso(r.submitted_at)}" if r.submitted_at else "")])
        story.append(_table(rows, st, [1.2 * inch, 0.6 * inch, 1.6 * inch, 1.6 * inch, 1.6 * inch]))
    else:
        story.append(Paragraph("No reports were generated before this one. No report has been submitted automatically.", st["body"]))
    story.append(Spacer(1, 6))
    story.append(Paragraph("Suggested reporting destinations (the user submits; PackieAI does not auto-send):", st["h2"]))
    for dest in REPORTING_DESTINATIONS:
        story.append(Paragraph(f"- {_safe(dest['name'])}: {_safe(dest['url'] or 'contact locally')} ({_safe(dest['use_for'])})", st["small"]))

    data = {
        "case": case.case_number,
        "conversations": conv_ids,
        "evidence_uids": [e.evidence_uid for e in evidence],
        "phone_count": len(phones),
        "domain_count": len(domains),
        "wallet_count": len(wallets),
        "tracked_hits": len(hits),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    return story, data


def generate_case_pdf(db: Session, case) -> tuple[str, bytes]:
    """Build, store and register a PDF report for a case."""
    story, data = build_case_story(db, case)
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=letter, leftMargin=0.7 * inch, rightMargin=0.7 * inch,
        topMargin=0.7 * inch, bottomMargin=0.7 * inch,
        title=f"PackieAI Evidence Report {case.case_number}", author="PackieAI",
    )

    def _footer(canvas, doc_obj):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(GREY)
        canvas.drawString(0.7 * inch, 0.4 * inch, f"PackieAI - {case.case_number} - generated {data['generated_at']}")
        canvas.drawRightString(letter[0] - 0.7 * inch, 0.4 * inch, f"Page {doc_obj.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    pdf = buffer.getvalue()
    report_dir = settings.REPORT_DIR or os.path.join(settings.BASE_DIR, "data", "reports")
    os.makedirs(report_dir, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    filename = f"{case.case_number}-evidence-report-{stamp}.pdf"
    path = os.path.join(report_dir, filename)
    with open(path, "wb") as handle:
        handle.write(pdf)
    digest = sha256_bytes(pdf)
    db.add(CaseReport(
        case_id=case.id, kind="pdf", filename=filename, file_path=path,
        sha256=digest, size_bytes=len(pdf),
    ))
    case.metadata_json = {**(case.metadata_json or {}), "report_history": list((case.metadata_json or {}).get("report_history", [])) + [{"filename": filename, "at": data["generated_at"], "sha256": digest}]}
    db.commit()
    return filename, pdf
