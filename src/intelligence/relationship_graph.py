"""Relationship graph across indicators, conversations and cases.

Edges are evidence-backed links. Confidence labels:
- exact shared indicator: strong technical match (does NOT prove same person)
- co-occurrence in one conversation: medium
- similar script/template: weak
"""

from collections import defaultdict
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from ..core.models import (
    CaseConversation,
    Conversation,
    ConversationMessage,
    IntelEntity,
    TrackedHit,
    TrackedLink,
)

KIND_TO_TYPE = {
    "phone": "phone",
    "url": "url",
    "email": "email",
    "wallet_btc": "wallet",
    "wallet_eth": "wallet",
    "wallet_trx": "wallet",
    "cashapp": "payment",
    "bank_account": "payment",
    "routing_number": "payment",
    "payment_method": "payment",
    "gift_card_brand": "payment",
    "sender_handle": "handle",
}


def _node_id(node_type: str, value: str) -> str:
    return f"{node_type}:{value}"


def build_graph(db: Session, indicator: Optional[str] = None, limit: int = 400) -> dict:
    entities = db.query(IntelEntity).order_by(IntelEntity.id.asc()).limit(5000).all()
    conversations = {c.id: c for c in db.query(Conversation).all()}
    case_links = db.query(CaseConversation).all()
    conv_cases = defaultdict(list)
    for link in case_links:
        conv_cases[link.conversation_id].append(link.case_id)

    nodes: dict[str, dict] = {}
    edges: dict[tuple, dict] = {}
    conv_indicators = defaultdict(set)

    def ensure_node(node_type: str, value: str) -> dict:
        nid = _node_id(node_type, value)
        node = nodes.get(nid)
        if node is None:
            node = {
                "id": nid, "type": node_type, "value": value,
                "observations": 0, "conversations": [], "cases": [],
                "first_seen": None, "last_seen": None,
            }
            nodes[nid] = node
        return node

    def touch(node: dict, conv_id: Optional[int], created) -> None:
        node["observations"] += 1
        if conv_id is not None and conv_id not in node["conversations"]:
            node["conversations"].append(conv_id)
            cases = conv_cases.get(conv_id, [])
            for cid in cases:
                if cid not in node["cases"]:
                    node["cases"].append(cid)
        if created:
            iso = created.isoformat()
            if node["first_seen"] is None or iso < node["first_seen"]:
                node["first_seen"] = iso
            if node["last_seen"] is None or iso > node["last_seen"]:
                node["last_seen"] = iso

    for ent in entities:
        node_type = KIND_TO_TYPE.get(ent.kind)
        if not node_type:
            continue
        value = (ent.value or "").strip()
        if not value:
            continue
        if node_type == "handle" and ent.kind == "sender_handle":
            # sender handles are the scammer's own number; keep them as handle nodes
            pass
        node = ensure_node(node_type, value)
        touch(node, ent.conversation_id, ent.created_at)
        if ent.conversation_id:
            conv_indicators[ent.conversation_id].add(node["id"])

    # Conversation nodes + observed edges
    for cid, indicators in conv_indicators.items():
        conv = conversations.get(cid)
        if conv is None:
            continue
        conv_node = ensure_node("conversation", f"#{cid} {conv.peer_handle}")
        conv_node["observations"] = conv.message_count or 0
        conv_node["first_seen"] = conv.first_message_at.isoformat() if conv.first_message_at else None
        conv_node["last_seen"] = conv.last_message_at.isoformat() if conv.last_message_at else None
        conv_node["cases"] = conv_cases.get(cid, [])
        for nid in indicators:
            edges[(conv_node["id"], nid)] = {
                "source": conv_node["id"], "target": nid,
                "relationship": "observed_in", "confidence": 1.0,
                "confidence_label": "verified observation",
                "evidence": [f"conversation:{cid}"],
            }
        # Co-occurrence between indicators seen in the same conversation
        inds = sorted(indicators)
        for i in range(len(inds)):
            for j in range(i + 1, len(inds)):
                a, b = inds[i], inds[j]
                key = (a, b)
                edge = edges.get(key)
                if edge is None:
                    edges[key] = {
                        "source": a, "target": b,
                        "relationship": "co_observed", "confidence": 0.5,
                        "confidence_label": "medium - seen in the same conversation",
                        "evidence": [f"conversation:{cid}"],
                    }
                else:
                    if f"conversation:{cid}" not in edge["evidence"]:
                        edge["evidence"].append(f"conversation:{cid}")
                    edge["confidence"] = min(0.7, edge["confidence"] + 0.05)

    # Case nodes link conversations and indicators
    for link in case_links:
        conv_node = next((n for n in nodes.values() if n["type"] == "conversation" and n["value"].startswith(f"#{link.conversation_id} ")), None)
        case_node = nodes.get(_node_id("case", str(link.case_id)))
        if case_node is None:
            case_node = ensure_node("case", str(link.case_id))
        if conv_node:
            edges[(case_node["id"], conv_node["id"])] = {
                "source": case_node["id"], "target": conv_node["id"],
                "relationship": "case_contains", "confidence": 1.0,
                "confidence_label": "verified observation",
                "evidence": [f"case:{link.case_id}"],
            }

    # Weak template similarity: identical normalized opening message across conversations
    openings = {}
    messages = db.query(ConversationMessage).filter_by(direction="inbound").order_by(ConversationMessage.id.asc()).limit(3000).all()
    seen_conv = set()
    for m in messages:
        if m.conversation_id in seen_conv:
            continue
        seen_conv.add(m.conversation_id)
        text = " ".join((m.text or "").lower().split())[:120]
        if len(text) < 20:
            continue
        openings.setdefault(text, []).append(m.conversation_id)
    template_idx = 0
    for text, cids in openings.items():
        if len(cids) < 2:
            continue
        template_idx += 1
        tnode = ensure_node("template", f"script-{template_idx}: {text[:40]}...")
        for cid in cids[:20]:
            for n in list(nodes.values()):
                if n["type"] == "conversation" and n["value"].startswith(f"#{cid} "):
                    edges[(tnode["id"], n["id"])] = {
                        "source": tnode["id"], "target": n["id"],
                        "relationship": "similar_template", "confidence": 0.3,
                        "confidence_label": "weak - similar message wording",
                        "evidence": [f"conversation:{cid}"],
                    }

    # Optional focus filter: one node and its direct neighbours
    node_list = list(nodes.values())
    edge_list = list(edges.values())
    if indicator:
        needle = indicator.strip().lower()
        matches = [n for n in node_list if needle in n["value"].lower() or needle == n["id"].lower()]
        keep = {n["id"] for n in matches}
        for e in edge_list:
            if e["source"] in keep or e["target"] in keep:
                keep.add(e["source"])
                keep.add(e["target"])
        node_list = [n for n in node_list if n["id"] in keep]
        edge_list = [e for e in edge_list if e["source"] in keep and e["target"] in keep]
    node_list = node_list[:limit]
    kept_ids = {n["id"] for n in node_list}
    edge_list = [e for e in edge_list if e["source"] in kept_ids and e["target"] in kept_ids]

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "nodes": node_list,
        "edges": edge_list,
        "disclaimer": "Links show shared indicators or shared wording. They do not prove two communications are from the same person.",
    }
