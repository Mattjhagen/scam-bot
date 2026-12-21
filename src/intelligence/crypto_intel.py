"""Cryptocurrency and payment indicator intelligence.

Blockchain associations are investigative leads, not proof of ownership.
No external blockchain API is called unless configured; explorer links are public.
"""

import re
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.orm import Session

from ..core.models import IntelEntity, WalletIntel

KIND_TO_NETWORK = {"wallet_btc": "btc", "wallet_eth": "eth", "wallet_trx": "trx"}
EXPLORERS = {
    "btc": "https://mempool.space/address/{address}",
    "eth": "https://etherscan.io/address/{address}",
    "trx": "https://tronscan.org/#/address/{address}",
}
TX_PATTERNS = {
    "eth": re.compile(r"\b0x[a-fA-F0-9]{64}\b"),
    "trx": re.compile(r"\b[0-9a-fA-F]{64}\b"),
    "btc": re.compile(r"\b[a-fA-F0-9]{64}\b"),
}


def explorer_url(network: str, address: str) -> Optional[str]:
    template = EXPLORERS.get(network)
    return template.format(address=address) if template else None


def extract_tx_hashes(text: str, network: str = "eth") -> list[str]:
    pattern = TX_PATTERNS.get(network)
    if not pattern or not text:
        return []
    found = pattern.findall(text)
    return list(dict.fromkeys(h.lower() if network != "btc" else h for h in found))[:20]


def sync_wallets(db: Session) -> None:
    """Create/update WalletIntel rows from extracted wallet indicators."""
    rows = db.query(IntelEntity).filter(IntelEntity.kind.in_(list(KIND_TO_NETWORK.keys()))).all()
    for entity in rows:
        network = KIND_TO_NETWORK.get(entity.kind)
        if not network:
            continue
        wallet = db.query(WalletIntel).filter_by(address=entity.value).first()
        if wallet is None:
            wallet = WalletIntel(address=entity.value, network=network, explorer_url=explorer_url(network, entity.value))
            db.add(wallet)
        wallet.network = network
        wallet.explorer_url = explorer_url(network, entity.value)
        created = entity.created_at or datetime.now(timezone.utc)
        wallet.first_seen = min(wallet.first_seen, created) if wallet.first_seen else created
        wallet.last_seen = max(wallet.last_seen, created) if wallet.last_seen else created
        wallet.observation_count = (wallet.observation_count or 0) + 1
        txt = f"{entity.raw_value or ''} {entity.notes or ''}"
        txs = extract_tx_hashes(txt, network)
        existing = list(wallet.transaction_hashes_json or [])
        for tx in txs:
            if tx not in existing:
                existing.append(tx)
        wallet.transaction_hashes_json = existing[-50:]
        associations = list(wallet.associations_json or [])
        conv_tag = f"conversation:{entity.conversation_id}"
        if conv_tag not in associations:
            associations.append(conv_tag)
        wallet.associations_json = associations[-100:]
        wallet.meta_json = {**(wallet.meta_json or {}), "note": "Wallet associations are investigative leads, not proof of ownership."}
    db.flush()


def list_wallets(db: Session, q: Optional[str] = None, limit: int = 100, offset: int = 0) -> list[dict]:
    sync_wallets(db)
    db.commit()
    query = db.query(WalletIntel)
    if q:
        query = query.filter(WalletIntel.address.ilike(f"%{q}%"))
    rows = query.order_by(WalletIntel.last_seen.desc().nullslast(), WalletIntel.id.desc()).offset(offset).limit(limit).all()
    return [serialize_wallet(r) for r in rows]


def serialize_wallet(row: WalletIntel) -> dict:
    return {
        "id": row.id,
        "address": row.address,
        "network": row.network,
        "explorer_url": row.explorer_url,
        "first_seen": row.first_seen.isoformat() if row.first_seen else None,
        "last_seen": row.last_seen.isoformat() if row.last_seen else None,
        "observation_count": row.observation_count or 0,
        "transaction_hashes": row.transaction_hashes_json or [],
        "associations": row.associations_json or [],
        "provider": row.provider_json or {},
        "notes": [
            "Public blockchain links are investigative leads only.",
            "Never label a wallet as belonging to a person without independent evidence.",
        ],
    }
