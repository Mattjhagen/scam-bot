# PackieAI Conversational Intelligence and Persistent Memory

This document describes the victim-only behavior, multi-label scam classification,
per-contact persistent memory, context-aware replies, reply validation and the
Contacts dashboard tab.

Two identities stay separate:
- **Conversational identity**: a believable potential victim. It only sees conversation memory.
- **Investigative identity**: classification, evidence, intel and cases. It is never shown to the contact.

## 1. Victim-only behavior

`HONEYPOT_DIRECTIVE` in `src/messaging/personas.py` now states that the AI is an ordinary
potential victim, never an investigator, analyst, interrogator or scammer. It must not reveal
AI/honeypot/intelligence, must not accuse, must answer the latest message first, must not invent
facts or objects, must never contradict earlier statements, and must not greet a returning
contact like a stranger. The elderly persona prompt in `src/nlp/generate_reply.py` no longer
asks about "which card" unless the caller mentioned a card.

## 2. Scam classification engine (`src/intelligence/scam_classifier.py`)

Rule-based, deterministic, explainable multi-label classifier. Categories:

`romance`, `financial`, `money_transfer`, `impersonation`, `phishing`, `employment`,
`marketplace`, `extortion`, `charity_emergency`, `other_unknown`.

Output per contact: primary category, secondary categories, confidence, supporting phrase
evidence, supporting message IDs, assessment label, timestamps and full history.
Labels: `unclassified`, `insufficient_evidence`, `suspicious`, `potential_scam`,
`probable_scam`, `strong_indicators_of_fraud`. A category is not forced when evidence is weak.
Classification is an assessment, not a legal determination.

`classify_contact` recomputes from all inbound messages of that contact only. New snapshots are
written only when the primary category, secondary set or label changes; older rows stay with
`is_current = false` as history. Legacy `Conversation.scam_type` / `scam_score` remain unchanged.

## 3. Persistent contact memory

New tables (`src/core/models.py`, created by `create_all`):

| Table | Purpose |
| --- | --- |
| `contacts` | One row per normalized phone/handle + platform. Has own `case_id`. |
| `contact_memories` | One row per contact: short-term context, long-term summary, established facts, unresolved topics. |
| `memory_facts` | Individual remembered facts: `contact_statement`, `packieai_statement`, `shared_indicator`, `unverified_claim` (and `verified_fact`/`ai_summary` reserved). |
| `scam_classifications` | Classification snapshots (history) for one contact. |

Every contact gets one persistent investigation `Case` (auto-created, linked to the contact's
conversations). The existing `cases`, `evidence_items` and `case_conversations` tables are reused.

Memory layers:
- **Short-term**: last messages, current topic, unresolved questions.
- **Long-term**: deterministic summary, contact statements, PackieAI's own statements, shared
  indicators, unresolved topics. Summaries never replace original messages.
- **Investigation**: classification, evidence, intel, case. Not passed to the language model.

All memory queries filter by `contact_id`. Isolation tests check that one contact's facts and
messages never appear in another contact's prompt or history.

## 4. Retrieval and reply generation

`src/memory/retrieval.py` loads contact-scoped recent messages, gap since last message,
relevant older messages by keyword overlap, last exchange before the recent window, facts and
unresolved topics. It builds a compact `CONVERSATION MEMORY` prompt block. Investigation notes,
risk scores and classifications are not included.

`handle_photon_event` flow (`src/messaging/agent.py`):
1. Reject/ignore duplicate deliveries (same provider message ID, or same text from the same
   contact within `HONEYPOT_DUPLICATE_WINDOW_SECONDS` that already has a reply).
2. Identify/create the `Contact` and its case; link the conversation.
3. Save the inbound message, evidence record, intel and contact memory (`ingest_inbound`:
   statements, indicators, short-term context, classification, summary).
4. Retrieve context, generate the reply with persona + fake identity + memory block and recent
   contact-scoped history.
5. Validate the reply (`src/memory/response_validator.py`). On failure, retry with a correction
   instruction up to `REPLY_MAX_TRIES`. If all tries fail, send a safe fallback.
6. Append the tracked-link sentence if due, send, save the outbound message, evidence and
   `ingest_outbound` (PackieAI's own statements and open questions).

`_generate_persona_reply` falls back to a contextual safe reply instead of reusing the first
greeting when the model returns nothing.

### Reply validation checks

- Empty, too long, list/markdown formatting.
- Internal words (honeypot, scam, scammer, fraud, evidence, case number, classification,
  investigation, law enforcement, AI, chatbot, PackieAI, ...).
- Repeats own recent message (longer replies), repeats the first greeting after history starts.
- Acts like a first contact ("who is this", "nice to meet you") when history exists.
- Mentions topic terms (gift card, bitcoin, bank account, password, hospital, ...) never in the
  conversation or memory.
- Contradicts PackieAI's own earlier "I live in / I am from / my name is" or "I have X" statements.

## 5. API endpoints (`src/api/contact_routes.py`, all require `X-API-Key`)

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/contacts?q=&limit=&offset=` | Contact list with classification, counts, case ID. Backfills memory for older conversations once. |
| GET | `/api/contacts/{id}` | Full profile: identity, memory, facts, classification + history, conversations, case detail. |
| GET | `/api/contacts/{id}/memory` | Summary, short-term context, facts, unresolved topics, classification. |
| GET | `/api/contacts/{id}/messages?direction=&q=&start=&end=&limit=&offset=` | Contact-scoped message history with filters. |
| POST | `/api/contacts/{id}/classify` | Re-run classification now. |
| GET | `/api/contacts/{id}/case` | Linked investigation case with evidence and timeline. |

## 6. Dashboard

New **Contacts** tab (same dark style): searchable contact list with classification, assessment,
case link and message count. Profile view shows identity chips, classification (primary,
secondary, confidence, label, first/last dates), memory (summary, contact statements,
PackieAI statements, unresolved topics, shared indicators), message history with direction
filter, text search and date range, classification history with supporting message IDs, and
the linked case with buttons to open it or generate a PDF report.

## 7. Tests (`src/tests/test_memory.py`)

10 required scenarios plus API checks:
1. Contact isolation between two numbers.
2. Returning contact after 21 days (gap prompt, prior statement retrieved, natural reply).
3. PackieAI remembers its own outgoing statements.
4. Consistency: validator blocks contradictions; retry; safe fallback.
5. Scam classification for romance, financial, impersonation, phishing, employment,
   money_transfer, extortion, marketplace, charity_emergency, and weak/empty text.
6. Multi-category scam evolving from romance to crypto/investment, with history.
7. Memory recovery after app restart (new lifespan + new DB session, API and retrieval).
8. Contextual relevance and rejection of irrelevant invented topics.
9. Unknown contact gets a new isolated record and its own case.
10. Internal information is never sent to the contact (retry then safe fallback).

## 8. Limitations

- Classification is keyword/phrase based. New slang can be missed; it does not force a category.
- Summaries are extractive and deterministic (no LLM summary yet). Original messages are always kept.
- Fact extraction is heuristic (first-person sentences). It can miss indirect claims.
- Writing-style matching is not implemented; the relationship graph covers shared indicators and
  identical openings.
- Memory backfill for very old conversations runs once on the first `/api/contacts` list call.
- Tests mock the language model. Real model output quality still needs live review.
