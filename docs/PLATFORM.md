# PackieAI Intelligence & Evidence Platform

This document describes the evidence vault, intelligence modules, relationship graph,
case management, reports and community intelligence that build on the existing honeypot.

Core principle: **Collect responsibly. Preserve accurately. Connect evidence carefully. Report professionally.**

## Evidence classifications

| Label | Meaning |
| --- | --- |
| `verified_observation` | Preserved directly from original communications or provider records. |
| `third_party_intel` | Obtained from an external lookup provider. |
| `ai_assessment` | Machine-generated interpretation (AI persona replies, AI notes). Needs human verification. |
| `unconfirmed_lead` | Possible link (shared indicator, similar wording) that is not independently established. |

## What was already present (audit summary)

- FastAPI backend (`src/main.py`) with routers: `src/api/routes.py` (telephony, users, scam numbers, health),
  `src/api/messaging_routes.py` (Photon webhook, tracked links, photo/tease pages), `src/api/admin_routes.py`
  (stats, inbox, personas, users, intel pools, integrations, exports).
- SQLAlchemy models in `src/core/models.py`, created with `Base.metadata.create_all` (no Alembic migrations).
- API key auth (`X-API-Key`) via `_require_api_key` in `src/api/routes.py`.
- Photon/Twilio messaging, AI personas (`src/messaging/personas.py`), fake identity generator, transcript/audio,
  intel extraction (`src/messaging/intel.py`), tracked-link hits with GeoIP and bot detection.
- Dashboard `src/static/index.html` (dark glass UI, tabs, PWA alerts).
- Tests in `src/tests/` (pytest).

## What was added

### Database tables (new, additive; `create_all` creates them on start)

`cases`, `case_notes`, `case_conversations`, `evidence_items`, `evidence_access_logs`,
`chain_of_custody_events`, `intelligence_lookups`, `phone_intel`, `domain_intel`,
`wallet_intel`, `community_indicators`, `case_reports`.
No existing table or column was changed.

### Modules

| Path | Purpose |
| --- | --- |
| `src/evidence/hashing.py` | SHA-256 for bytes and files. |
| `src/evidence/vault.py` | Store evidence once by hash, verify hashes, access log, chain of custody. |
| `src/evidence/evidence_export.py` | ZIP bundle export with `manifest.json` and chain of custody. |
| `src/intelligence/phone_intel.py` | E.164 normalization, numbering-plan hint, stats, optional carrier lookup. |
| `src/intelligence/domain_intel.py` | URL parsing, SSRF guard, safe server-side inspection, provider lookups. |
| `src/intelligence/crypto_intel.py` | Wallet sync, explorer links, transaction hash extraction. |
| `src/intelligence/relationship_graph.py` | Indicator / conversation / case graph with confidence labels. |
| `src/cases/case_manager.py`, `case_timeline.py` | Case CRUD, notes, conversation linking, timeline, complete ZIP export. |
| `src/reporting/report_generator.py` | PDF report with 16 sections, hash manifest, classification labels. |
| `src/reporting/authority_templates.py` | Reporting destinations and classification labels. |
| `src/integrations/phone_lookup.py` | Twilio Lookup adapter (optional). |
| `src/integrations/virustotal.py` | VirusTotal domain adapter (optional). |
| `src/integrations/urlhaus.py` | URLhaus public URL lookup adapter (optional; no key needed). |
| `src/integrations/urlscan.py` | urlscan.io search adapter (optional). |
| `src/api/platform_routes.py` | New API endpoints (all require `X-API-Key` when `API_KEY` is set). |

### Automatic evidence capture

- Inbound and outbound conversation messages are saved as `text_message` evidence by
  `handle_photon_event` (outbound AI replies are marked `ai_assessment`).
- Tracked-link hits are saved as `tracking_event` evidence (observed request metadata,
  bot flag, approximate GeoIP when enabled).
- Both hooks are fail-soft: an evidence error logs a warning but does not stop messaging.

### Safe URL inspection

- Only `http` / `https`.
- Host is resolved and every address must be public. Loopback, private, link-local,
  multicast, reserved and unspecified addresses are blocked (`UnsafeURLError`).
- Every redirect hop is re-checked (max 3 redirects).
- Timeouts via `INTEL_FETCH_TIMEOUT`, body read capped by `INTEL_FETCH_MAX_BYTES`.
- Downloads are never saved or executed; pages are never opened in a user browser.
- TLS certificate issuer and expiry are read for https targets (no verification bypass).

### Limitations to keep in mind

- Phone numbering-plan region is a hint, not a physical location. A number never proves identity.
- Carrier, number type, registrar, VirusTotal, urlscan and URLhaus data are only stored when the
  provider is configured and returns data. Missing credentials give `available: false`; nothing is invented.
- ASN / hosting provider enrichment is not implemented yet (fields stay empty).
- Blockchain data uses public explorer links and locally observed transaction hashes only.
- Relationship edges are evidence-backed leads, not proof of common ownership.
- SHA-256 proves integrity after collection, not authorship.
- External enrichment and report generation run synchronously inside the request (with rate limiting
  and timeouts), not in a background worker queue yet.
- Community intelligence is stored inside this deployment only; there is no cross-instance federation yet.
  Reporter identity is a truncated hash of the API key, not a verified account.
- Evidence access logs record API actions, not individual user identities (the dashboard uses one API key).

## API endpoints

All endpoints below require `X-API-Key` when `API_KEY` is set (the same key as the existing admin API).
List endpoints accept `limit` and `offset`. Enrichment endpoints are rate limited (30/min; URL inspect 20/min;
report generation 10/min per client).

### Intelligence
| Method | Path | Notes |
| --- | --- | --- |
| GET | `/api/intel/overview` | Counts for the Intelligence Overview. |
| GET | `/api/intel/phones?q=` | Phone database. |
| POST | `/api/intel/phone/enrich` | Body `{"phone": "..."}`. Carrier/type lookup (unavailable if Twilio is not set). |
| GET | `/api/intel/domains?q=` | Domain database. |
| POST | `/api/intel/domain/enrich` | Body `{"url": "...", "fetch": true}`. Safe inspection + provider lookups. |
| POST | `/api/intel/url/inspect` | Safe inspection only (no saved provider lookup). |
| GET | `/api/intel/wallets?q=` | Wallet database. |
| GET | `/api/intel/lookups?kind=` | Provider lookup history with timestamp and provider name. |
| GET | `/api/intel/export.csv?kind=phones\|domains\|wallets\|evidence` | CSV export. |

### Relationship graph
| GET | `/api/graph?indicator=&limit=` | Nodes and edges. Each edge has `relationship`, `confidence`, `confidence_label`, `evidence`. |

### Evidence Vault
| Method | Path | Notes |
| --- | --- | --- |
| GET | `/api/evidence?case_id=&conversation_id=&evidence_type=&q=` | Paginated list. |
| POST | `/api/evidence` | Multipart form: `evidence_type`, `content_text` or `file` (max 10 MB, executable types rejected), optional identifiers and `case_id`. |
| GET | `/api/evidence/{id}` | Full record; logs `viewed`. |
| POST | `/api/evidence/{id}/verify` | Recomputes SHA-256 and logs `verified`. |
| GET | `/api/evidence/{id}/history` | Access log + chain of custody. |
| GET | `/api/evidence/{id}/download` | Original file or text; logs `downloaded`. |
| POST | `/api/evidence/export` | Body `{"evidence_ids": [...]}` or `{"case_id": 1}`. ZIP with `manifest.json`; logs `exported`. |

### Cases
| Method | Path | Notes |
| --- | --- | --- |
| GET | `/api/cases?status=` | List with counts. |
| POST | `/api/cases` | Body `{"title", "description", "priority"}`. |
| GET | `/api/cases/{id}` | Detail: conversations, notes, evidence, timeline, reports. |
| PATCH | `/api/cases/{id}` | Update title, description, status, priority, reported_to. |
| POST | `/api/cases/{id}/notes` | Body `{"text", "author"}`. |
| POST | `/api/cases/{id}/conversations` | Body `{"conversation_id"}`; links conversation evidence to the case. |
| POST | `/api/cases/{id}/evidence` | Body `{"evidence_id"}`. |
| GET | `/api/cases/{id}/timeline` | Ordered events. |
| POST | `/api/cases/{id}/report` | Generate PDF report (16 sections + hash manifest). |
| GET | `/api/cases/{id}/export` | Complete ZIP: case JSON, timeline, PDF, evidence records/files, manifest, chain of custody. |
| POST | `/api/cases/{id}/reporting-log` | You record a submission you made yourself (`submitted_to`). Nothing is sent. |

### Reports
| Method | Path | Notes |
| --- | --- | --- |
| GET | `/api/reports` | Generated reports + reporting destinations. |
| GET | `/api/reports/destinations` | Reporting links (IC3, FTC, etc.). |
| GET | `/api/reports/{id}/download` | PDF download. |

### Community intelligence
| Method | Path | Notes |
| --- | --- | --- |
| POST | `/api/community/submit` | Body `{"indicator_type", "value", "note"}`. Dedupes by normalized value and increments `report_count`. |
| GET | `/api/community?indicator_type=&q=&status=` | List (removed items hidden unless filtered). |
| GET | `/api/community/lookup?indicator_type=&value=` | Lookup normalized value. |
| PATCH | `/api/community/{id}` | Moderation: `status` = reported / reviewing / confirmed / rejected / removed, optional `moderation_note`. |
| POST | `/api/community/{id}/report-abuse` | Sets status to `reviewing` with reason. |

Case statuses: `new`, `reviewing`, `active`, `awaiting_evidence`, `ready_for_reporting`, `reported`, `closed`.
Priorities: `low`, `normal`, `high`, `urgent`.

## Environment variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `EVIDENCE_DIR` | `./data/evidence` | Where original evidence files are stored (by SHA-256). |
| `REPORT_DIR` | `./data/reports` | Where generated PDF reports are stored. |
| `INTEL_SAFE_FETCH` | `true` | Enable server-side URL inspection. The SSRF guard always runs. |
| `INTEL_FETCH_TIMEOUT` | `8` | Timeout in seconds for inspection and provider calls. |
| `INTEL_FETCH_MAX_BYTES` | `262144` | Maximum body bytes read during inspection. |
| `VIRUSTOTAL_API_KEY` | empty | VirusTotal domain reputation (optional). |
| `URLSCAN_API_KEY` | empty | urlscan.io domain search (optional). |
| `URLHAUS_ENABLED` | `true` | URLhaus public URL lookup (no key; set `false` to disable). |
| `COMMUNITY_SUBMISSIONS_ENABLED` | `true` | Allow community indicator submissions. |
| `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN` | empty | Also used for optional Twilio Lookup carrier/type data. |

## Dashboard

New tabs (same dark theme): **Intel** (overview, phone/domain/crypto search and enrichment, CSV export),
**Graph** (SVG relationship graph, click a node for evidence-backed links), **Evidence Vault** (list, upload,
verify, inspect custody, download, export ZIP), **Cases** (create, link conversations, notes, timeline, report,
export, log submission), **Reports** (list, generate, download, destinations), **Community** (submit, search,
moderate). Existing tabs are unchanged.

## Not yet verified on the live server

This work was tested with pytest (unit/API tests, mocked or unavailable providers). The new dashboard tabs
were syntax-checked only. Live provider calls (VirusTotal, urlscan, URLhaus, Twilio Lookup) need keys and network
access and were not executed against real providers.
