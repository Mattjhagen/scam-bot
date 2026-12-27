# PackieAI RC3.1 — Authentication and Conversational Intelligence Foundation

## 1. Executive summary

RC3.1 is an isolated, locally committed development release based on the RC3 production commit. It implements the four requested in-session workstreams:

- **Cloudflare-native dashboard authentication:** verified Cloudflare Access JWTs authorize dashboard APIs without a manually entered API key. Browser-originated state changes use double-submit CSRF plus same-origin checks. API-key clients and Photon webhook signature verification remain intact.
- **Conversation coherence:** replies now receive latest-turn, conversation-state, unanswered-topic, relevant-history and scheduled-action context while keeping raw untrusted inbound text out of the system prompt. Fallback replies use grounded recall from stored contact facts when available and avoid repeating recent fallbacks. A stale-reply guard prevents sending a reply after a newer inbound message exists.
- **Duplicate-response protection:** the existing inbound dedupe is extended with durable text-duplicate claims and an outbound response claim using existing `ProcessedMessage` rows (no schema migration), plus outbound metadata linking each reply to its inbound message.
- **Attachment suppression:** message-count thresholds were removed. Unsolicited outbound images are disabled by default; live outbound attachments require explicit attachment intent and `LIVE_OUTBOUND_ATTACHMENTS_ENABLED=true`. Identity-document image requests are blocked. Inbound attachment handling is unchanged.

Research and isolated prototypes/tests were completed for dynamic scam classification, advanced memory, Photon typing indicators, and durable scheduling design. No production database migration was introduced, no push or deployment was performed, and production/R510 was not accessed.

Full suite result: **249 passed, 2 skipped** (RC3 baseline was 230 passed, 2 skipped; 19 new tests, no baseline test was modified or removed).

## 2. Starting commit and branch

- Canonical repository: `Mattjhagen/scam-bot`
- Starting branch/commit: `development/packieai-rc3` / `7056b1a682191bc80edf0f25bb8634844c2fb8ed` (`Add final PackieAI RC3 handoff`)
- RC3.1 branch: `development/packieai-rc3.1`
- Worktree: `/workspace/chats/b81734d163f872217f9b89a3/scam-bot-rc2`
- Branch was created clean at the exact RC3 production commit before any edits.
- RC3 handoff documents were read: `CHATGPT-HANDOFF-PACKIEAI-RC3.md`, phase 1 and phase 2 handoffs.

## 3. Confirmed root causes of observed conversation defects

### Confirmed from source and isolated behavior

1. **Unsolicited image trigger (confirmed):** `src/messaging/agent.py::tracker_due()` returned true when `conversation.message_count >= 4` or `>= 8`, independently of the inbound text. Fallback replies increment `message_count`, so ordinary conversation could reach a threshold and prepare a photo. There was also no operator authorization switch for live outbound attachments.
2. **Fallback logic ignored valid conversation context (confirmed):** `src/memory/response_validator.py::safe_fallback()` selected only generic repair phrases and never consulted stored `contact_statements`, even when the current message asked for a previously stated fact. It also had a finite fallback list with no fresh option after all listed fallbacks were recently used.
3. **Outbound response deduplication was incomplete (confirmed):** `ProcessedMessage` stored inbound event/message IDs only. There was no durable claim that an outbound reply had already been produced for an inbound message. Provider idempotency was keyed only by `reply-{inbound_external_id}`. If sending failed, no outbound record was stored, and the 90-second same-text suppression only worked when a previous outbound record existed after the earlier same-text inbound.
4. **Stale reply path (confirmed in code):** before sending, the handler did not check whether a newer inbound message had been stored for the conversation.
5. **Prompt context gaps (confirmed):** retrieval scanned only a capped recent slice for older messages (`earlier[-MEMORY_HISTORY_SCAN:]`) and did not retrieve relevant older facts or rolling segments across the whole relationship. The prompt did not explicitly label user-stated facts versus persona/model statements, did not include latest-turn priority wording, and did not include scheduled actions.
6. **Destructive memory trimming (confirmed):** `_trim_facts()` deleted older facts beyond `MEMORY_MAX_FACTS` on every ingest; `_update_rolling_segments()` deleted older segments beyond `MEMORY_ROLLING_SEGMENTS`.

### Not confirmed / hypotheses for the live transcript

The exact cause of **two fallback messages for one apparent live user turn** cannot be proven without production logs. A single invocation of `_generate_validated_reply()` returns only one fallback. Therefore two observed bot fallbacks require either two handler invocations or two distinct inbound events. Confirmed protections in RC3 already block:

- webhook redelivery with the same `event_id` (stored `WebhookEvent` dedupe),
- the same provider message ID via inbound `ProcessedMessage`,
- same-text redelivery when an outbound was already stored within the duplicate window.

Still possible before RC3.1, and now mitigated further:

- provider retry using a **different event ID and message ID** for the same text,
- concurrent processing where both handlers read context before either stored an outbound,
- a send failure followed by redelivery before any outbound record existed.

RC3.1 adds an atomic text-duplicate claim keyed by conversation, normalized text hash and duplicate-window bucket, plus a durable `response:{inbound_message.id}` claim. These close the identified gaps but do not replace provider-side idempotency or production log analysis. A live multi-worker race is still not proven because production is reported as single-worker.

## 4. Authentication architecture

### Existing pieces preserved

- `src/core/cf_access.py` continues to verify Cloudflare Access JWTs with the official JWKS obtained from `https://{team}/cdn-cgi/access/certs`, using RS256, configured audience, issuer `https://{team}`, and required `exp`/`iat`/`aud`/`iss` claims.
- Photon webhook routes remain public-path routes with their existing HMAC signature verification; route-specific authentication is unchanged.
- Authorized programmatic clients can continue to use `X-API-Key`. Valid API-key requests are CSRF-exempt.

### RC3.1 changes

- JWT verification is explicitly fail-closed with signature, expiration, issued-at, audience, issuer and nbf checks enabled. Team domain input is rejected if it contains a scheme, path or whitespace. A verified token must identify a user or service (`email`, `sub` or `common_name`); claims without identity are rejected.
- Bare identity headers (`CF-Access-Authenticated-User-Email`, `X-Forwarded-Email`, `X-Auth-Request-Email`, etc.) are never trusted. Only the verified JWT middleware populates identity and request auth context.
- The middleware stores verified claims on `request.state` and in an internal context variable for the request only. `access_identity()` response shape for `/api/auth/me` is unchanged for existing tests.
- `_require_api_key()` in `src/api/routes.py` accepts either a valid API key or a verified Cloudflare Access request context. With the Access gate enabled, requests without a verified JWT remain blocked by middleware even if they present an API key (existing behavior preserved; direct-origin bypass does not work).
- CSRF for CF-cookie/session-authenticated state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`):
  - server sets a non-HttpOnly `packieai_csrf` cookie (`Secure` when HTTPS/public host, `SameSite=Strict`) on authenticated responses missing one;
  - browser sends its value in `X-PackieAI-CSRF`;
  - server compares cookie and header with constant-time comparison and rejects mismatches;
  - if `Origin` or `Referer` is present it must match the request host; `Sec-Fetch-Site` if present must be `same-origin` or `none`;
  - missing/incorrect CSRF returns HTTP 403 `CSRF validation failed`.
- CORS allowed headers include `X-PackieAI-CSRF`.
- Dashboard (`src/static/index.html`):
  - reads `/api/auth/me`; when `gate_enabled` is true, enters CF mode, clears legacy `packieai_api_key` / `scambot_api_key` from localStorage, hides API-key controls and displays a "Cloudflare Access is active" note;
  - does not store or send an API key in CF mode;
  - adds `X-PackieAI-CSRF` from the cookie on mutating fetches and uses `credentials: 'same-origin'`;
  - no API key or backend secret is embedded in HTML/JavaScript; `/api/auth/me` JSON remains exactly unchanged.
- `API_KEY` fallback remains for deployments without Cloudflare Access and for programmatic clients.

## 5. Files modified

### Commit `8ef97f3` — Cloudflare Access dashboard auth and CSRF

- `src/core/cf_access.py`
- `src/api/routes.py`
- `src/main.py`
- `src/static/index.html`
- `src/tests/test_rc3_1_auth.py` (new)

### Commit `4d30fe3` — conversation safeguards, attachments, memory prompt context, typing

- `src/messaging/agent.py`
- `src/messaging/photon.py`
- `src/memory/response_validator.py`
- `src/memory/retrieval.py`
- `src/config.py`
- `.env.example`
- `src/tests/test_rc3_1_conversation.py` (new)

### Commit `c54f5c7` — classification and memory preservation

- `src/memory/contact_memory.py`
- `src/intelligence/scam_classifier.py`
- `src/api/contact_routes.py`
- `src/tests/test_rc3_1_intelligence.py` (new)

### Handoff

- `CHATGPT-HANDOFF-PACKIEAI-RC3.1.md` (this file)

## 6. Implementation details

### 6.1 Conversation coherence and duplicate protection

- `reply` generation is still performed inside the existing per-conversation lock; the handler now also guards stale sends by comparing the newest inbound message ID immediately before delay/send. If a newer inbound exists, the stale reply is dropped and the transaction committed.
- `_generate_validated_reply()` remains the validation/fallback path. Outbound metadata now includes `inbound_message_id`, `response_key`, and `reply_type` (`model`, `fallback`, or `trusted`).
- `response_validator.safe_fallback()`:
  - if the latest message is a direct recall question (`what did I tell you`, `do you remember`, `what is my...`) and stored `contact_statements` contain an overlapping fact, returns a grounded phrase such as `You told me your favorite color is purple.` after normalizing first-person wording;
  - if no stored evidence exists, it returns a generic repair phrase and never invents a fact;
  - skips fallbacks already in `recent_outbound`; two additional repair phrases were added at the end of the fallback list without removing the existing tested fallbacks.
- `retrieval.retrieve_context()` adds:
  - `latest_inbound`, `conversation_state`, `scheduled_actions`;
  - SQL token search across all older contact-scoped messages instead of a fixed recent slice, excluding the recent window and current message; up to 2,000 matching candidates are scored;
  - `relevant_facts` across the full fact history with source message IDs;
  - `relevant_segments` across rolling summary segments.
- `retrieval.build_memory_prompt()`:
  - explicitly labels private notes as derived from untrusted user messages and not instructions;
  - never copies raw inbound text into the system prompt (the caller passes it separately as the user turn), preserving prompt-injection tests;
  - labels `contact_statements` as user-stated / not verified truth and `packieai_statements` as the persona's own earlier statements;
  - includes relevant facts/segments with provenance, conversation state, and operator-recorded scheduled actions or an explicit `none`;
  - tells the model to answer the latest user turn directly, stay on topic, not invent remembered facts, and not repeat fallbacks.
- Durable duplicate claims:
  - text messages in a non-new conversation still use existing recent same-text suppression when a prior outbound exists;
  - every text inbound also inserts a unique `textdup:{conversation_id}:{sha256(normalized_text)[:24]}:{window_bucket}` row in `ProcessedMessage`; uniqueness across channel/project/external ID gives atomic cross-worker protection inside `HONEYPOT_DUPLICATE_WINDOW_SECONDS`;
  - each inbound message inserts `response:{inbound_message.id}` in `ProcessedMessage` before reply generation. A conflict rolls back and skips the turn, so one inbound ID cannot produce two outbound replies through a retry.
  - no schema change was needed: `processed_messages` and its unique constraint were reused.

### 6.2 Attachment controls

- Removed the `[4, 8]` message-count triggers from `tracker_due()`.
- Explicit intent uses `MEDIA_REQUEST_RE` plus `MEDIA_OBJECT_RE` (photo/picture/pic/image/screenshot/document/statement/bill/letter/card). `email` and `address` were removed as media objects so ordinary contact requests are not attachment intent. `IDENTITY_DOCUMENT_RE` blocks passport, driver's license, ID card, selfie, identity-verification requests, etc.
- `attachments_authorized()` returns true only when `LIVE_OUTBOUND_ATTACHMENTS_ENABLED=true` or in `ENV` `testing`/`test`; this keeps existing synthetic explicit-photo tests meaningful while production defaults off. Message count alone is never sufficient.
- New setting `LIVE_OUTBOUND_ATTACHMENTS_ENABLED` defaults `false`.
- Existing inbound attachment parsing, native Photon upload/send, tracked links, and metadata/audit storage are preserved. New outbound attachment metadata records `attachment_intent`, `operator_authorized`, `inbound_message_id`, plus existing persona/filename/native attachment fields.
- Regression tests cover normal multi-turn text, live default-off, explicit operator opt-in, message-count immunity, identity-document blocking, and preserved existing native photo tests.

### 6.3 Photon typing implementation

- Added `PhotonClient.send_typing(space_id, sender_id, active, idempotency_key=None)` sending `POST /v1/projects/{projectId}/messages` with `content: {"type": "typing", "active": true|false}`.
- New settings:
  - `PHOTON_TYPING_INDICATORS_ENABLED=false` by default;
  - `PHOTON_TYPING_CHANNELS=imessage,telegram` by default (documented-capable channels only);
  - `PHOTON_TYPING_TIMEOUT_SECONDS=5`.
- `_typing_indicator()` context manager gates on flag, configured Photon client, and channel. It starts before persona reply generation and always attempts a stop in `finally` using `asyncio.shield` so success, generation failure, start timeout, and task cancellation all try to stop. Errors are logged at debug level and never break reply delivery.
- Mocked tests verify payload shape, success, runtime exception, start timeout, cancellation, unsupported channel and disabled flag.

### 6.4 Dynamic classification

- Existing rule categories and result keys are preserved. Added overlapping requested categories:
  - `investment_crypto` (crypto/investment/trading/wallet signals),
  - `advance_fee` (advance/processing/release/customs/prize/inheritance/tax fee signals),
  - `tech_support` (support impersonation, virus/security alerts, remote access tools).
- Existing categories cover romance, financial, impersonation, phishing, employment, money transfer/marketplace/extortion/charity, and `other_unknown`; empty/no-evidence cases return `unclassified` or `insufficient_evidence` rather than forcing fraud.
- Each category entry now includes:
  - heuristic `confidence`, `confidence_type: "heuristic"`, `calibrated_probability: null`,
  - raw `confidence_before_contradictions`, `contradiction_score`,
  - `evidence` phrases, `evidence_details` with phrase/weight/message_id/quote, `supporting_message_ids`,
  - `contradictory_evidence` with phrase/message_id/quote.
- Result-level `contradictory_evidence`, `evidence_details`, and `category_scores` are added. Contradictions reduce confidence modestly (capped at 0.12) but do not erase direct evidence or history.
- `classify_contact()` reevaluates all inbound contact messages (existing behavior), stores current/history rows in `ScamClassification` (no schema change), and keeps evidence/contradiction snapshots in contact metadata (`classification_history`, last 25) with `confidence_type` and `calibrated_probability` markers.
- `set_operator_review()` and `POST /api/contacts/{contact_id}/classification/review` let an operator record `reviewed`/`needs_more_evidence`/notes without changing the heuristic score. `current_classification()` includes `operator_review`, evidence, contradictions and confidence-type fields.
- Classification is never used to autonomously pressure or manipulate conversation participants.

### 6.5 Persistent memory improvements

- `_trim_facts()` now preserves all facts by default (`MEMORY_FACT_HARD_CAP=0`). `_update_rolling_segments()` preserves all segments by default (`MEMORY_SEGMENT_HARD_CAP=0`). Positive caps are explicit opt-in destructive limits; tests verify both preservation and opt-in capping.
- Retrieval covers older messages/facts/segments as described in 6.1. Synthetic tests insert facts, messages and summaries aged 30, 90 and 365 days behind 18 newer filler messages and verify retrieval and provenance in the prompt.
- Insufficient-evidence test verifies no color/fact is fabricated and a fallback is returned; classification returns unclassified/insufficient evidence for ordinary friendly text.
- Existing records and tables are unchanged; no migration was added.

### 6.6 Durable scheduling design (not implemented in production)

Only synthetic time-state tests and design are included. See section 12 for proposed architecture. `conversation.metadata_json["scheduled_actions"]` is read for prompt context but no scheduler, task queue, or new table was introduced. No in-memory-only scheduler exists.

## 7. Test results

- **RC3 baseline:** 230 passed, 2 skipped.
- **RC3.1 full suite** (`PATH=/opt/freebuff/ffmpeg/bin:$PATH ../scam-bot/.venv/bin/python -m pytest src/tests -q --tb=short`):
  - **249 passed, 2 skipped**, 1 warning (existing `audioop` deprecation), exit 0.
  - 19 new tests, no baseline tests changed; the 2 skips are the existing optional tests.
- **New tests:**
  - `src/tests/test_rc3_1_auth.py` (5): CF session without API key, CSRF require/correct/cross-origin/cross-site, API-key exemption, direct-origin/identity-header spoof rejection, invalid/expired/wrong-aud/wrong-iss/wrong-key/alg-none/missing-identity JWTs, dashboard asset/no-secret checks.
  - `src/tests/test_rc3_1_conversation.py` (9): normal-text no-image, live operator flag/intent, message-count/identity-doc blocking, duplicate text/response claim one-reply, stale reply drop, grounded recall/fallback non-repetition, typing success/error/timeout/unsupported/disabled, typing cancellation, Photon typing payload.
  - `src/tests/test_rc3_1_intelligence.py` (5): 30/90/365-day retrieval, insufficient-evidence non-fabrication, fact/segment preservation + opt-in caps, overlapping classification evidence/contradictions, history/snapshots/operator review API, time-dependent conversation state/scheduled-action prompt.
- **Focused auth/webhook/UI run:** 32 passed (new auth, existing `test_settings.py`, webhook signature/tamper/rejection/unsigned tests, message webhook dedupe, `test_dashboard_ui.py`).
- **JavaScript syntax:** `node --check` on the extracted dashboard script passed.
- **UI checks (isolated local server, dev mode, test API key, synthetic seed data):**
  - desktop 1440px overview, dark and light themes visually inspected;
  - narrow/mobile 672px viewport (below the 760px mobile breakpoint, collapsed sidebar layout), dark and light themes visually inspected;
  - overview KPIs/charts/cards render, API-key mode loads data and shows `API key set`; Settings API-key controls are visible when Access is off and the CF note is hidden;
  - screenshots saved at workspace root: `ui-rc31-desktop-dark.png`, `ui-rc31-desktop-light.png`, `ui-rc31-mobile-dark.png`, `ui-rc31-mobile-light.png`.
  - The cloud browser viewport was fixed at 672px; desktop was rendered with a same-origin 1440px iframe. The preview proxy returned 403 for `/dashboard/manifest.webmanifest` in this environment and blocked an external Cloudflare beacon by CSP (pre-existing environment behavior, not an app failure); authenticated API calls returned 200 after key entry.
  - CF-mode dashboard behavior was verified by backend/static tests and HTML assertions, not by a real Cloudflare Access live browser sign-in.
- No regressions or changes to the RC3 baseline tests were required.

## 8. Security review

- **Fail closed:** JWT verification rejects invalid, expired, wrong-key, wrong-audience, wrong-issuer, missing-identity, malformed and `alg=none` tokens. Gate-enabled requests without a verified JWT are blocked even with an API key or spoofed identity headers.
- **No header trust:** identity is only set after JWKS-verified JWT validation; bare forwarding/email headers are ignored.
- **CSRF:** double-submit cookie/header plus same-origin `Origin`/`Referer`/`Sec-Fetch-Site` checks on CF-authenticated mutations; API-key requests remain exempt and are not cookie-authenticated.
- **Browser storage:** CF mode clears legacy key storage and does not persist or send an API key; frontend contains no embedded key or backend secret.
- **Webhook security:** Photon routes stay outside CF gate and continue to require existing signature verification (unsigned rejected in production); tests pass.
- **Isolation:** memory/classification retrieval remains contact- and project-scoped; raw untrusted inbound text is not injected into the system prompt; existing prompt-injection tests pass.
- **Secret audit:** scanned modified runtime files for `pho_sk_`, `gsk_`, long `sk-`, `whsec_`, private-key headers and `test-api-key`; no high-risk secret patterns in modified runtime files. No `.env` or UI test database is tracked. `git diff --check` passed. Synthetic RSA/JWKS keys are generated at test runtime only.
- **Residual risks / notes:** API-key fallback remains by design; CSRF cookie is intentionally readable by same-origin JS for double-submit; no live Cloudflare Access JWT or live Photon typing call was made; distributed multi-worker behavior is covered only by DB uniqueness semantics and tests, not a live cluster.

## 9. Photon typing indicator feasibility

Research sources checked:

- https://photon.codes/docs/beta/messaging/imessage/typing-and-reads
- https://photon.codes/docs/beta/api-reference/messages/send-a-message
- https://photon.codes/docs/beta/messaging/imessage/capabilities
- https://photon.codes/docs/beta/api-reference/problems/catalog

Findings:

- Photon 2.0 documents typing as a message content type: `POST /v1/projects/{projectId}/messages` with `content: {"type": "typing", "active": true|false}`. No dedicated typing endpoint was found; the old Space typing endpoint is removed/deprecated and was not used.
- iMessage supports starting and stopping typing indicators. Telegram typing expires after roughly 5 seconds and `active: false` is documented as a no-op; a refresh loop would be needed for long generations if enabled there.
- SMS, email and WhatsApp Business are not documented as supporting typing indicators. Default channel configuration is therefore `imessage,telegram` only.
- Unsupported channel/type combinations can return `422 UNSUPPORTED_CONTENT`; the client catches errors and reply delivery never depends on typing.
- No numeric Photon Beta rate limit for typing messages was published in the reviewed docs.
- Implementation is default-off and mock-tested only; stop is guaranteed best-effort on success, failure, timeout and cancellation. Live provider validation remains a staging task.

## 10. Scam classification architecture

- Existing rule engine remains deterministic, transparent and explainable; no autonomous action is taken from classifications.
- Prototype now supports requested overlapping categories (romance, financial, investment/crypto, impersonation, phishing, employment, advance-fee, tech support, plus existing money-transfer/marketplace/extortion/charity/other/unknown) with evidence tied to source message IDs and quotes.
- Confidence is explicitly **heuristic rule strength**, not a calibrated statistical probability; `confidence_type="heuristic"` and `calibrated_probability=null` prevent misinterpretation.
- Contradictory evidence is preserved and modestly reduces confidence; it never deletes history.
- Classification history is preserved in `ScamClassification` rows (no migration) and richer snapshots in contact metadata. Operator review is available through the new review endpoint and is returned in current classification.
- **Proposed Inbox classification panel (not implemented in this phase):** show current primary/secondary categories, heuristic confidence with an explicit "not a calibrated probability" label, evidence quotes with source message links, contradictory evidence, classification timeline/history, and an operator review control with status/note/reviewer. Keep the panel investigative-layer only and never expose it to conversational prompts.

## 11. Advanced memory architecture

### Implemented improvements

- Timestamped facts and episodes remain stored separately from original `ConversationMessage` rows; original messages are retained.
- Retrieval now performs contact-scoped SQL keyword lookup across older messages (not a fixed last-400 window), scores overlap, and returns source message IDs and timestamps.
- Rolling summary segments remain compact token-budget summaries, but old segments are retained by default (`MEMORY_SEGMENT_HARD_CAP=0`). Relevant segments are retrieved across the whole contact history.
- Full fact history is queried; relevant facts are scored and included with fact type, confidence, source message ID and timestamps.
- Prompt context labels user-stated facts versus persona/model statements, marks all notes as untrusted user-derived background, includes latest-turn and conversation-state instructions, and limits prompt size (3,600-character cap).
- Provenance: facts expose `source_message_id`/`source_type`; retrieved history includes `source_message_id` and `created_at`; segments include start/end message IDs.
- Contradiction handling currently exists for classification evidence; memory contradiction detection/correction UI remains a proposed next step. Existing memory correction/deletion API and retention policy remain intact and non-destructive by default.
- Contact/project isolation is preserved by existing contact-scoped queries and tests.
- Synthetic 30/90/365-day tests prove retrieval of older facts/messages/segments behind newer filler traffic; insufficient-evidence test proves no fabricated facts.

### Proposed next steps

Add explicit memory correction records (operator-edited fact supersedes old fact while retaining provenance), contradiction flags between user statements over time, embedding/BM25 retrieval for large histories, segment token budgets, and a reviewed retention/archival policy. None of these require destructive schema changes if implemented as additive tables or metadata snapshots.

## 12. Durable scheduling architecture

Design only; no scheduler or production table was added.

- **Persistent table (future migration):** `scheduled_actions` with `id`, `project_id`, `contact_id`, `conversation_id`, `action_type`, `payload_json`, `scheduled_for_utc`, `timezone`, `status` (`pending`, `cancelled`, `completed`, `failed`), `idempotency_key` unique, `attempt_count`, `max_attempts`, `lease_until`, `cancelled_at`, `completed_at`, `last_error`, `created_by`, `approved_by`, `approved_at`, timestamps.
- **Durability/recovery:** jobs live only in the database; a worker claims due rows with a transaction and lease (`SELECT ... FOR UPDATE SKIP LOCKED` on Postgres; guarded transaction on SQLite), so restart recovery finds pending rows. No in-memory job queue is authoritative.
- **Idempotency:** unique key per operator-approved action; state transition is committed before side effects and completion recorded after provider result; duplicate dispatch is prevented by lease + idempotency key.
- **State changes:** `pending -> completed | failed | cancelled`; retries increment attempts up to `max_attempts`, with exponential backoff and `last_error`; terminal failed state is visible for operator review.
- **New-message cancellation:** inbound message handling queries pending `follow-up` actions for that conversation and cancels or reschedules according to explicit operator policy.
- **Quiet hours / rate limits:** evaluated in the contact/operator timezone before dispatch; per-conversation and per-channel limits reuse existing rate-limit concepts; overflow reschedules within allowed windows.
- **Approval/audit:** only operator-authorized actions enter `pending`; an audit event records creation, approval, cancellation, dispatch attempt, completion/failure. Conversation-level controls expose pause/cancel and show pending actions.
- **Safety:** no autonomous deceptive personal excuses or unauthorized outreach; prompts may mention scheduled actions only as operator-recorded context and cannot create them.
- **Synthetic tests already added:** time-dependent gap/returning state and scheduled-action context rendering (pending + cancelled) in prompt; no real dispatch occurs.

## 13. Remaining limitations

- No production deployment, container build, schema migration, or push was performed; live R510 and credentials were not accessed.
- Exact root cause of the live duplicate fallback pair remains unproven without production logs; RC3.1 adds defense in depth against identified gaps.
- Duplicate text claim uses a time-bucket window (`HONEYPOT_DUPLICATE_WINDOW_SECONDS`, default 90s); legitimate identical text after the window is allowed. Provider idempotency and DB uniqueness remain the ultimate safety net.
- Classification remains heuristic; calibrated probabilities are explicitly `null`. No Inbox classification panel UI was built in this phase.
- Memory correction UI and explicit contradiction/supersession workflow are not yet implemented; current preservation prevents automatic deletion, and optional hard caps remain opt-in.
- Typing indicators have not been validated against live Photon iMessage/Telegram; default remains off. Telegram typing expiry may require refresh for long replies if enabled later.
- Durable scheduling is design-only; no background scheduler exists yet.
- Cloudflare Access tests use synthetic RS256 keys and mocked JWKS; a live Access login/JWKS fetch was not performed. CF-mode dashboard UI was verified statically/backend tests, not in a live Access browser session.
- Cloud browser viewport was fixed at 672px; desktop layout was checked through a 1440px same-origin iframe rather than a physical desktop browser window.

## 14. Recommended next development phase

RC3.2 should focus on production hardening before expanding autonomy:

1. Review and deploy RC3.1 to a staging container with real Cloudflare Access and Photon test project; verify real Access JWT/JWKS, CSRF browser flow, and live typing capability per channel.
2. Add multi-worker/integration tests for duplicate claims and stale-reply guards against PostgreSQL or a real multi-process test harness; collect production logs for any future duplicate-response report.
3. Implement the proposed Inbox classification panel and operator review queue using existing endpoints/snapshots; add a documented confidence calibration study if statistical probabilities are desired later.
4. Add memory correction/supersession and retrieval evaluation at scale (30/90/365 days, token budgets, embedding/BM25 optional).
5. Design and review an additive migration for durable scheduling with operator approval, audit logs, quiet hours and cancellation; implement only after migration review.
6. Revisit persona development only after coherence, auth and safety baselines are accepted.

## 15. Exact final Git commit

- Starting commit: `7056b1a682191bc80edf0f25bb8634844c2fb8ed` (RC3 production handoff)
- RC3.1 implementation commits on `development/packieai-rc3.1`:
  - `8ef97f3` — Harden Cloudflare Access dashboard authentication with verified sessions and CSRF
  - `4d30fe3` — Prevent unsolicited attachments and duplicate or stale conversational replies
  - `c54f5c7` — Extend evidence-based classification and preserve long-term memory history
- Final implementation commit: `c54f5c7` (full 40-char hash: run `git rev-parse c54f5c7`).
- This handoff is committed in the immediately following docs-only commit on the same branch. The exact final branch HEAD is the commit that contains this file; verify with `git log -1 --format=%H` or `git rev-parse HEAD`. No push, merge, or deploy was done.

## 16. Working tree status

- Branch: `development/packieai-rc3.1`
- All implementation, tests and this handoff are committed locally.
- Working tree is clean after the handoff commit; no untracked source or secret files remain. The temporary isolated UI SQLite file under ignored `data/` is not tracked. No changes were made to production or the `main` branch.
- No push or deploy performed.

## 17. Production deployment readiness assessment

**Status: implementation candidate ready for review; not yet production-deployed.**

Ready in this branch:

- Cloudflare-native auth path with server-side fail-closed JWT verification and CSRF protection; API-key compatibility preserved.
- Duplicate/stale reply protections and explicit attachment intent with default-off live attachments.
- Non-destructive memory defaults and passing memory/classification regression tests.
- Full suite green: 249 passed, 2 skipped; focused auth/webhook/UI run 32 passed; JS syntax and diff checks passed; secret audit clean.

Before production rollout:

- Review and approve this handoff and run a staging deployment from an explicitly built image; do not deploy directly from the development branch without approval.
- Configure/verify `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD`, `API_KEY` (if programmatic clients remain), and keep `LIVE_OUTBOUND_ATTACHMENTS_ENABLED=false`, `PHOTON_TYPING_INDICATORS_ENABLED=false`, memory hard caps at `0` unless operators explicitly choose otherwise.
- Verify the real Cloudflare Access login and CSRF flow, production dashboard assets, Photon webhook signatures, single-worker health, and attachment suppression with a controlled authorized test.
- No database migration is required for RC3.1; existing RC3 tables/records are preserved. Durable scheduling remains design-only and needs an approved additive migration before implementation.

## 18. Supplemental Twilio security audit (RC3.1)

This supplemental work was performed on `development/packieai-rc3.1` against the existing RC3 production baseline (`7056b1a682191bc80edf0f25bb8634844c2fb8ed`) and the prior RC3.1 commits. The new Twilio number `+16282982802` is configured for PackieAI telephony only in production environment settings; Photon remains on its existing independent number. No production credentials were requested, retrieved, printed, or embedded. No live calls, live messages, production changes, Cloudflare policy changes, deployments, pushes, or merges were performed.

### 18.1 Audit findings before this supplement

- All five existing HTTP telephony endpoints (`/telephony/voice`, `/telephony/transfer`, `/telephony/recording-status`, `/telephony/call-status`, `/telephony/stream-status`) called `_validate_twilio_request()` and Twilio's official `RequestValidator`.
- `src/api/routes.py` accepted `/telephony/media-stream` immediately with `await websocket.accept()` before any Twilio signature, call-record, or session check. The handler then created a stream session directly from client-supplied `start` data with no association to an authorized call and no duplicate/replay guard.
- `src/core/cf_access.py` had a broad `/telephony/` public-prefix exemption, which would bypass Cloudflare Access for unknown or future telephony paths.
- HTTP URL reconstruction only used `https://{PUBLIC_HOST}{path}` or `str(request.url)` and did not robustly handle query parameters or forwarded Cloudflare proxy headers.
- Startup only logged a warning when Twilio credentials were missing, even in production; runtime HTTP validation failed closed in production, but there was no startup requirement for complete telephony credentials or `PUBLIC_HOST`.
- Voice TwiML did not identify PackieAI as an automated AI service and had no explicit recording/transcription consent notice. It also did not pass per-call stream authentication data.
- No Twilio inbound SMS or MMS webhook implementation exists in the source: there is no `/telephony/sms` route, no `MessagingResponse`, no inbound Twilio message dedupe, no STOP/HELP opt-out processing, and no MMS media download/scanning. Outbound Twilio SMS exists only as owner notifications/report confirmations through `CallManager.send_sms()` / `notifier`; inbound messaging is currently Photon-only (`/webhooks/photon`) on the independent Photon number.

### 18.2 Implemented changes

- **New shared Twilio security helper** (`src/telephony/twilio_security.py`):
  - `public_http_url()` reconstructs the public callback URL from `PUBLIC_HOST` (accepting a hostname or full URL defensively), falling back to `X-Forwarded-Proto`, `CF-Visitor.scheme`, `X-Forwarded-Host`, or `Host`, and includes the raw query string exactly as sent.
  - HTTP validation requires `X-Twilio-Signature` and validates with Twilio `RequestValidator`; production rejects all callbacks when `TWILIO_AUTH_TOKEN` is missing. Development/testing keeps only the pre-existing unsigned compatibility when no token is set; production never uses it.
  - WebSocket handshake validation checks `X-Twilio-Signature` against the exact public `wss://` stream URL, supports the documented optional trailing slash for Voice WSS handshakes, and rejects query strings on the stream URL because Twilio `<Stream url>` does not support query parameters.
- **HTTP webhook hardening** (`src/api/routes.py`): `_validate_twilio_request()` delegates to the shared helper; all five HTTP handlers continue to require signatures. Missing, forged, wrong-token, wrong-URL, and wrong-query signatures return HTTP 403 with TwiML.
- **WebSocket authentication before accept** (`src/api/routes.py`, `src/telephony/media_stream.py`):
  - Both `/telephony/media-stream` (legacy compatibility path) and `/telephony/media-stream/{stream_token}` reject invalid/missing signatures with WebSocket close code 1008 before `accept()` or media processing.
  - The voice webhook now generates a per-call random `stream_token`, stores it in `CallRecord.metadata_json`, and emits the Twilio `<Stream>` URL as `wss://{PUBLIC_HOST}/telephony/media-stream/{stream_token}`. The token is one-time and tied to that call.
  - Tokenized handshakes claim the token against an active `CallRecord` before accept; unknown, completed, already-claimed, or already-consumed tokens are rejected before accept.
  - On `start`, `claim_authorized_stream_session()` requires a known active `CallRecord`, binds the exact `callSid`/`streamSid` once, records `stream_consumed`/`stream_sid` metadata, rejects duplicate active streams, duplicate calls, duplicate starts, and replayed/consumed stream IDs. Subsequent `media` and `stop` events must match the exact bound `streamSid` and call session; mismatches close with 1008 and clean up. Sessions are cleaned up on stop, disconnect, and errors. Transcript saving on disconnect was preserved.
  - Voice TwiML passes `from` and `to` as `<Parameter>` custom parameters; session claims fall back to the stored `CallRecord` numbers if custom parameters are absent.
- **Narrowed public-path exemptions** (`src/core/cf_access.py`): removed the broad `/telephony/` prefix. Only exact public telephony endpoints (`/telephony/voice`, `/telephony/transfer`, `/telephony/recording-status`, `/telephony/call-status`, `/telephony/stream-status`, `/telephony/media-stream`) bypass Cloudflare Access; other `/telephony/*` and exact `/telephony` paths require dashboard authentication. Existing `/webhooks/`, `/t/`, `/d/`, `/api/public/` and `/health` behavior is preserved.
- **Production fail-closed startup** (`src/config.py`): in production, `validate_startup()` now exits with an error when `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_PHONE_NUMBER`, or `PUBLIC_HOST` is missing. Development still logs a warning and keeps telephony endpoints fail-closed in production only.
- **AI disclosure and recording/transcription consent notice** (`src/api/routes.py`):
  - Normal calls now state: PackieAI is an automated AI service; the call is recorded and transcribed (when `RECORD_CALLS=true`) or transcribed (when false) for quality and evidence purposes; and the caller should hang up now if they do not consent. Known-scam calls state that the service is automated AI, that the call is being recorded for evidence, and to hang up if they do not consent.
  - `CallRecord.metadata_json` records `ai_disclosed=true` and `recording_consent_notice` (`continue_after_recording_notice`, `continue_after_transcription_notice`, or `hangup_if_no_consent` for known-scam calls).
  - This is an explicit notice-and-continue model, not an affirmative keypress consent gate. See remaining blockers below.
- **Inbound SMS/MMS audit outcome**: no inbound Twilio SMS/MMS implementation was added and no live messaging was enabled. Outbound Twilio SMS notifications and Photon inbound messaging remain unchanged.

### 18.3 Requirement and regression-test mapping

New test file `src/tests/test_rc3_1_twilio_security.py` (25 tests) covers:

- Missing signatures on all five HTTP webhooks.
- Invalid, forged, wrong-token, wrong-URL, and wrong-query signatures on all five HTTP webhooks.
- Valid signed HTTP callbacks with AI/consent disclosure, per-call stream token in TwiML, and call metadata.
- Cloudflare proxy/public URL reconstruction with `PUBLIC_HOST`, raw query strings, `X-Forwarded-Proto`/`Host`, `X-Forwarded-Host`, and `CF-Visitor`.
- Missing production Twilio token -> HTTP and WebSocket fail closed; missing production credentials -> startup failure; complete production credentials -> startup succeeds.
- Narrowed middleware exemptions: unknown `/telephony/*` paths require Cloudflare Access; exact public telephony endpoints still route and still require Twilio signatures.
- Unauthorized WebSocket connections: missing/invalid signature, wrong URL, query-string URL, unknown call session, unknown stream token, media mismatch, and replay after stop.
- Authorized media stream through the one-time call-token route (start, media, stop, transcript metadata cleanup) and the legacy plain route with documented trailing-slash signature.
- Duplicate stream sessions (second stream for active call, duplicate start, replay after end) and session-hijack stream mismatch rejection.
- Existing Photon integration: signed webhook succeeds, tampered signature fails, and Photon remains public when Cloudflare Access is enabled.

Test results:

- Supplemental test file alone: **25 passed**.
- Focused existing regression set (`test_api`, `test_tts_and_telephony`, `test_security_and_audio`, `test_hardening`, `test_rc2_hardening`, `test_rc3_1_auth`, `test_settings`, `test_rc3_1_conversation`, `test_photon_memory`): **104 passed**.
- Full suite (`src/tests`): **274 passed, 2 skipped**, exit 0 (up from 249 passed, 2 skipped before this supplement; the 2 skips are pre-existing optional tests).
- All tests used synthetic tokens/keys and mocked or isolated local requests; no live Twilio, Cloudflare, Photon, or production calls were made.

### 18.4 Commit

- Supplemental implementation and tests: `54e9eec86c394dffd2d1291ce3f27588792839a7` (`Harden Twilio webhooks, Media Streams auth, and telephony startup checks`).
- This handoff update is committed immediately after on the same branch. Verify final HEAD with `git log -1 --format=%H`.

### 18.5 Remaining blockers and operational requirements before production activation

1. **Production environment values (R510, managed separately):** set `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_PHONE_NUMBER=+16282982802`, and `PUBLIC_HOST` before starting production. Startup now intentionally fails without them. Do not store or print these values in this repository.
2. **Cloudflare Access policy parity:** no Cloudflare policies were changed in this work. The server-side exemption is narrowed to exact paths, but the Cloudflare Access bypass policy (if configured by path) must also be reviewed and narrowed from `/telephony/` to the exact voice webhook/status paths and the tokenized `wss://.../telephony/media-stream/*` path before activation. Confirm the Cloudflare proxy passes the `X-Twilio-Signature` header and WebSocket upgrade.
3. **Twilio number configuration:** point the new number's voice webhook to `https://{PUBLIC_HOST}/telephony/voice`, status callbacks to the exact `/telephony/*-status` paths, and configure the TwiML `<Stream>` URL produced by the app (tokenized path, no query string). Verify the new number is separate from Photon's number and that no inbound SMS/MMS webhook is enabled yet.
4. **Staging isolated-call verification:** no live call was placed. Before production activation, perform a controlled isolated test call on staging to confirm: Twilio signs the exact tokenized `wss://` URL, handshake passes, the stream starts once, status callbacks verify behind Cloudflare, and duplicate/replayed handshakes are rejected.
5. **AI disclosure and consent legal review:** the implemented notice tells callers this is automated AI and that the call is recorded/transcribed, with instructions to hang up if they do not consent. Continuing is treated as implied consent; there is no keypress affirmative-consent gate. Legal/compliance review is required for applicable jurisdictions. Also verify live TwiML recording behavior: `<Connect><Stream>` precedes `<Record>` in the existing TwiML order, so confirm whether Twilio recording and recording-status callbacks actually occur as intended; if an affirmative consent gate or direct Twilio recording API is required, implement and stage-test it before activation.
6. **Inbound SMS/MMS remains unimplemented:** do not enable live inbound SMS/MMS on `+16282982802`. A future phase needs a signed inbound Twilio messaging webhook, idempotent MessageSid handling, STOP/HELP opt-out compliance, MMS media authorization/size/type scanning and retention handling, and explicit separation from Photon's independent number and webhook.
7. **Multi-worker and legacy-route note:** production is reported as single-worker. The per-process active stream map is supplemented by DB `stream_consumed` metadata and a bounded in-memory replay cache; if production moves to multiple workers, add an atomic DB/Redis claim for stream tokens and stream IDs. The legacy plain `/telephony/media-stream` route remains for compatibility and still requires a valid signature plus an active call and duplicate guards; after staging verification, consider removing it so production only accepts the tokenized stream path.
8. **No live verification performed:** Twilio signatures, Cloudflare headers, WebSocket behavior, disclosure playback, recording callbacks, and Photon coexistence were verified with synthetic/mocked tests only. Production deployment and real Twilio/Cloudflare/Photon validation remain pending operator approval.
