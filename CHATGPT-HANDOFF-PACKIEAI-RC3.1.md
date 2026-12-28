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

## 19. Human-in-the-loop voice intelligence (RC3.1 supplemental)

This supplement prioritizes human-operated voice calls over autonomous voice impersonation. PackieAI is implemented as a private real-time intelligence copilot for an authorized human operator. A complete production browser-audio + Photon SIP forwarding console exceeds this RC3.1 scope, so this phase delivers: (a) the researched architecture, (b) a working synthetic prototype with backend, scoped browser tokens, dashboard panel, persistent briefing/memory/evidence integration, audit logs and tests, and (c) a phased roadmap for live audio, real-time transcription and forwarding. No forwarding was enabled, no live calls or messages were placed, no production access or credentials were used, and no provider/Cloudflare policies were changed.

### 19.1 Research findings: Photon-to-Twilio inbound call forwarding

Research sources checked (2026-12-27):

- Photon Twilio voice cookbook: https://photon.codes/docs/beta/cookbooks/voice/twilio
- Photon voice overview: https://photon.codes/docs/beta/get-started/voice
- Photon 2.0 voice announcement: https://photon.codes/blog/introducing-photon-2.0
- Photon platform/voice CLI reference: https://photon.codes/docs/beta/cli/projects/platform
- Twilio Access Tokens (VoiceGrant, TTL, best practices): https://www.twilio.com/docs/iam/access-tokens
- Twilio Voice JavaScript SDK: https://www.twilio.com/docs/voice/sdks/javascript
- Twilio `<Dial>` and `<Client>`: https://www.twilio.com/docs/voice/twiml/dial and https://www.twilio.com/docs/voice/twiml/client
- Twilio Media Streams: https://www.twilio.com/docs/voice/media-streams
- Twilio Voice SDK best practices: https://www.twilio.com/docs/voice/sdks/javascript/best-practices

Findings:

- Photon 2.0 is not messaging-only. Eligible numbers (an SMS number, WhatsApp number, or dedicated iMessage line; shared iMessage lines cannot take calls) can receive inbound calls through **Voice profiles**. Photon delivers inbound calls over **SIP** to a configured SIP destination; it does not terminate directly to a Twilio DID.
- The official Photon-to-Twilio pattern is: caller → Photon number → Photon Voice profile inbound SIP destination `sips:<domain>.sip.twilio.com` (TLS, with SIP credentials) → Twilio SIP Domain call control (TwiML webhook/Function/Studio) → destination. The Photon cookbook explicitly supports replacing its sample TwiML Bin with your own webhook/call handling.
- A Twilio SIP Domain call-control webhook can return `<Response><Dial><Client>operator_identity</Client></Dial></Response>` to ring an authorized browser operator through the Twilio Voice JavaScript SDK. Direct calls to the existing/new Twilio number `+16282982802` can use the same handler without Photon.
- Browser answering uses a server-minted Twilio **AccessToken** with a **VoiceGrant** (`identity`, `incoming_allow: true`, `outgoing_application_sid` for the TwiML App). Twilio recommends the shortest feasible TTL and one identity per operator/session; the account auth token must stay server-side. Programmable Voice Access Tokens cap concurrent sessions per identity (10; an 11th registration evicts the oldest).
- Twilio Media Streams can provide raw audio to the server for custom real-time transcription, but browser Voice SDK audio + server-side streaming transcription/consent capture is a staging integration, not part of this synthetic prototype.
- Photon voice is plan-gated (Business/Enterprise per current Photon pricing/docs) and requires project Voice-profile permissions. This phase did not inspect or change any Photon/Twilio account settings.

### 19.2 Target architecture (live path, phased)

```
Caller
  │ PSTN / iMessage call
  ▼
Photon number (existing independent line) ── Voice profile ──► Twilio SIP Domain (TLS + SIP creds)
  │                                                                    │
  │ (alternative: direct Twilio DID +16282982802)                     │ POST /telephony/operator-voice (signed)
  └──────────────────────────────────────────────────────────────► Twilio Voice webhook
                                                                       │
                              ┌────────────────────────────────────────┴─────────────────────────────┐
                              ▼                                                                      ▼
                 Create ringing console call + briefing                         TwiML notice + <Dial><Client>op_identity</Client>
                 resolve project contact/history/risk/cases/evidence                         │
                              │                                                    Browser Twilio Voice SDK (short-lived VoiceGrant token)
                              ▼                                                                      │
                 Operator dashboard WebSocket/REST ◄── actions, transcript, analysis ◄── Operator speaks/listens
                              │
                              ▼
                 Post-call summary + transcript evidence + persistent contact memory update
```

Security boundaries:

- Operator authentication: existing API key or verified Cloudflare Access session protects token minting and all operator routes. Browser console events/actions use a separate short-lived HS256 token scoped to `voice_console:read` and/or `voice_console:control`, bound to one operator identity and one project ID. Token TTL defaults to 300 seconds (clamped 30–900). Tokens are kept in memory in the browser, not in localStorage.
- Twilio credentials stay server-side. The live Twilio Voice SDK AccessToken is minted only on the server and only when `VOICE_CONSOLE_LIVE_ANSWER_ENABLED=true` with `TWILIO_ACCOUNT_SID`, `TWILIO_API_KEY_SID`, `TWILIO_API_KEY_SECRET` and `TWILIO_TWIML_APP_SID`. The account auth token is never returned to the browser; the API key secret is never returned.
- Live audio and forwarding are two separate explicit switches: `VOICE_CONSOLE_LIVE_ANSWER_ENABLED=false` and `VOICE_FORWARDING_ENABLED=false` by default. Forwarding additionally requires live audio to be configured. `/telephony/operator-voice` uses the same Twilio signature validation and production fail-closed checks as all other telephony webhooks; while disabled it never returns a `<Client>` dial.
- All console state is project-scoped. Contact resolution matches normalized phone only inside the same recorded project; other-project contacts/memory are never attached. Console tokens cannot read or control calls in another project; assigned calls reject other operators.
- All operator token issuance, briefing views, call actions, consent updates, transcript segments, private analyses, incoming calls and finalization write audit events without transcript bodies or secrets.

### 19.3 Implemented synthetic prototype (RC3.1)

New files and changes:

- `src/telephony/voice_console.py` (new): token mint/decode, Twilio VoiceGrant minting, project-scoped contact resolution, pre-call briefing builder, call lifecycle/create/list/serialize, actions, consent, transcript, private analysis, post-call summary, persistent memory + transcript evidence update.
- `src/api/voice_console_routes.py` (new): authenticated REST + WebSocket routes and signed `/telephony/operator-voice` webhook (disabled by default).
- `src/static/index.html`: added an **Operator Voice Console** panel inside the existing Live Operations page (no new tab/nav item, no external scripts, preserves dashboard auth/UI tests). It lists incoming call notifications, shows briefing/risk/cases/evidence/inconsistencies, supports synthetic call simulation, answer/decline/mute/unmute/end, consent, transcript lines and private AI analysis, and uses a short-lived scoped token in memory plus optional WebSocket notifications.
- `src/config.py`, `.env.example`: new `VOICE_CONSOLE_*`, `VOICE_FORWARDING_ENABLED`, `TWILIO_API_KEY_SID`, `TWILIO_API_KEY_SECRET`, `TWILIO_TWIML_APP_SID` settings. Production startup warns when live voice/forwarding flags are enabled without Twilio browser voice credentials.
- `src/core/cf_access.py`: added exact public path `/telephony/operator-voice` (still Twilio-signature validated; not a broad exemption).
- `src/main.py`: mounted the new router.
- `src/tests/test_rc3_1_voice_console.py` (new): 10 synthetic tests covering tokens, live gating, briefing, project isolation, call controls, consent/transcript/analysis, memory/evidence, authorization, WebSocket notifications, webhook security and disabled fail-closed behavior.

No database migration was added. Console call state lives in existing `CallRecord.metadata_json["operator_console"]`; post-call transcript evidence uses existing `EvidenceItem`/vault; memory uses existing `MemoryFact` + `ContactMemory` + `memory.rebuild_summary`; audit uses existing `SecurityEvent` via `log_event`.

Implemented API surface (all require operator auth, except WebSocket which requires the scoped token):

| Method | Path | Scope / auth | Purpose |
|---|---|---|---|
| POST | `/api/voice-console/token` | API key / verified CF session | Mint short-lived console token; optionally mint Twilio VoiceGrant token only when live mode is configured and enabled |
| GET | `/api/voice-console/config` | read | Console/live/forwarding status and project binding |
| GET | `/api/voice-console/calls` | read | Incoming notifications + active/recent console calls for the token/operator project |
| POST | `/api/voice-console/synthetic/incoming` | control | Create synthetic ringing call, resolve caller, build briefing, broadcast notification (disabled in production unless explicitly opted in) |
| GET | `/api/voice-console/calls/{call_sid}` | read | Full pre-call briefing, history, memory, risk, cases, evidence, inconsistencies, transcript, analysis, audit view event |
| POST | `/api/voice-console/calls/{call_sid}/actions` | control | `answer`, `decline`, `mute`, `unmute`, `end` (end generates summary and updates memory/evidence) |
| POST | `/api/voice-console/calls/{call_sid}/consent` | control | Record AI notice / recording / transcription consent fields and basis |
| POST | `/api/voice-console/calls/{call_sid}/transcript` | control | Append transcript segment only while answered and only when transcription consent + basis are recorded |
| POST | `/api/voice-console/calls/{call_sid}/analysis` | control | Generate private operator-only risk cues, inconsistencies and suggested questions; saved with disclaimer |
| WS | `/api/voice-console/ws?token=...` | read token | Push connected state, incoming call notifications, call updates, transcript/analysis updates; rejects invalid/expired/missing tokens before accept (1008) |
| POST | `/telephony/operator-voice` | Twilio signature | Live Twilio/Photon-forwarded inbound call entry point; returns disabled response unless both live flags/config are explicitly enabled, then notice + `<Dial><Client>` |

Synthetic prototype behavior:

- **Incoming call notification:** synthetic incoming call creates a ringing `CallRecord` with `provider=synthetic`, `synthetic=true`, a briefing and timeline; WebSocket clients in the same project receive `incoming_call`; dashboard polling shows it in the Operator Voice Console panel.
- **Caller resolution:** matches existing normalized phone contacts in the same project regardless of text platform (cross-channel), else creates a project-isolated voice contact/case. It never attaches another project's contact or memory.
- **Pre-call briefing:** concise deterministic summary plus structured recent text history (up to 10 messages), persistent memory (long-term summary, established facts, unresolved topics, recent facts), risk classification (heuristic confidence; calibrated probability explicitly `null`), associated cases, evidence items, and known inconsistencies (classification contradictory evidence, operator metadata flags, unverified claims, `needs_more_evidence` review note). Marked private to operator with a verify-before-use disclaimer.
- **Call controls:** answer assigns operator and sets answered; decline ends before answer; mute/unmute toggles state; end generates deterministic post-call summary and finalizes. State transitions reject invalid actions (409) and other operators assigned to the call (403).
- **Consent + transcript:** transcript append is rejected until transcription consent and a non-pending basis are recorded; synthetic API accepts operator-recorded consent fields. Real caller consent capture is a phased live-call requirement, not fabricated.
- **Private AI analysis:** deterministic heuristic risk cues from caller text, suggested questions and known inconsistencies, clearly labelled private to the operator and not to be read to the caller. No external AI provider call was made.
- **Post-call persistence:** summary saved to call metadata; caller statements/shared indicators/summary added to `MemoryFact`; `ContactMemory.long_term_summary` updated; transcript evidence added to `EvidenceItem` linked to the contact case with chain-of-custody/audit; all updates are project-scoped and idempotent (existing transcript evidence is reused if finalize repeats).
- **Browser token:** tested HS256 claims (`sub`, `scope`, `project_id`, short `exp`, `jti`, audience/issuer); expired/tampered/wrong-scope/wrong-project tokens rejected. Twilio secrets are excluded from responses.

### 19.4 Requirement mapping

| Requirement | RC3.1 status |
|---|---|
| Research Photon-to-Twilio inbound call forwarding | Done; official Photon SIP/Twilio cookbook and Twilio browser-routing findings in 19.1 |
| Browser-based call answering through dashboard | Synthetic prototype in dashboard panel for controls/state; live Twilio Voice SDK audio is architecture + server token minting, gated off (Phase 1) |
| Display incoming call notifications | Done: WebSocket `incoming_call` + polling API + dashboard panel; tested |
| Resolve incoming callers against project-scoped contacts | Done: cross-channel normalized phone resolution inside project only; tested isolation |
| Retrieve relevant text history and persistent memory | Done: recent history + long-term summary + facts + memory segments; tested |
| Concise pre-call intelligence briefing | Done: deterministic concise summary + structured briefing; tested |
| Cases, evidence, risk classifications, known inconsistencies | Done in briefing/API/UI; tested |
| Real-time transcription with legal permission/consent | Synthetic transcript API + consent enforcement done; live audio streaming/STT is Phase 3; legal consent capture is a blocker |
| Private AI-assisted analysis during calls | Done: deterministic private cues/questions/inconsistencies; LLM provider-backed analysis is future phase; tested |
| Post-call summaries and shared persistent memory updates | Done: summary + `MemoryFact` + `ContactMemory` + transcript evidence; tested |
| Answering, declining, muting, ending calls | Done: state machine/API/UI controls; tested |
| Operator authorization and audit logging | Done: API key/CF auth, scoped short-lived tokens, project scope, assigned operator check, SecurityEvent audit; tested |
| Twilio credentials server-side; short-lived scoped browser tokens | Done: server-side token mint; no auth token/secret in responses; short TTL; tested |
| Preserve webhook security, WS auth, project isolation, Photon regression | Done: previous 25 Twilio security tests + auth/settings/API/Photon/dashboard suites pass |

### 19.5 Phased roadmap for live browser voice console

**Phase 0 — Research + synthetic prototype (complete in this commit)**
- Architecture, scoped tokens, project-isolated contacts/briefing/memory/evidence, call state machine, consent-gated transcript API, private analysis, dashboard panel, audit logs and synthetic tests.
- Live flags remain OFF. No provider accounts or forwarding changed.

**Phase 1 — Live Twilio browser audio (staging only, explicit approval)**
- Create/verify a Twilio TwiML App and API Key/Secret; configure `TWILIO_API_KEY_SID`, `TWILIO_API_KEY_SECRET`, `TWILIO_TWIML_APP_SID` on staging (never in repo; account auth token stays server-only).
- Add a server-served (not CDN) Twilio Voice JS SDK bundle or approved build step; wire `Device` incoming/answer/disconnect/mute events to the existing console APIs and status callbacks.
- Add Twilio call status callbacks to synchronize ringing/answered/completed state and operator assignment; verify with isolated staging calls to the new Twilio number `+16282982802` only.
- Keep `VOICE_FORWARDING_ENABLED=false`; enable `VOICE_CONSOLE_LIVE_ANSWER_ENABLED=true` only after staged call tests and legal/consent review. Test token TTL, identity isolation, one answer per call, and audit records.
- Decide/implement audio-only browser constraints, microphone permission UX, ring timeout/fallback, and operator availability.

**Phase 2 — Photon SIP forwarding (staging only, explicit approval)**
- Confirm Photon plan/voice eligibility for the Photon number (dedicated line/SMS/WhatsApp; shared iMessage not eligible). Do not reuse the Twilio number for Photon identity.
- In an approved staging/maintenance window, create a Twilio SIP Domain with TLS + SIP credentials and assign its voice webhook to `https://{PUBLIC_HOST}/telephony/operator-voice`; configure the Photon Voice profile inbound destination to the Twilio SIP URI (`sips:` with credentials), then test with isolated caller/call endpoints.
- Verify forwarding caller ID, AI/recording/transcription notices, consent, Twilio signature validation, duplicate/replay protection, and that existing Photon messaging/webhook behavior remains unchanged.
- Only then set `VOICE_FORWARDING_ENABLED=true`; rollback plan restores the previous Photon profile and removes the SIP route.

**Phase 3 — Real-time transcription and richer private AI copilot**
- Add an explicit caller-consent step before audio capture/transcription (notice + affirmative DTMF/verbal capture; jurisdiction-specific legal review). Ensure no audio/transcript is stored without recorded consent.
- Integrate Twilio Media Streams or Twilio real-time transcription with consent gating, retention limits and redaction; stream partial transcript lines to the operator WebSocket.
- Add provider-backed private AI analysis with strict operator-only prompts, no raw untrusted text as instructions, prompt-injection protections, confidence/uncertainty labels and audit of provider use. Keep deterministic fallback for offline/dev.
- Add audio/recording evidence handling with the existing vault hash/chain-of-custody rules; do not expose transcripts or notes to callers.

**Phase 4 — Production hardening and operations**
- Move WebSocket connection registry/broadcast and token revocation/rate limits to a shared store (Redis/DB) for multi-worker deployments; keep existing in-memory fallback for single-worker.
- Harden browser console serving (CSP, no third-party CDN, SRI if bundled, HTTPS-only, microphone permissions), accessibility/mobile checks and visual/browser QA.
- Add alerting/retention for voice-console audit events, operator shift/assignment model, and incident review; update Cloudflare Access policy/WS route handling without weakening the existing auth gate.
- Keep human operator in control: never enable autonomous voice impersonation or unapproved outbound calls; all live flags default false and require explicit staging sign-off.

### 19.6 Remaining blockers and safety notes

1. **Live browser audio is not implemented/enabled in this commit.** The synthetic prototype exercises dashboard controls/state, briefing, transcript and analysis APIs with mocked/synthetic data. Real Twilio Voice JS SDK media, microphone permissions, Twilio call status callbacks and live agent state are Phase 1; no live audio was tested.
2. **Photon forwarding is not configured/enabled.** Required work remains: Photon plan/eligibility check, Twilio SIP Domain + TLS credentials, Photon Voice profile inbound destination, and isolated staging call tests. No Photon/Twilio/Cloudflare settings were changed. The existing Photon messaging integration and Twilio webhook security were preserved and tested.
3. **Real caller consent/legal review is still required.** The synthetic consent endpoint records operator-supplied consent fields and the TwiML notice says transcription requires consent, but real calls need legally reviewed AI disclosure, recording/transcription notice and affirmative consent capture before audio/transcript handling. Do not record or transcribe without it.
4. **Secrets/configuration:** production must set Twilio server-side credentials and, only for Phase 1 live audio, Twilio API Key/Secret + TwiML App SID on the protected server (R510). Do not put `TWILIO_AUTH_TOKEN` or API key secrets in browser code or the repo. The dashboard token stays in memory and has a 300s default TTL; production still needs API key/Cloudflare Access sign-in.
5. **UI visual check not performed.** Dashboard HTML/JS tests and Node syntax check pass; the new Operator Voice Console panel was not inspected in a live browser in this environment. Real browser audio and mobile layout need manual staging QA in Phase 1.
6. **Single-process WebSocket registry:** `_WS_CONNECTIONS` is in-memory per process; production is reported single-worker. Multi-worker requires shared pub/sub/state (Phase 4).
7. **Post-call summary and private analysis are deterministic synthetic implementations.** Provider-backed summarization/AI analysis with prompt-injection protections and provenance is Phase 3; current outputs are explicitly marked private/operator and heuristic.
8. **No production/live verification:** no production database, R510, Twilio/Photon account, Cloudflare policy or live call/message was accessed or changed. All tests used synthetic credentials/data and mocked/local requests. Inbound Twilio SMS/MMS remains unimplemented from section 18.

### 19.7 Tests and commit

- New test file: `src/tests/test_rc3_1_voice_console.py` (10 tests) covers:
  - short-lived scoped token mint, claim/TTL/project binding, no Twilio auth token/secret in responses;
  - expired/tampered/read-only/wrong-project token rejection;
  - live VoiceGrant token gated off by default, correctly minted with synthetic config when explicitly enabled, and failing closed when config is incomplete;
  - project-scoped caller resolution, cross-channel text history, persistent memory, risk classification, cases, evidence and known inconsistencies in the briefing, with project B isolation;
  - answer/mute/unmute/end/decline state transitions, assigned-operator authorization, consent-gated transcript, private analysis, post-call summary, memory facts/`ContactMemory` update and transcript evidence;
  - WebSocket token rejection before accept, connected/ping/pong and live incoming-call notification;
  - `/telephony/operator-voice` Twilio signature rejection, default-off disabled response and gated `<Dial><Client>` only with explicit live config; console-disabled fail-closed behavior.
- Focused regression run (new console + previous Twilio security + auth + settings + API + dashboard + conversation + Photon memory): **102 passed**.
- Full suite (`src/tests`): **284 passed, 2 skipped**, exit 0 (previous supplement was 274 passed, 2 skipped; 10 new console tests; 2 pre-existing skips).
- Commit for this supplement: `599293af918f2e415f96b86ba109e78a5a3fc291` (`Add human-in-the-loop voice console synthetic prototype`).
- This handoff update is committed immediately after on the same branch. Verify final HEAD with `git log -1 --format=%H`. No push, merge, deployment, forwarding enablement or live call was performed.

## 20. Multichannel expansion and WhatsApp feasibility (architecture task)

Status: **design only**. No runtime code, accounts, phone numbers, webhooks, Cloudflare rules or production credentials were created or changed. RC3.1 runtime remains on the voice-console baseline (`5da01fa`). Full design, comparisons, interface definitions, schema proposal, testing plan, risks and sources are in `docs/CHANNEL-ARCHITECTURE-WHATSAPP.md`.

### 20.1 Recommendation

- Use an **inbound-first, official-provider** design. Prioritize unsolicited incoming message analysis, evidence preservation and authorized human operator replies. Do not initiate unsolicited outreach. Do not automate personal WhatsApp accounts or bypass platform controls.
- **Separate WhatsApp assist mode from the legacy honeypot mode.** Existing persona replies, fake identities, proactive bait and tracked-link tricks must not be enabled on WhatsApp. They conflict with provider terms and are unnecessary for inbound analysis. Default new WhatsApp threads to `assist` (analysis + operator drafts only); an authorized operator must explicitly take over and send.
- Build the provider-neutral adapter layer first, then add providers. Keep the existing `/webhooks/photon` flow and RC3.1 dashboard working behind current behavior and disabled-by-default new flags.
- **Preferred production WhatsApp adapter: Meta WhatsApp Business Cloud API (direct), subject to legal/provider sign-off.** It supports open inbound messages, media download, delivery/read receipts, typing indicators and direct Meta billing. It requires the most onboarding work.
- **Managed fallback: Twilio WhatsApp.** Choose it if PackieAI wants one vendor/existing Twilio support or Twilio confirms the use case. It adds USD 0.005 per message inbound or outbound on top of Meta fees, and its acceptable-use rules explicitly restrict simulated scams/phishing while not clearly listing anti-scam analysis as an approved use case.
- **Photon WhatsApp Business is a narrow text-only pilot option, not the target production adapter.** It is an official Meta Business Technology Provider route and adds no Photon charge for WhatsApp Business messages (Meta bills PackieAI directly), but it can only send text replies, has no templates and no typing indicator, and replies must stay inside the 24-hour customer service window. Do not use Photon's personal-WhatsApp shared lines for open stranger traffic; those are opt-in/linked lines for known assigned contacts.
- **Block all proactive business-initiated WhatsApp messaging in v1.** No template campaigns or "start conversation" UI. A user message opens the 24-hour customer service window; it is not opt-in for later proactive messages.

### 20.2 WhatsApp feasibility comparison (verified 2026-12-27)

| Topic | Photon WhatsApp | Meta Cloud API (direct) | Twilio WhatsApp |
|---|---|---|---|
| Registration | Connect Photon SMS number + Meta signup, OTP, display-name review, 2FA PIN; number tied to Photon | Meta Business portfolio/app, WABA/Messaging account, add/verify number, register through API, display name; business verification for scaling | Console WhatsApp Self Sign-up (Continue with Facebook, link WABA, Meta business verification), OTP, display name; extra senders via API; sandbox for joined users only |
| Unsolicited inbound | WhatsApp Business: yes, users can message a connected number. Personal: assigned/opted-in only | Yes in production; any user can message the business number | Yes for a production sender; sandbox only joined users (strict trial limits) |
| Replies / window | Text only, inside the 24-hour window; cannot start a conversation or send templates | Free-form inside 24h window; outside only approved templates | Free-form inside 24h window; outside only approved Content Templates |
| Media | WA Business: receives media/voice, **cannot send attachments/voice** | Images/video/audio/documents/stickers, within type/size limits | Media supported; documents lack filename/caption |
| Receipts | `message.delivered` / `message.failed`; personal has read receipts | sent/delivered/read/failed status webhooks | StatusCallback: queued/failed/sent/delivered/read |
| Typing | WA Business: no; personal: yes | Yes | Yes, Public Beta |
| Identity | `sentBy.id` is stable; `handle` can be opaque LID | BSUID (`user_id`, `from_user_id`, `username`); phone/`wa_id` can be omitted for username users | WhatsApp number/profile fields; BSUID pass-through not confirmed in sources checked |
| Webhook auth | Standard Webhooks: HMAC-SHA256 over `id.timestamp.rawBody`; 5-minute replay window; dedupe `webhook-id` | GET verify challenge; POST `X-Hub-Signature-256` HMAC-SHA256 over raw payload with app secret | `X-Twilio-Signature` with Account Auth Token (legacy HMAC-SHA1) or recommended dedicated shared key HMAC-SHA256/SHA1 over URL + form params |
| Cost | WA Business adds no Photon usage charge; Meta bills direct in Billing Hub. Photon personal/plan pricing separate | Per delivered outbound message by category/market; inbound user messages free. Since July 1, 2025 per-message. From Oct 1, 2026 service messages charged after 1,000 free/month per business phone number; verify current rate card | USD 0.005 per message inbound or outbound plus Meta fees passed through; prices shown as of Sept 2026 |
| Limits | WA Business subject to Meta limits; Photon plan limits lines | Portfolio-level: new 250 unique users/24h outside window -> 2,000 via scaling path -> 10,000/100,000/unlimited automatically; throughput starts at 80 msg/s per number | Meta portfolio limits; display-name rejection can cap at 250 business-initiated messages/24h |
| Fit | Low-cost text pilot only; not full media delivery/typing/templates | Best target adapter; full inbound/media/receipt/typing support, direct billing, BSUID-aware design | Good managed alternative with existing Twilio security helpers; higher cost and AUP risk |

Cost examples are illustrative, not quotes. Confirm per-market Meta rates and free allowances before budgeting.

### 20.3 Terms, acceptable use and feasibility

- **Meta/WhatsApp:** contact people only with their phone/username and opt-in for later messages. A user who messages first does not opt them in for future proactive messages. Deceptive, misleading, spam or surprising messages are prohibited. Policy categories include `SCAM` and `MISLEADING`, with escalating blocks/offboarding. WhatsApp Business Terms §4.1 restricts using WhatsApp Business Platform Data to track, build or augment profiles on individual users beyond message threads and restricts redistribution; this limits cross-case profiling and tracked-link baiting. Confirm PackieAI's evidence/case use with counsel and Meta before production.
- **Twilio:** Messaging Policy (April 13, 2026) covers WhatsApp and prohibits messages used for security testing, including simulated phishing and social-engineering-like activities, plus unsolicited bulk messaging. Twilio's WhatsApp allowed-use list does not clearly include anti-scam investigation/scam-baiting. Obtain written use-case confirmation before enabling Twilio WhatsApp.
- **Photon:** Terms prohibit spam, unsolicited messaging, illegal/fraudulent/deceptive content, impersonation, fake/deceptive digital interactions and evading safeguards. OTP filtering/third-party verification restrictions apply to personal WhatsApp lines.
- **Bottom line:** no provider names "honeypot" or "scam-baiting" verbatim in the sources checked, but all three treat unsolicited proactive outreach as prohibited, and Twilio's simulated-scam clause is the clearest blocker for proactive baiting. A defensible PackieAI WhatsApp design is **inbound analysis plus factual, clearly disclosed human operator replies inside the 24-hour window**, with no persona impersonation, no proactive outreach, no personal-account automation and legal/provider sign-off as a release gate.
- **Security/privacy:** verify raw-body signatures before parsing; fail closed without secrets in production; cap payload size/depth; dedupe retries; restrict raw payload/media access; scan media; never inline-render active content; log audit metadata without bodies/secrets; define retention, deletion and legal-hold rules.

### 20.4 Unified channel architecture

```text
Provider webhook -> provider-specific thin route (raw body, fast ACK)
  -> adapter.verify_webhook()
  -> resolve ChannelAccount (one provider sender -> one project)
  -> adapter.parse_webhook() -> normalized inbound messages/status events
  -> durable ChannelWebhookEvent (dedupe provider + account + event_id)
  -> background worker -> media fetch/quarantine/evidence
  -> ChannelIdentity -> project-scoped Contact + Conversation/ConversationMessage store
  -> classification, persistent memory, case association, evidence vault, audit
  -> operator notification -> takeover -> OutboundPolicyGuard -> adapter.send_* -> receipts
```

Provider adapter interface (design in doc section 5.2): `verify_webhook`, `parse_webhook`, `download_media`, `send_text`, `send_media`, `send_typing`, optional blocked `send_template`, plus a `capabilities` declaration. Shared code never puts provider-specific logic in routes or dashboard code.

Required shared contracts:

- **Inbound messages:** normalize text, media, location, interactive/unsupported events with provider message ID, provider timestamp and raw payload reference; unknown event types are recorded and ignored, not retried forever.
- **Outgoing messages:** all sends go through one guard: active account/project, operator takeover, no opt-out/block, free-form only inside the 24-hour window, template block in v1, rate limits and idempotency. AI drafts never auto-send.
- **Media:** authenticated download, size/type limits, magic-byte validation, malware scan, quarantine, SHA-256 content-address in the evidence vault, safe non-inline download, retention/deletion. Never fetch attacker links outside an isolated sandbox.
- **Delivery receipts and typing:** normalized state history with out-of-order protection; typing is capability-gated and non-fatal when unsupported.
- **Provider contact identifiers:** new `ChannelIdentity` aliases keyed by project + provider + account + external user ID. Meta: key on BSUID and keep phone optional; Photon: use `sentBy.id`, not `handle` alone; Twilio: use WhatsApp number/profile and store future BSUID when exposed. Link contacts only inside one project; never auto-merge across projects.
- **Webhook authentication:** Meta `X-Hub-Signature-256` + verify challenge; Twilio existing signature utility + form params; Photon Standard Webhooks. Reject unsigned production requests and enforce replay windows.
- **Dedupe:** new account-aware unique keys for webhook events and messages; existing `ProcessedMessage(channel, project_id, external_id)` and `WebhookEvent.event_id` are not sufficient for multiple accounts/providers. Lock conversations across workers, not only in-process.
- **Human operator takeover:** explicit control state (`assist` default for WhatsApp, `operator`, `paused`; legacy `honeypot`/`trusted` unchanged for existing channels). Takeover atomically assigns operator, cancels queued AI replies, increments a control version and audits. Only the assigned operator or supervisor can release. Reuse short-lived project-bound scoped tokens (`inbox:read`, `inbox:control`, `inbox:send`).
- **Shared infrastructure:** reuse project-scoped `Contact`, `ContactMemory`, `MemoryFact`, `Conversation`/`ConversationMessage`, classification snapshots, `Case`/`CaseNote`, `EvidenceItem`, `SecurityEvent` and existing retention policy. Add provider/account fields and additive tables (`ChannelAccount`, `ChannelIdentity`, `ChannelWebhookEvent`, `ChannelOutbound`, `ChannelDelivery`) and an explicit additive migration/backfill script; `create_all` alone is not enough for new columns on existing databases. No runtime schema changes made in this task.
- **Rate limits/policy guard:** per account, conversation, operator and project token buckets; enforce provider throughput and back off on 429/5xx; no blind retry of ambiguous sends. Messaging limits constrain business-initiated outreach; v1 blocks that anyway.
- **Retention/deletion:** keep message/fact policy; add media and raw webhook retention, legal hold, contact/project deletion across messages, facts, aliases, cached media and raw events, with audit records.

### 20.5 Unified inbox dashboard design

Extend the existing three-panel inbox (`src/static/index.html`) without adding a nav tab or breaking the exact tab tests:

- **Channel/provider indicators:** show both channel and provider/account (for example `WhatsApp · Cloud API`, `WhatsApp · Twilio`, `iMessage · Photon`), with sender business number/label; never collapse all WhatsApp into one badge. Capability/health badges come from `/api/channels`.
- **Filtering:** search; provider/channel, project, classification/risk, assignment, unread, active/closed, case-linked, media-only, CSW open/closed and quick views (`Needs attention`, `My conversations`, `Unassigned`, `All`).
- **Thread:** contact / PackieAI assist / operator / system sender labels, provider timestamps, delivery-state ticks/errors, reply references, safe attachment cards with evidence download, private analysis kept out of outgoing bubbles, AI drafts clearly marked.
- **Contact/case context:** project-scoped contact profile, persistent memory, inconsistencies, classification history, associated case and evidence, same-project cross-channel links, provider aliases masked by default, opt-out/block status.
- **Operator controls:** Take over/Release, Assign to me, Close/Reopen, classification review, link/create case and evidence, note, export bundle. Composer is disabled in `assist` with "Take over to reply"; in `operator` state supports text/media with confirmation and idempotency. Show CSW countdown and block when closed. No new-conversation/proactive-outreach or template UI in v1. Add visible note: "PackieAI never starts unsolicited WhatsApp chats."
- **Proposed API:** `GET /api/channels`, cursor-paginated `GET /api/inbox/conversations`, detail `GET /api/inbox/conversations/{id}`, `POST .../takeover`, `.../release`, `.../messages` (idempotency key), `.../typing`, `.../read`, live updates via `/api/inbox/ws` with polling fallback, and safe `/api/media/{evidence_uid}`. Keep existing `/api/conversations` endpoints backward compatible during migration.

### 20.6 Migration and compatibility

- Keep `/webhooks/photon`, its signature verification and current `agent.py` flow active behind current settings. New adapters go under `src/channels/` with feature flags off by default (`CHANNEL_ADAPTERS_ENABLED=false`, `WHATSAPP_PROVIDER=disabled`); no provider tokens in repo or browser.
- Do not convert existing Photon conversations to Meta/Twilio threads. New provider accounts start new provider-scoped conversations/identities; optional cross-channel link suggestions stay within one project.
- Extract shared memory/case/evidence/classification calls instead of duplicating them; existing Photon regression tests must keep passing.
- Current gaps found during review: single hardcoded Photon webhook flow, no provider-account table, dedupe key lacks account ID, channel says only `whatsapp`, dashboard is read-only and says delivery status is not tracked, no CSW/template/rate-limit guard, media mostly provider-referenced, and no first-class media/raw-payload retention policy.

### 20.7 Proposed release milestones

| Milestone | Scope | Exit criteria |
|---|---|---|
| **M0 - Approval and provider choice** (about 1 week, no production code) | Legal/product review of inbound-assist scope, AI disclosure, retention, evidence use and provider terms; confirm provider (default Meta Cloud API), test number, business portfolio/billing owner; get provider use-case confirmation where possible | Signed-off scope/retention/opt-out policy, named release owner, provider decision; no accounts/runtime changes without approval |
| **M1 - Adapter foundation + Meta test-number inbound** (2-3 sprints) | Adapter protocol/registry, normalized events, ingress service, additive schema/migration, Meta webhook verify/signature/parse/media/identity/dedupe/audit; flags off by default; Photon unchanged | Synthetic contract tests + existing full suite pass; Meta test-number inbound message is classified, stored, linked to project-scoped contact/case and preserved as evidence; replay/duplicate tests pass; no outbound |
| **M2 - Inbound assist + unified inbox MVP** (2 sprints) | Channel/provider badges/filters, thread/context, attachments, takeover/release, CSW state, private analysis/drafts; operator text send inside window with confirmation/idempotency/policy guard/delivery status; Meta business verification + production sender for one pilot project; no templates/outreach | Controlled real inbound -> analysis -> evidence -> takeover -> one operator reply in window; closed-window send blocked; cross-project isolation/audit proven; legal sign-off recorded |
| **M3 - Media, receipts, typing, retention** (1-2 sprints) | Operator media send within limits, richer receipt/failure UI, capability-gated typing, out-of-order receipts, malware quarantine workflow, retention settings/deletion/legal hold, export audit, inbox WebSocket + polling fallback, metrics | Media limit/quarantine tests, retention dry-run/run/deletion tests, dashboard browser/mobile/keyboard QA pass |
| **M4 - Optional second adapter / multi-account** (1-2 sprints) | Twilio WhatsApp adapter if selected (reuse Twilio signature utility, StatusCallback receipts, media, typing beta); Photon WA Business adapter only for a text-only pilot; multiple accounts per project; unified adapter contract suite | At least two adapters pass the same shared contract suite; one project runs iMessage/Photon + WhatsApp in one inbox with no cross-project leaks; existing Photon tests pass |
| **M5 - Hardening and phased rollout** (ongoing) | Shared Redis state for limits/locks/notifications, key rotation, alerting/runbooks, load/abuse/replay tests, access review, backup/restore, operator training; one account/project at a time with account kill switch | Rollout/rollback drill passes; kill switch disables account without deleting evidence; templates remain off, human takeover default, no unsolicited outreach or WhatsApp persona automation |

### 20.8 Risks and open decisions

- Provider terms and enforcement are the main risk: Meta's profile-building restriction/`SCAM` and `MISLEADING` policies, Twilio's simulated-scam prohibition and uncertain WhatsApp use-case approval, and Photon's deception/impersonation clauses. Default to inbound analysis + factual human replies; obtain legal/provider sign-off before production.
- Meta BSUID/username-only users: design identity keys now, keep phone optional.
- Onboarding delay: start adapter core and synthetic tests before account approval; do not block engineering on registration.
- Raw payload/media sensitivity: encrypt/access-control, minimize retention, scan/quarantine, restrict downloads, audit access. Separate evidence legal hold from raw webhook/media cache.
- Multi-worker dedupe/locks/WebSocket need shared state before horizontal scaling.
- Cost: Meta per-market fees (service/template changes effective Oct 2026) plus Twilio USD 0.005/message if Twilio is used; monitor outbound volume and keep free-form replies in-window.
- Open decisions: first provider, written use-case approval, permitted operator disclosure/identity, retention days, whether templates are ever allowed (recommend disabled), media scanning tool, test number/business portfolio owner.

### 20.9 Documentation and verification

- Full architecture/feasibility document: `docs/CHANNEL-ARCHITECTURE-WHATSAPP.md` (provider comparison, adapter protocol and typed objects, ingress/dedupe, identity, takeover, policy guard, schema proposal, dashboard/API design, testing plan, milestones, official source URLs).
- This task made documentation changes only; no Python/JS/runtime files, `.env`, provider settings, accounts or credentials were changed. Existing runtime tests were not re-run because no runtime code changed; the last full-suite result remains **284 passed, 2 skipped** at commit `5da01fa`. Documentation task is ready for review and local commit when requested.

---

## 21. RC3.1 cross-channel memory regression (production finding, December 27, 2026)

### 21.1 Finding

Production RC3 acceptance testing found a cross-channel memory failure:

- Photon WhatsApp Shared Line was activated on the same Photon number as iMessage.
- During an authorized iMessage test, the operator told PackieAI that their favorite color was purple. PackieAI recalled purple on iMessage.
- The same operator then asked on WhatsApp whether PackieAI remembered their favorite color. PackieAI replied: "I'm not sure—could you remind me what your favorite color is?"
- Cross-channel memory acceptance test: **FAIL**.

### 21.2 Root cause

**Primary cause: contact resolution keyed identity by channel.** `contact_memory.get_or_create_contact()` looked up contacts by `(normalized_phone, platform, project_id)`. The same verified phone number on `imessage` and `whatsapp` therefore produced two different `Contact` rows and two separate `ContactMemory` records. The WhatsApp turn loaded the new, empty WhatsApp contact, so retrieval had no history. The prompt was built as a first contact (`This is a new contact...`), and the model asked the operator to repeat the fact. The iMessage memory was still persisted and retrievable under the iMessage contact; this was not a database persistence failure.

**Secondary cause: deterministic fallback could pick a stored question as a fact.** Contact questions were stored as `contact_statement` facts. When the model returned no reply, `response_validator._recall_fact()` scored token overlap and could rank the earlier question "Do you remember what my favorite color is?" above the factual statement "My favorite color is purple." The fallback then produced "You told me what is your favorite color?" instead of the remembered color.

Project scoping was working as designed: records with missing or different `project_id` were already rejected. The defect was the channel part of the contact identity key, not project isolation or memory storage.

### 21.3 Fix and identity rules

- **Unified phone contact identity within one project.** `get_or_create_contact()` now treats a valid E.164-style phone handle (`+` followed by 6–15 digits) as one identity across linked messaging channels (iMessage, WhatsApp, SMS) inside the exact same `project_id`. `metadata_json["platforms"]` records every linked channel; `platform` remains the primary channel on the oldest contact.
- **Platform scoping kept for non-phone handles.** Email addresses, Telegram usernames and other non-phone handles still require the same `platform` as well as the same handle and project.
- **No weakening of project isolation.** Every match still requires `recorded_project(contact.metadata_json) == project`. Legacy unassigned contacts and conversations are still never adopted by a named project. Different projects for the same phone remain separate contacts with separate memory.
- **Existing duplicate rows are consolidated.** Production already created separate iMessage and WhatsApp contacts under the old model. On the next inbound event for that phone and project, duplicate rows are merged into the oldest contact: facts, summary segments, classifications, memory, conversations, case link and campaign attribution move to the canonical contact; facts are deduplicated and the long-term summary is rebuilt. No schema migration is needed. Deleting duplicate contact rows is automatic and project-scoped.
- **Cross-channel retrieval and history now work.** `contact_conversations()` includes conversations owned by the canonical contact on every linked channel, and legacy unowned conversations may link across channels only for a verified phone identity in the same project. `retrieve_context()`, `_contact_history()` and fact retrieval therefore see the iMessage messages and facts during a WhatsApp turn.
- **Fallback recall ignores stored questions.** `_recall_fact()` skips contact statements that end with `?`, so a factual statement such as "My favorite color is purple" is selected. The "What did I tell you?" fallback also skips questions.
- **API note updated.** `/api/memory` now describes shared verified-phone memory inside one project; `serialize_memory()` returns `platforms`.

### 21.4 Implementation changes

| File | Change |
| --- | --- |
| `src/memory/contact_memory.py` | Cross-channel phone identity in `get_or_create_contact()`, `contact_platforms()`, duplicate consolidation `_merge_cross_channel_contacts()`, cross-channel legacy conversation linking for phone identities, `platforms` in serialized memory. |
| `src/memory/response_validator.py` | `_recall_fact()` ignores stored contact questions when selecting a recall fact. |
| `src/api/memory_routes.py` | Updated memory-scope note text. |
| `src/tests/test_rc3_1_cross_channel_memory.py` | New synthetic regression tests: exact iMessage purple → WhatsApp recall scenario, deterministic fallback, project isolation, existing duplicate-channel consolidation, non-phone platform scoping. |
| `src/tests/test_photon_memory.py` | Updated the old assertion that treated the same phone on WhatsApp as isolated; it now verifies shared memory within one project while keeping project isolation. |

### 21.5 Regression results

- New regression test `test_whatsapp_recalls_favorite_color_learned_on_imessage`: **PASS**. It reproduces the exact scenario: iMessage "My favorite color is purple.", then WhatsApp "Do you remember what my favorite color is?". It asserts one contact for both channels, linked iMessage and WhatsApp conversations, `purple` in the retrieval prompt, and `purple` in the deterministic fallback reply when the model returns an empty response.
- Additional tests in the same file: project isolation (**PASS**), consolidation of pre-existing duplicate iMessage/WhatsApp contact rows (**PASS**), and platform scoping for non-phone handles (**PASS**).
- Final focused run (`test_rc3_1_cross_channel_memory.py` and `test_photon_memory.py`): **16 passed**. Earlier focused run also covered `test_rc2_hardening.py` and `test_memory.py`.
- Full suite: **288 passed, 2 skipped** (142.11s). Previous baseline at `5da01fa`: 284 passed, 2 skipped; four new tests were added.

### 21.6 Production and verification limits

- No production, Cloudflare, Photon, Twilio or other live settings were changed. No live message was sent. All verification used synthetic Photon webhook events and mocked LLM replies.
- The fix reaches production only on the next approved deployment. After deployment, the first inbound message from the operator's phone on WhatsApp triggers duplicate consolidation and returns the iMessage memory. A controlled re-test on iMessage then WhatsApp is still required to confirm live behavior.
- Working tree changes are local and uncommitted; prior audit/architecture docs from sections 20 and `PHOTON-MULTICHANNEL-AUDIT.md` remain uncommitted alongside this fix.
