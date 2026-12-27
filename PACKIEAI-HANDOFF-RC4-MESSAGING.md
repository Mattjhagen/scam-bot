# PackieAI RC4 Handoff - Messaging Reliability, Platform Integration and Inbox Human Intervention

Date: 2026-12-27
Branch: `development/packieai-rc4` (local only; not pushed, merged or deployed)
Base: `development/packieai-rc3.1` at `5da01fa`

## 1. Summary

RC4 work is divided into small local commits on `development/packieai-rc4`:

| Commit | Milestone |
|---|---|
| `b7d8917` | Baseline: commit pending RC3.1 cross-channel memory fix and multichannel audit docs |
| `7d397da` | Phase 1: Photon platform integration audit and hardening (errors, API version, channel capabilities) |
| `31ac2bc` | Phase 2: persistent transactional outbox with delivery tracking and manual controls |
| `a716523` | Phase 3: persistent conversation memory (verified facts, unverified claims, operator correction) |
| `629e3e0` | Inbox human intervention: persistent AI/Manual mode, manual composer, safe handoff, UI and tests |
| (this file) | RC4 handoff document |

All work is independent of Modal and live inference. Tests use synthetic contacts and mocked providers. No production system, live Photon account, Twilio number, Cloudflare setting or R510 was used or changed.

### Already in place before this Inbox task

- **Photon audit** (`PHOTON-PLATFORM-AUDIT-RC4.md`): API version `2026-07-01`, send `202` is accepted (not delivered), Standard Webhooks signature verification, project-scoped idempotency, WhatsApp Business text-only / 24h window, `OPERATION_OUTCOME_UNKNOWN` must not be retried blindly. Hardening added problem-JSON parsing (`PhotonError.code/title/detail/request_id/outcome_unknown/safe_retryable`), unsupported `apiVersion` ignore-and-store, attachment/typing channel capability gates.
- **Outbox** (`src/messaging/outbox.py`, `src/api/outbox_routes.py`, `outbox_messages` table): states `queued`, `pending_approval`, `submitted`, `accepted`, `delivered`, `failed`, `cancelled`, `unknown`; unique `(project_id, idempotency_key)`; atomic claim leases; safe retry only for `429`/rate-limited with backoff and same key; transport/5xx/unknown outcomes become `unknown` and are never retried automatically; status events update rows monotonically; startup recovery; authenticated diagnostics/approve/cancel/retry/dispatch API.
- **Memory** (`src/memory/*`): `unverified_claim` classification for payment promises/commitments, operator `verify` and `correct` endpoints (`POST /api/contacts/{id}/facts/{fact_id}/verify|correct`), `verified_fact` / `superseded_fact` types, verified facts preferred in recall and clearly marked in the prompt.

## 2. Inbox human intervention (commit `629e3e0`)

### 2.1 Persistent AI / Manual reply mode

- Stored per conversation in `Conversation.metadata_json`:
  - `reply_mode`: `"ai"` (default for all existing rows and when the key is missing) or `"manual"`
  - `reply_mode_changed_at`, `reply_mode_changed_by`
- **Inbound processing in Manual mode:** the webhook handler still records the inbound message, contact memory, classification, intel and evidence. It then returns before reply generation, so no typing indicator, no AI generation, no tracked photo and no outbound message occur.
- **Persistence across restarts:** mode is read from the database on every event and is returned by `GET /api/conversations` and `GET /api/conversations/{id}`. A fresh application lifespan loads the saved mode.
- **Conversation isolation:** mode is read and written for one `Conversation.id` only. Switching mode never changes another conversation.
- Switching back to AI never sends a reply by itself. The next inbound message gets the normal AI reply. The UI and API state this explicitly (`auto_reply_triggered: false`, handoff note).

### 2.2 Manual message composer

- Endpoint: `POST /api/inbox/conversations/{conversation_id}/messages` with `text`, optional `idempotency_key`, optional `project_id`, optional `actor`.
- Sends through the conversation's existing provider binding (`space_id` + `agent_id`) and channel using `PhotonClient.send_text`, via the persistent outbox.
- **Durable order:**
  1. Validate request and capability.
  2. Insert outbox row (`metadata.automated=false`, `source=operator_manual`, `operator`, `project_id`, `conversation_id`) and the outbound `ConversationMessage` in one transaction.
  3. Commit (both survive a crash/restart before any provider call).
  4. Dispatch once using one stable `Idempotency-Key` (`manual:{conversation_id}:{client_key}`).
- **Status shown (never overclaims):**
  - `queued`, `pending_approval`, `submitted` ("Submitted - not delivered yet"), `accepted` ("Accepted - awaiting delivery receipt"), `delivered`, `failed` ("Failed - not sent"), `cancelled`, `unknown` ("Unknown outcome - may or may not be delivered").
  - A provider `202`/accepted response becomes `submitted`, not `delivered`. Only a `message.delivered` event (or an explicit provider response with status `delivered`) marks delivery.
- **Conversation history:** each manual message is a `ConversationMessage` row with:
  - original `text` and `created_at` timestamp,
  - `meta.operator`, `meta.source="operator_manual"`,
  - `meta.outbox_id`, `meta.idempotency_key`,
  - `external_id` and `meta.provider_message_id` (set when the provider returns an id),
  - `meta.delivery_outcome` / `meta.outbox_state` (kept in sync by dispatch, status events, cancel and retry through `_sync_outbound_message`).
- **No automatic resend:** `failed` and `unknown` rows are never retried automatically (worker and `/api/outbox/dispatch` skip them; restart recovery does not resend them). Only a safe, explicit `429` rate-limit uses the outbox's existing bounded same-key retry. An operator can use the existing outbox retry endpoint (`POST /api/outbox/{id}/retry`) after review. Duplicate client `idempotency_key` returns the existing record without sending again.
- **Clear channel errors:**
  - Unsupported channel for manual sends (for example `email`): HTTP 422 with `Manual messages are not supported on the email channel.`
  - Attachments / non-text: HTTP 422 (`Manual attachments are not supported in the Inbox composer. Send a text message only.`).
  - Closed conversation: HTTP 409 (`Conversation is closed. Reopen it before sending a manual message.`).
  - Empty text: 422. Text longer than `INBOX_MANUAL_MAX_LENGTH` (default 4000): 422. Invalid idempotency key characters: 422.
  - WhatsApp Business: free-form text requires an inbound message inside the last `INBOX_WHATSAPP_WINDOW_SECONDS` (default 86400 seconds / 24 hours). Outside the window (or with no inbound message), HTTP 409 explains the 24-hour window and no provider call is made. No templates exist yet.

### 2.3 Safe handoff between modes

- `POST /api/inbox/conversations/{conversation_id}/mode` with `{"mode": "ai" | "manual"}`, optional `project_id`, optional `actor`.
- **Manual switch cancellation:** all automated rows (`automated=true`, or legacy non-manual rows) for that conversation/project in `queued` or `pending_approval` become `cancelled` with reason "conversation switched to Manual mode". Manual operator messages are never cancelled by a mode switch.
- **Already submitted:** `submitted` and `accepted` automated rows cannot be recalled. They are returned in `handoff.already_submitted` with `may_still_be_delivered: true` and a clear note: "They may still be delivered." `unknown` rows are returned in `handoff.unknown_outbox_ids` with the same warning. The API also sets `may_still_be_delivered` and the UI shows a warning banner.
- **Race protection:**
  - One per-conversation asyncio lock (`outbox.conversation_dispatch_lock`) is shared by outbox dispatch, mode switching and manual sends.
  - Mode switch holds the lock while it persists `reply_mode=manual` and cancels unsent rows. Dispatch holds the same lock around claim + mode check + provider call + state commit.
  - If dispatch holds the lock first, the switch waits; the dispatch finishes and the switch then reports the row as already submitted / may still be delivered. If the switch holds the lock first, the row is cancelled and dispatch cannot claim it.
  - Dispatch also re-checks Manual mode after claim and cancels without a provider call (`REPLY_MODE_MANUAL`, attempt count unchanged, `transitions[-1].actor="system"`). This covers an AI reply enqueued after the switch (for example, generation finished late).
  - The agent re-checks mode after any typing delay, before enqueue and before direct-send fallback. Pending automated photos are skipped in Manual mode or when the reply outbox row is cancelled.
  - An outbound AI history message is not created for a cancelled automated reply.
- **Context when switching back to AI:**
  - Chat history passed to the model includes manual operator messages and inbound messages. Outgoing messages carry explicit labels: `[Operator manual message - delivered]`, `[Operator manual message - submitted, not yet confirmed delivered]`, `[Operator manual message - delivery FAILED; the contact did not receive it]`, `[Operator manual message - delivery UNKNOWN; do not assume the contact saw it]`, `[Operator manual message - queued, not sent yet; do not assume the contact saw it]`.
  - Retrieval context (`recent_messages`, `relevant_history`, `last_exchange`) includes `source`, `operator` and `delivery_status` for outgoing messages. `build_memory_prompt` names the operator and adds delivery notes, plus an explicit instruction not to assume failed/cancelled/queued/unknown outgoing messages were received or read.
  - Failed/unknown/cancelled outgoing messages are excluded from `last_packieai_message` and `recent_outbound` so the AI does not treat them as things it already said.

### 2.4 Security

- All new endpoints use the existing dashboard auth (`_require_api_key`): valid API key or verified Cloudflare Access browser session (CSRF enforced for CF cookie mutations). Missing or wrong credentials return 403.
- Provider credentials stay server-side. API responses contain only conversation/outbox/history fields, never API keys or webhook secrets (tested).
- Audit events via `SecurityEvent` (`log_event`):
  - `conversation_mode_changed`: actor, conversation id, from/to mode, cancelled/submitted/unknown counts, project. No message body.
  - `manual_message_sent`: actor, conversation id, channel, outbox id, state, attempts, project. No message text.
  - Outbox cancel/approve/retry audit events continue to work.
- Cross-conversation and cross-project controls:
  - Every query and update is keyed by the target `conversation_id`; outbox cancellation filters by the conversation's recorded project and never touches another project's rows.
  - Optional `project_id` in mode/send payloads must match the conversation's recorded project; mismatch returns 403. A wrong project cannot alter mode, cancel outbox rows, send, or read/update another conversation.
  - Conversation list/detail responses include `reply_mode` and `inbox_control` capability data.
- Provider restrictions: channel allow-list, text-only content, text length/empty/NUL checks, closed-conversation check, WhatsApp Business 24h window, and existing outbox idempotency/project scoping.

### 2.5 Dashboard UI (`src/static/index.html`)

- Inbox thread header shows a clear badge: `AI mode - automatic replies on` or `Manual mode - AI replies paused`, plus `AI mode` / `Manual mode` buttons. The conversation list shows a `manual` badge.
- Handoff notice banner lists cancelled count and any "may still be delivered" warnings.
- Manual composer with text area, Send button, inline error line and last manual send status/explanation. The send button disables only while a request is in flight. A pending client idempotency key is reused after an error to prevent duplicates.
- Message bubbles show `Operator · <name>` for manual messages, delivery status badges (`Delivered`, `Submitted - not delivered yet`, `Failed - not sent`, `Unknown outcome - may or may not be delivered`, etc.) and provider message id.
- The existing "Full view" modal also shows reply-mode badge/buttons, the composer and status-labelled bubbles.
- Context panel shows `Reply mode`.
- No native `confirm()` calls were added. Existing nav/tab IDs and layout tests still pass.
- Layout verified in the running dev server with Playwright (synthetic database, mocked/unconfigured provider):
  - Desktop 1440x1000: three columns (list 310px, thread 515px, context 300px), no horizontal overflow (`scrollWidth 1431 <= 1440`), composer and statuses visible.
  - Mobile 390x844: single-column layout, no horizontal overflow (`scrollWidth 381 <= 390`), composer textarea and Send button full-width and visible, bubbles do not overflow.
  - Full view modal: mode badge, composer, send button, 7 status badges and operator labels present.
  - Empty send showed inline "Message text is required.".
  - A real send through the dev UI with unconfigured Photon showed `Failed - not sent` and the explanation "Not sent: the Photon client is not configured." — it was not labelled delivered. Mode switching through the UI showed the AI-mode banner and persisted the mode (manual mode restored afterwards).
  - Screenshots are outside the repo: `inbox-desktop-composer.png`, `inbox-mobile.png`, `inbox-modal.png`.
  - Not tested in a real browser against a live Photon provider or with real operator credentials.

### 2.6 API summary (new)

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/api/inbox/conversations/{id}/control` | API key / CF Access | Mode, project, capability (channel, WhatsApp window) |
| `POST` | `/api/inbox/conversations/{id}/mode` | API key / CF Access | Switch AI/Manual, cancel unsent AI replies, report submitted/unknown |
| `POST` | `/api/inbox/conversations/{id}/messages` | API key / CF Access | Send manual text via outbox with history and status |

Existing `GET /api/conversations` and `GET /api/conversations/{id}` now include `reply_mode`, `reply_mode_changed_at/by`, `inbox_control`, and per-message `operator`, `source`, `delivery_status`, `delivery_label`, `provider_message_id`.

## 3. Changed files in the Inbox commit (`629e3e0`)

- `src/messaging/inbox_control.py` (new): mode helpers, capability/window validation, cancellation, `switch_reply_mode`, `send_manual_message`, handoff/result shapes.
- `src/api/inbox_routes.py` (new): authenticated control API.
- `src/messaging/outbox.py`: shared conversation dispatch lock, automated-row detection, mode race guard with cancellation, history message delivery sync (`_sync_outbound_message` sets `external_id` and meta), sync on dispatch/status/controls.
- `src/messaging/agent.py`: manual-mode skip before generation and after delay, fallback/direct-send mode guard, automated outbox metadata, cancelled-reply history exclusion, outbound/outbox linking, automated photo guard, delivery-aware history labels.
- `src/api/admin_routes.py`: reply mode in summaries, per-message delivery fields, `inbox_control` capability block.
- `src/memory/retrieval.py`: delivery status/source/operator in context items, prompt delivery notes, manual/delivery section, instruction not to assume failed/unknown messages were seen; excludes failed/unknown/cancelled outbound from last AI message lists.
- `src/memory/contact_memory.py`: removed bare "i paid" from claim patterns so factual past-payment statements (for example "I paid with a gift card...") stay `contact_statement` (fixes existing voice-console regression); payment promises and "I sent the / I have sent / I already paid / I transferred" remain `unverified_claim`.
- `src/config.py`, `.env.example`: `INBOX_WHATSAPP_WINDOW_SECONDS` (86400), `INBOX_MANUAL_MAX_LENGTH` (4000).
- `src/main.py`: include inbox router.
- `src/static/index.html`: mode badge/buttons, handoff notice, composer, status-labelled bubbles, operator/provider display, modal controls, responsive CSS.
- `src/tests/test_rc4_inbox_control.py` (new): 17 tests (see below).

## 4. Tests and results

- New file `src/tests/test_rc4_inbox_control.py`: **17 passed**
  - mode persistence across TestClient restart; inbound recorded in Manual with no generation/send; manual mode persists after inbound
  - switching one conversation does not affect another; switching back to AI sends nothing until next inbound
  - switch to Manual cancels queued and pending-approval AI replies, reports already-submitted rows as may still be delivered, leaves submitted rows untouched, due dispatch sends nothing
  - AI reply enqueued after Manual switch is cancelled without a provider call (`attempt_count == 0`)
  - concurrent dispatch + Manual switch is ordered by the control lock (in-flight finishes first, reported submitted/may still arrive; later AI dispatch cancelled)
  - concurrent mode changes are serialized (no lost update, two audit events)
  - manual send history records operator, timestamp, text, provider id, submitted (not delivered) status; delivered event upgrades both outbox and history; duplicate idempotency key does not resend
  - provider rejection → `failed` with explanation; transport error → `unknown`; neither is auto-retried by due dispatch or restart
  - queued manual outbox row recovers after restart and syncs history once, no duplicate
  - WhatsApp Business closed/no-inbound and 25h-old inbound → 409 with 24h message; fresh inbound allows send; attachment refused 422
  - unsupported channel 422, closed conversation 409, empty/too-long/bad key 422 with no new outbox row
  - AI context after switching back includes delivered/failed/unknown manual messages and inbound with clear labels; retrieval prompt distinguishes delivery states
  - auth required (no key and wrong key → 403), 404 for unknown conversation
  - cross-project mismatch rejected 403; switching project A does not cancel project B queued row; manual send stays in its own conversation/project
  - no credentials/Authorization headers in responses
  - static UI contains mode controls, composer, handoff notice, status labels and no native `confirm()` in new send code
- Focused regression run (new Inbox + outbox + memory + honeypot + rc2 hardening): **58 passed** at the time of the Inbox implementation; after the final claim-pattern tweak, Inbox + memory + voice-console test: **21 passed**.
- `src/tests/test_dashboard_ui.py`: **13 passed** (nav/tab IDs, unique HTML IDs, JS syntax, inbox workspace).
- Full suite after all changes: `../scam-bot/.venv/bin/python -m pytest src/tests -q --tb=short --disable-warnings` → **325 passed, 2 skipped in 169.59s**.
- `git diff --check`: clean.
- No live provider calls, no Modal, no production access.

## 5. Database migration

**No schema migration is required.**

- Reply mode, timestamps and operator are stored in existing JSON columns: `conversations.metadata_json` and `conversation_messages.meta`.
- Outbox rows use the existing `outbox_messages` table created in commit `31ac2bc` (SQLAlchemy `init_db()` creates it on startup for SQLite/dev; existing deployments that already pulled `31ac2bc` already have it). No new columns were added for the Inbox work.
- `metadata.outbound_message_id` on outbox rows links to the history message; missing keys are handled safely.
- Existing conversations without `reply_mode` behave as AI mode. No data backfill is needed.
- If a deployment has not yet run `init_db()`/applied the outbox table from Phase 2, it must do so before deploying this branch.

## 6. Security findings and notes

- New endpoints correctly require existing dashboard authentication and authorization; API-key requests remain CSRF-exempt as before, Cloudflare Access cookie mutations require CSRF.
- Audit events do not include message text or provider secrets.
- `actor` in requests is a display/audit label only; real identity comes from the API key or Cloudflare Access session. For per-operator accountability, map the authenticated Cloudflare identity to `actor` in a future change instead of trusting the optional body field.
- Dashboard auth is global (single operator role); `project_id` mismatch checks protect against cross-project requests that specify a project, but the dashboard API itself is not partitioned per project. Conversation id and project filters prevent cross-conversation/cross-project changes in the new code.
- The race-control lock is an in-process `asyncio.Lock` per event loop (matching the existing agent lock design). In a single-process deployment (current uvicorn setup) it fully orders dispatch, mode switch and manual sends. With multiple worker processes, a mode switch in one process cannot wait for an in-flight dispatch in another; queued rows are still cancelled atomically in the database, but a provider call already in flight in another process could complete after the switch returns. A database/advisory lock or shared lease would be needed before running multiple workers.
- WhatsApp Business free-form window is enforced from the locally stored last inbound message timestamp. Provider template messages outside the window are not implemented (by design/restriction).
- Outbox `submitted` without receipt becomes `unknown` after `OUTBOX_STALE_SUBMITTED_SECONDS` (default 1 hour) during recovery; this is never auto-retried.

## 7. Known limitations

- Manual composer is text-only; attachments are refused with a clear error.
- Manual messages feature: no inline retry button in the composer; operators use the existing outbox API/dashboard for an explicit retry of failed/unknown rows. Retry reuses the same idempotency key.
- Accepted vs delivered depends on Photon sending `message.delivered` events; the UI never treats `submitted` as delivered.
- The pending native-photo path still checks Manual mode immediately before sending, but is not represented as an outbox row, so a switch during that instant reports only outbox rows. Pending photos are skipped when Manual mode is already active.
- Mode change notices in the UI are per browser session (in-memory `PACKIE.inbox.notices`); the persistent mode and audit events are on the server.
- Legacy "Full view" modal uses its own composer and mode buttons; both surfaces are covered, but the Inbox thread is the primary workspace.
- Original RC4 items not part of this Inbox pass remain open: expanded scam classification labels/categories, broader dashboard delivery diagnostics/provider-health cards, and a consolidated final RC4 security audit report. The Phase 1 audit report and outbox API/diagnostics exist; the Inbox UI now exposes delivery status for conversation messages.

## 8. Next steps

1. Add an explicit, confirmed operator retry action in the composer for failed/unknown manual messages (same idempotency key, never automatic).
2. Map Cloudflare Access identity (or per-operator keys) into the audit `actor` instead of the optional body field; add per-project authorization if the dashboard becomes multi-tenant.
3. If running multiple uvicorn workers, replace the in-process dispatch lock with a database-level conversation lock so the Manual-mode race guarantee holds across processes.
4. Add WhatsApp Business template support for messages outside the 24-hour window (requires approved templates).
5. Continue remaining RC4 phases: classification category expansion/disclaimer fields, outbox/provider-health dashboard cards, and consolidated security audit.
6. Before any deployment: confirm `OUTBOX_ENABLED`, `OUTBOX_WORKER_ENABLED`, `INBOX_*` env values in the target environment, confirm outbox table migration from `31ac2bc`, and run the full test suite in CI. No push, merge, deploy or production change was done here.
