# PackieAI RC4 Handoff - Conversation Continuity, Memory, Style and Scheduling

Date: 2026-12-28
Branch: `development/packieai-rc4` (local only; not pushed, deployed or merged)
Base: existing uncommitted RC4 work, including `PACKIEAI-HANDOFF-RC4-AI-PROVIDER-MANAGER.md`

> Later mobile PWA and private push work adds three more tables
> (`push_subscriptions`, `notification_settings`, `operator_alerts`). The actual
> `Base.metadata` table count is now **51** (48 before that work; this handoff's 47 count
> omitted the existing legacy `notifications` table). See
> `PACKIEAI-HANDOFF-RC4-MOBILE-PWA-PUSH.md`.

## 1. Summary

This work extends the existing RC4 memory, provider manager, outbox, Manual mode and Inbox
code. It does not create a second outbox, a second generation pipeline or a second mode
system.

- **Durable conversation memory** is stored per conversation and project with source
  message, timestamp, confidence, attribution and status. Claims and inferred notes are
  labelled. Operators can inspect, confirm, correct and remove facts.
- **Conversation quality** uses the latest message, recent history, older relevant facts
  from the existing date-aware retrieval and new conversation-scoped facts. The prompt
  tells the model to answer the latest message first, address important questions, avoid
  inert repetition and never invent a memory when retrieval finds nothing.
- **Conversational style** is a small fixed set: `balanced` (default), `outgoing` and
  `reserved`. It is selected per conversation, persists across restarts and changes tone
  and length only. The prompt says never to impersonate a real person. Synthetic tests use
  fictional adult profiles and mocked providers.
- **Reply pacing and scheduled follow-ups** use persistent settings and a persistent
  action table, then the existing transactional outbox for delivery. A follow-up stores
  its reason, due time, source conversation version, source inbound message and status.
  It is rechecked before send. New inbound messages, Manual mode, closed conversations and
  expired WhatsApp Business windows cancel or expire stale follow-ups. Restarts and repeat
  workers do not duplicate sends.
- **Dashboard** adds continuity controls in the Inbox context panel: memory inspection and
  correction/removal, style, pacing/availability, next scheduled action, cancel, schedule,
  disable follow-ups, AI draft status and scheduled/submitted/delivered/failure states.

No live provider, Photon, WhatsApp or production call was made. No real messages were sent.

## 2. Files changed

New files:

- `src/memory/conversation_memory.py` - conversation/project-scoped fact store, deterministic
  extraction, claims/inferred labels, superseding, retrieval, prompt block, correction,
  deletion and audit.
- `src/messaging/conversation_style.py` - stable style set, per-conversation persistence,
  style prompts and the fixed safety/truthfulness rule.
- `src/messaging/scheduler.py` - pacing, availability/time zone calculation, persistent
  scheduled actions, due processing, rechecks, cancellation, outbox handoff and worker.
- `src/tests/test_rc4_conversation_continuity.py` - new synthetic tests.
- `PACKIEAI-HANDOFF-RC4-CONVERSATION-CONTINUITY.md` - this handoff.

Modified files:

- `src/core/models.py` - two new tables: `conversation_memory_facts` and
  `conversation_scheduled_actions`. No existing table or column changed.
- `src/config.py` - long-break, availability and follow-up settings.
- `src/memory/retrieval.py` - scoped conversation retrieval, scoped summary, new conversation
  facts, actually scheduled follow-ups and stronger latest-message/quality instructions.
- `src/memory/response_validator.py` - grounding and safe recall include the new scoped facts
  and scheduled follow-ups.
- `src/messaging/agent.py` - records inbound/outbound conversation facts, cancels pending
  follow-ups on new inbound, applies per-conversation style to Modal and legacy prompts,
  uses configurable pacing, and uses scoped history.
- `src/messaging/inbox_control.py` - Manual switch cancels pending scheduled actions with
  reason `manual_mode`; manual operator messages are stored in conversation memory with
  their real delivery state.
- `src/messaging/outbox.py` - syncs scheduled-action status and memory delivery state from
  outbox changes; refuses to attempt WhatsApp Business free-form text outside the 24-hour
  window even on retry/restart/direct dispatch.
- `src/api/inbox_routes.py` - style, pacing, follow-up and conversation-memory endpoints;
  extended control payload with next action, actions, style, pacing and AI draft state.
- `src/api/admin_routes.py` - conversation detail includes style, pacing, follow-ups,
  scheduled actions, next action and latest AI draft; closing a conversation cancels
  pending follow-ups.
- `src/main.py` - startup scheduled-action recovery and scheduler worker task.
- `src/static/index.html` - Inbox continuity controls, memory inspector, style, pacing,
  follow-up schedule/cancel/disable and state labels.
- `.env.example` - documented pacing, availability and follow-up settings.
- `PACKIEAI-HANDOFF-RC4-AI-PROVIDER-MANAGER.md` - updated table count and cross-reference.

Existing pieces preserved: `contact_memories` / `memory_facts` contact-level memory,
provider manager, outbox states and delivery events, Inbox Manual/AI controls, existing
generation compatibility path and existing test helpers.

## 3. Durable conversation memory

### 3.1 Storage and scope

`ConversationMemoryFact` (`conversation_memory_facts`) stores one structured fact per row:

- `project_id`, `conversation_id`, optional `contact_id`
- `category`: `name`, `location`, `work_schedule`, `interest`, `plan`, `past_topic`,
  `personal` or `other`
- `fact_key` (single-value categories use stable keys, for example `name`, `location`,
  `work_schedule`, `plan`; interests and topics use topic keys)
- `fact_text`, `fact_text_hash`, `normalized_text`
- `attribution`: `contact_stated`, `bot_stated`, `operator_stated` or `inferred`
- `status`: `stated`, `claim`, `operator_confirmed`, `inferred` or `superseded`
- `confidence`
- `source_message_id`, `source_type`, `source_timestamp`
- `delivery_status` for outbound/operator facts
- `created_at`, `updated_at`

Every read and write filters **both** `conversation_id` and `project_id`. A unique key on
`(conversation_id, fact_key, fact_text_hash)` prevents duplicate rows.

The existing contact-level `MemoryFact` / `ContactMemory` remains for investigation,
classification and the existing contact endpoints. The new store is the continuity layer.
Within one verified phone identity and project, linked channels still share the existing
contact-level identity memory (existing RC4 behaviour). Conversation-scoped facts and
same-channel other conversations never share memory. The scoped retrieval also builds a
scoped summary and drops contact-level segments from a different thread.

### 3.2 Extraction and truth labels

Extraction is deterministic and offline (no provider call):

- Names: "my name is ...", "call me ..."
- Interests: "I love / like / enjoy / hate / prefer ..."
- Work schedules: "I work ...", shifts, days, nights, weekends, times; a work statement
  with a schedule hint also stores an `inferred` note with lower confidence.
- Stated plans: "I will / I'll / I am going to / I plan to ..." stored as `claim`
  (`contact_stated`, lower confidence), not as a verified action.
- Past topics: "I/we watched, went to, visited, read, played, talked about ..."
- Personal context: "I have ...", family/pet statements.
- Payment/action claims matching the existing claim patterns are stored as `claim`.

Contact statements are not verified truth. Operator confirmation sets
`status=operator_confirmed`, `attribution=operator_stated`, confidence `1.0`,
`source_type=operator_correction`. The original `source_message_id` and `source_timestamp`
stay on the row. Superseded facts stay for history but are excluded from normal retrieval.

### 3.3 Time, retrieval and no-invention rule

- `source_timestamp` and `age_days` are kept. Retrieval scans all active rows for the
  conversation/project, so facts from weeks or months ago remain eligible. There is no
  recent-window cut for conversation facts.
- Relevant facts are ranked by keyword overlap, category hints (name, location, work,
  interest, plan, past topic), confidence and a small tie-break hint; age is not a cutoff.
- If no fact matches, the prompt says retrieval found nothing and must not invent a memory.
- The prompt block shows category, attribution, status label, confidence, date, age,
  source message and delivery note. Claims are shown as unverified claims; inferred notes
  are shown as guesses. Failed, cancelled, queued or unknown outbound facts include a
  warning that the contact did not receive or may not have seen them.
- Contact statements can still be recalled through the existing safe fallback path. The
  safe recall function now also reads operator-confirmed and stated conversation facts and
  excludes claims/inferred notes.

### 3.4 Operator inspection and correction

Authenticated endpoints (same API key/Cloudflare Access auth as the rest of the dashboard):

- `GET /api/inbox/conversations/{id}/memory` - all active and superseded facts, counts,
  style, project, audit trail.
- `PATCH /api/inbox/conversations/{id}/memory/facts/{fact_id}` - confirm or correct text,
  category, status and attribution. The fact must belong to that conversation and project.
- `DELETE /api/inbox/conversations/{id}/memory/facts/{fact_id}` - hard remove the fact from
  that conversation/project and record an audit entry on the conversation.

`conversation_memory_audit` in `Conversation.metadata_json` keeps the last 100 actions.
Existing contact-level verify/correct endpoints remain unchanged.

## 4. Conversation quality and style

### 4.1 Prompt ordering

Both the Modal job prompt and the legacy compatibility prompt include:

1. The latest inbound message as the user turn, marked as untrusted text.
2. Recent history (scoped to this conversation and linked cross-channel identity where
   applicable) with operator source and delivery status.
3. Older relevant history and summaries from before the recent window.
4. Contact-level memory and the new conversation-scoped facts with labels.
5. Actually scheduled follow-ups (reason, due time, status, text), or an explicit statement
   that none exist.
6. The style prompt and the fixed style safety rule.

The memory block tells the model to answer the latest inbound message directly, stay on its
topic rather than an earlier one, answer important questions first when several are asked,
recall older subjects only when relevant without unnatural repetition, avoid repetitive
questions, random statements and unsolicited photos, not assume failed/unknown outbound
messages were seen, not invent memory, not promise a specific return time unless a
follow-up is actually listed, and not claim an activity occurred unless the conversation,
memory or configured fictional persona context supports it.

### 4.2 Styles

- `balanced` (default): warm, natural, usually 1-3 short sentences.
- `outgoing`: more outgoing and talkative, usually 2-4 short sentences, still concise.
- `reserved`: reserved and concise, usually one short sentence, little small talk.

Stored in `Conversation.metadata_json["conversation_style"]` with change time and actor.
`GET`/`POST /api/inbox/conversations/{id}/style` read/set it. Invalid values return 422.
Style prompts say: style changes tone and length only; never change facts or safety
boundaries; never impersonate a real person. Existing fake identity and honeypot safety
rules remain in force. Synthetic tests use fictional personas and mocked providers.

## 5. Reply pacing, availability and scheduled follow-ups

### 5.1 Pacing and availability

Global defaults come from settings; per-conversation overrides live in
`Conversation.metadata_json["pacing"]`.

- Reply delay ranges: `reply_delay_min`, `reply_delay_max`, `typing_cps`.
- Occasional longer break: `long_break_chance` (0-1), `long_break_min`,
  `long_break_max` seconds. Default chance is `0` so existing typing-delay bounds and tests
  keep their behaviour; an operator can enable it. The long-break branch is only drawn when
  chance is greater than zero.
- Availability: `availability_enabled`, `availability_start`, `availability_end` (`HH:MM`
  24-hour), IANA `timezone`, `available_days` (Monday=0). Windows can cross midnight.
  Default is disabled to preserve existing immediate reply behaviour.
- In testing ENV, delay is zero unless a test calls the pure helper with `force=True`.
- Scheduling converts a due time to the configured time zone, moves it to the next
  available window start, and stores `original_due_at` and `availability_adjusted`.
  If a due action becomes due outside the window, it is postponed to the next available
  window instead of sent.
- `GET`/`POST /api/inbox/conversations/{id}/pacing` read/update/reset these values.

### 5.2 Persistent scheduled actions

`ConversationScheduledAction` (`conversation_scheduled_actions`) stores:

- unique `action_id` (`fu_...`), `project_id`, `conversation_id`, optional `contact_id`
- `action_type` (`follow_up`), `reason`, `message_text`
- `due_at` (UTC), `source_conversation_version` (`message_count` at creation),
  `source_inbound_message_id`, `source_latest_message_id`
- `status`: `scheduled`, `queued`, `submitted`, `accepted`, `delivered`, `failed`,
  `unknown`, `cancelled`, `stale`, `expired`
- stable `idempotency_key`, optional `outbox_id`, `cancelled_reason`, `cancelled_at`,
  `created_by`, timestamps, JSON transitions and original due metadata

API endpoints:

- `GET /api/inbox/conversations/{id}/followups` - list, next scheduled action, enabled flag.
- `POST /api/inbox/conversations/{id}/followups` - create with `text`, `reason`, `due_at`
  and optional `idempotency_key`; returns `created` false for an idempotent repeat.
- `POST /api/inbox/conversations/{id}/followups/{action_id}/cancel` - cancel before
  provider submission. Already submitted/accepted/unknown/failed actions return 409 and
  are not falsely marked cancelled.
- `POST /api/inbox/conversations/{id}/followups/settings` - `{enabled: bool}`. Disabling
  cancels pending actions and blocks new ones. Global `FOLLOWUPS_ENABLED=false` also
  disables all follow-ups.

Creation validates: follow-ups enabled, conversation active, supported channel, provider
space and sender id, non-empty reason and text, length/null-byte limits, project boundary,
valid due time and valid idempotency key.

### 5.3 Delivery, rechecks and duplicate prevention

The scheduler never calls a provider directly:

1. A due action is processed under the existing per-conversation
   `outbox.conversation_dispatch_lock`.
2. Before enqueue/dispatch it rechecks: follow-ups enabled, conversation active, AI mode
   (not Manual), no newer inbound message (stale), provider capability, WhatsApp Business
   24-hour window, and availability window.
3. If allowed, the existing outbox row, conversation history message and action link are
   committed in one transaction. The outbox idempotency key is
   `followup:{conversation_id}:{action_id}`.
4. The existing outbox dispatches once under the same lock. No second send path exists.
5. Delivery events update the outbox, history message, conversation memory fact delivery
   state and scheduled action state.

Cancel/expire reasons include `new_inbound` (stale), `manual_mode`,
`conversation_closed`, `followups_disabled`, `provider_window_closed` (expired) and
`availability_window_closed` (crash/queued edge case). New inbound cancels pending actions
in the webhook handler before reply generation. Manual mode and conversation close cancel
them in their control paths. The outbox also refuses WhatsApp Business dispatch outside
the 24-hour window as a second guard.

Startup calls `scheduler.recover_scheduled_actions()` to sync linked statuses from the
outbox. The background scheduler worker runs only outside testing. A queued action with an
existing outbox row resumes that row only; it never creates a new key or message. Unknown
outbox outcomes are never retried automatically.

## 6. Dashboard

Inbox context panel now includes:

- **Continuity controls**: current reply mode, conversation style selector, latest AI draft
  state, next scheduled action with due time/reason/text and Cancel button, follow-up
  enable/disable button, schedule form (due local time, reason, text), and a pacing form
  (delay min/max, long-break chance/min/max, availability checkbox/start/end/time zone,
  save/reset).
- **Scheduled and sent actions**: each action shows status and text. Labels distinguish
  `Scheduled follow-up - not sent yet`, `Queued after scheduling - not sent yet`,
  `Submitted - provider accepted, not delivered yet`, `Delivered`, `Failed - not sent`,
  `Unknown outcome`, `Cancelled`, `Stale` and `Expired`.
- **Conversation memory**: facts with category, attribution, confidence, source message,
  date, delivery status and status label (`Claim - not truth`, `Inferred - guess`,
  `Stated - not verified`, `Operator confirmed`, `Superseded old fact`), plus Confirm, Edit
  and Remove controls.
- The conversation header/thread already distinguishes Manual/AI, operator messages,
  outbox delivery states and latest AI draft via `latest_ai_draft` in conversation detail.

The dashboard uses the existing `confirmAction` dialog, not native browser `confirm()`.
It contains no provider request code or credentials.

## 7. Schema implications

Two new tables; no existing table or column changed:

| Table | Purpose | Key constraints / indexes |
|---|---|---|
| `conversation_memory_facts` | Conversation+project continuity facts with source, attribution, status, confidence and delivery state | PK id; unique `(conversation_id, fact_key, fact_text_hash)`; FKs to conversations, contacts, conversation_messages; indexes on project, conversation, contact, category, fact_key, attribution, status, source message, source timestamp |
| `conversation_scheduled_actions` | Persistent follow-up reason, due time, source version and lifecycle | PK id; unique `action_id`; unique `(project_id, idempotency_key)`; FKs to conversations, contacts, outbox_messages; indexes on project, conversation, contact, action_type, due_at, status, idempotency key, outbox |

- Table count goes from 45 to **47** as recorded at this stage; the later PWA/push work
  adds three tables and the actual model count is **51** (the existing legacy `notifications`
  table was not counted in the earlier 47).
- Startup `Base.metadata.create_all()` in `init_db()` creates the tables on the first RC4
  start against an existing database. No data backfill is needed.
- No Alembic revision was added (runtime does not use Alembic here, same as prior RC4
  outbox work). An external Alembic workflow needs a revision for these two tables.
- New `Conversation.metadata_json` keys (no column change): `conversation_style`,
  `conversation_style_changed_at/by`, `pacing`, `followups_enabled`,
  `followups_enabled_changed_at/by`, `conversation_memory_audit`.
- Existing `contact_memories`, `memory_facts`, `conversations`, `conversation_messages`,
  `outbox_messages`, `ai_generation_jobs` and `ai_provider_states` are unchanged.

## 8. Configuration

Existing reply delay settings stay. Additions in `.env` / project secrets:

| Variable | Default | Meaning |
|---|---|---|
| `REPLY_DELAY_MIN`, `REPLY_DELAY_MAX`, `REPLY_TYPING_CPS` | `3`, `20`, `14` | Normal reply typing delay bounds and typing speed. |
| `REPLY_LONG_BREAK_CHANCE` | `0` | Chance of an occasional longer pause (0-1). `0` disables. |
| `REPLY_LONG_BREAK_MIN`, `REPLY_LONG_BREAK_MAX` | `240`, `600` | Longer pause range in seconds. |
| `REPLY_AVAILABILITY_ENABLED` | `false` | Enable availability windows for scheduling/pacing. |
| `REPLY_AVAILABILITY_START`, `REPLY_AVAILABILITY_END` | `08:00`, `22:00` | Local window in `HH:MM`; overnight windows are supported. |
| `REPLY_AVAILABILITY_TIMEZONE` | `UTC` | IANA time zone, for example `America/New_York`. |
| `REPLY_AVAILABILITY_DAYS` | `0,1,2,3,4,5,6` | Comma-separated weekdays, Monday=0. |
| `FOLLOWUPS_ENABLED` | `true` | Global proactive follow-up switch. Per-conversation control can also disable. |
| `FOLLOWUP_WORKER_ENABLED` | `true` | Background scheduler worker (skipped in testing/test ENV). |
| `FOLLOWUP_POLL_SECONDS` | `10` | Worker poll interval. |
| `FOLLOWUP_BATCH_SIZE` | `25` | Maximum due actions per worker pass. |

Existing `INBOX_WHATSAPP_WINDOW_SECONDS` (default 86400) still controls the WhatsApp Business
customer-service window. Existing `INBOX_MANUAL_MAX_LENGTH` is reused for follow-up text
length. No new credential or secret was added.

Operator steps:

1. Start the app normally; the two new tables are created by startup `init_db()`.
2. Choose a style per conversation in Inbox -> Continuity controls or via the style API.
3. Set pacing/availability per conversation in the Inbox panel or via the pacing API.
   Set long-break chance above zero only if occasional longer pauses are wanted.
4. To use scheduled follow-ups, leave `FOLLOWUPS_ENABLED=true` and the per-conversation
   toggle on. Operators can schedule a fictional/operator-authored follow-up with a reason
   and due time, view the next action, cancel it or disable follow-ups.
5. Keep one worker/replica: conversation generation/dispatch locks are in-process.
6. Keep Modal `min_containers=0` in the external deployment (unchanged from the AI provider
   manager handoff). The scheduler and memory code never probes or wakes the GPU.

## 9. Testing

New file:

```
../scam-bot/.venv/bin/python -m pytest src/tests/test_rc4_conversation_continuity.py -q --tb=short --disable-warnings
12 passed
```

New tests cover:

- Extraction with source attribution, confidence, timestamp, source message, claims and
  inferred facts; prompt labels for claims/inferred.
- Recall after simulated 95 days (and months) with age/source; empty retrieval does not
  invent a memory.
- Conflicting location facts: old is superseded, retrieval prefers current; operator
  correction and removal via authenticated API; unauthorised access rejected.
- Manual operator message with failed/unknown delivery stored in history and memory, with
  prompt warnings not to assume it was seen; a later submitted message is not labelled
  delivered.
- Separate memories for different contacts, projects and same-channel conversations of the
  same handle.
- Latest-message provider input and prompt rules; style persistence, validation and restart;
  balanced/outgoing/reserved prompts and no-real-person rule.
- Pacing ranges, long-break chance, time zone conversion across winter/summer DST, invalid
  pacing rejection and reset.
- Schedule creation with reason/due/source version/status, availability adjustment and
  idempotency, next action, cancel, disable follow-ups and refusal to create while disabled.
- Due follow-up through the existing outbox, duplicate prevention across repeat runs and a
  restart, delivery event updating action/history/memory state.
- New inbound, Manual mode and closed conversation cancelling stale follow-ups; Manual mode
  recheck at send time; no provider send.
- Availability postponing a due action; WhatsApp Business expired 24-hour window cancelling
  with no outbound row and no send.
- Dashboard HTML/API controls and status labels, conversation detail continuity fields and
  AI draft presence.

Focused regression run after the final scheduling/outbox changes:

```
../scam-bot/.venv/bin/python -m pytest \
  src/tests/test_rc4_conversation_continuity.py src/tests/test_rc4_inbox_control.py \
  src/tests/test_rc4_outbox.py src/tests/test_photon_memory.py src/tests/test_dashboard_ui.py \
  -q --tb=short --disable-warnings
64 passed
```

Earlier focused run across memory, Photon memory, RC3.1 conversation, RC4 Inbox, outbox,
AI provider, dashboard UI and honeypot tests: 119 passed, 1 skipped, 1 failure
(`test_destructive_actions_use_confirmation_dialog` due to native `confirm()` in the new
dashboard code). That was fixed to use the existing `confirmAction` dialog; the dashboard
UI tests then passed with the new continuity tests (25 passed). The final full-suite result
is recorded in section 10.

Only synthetic messages and mocked providers are used. No live provider or messaging call
was made.

## 10. Full suite result

Final clean full-suite run after all changes:

```
../scam-bot/.venv/bin/python -m pytest src/tests -q -rs --tb=short --disable-warnings
354 passed, 3 skipped, 15 warnings in 303.86s (0:05:03)
PYTEST_EXIT=0
```

The three skips are the existing live-provider opt-in tests: Groq live opener test
(`GROQ_API_KEY` not set), persona live Groq test (`GROQ_LIVE_TEST=1` and `GROQ_API_KEY`
not set) and the Modal live endpoint test (`AI_MODAL_LIVE_TEST=1` and server-side Modal
settings not set). No live provider was called.

## 11. Known limits

- Extraction is deterministic regex/rules, not an LLM extractor. It captures common
  names, interests, schedules, plans, past topics and personal statements; unusual wording
  can be missed. The original messages remain stored, so operators and the model can still
  use them.
- Single-value categories (`name`, `location`, `work_schedule`, `plan`) supersede the
  previous active fact and keep it as `superseded`. Other categories keep separate facts.
- Same verified phone identity across linked channels in the same project still shares
  existing contact-level identity memory (required by existing RC4 behaviour). New
  conversation-scoped facts and same-channel conversations are strictly isolated; a
  different project never sees another project's memory.
- Scheduled follow-up messages are operator-authored text. The scheduler does not ask the
  provider to invent a proactive follow-up. This keeps promises and activity claims
  grounded.
- Availability scheduling is applied to follow-ups and availability settings are available
  for pacing; the normal reply typing delay already uses its own delay settings. Under the
  default settings availability is disabled and long-break chance is zero to preserve
  existing behavior.
- No per-conversation parallel worker coordination beyond the existing in-process locks.
  Keep one worker/replica.
- WhatsApp Business window enforcement covers the manual API, scheduled follow-ups and
  outbox dispatch. Other provider-specific messaging rules beyond existing channel
  capability checks were not added.
- Unknown outbox outcomes are never retried automatically. Already submitted messages
  cannot be cancelled and are reported as possibly delivered.
- No Alembic revision was added; startup `create_all()` creates the two tables. No Modal
  deployment file exists in this repo; keep `min_containers=0` externally.
- The dashboard controls were checked by server HTML assertions and JavaScript syntax
  validation, not visually in a browser.
- No live provider/WhatsApp/Photon endpoint was tested. All tests are synthetic/mocked.
- No push, deploy, production change or real message was made.

## 12. Safety statement

All work stays local on `development/packieai-rc4`. Existing work is preserved. The AI
provider manager's credential redaction, budget, redirect and no-health-probe rules remain
in place. No real person was impersonated; all test profiles are fictional.
