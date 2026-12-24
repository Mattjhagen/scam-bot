# PackieAI — Persistent Conversation Memory Handoff

Date: 2026-12-23
Status: Implemented and tested locally. Committed on local branch
`freebuff/packieai-persistent-memory` (commit `ab8e6c6`). **Not pushed, merged or
deployed. Waiting for approval.**
Checkpoint updated: 2026-12-23 (Git state, schema, API, dashboard, Twilio failures,
repeated tests, production concurrency, authorization, premium-dashboard integration plan).
Git checkpoint updated: 2026-12-23 (see section 9).

## 1. Audit summary

The repository already had a working memory core:

- `src/memory/contact_memory.py` — contact identity, facts with `source_message_id`,
  short-term context, deterministic summary, classification.
- `src/memory/retrieval.py` — contact-scoped context retrieval and prompt block.
- `src/memory/response_validator.py` — persona safety / consistency checks.
- `src/messaging/agent.py` — Photon webhook processing, dedupe checks, outbound history.
- `src/core/models.py` — `Contact`, `ContactMemory`, `MemoryFact`, `ConversationMessage`,
  `WebhookEvent`, `SyntheticPersona`, `SyntheticTestSession`.
- `src/api/contact_routes.py` and the dashboard Contacts tab — basic memory inspector.

Working pieces were extended instead of replaced. No Photon credentials, Cloudflare
configuration, webhook signature verification, Git history or Docker volumes were changed.

## 2. Changes made

### Persistent identity per sender, project and channel
- `get_or_create_contact` now scopes identity by normalized handle + platform + Photon
  project. Project is stored in `Contact.metadata_json` so no existing column was altered.
- Conversation lookup in `agent.py` also respects project and adopts legacy rows that
  have no project recorded yet.
- Legacy contacts remain usable with their existing `contact_id` links.

### Full history, recall, rolling summaries and source references
- Inbound and outbound messages were already stored; outbound photo attachment messages
  are now stored too.
- Added `MemorySummarySegment` (new table) and rolling segment generation. Older messages
  are compressed into bounded segments (`MEMORY_SEGMENT_MESSAGES`, `MEMORY_ROLLING_SEGMENTS`)
  and included in the long-term summary.
- Facts continue to store `source_message_id`; the inspector now shows fact type,
  confidence and source message reference.
- `serialize_memory` exposes `summary_segments`, project id and fact source metadata.

### Concurrency, dedupe and restarts
- Added per-conversation, per-event-loop `asyncio.Lock` serialization in
  `agent.handle_photon_event`.
- Added `ProcessedMessage` (new table) with a unique constraint on
  `(channel, project_id, external_id)` for durable message dedupe. Existing
  `WebhookEvent` event-id dedupe and short-window text dedupe remain.
- SQLite writes are serialized per conversation; existing `db.commit()` and startup
  `init_db()` keep all state durable across Docker restarts and server reboots.

### Persona consistency and authorized simulation conversations
- Real conversations keep the same stored fake identity and conversation persona across
  restarts.
- Added `SyntheticSessionMemory` (new table) and `persona_manager` functions to append
  simulation turns, remember facts with source message indexes, and keep persona state.
- New authenticated routes:
  - `POST /api/synthetic/sessions/{id}/messages`
  - `GET /api/synthetic/sessions/{id}/memory`
- Synthetic data stays in synthetic tables and is never linked to real contacts, cases
  or evidence.

### Dashboard memory inspector and testing controls
- Contacts tab now shows:
  - long-term summary and rolling segments;
  - all remembered facts with source message references;
  - classification and classification history (existing);
  - message history (existing);
  - read-only recall test button (`POST /api/memory/testing/probe`);
  - delete-memory button with optional message deletion;
  - trusted sender management;
  - retention policy controls and dry-run/run buttons.
- New authenticated API routes in `src/api/memory_routes.py`:
  - `GET /api/memory/overview`
  - `GET/POST/DELETE /api/memory/trusted-senders`
  - `GET/PUT /api/memory/retention`
  - `POST /api/memory/retention/run`
  - `DELETE /api/contacts/{id}/memory`
  - `POST /api/memory/testing/probe`
- All new routes require the existing API key auth and stay behind the existing
  Cloudflare Access gate.

### Trusted sender configuration
- Added `TrustedSender` (new table). `is_trusted_handle` now checks:
  1. registered app users;
  2. `PHOTON_TRUSTED_HANDLES`;
  3. dashboard-managed `TrustedSender` rows (platform `*` or matching, project empty
     means all projects).
- Removing a trusted sender now takes effect on the next message and switches an
  existing conversation back to honeypot mode.

### Phone masking in routine logs
- Added `src/core/log_redaction.py`:
  - `mask_phone()` and `mask_phone_numbers()`;
  - `PhoneRedactionFilter`;
  - `install_log_redaction()` called at logging setup in `main.py`.
- Agent logs use masked handles for routine log lines (final flow log, send errors,
  delay log, phone intel sync, duplicate skip).
- Stored message records and audit data are unchanged; only log output is masked.
- Controlled by `LOG_MASK_PHONE_NUMBERS` (default true).

### Retention and deletion controls
- Added `MemoryRetentionPolicy` (new table) and `src/memory/policy.py`.
- Runtime policy supports `message_retention_days` and `fact_retention_days`
  (0 = keep forever) plus deletion enable flag.
- Retention removes old messages, facts and summary segments only; cases and evidence
  vault records are not deleted.
- Per-contact deletion can remove remembered facts/summaries/memory, optionally
  message history, classifications, or the contact and its conversations.
- Defaults from env: `MEMORY_MESSAGE_RETENTION_DAYS=0`, `MEMORY_FACT_RETENTION_DAYS=0`.

### Image delivery
- Added native Photon attachment support in `agent.py`:
  - uploads persona photo via `PhotonClient.upload_attachment`;
  - sends via `PhotonClient.send_attachment` with idempotency key;
  - uses neutral filename/title format `IMG_<number>.jpg`;
  - falls back to the existing tracked link text if native upload/send fails.
- Setting `PHOTON_IMAGE_DELIVERY`:
  - `auto` (default) = native when the configured Photon client supports attachments,
    otherwise tracked link;
  - `native` = native attachment;
  - `link` = existing tracked link behavior.
- Existing `TRACKED_PREVIEW=photo` mode already uses the neutral `IMG_...jpg` title;
  existing `tease` preview behavior is preserved for compatibility.

## 3. Database and backup

No existing table columns were altered and no destructive migration was run.
`Base.metadata.create_all()` in startup `init_db()` creates the new tables:

- `processed_messages`
- `trusted_senders`
- `memory_retention_policies`
- `synthetic_session_memories`
- `memory_summary_segments`

Backups created before changes/tests:

- `backups/test_scam_bot_pre_memory_20261223T220611Z.db` (local test DB)
- Existing production backup files in `backups/` were not modified.

Note: `data/scam_bot.db` did not exist in this workspace checkout. Before deploying to
production, create a fresh production database backup using the existing deploy script
or SQLite backup command, for example:

```bash
cp -p data/scam_bot.db "backups/scam_bot_pre_memory_$(date -u +%Y%m%dT%H%M%SZ).db"
```

## 4. Changed files

New files:
- `src/api/memory_routes.py`
- `src/core/log_redaction.py`
- `src/memory/policy.py`
- `src/tests/test_photon_memory.py`
- `CHATGPT-HANDOFF-PHOTON-MEMORY.md`

Modified files:
- `src/core/models.py` (new tables/models)
- `src/memory/contact_memory.py` (project identity, rolling segments, serialization)
- `src/messaging/agent.py` (project scoping, trusted sender check, locks, durable
  dedupe, native image delivery, masked logs)
- `src/config.py` (memory/retention/image/log settings)
- `src/main.py` (memory router, log redaction install)
- `src/api/synthetic_routes.py` (simulation memory routes)
- `src/synthetic/persona_manager.py` (simulation memory state/facts)
- `src/static/index.html` (inspector, trusted senders, retention/test controls)
- `conftest.py` (test cleanup for new tables, test CF env isolation)
- `.env.example` (new settings documented)

Pre-existing working-tree changes not created by this task were left intact:
- `docs/SYNTHETIC_PERSONAS.md`
- `src/core/database.py`
- `src/intelligence/phone_intel.py`
- `src/tests/test_platform.py`
- `src/tests/test_synthetic.py`
- Existing phone intel startup sync lines in `src/main.py`

## 5. Test results

Focused memory/messaging suite:

```bash
.venv/bin/python -m pytest -q \
  src/tests/test_photon_memory.py \
  src/tests/test_memory.py \
  src/tests/test_honeypot.py \
  src/tests/test_synthetic.py
```

Result: **66 passed**.

Coverage added in `src/tests/test_photon_memory.py`:
- memory recall with rolling summary segments and fact source message references;
- isolation by sender, platform and Photon project;
- context restoration after simulated restart;
- concurrent incoming messages on one conversation;
- webhook event-id and provider message-id deduplication;
- persona identity consistency across restart;
- synthetic simulation persona state persistence and reset;
- configurable trusted sender add/remove and auth requirement;
- retention dry run/run and scoped contact deletion;
- phone masking helper/filter and routine agent log masking;
- native Photon image attachment upload/send and neutral preview title.

Full local suite:

```bash
.venv/bin/python -m pytest -q
```

Result: **205 passed, 2 skipped, 3 failed**.

The 3 failures are pre-existing `src/tests/test_api.py` Twilio tests:
- `test_voice_webhook_known_scam`
- `test_voice_webhook_unknown`
- `test_export_call_transcript`

Cause observed: local `.env` sets `PUBLIC_HOST`; tests sign `http://testserver/telephony/voice`
while the app validates `https://<PUBLIC_HOST>/telephony/voice`, so the voice webhook returns
403 and the export call record is never created (404). Not related to this memory change.
The focused memory/messaging suite passes.

## 6. Remaining blockers / checks before deploy

1. Deployment requires explicit approval (not deployed).
2. Create a fresh production DB backup immediately before deploying.
3. Confirm production env settings if desired:
   - `PHOTON_IMAGE_DELIVERY=auto` (native when supported; set `link` to keep old behavior);
   - `MEMORY_MESSAGE_RETENTION_DAYS=0`, `MEMORY_FACT_RETENTION_DAYS=0` (keep forever);
   - `LOG_MASK_PHONE_NUMBERS=true`.
4. Native Photon image delivery was tested with a mocked Photon client only. Verify one
   real attachment send after deploy, or set `PHOTON_IMAGE_DELIVERY=link` first.
5. Dashboard UI changes were not visually reviewed in a browser. Check Contacts tab
   cards, trusted sender controls, retention controls and memory deletion confirmations.
6. Resolve or ignore the 3 local Twilio/public-host test failures separately.
7. No Alembic revision was added because the existing app creates new tables via
   `create_all()`. If production uses Alembic migrations exclusively, generate an
   additive migration for the five new tables before deploy.

## 7. Rollback instructions

1. Stop the service (do not delete Docker volumes or data).
2. Restore the pre-deploy DB backup:
   ```bash
   cp -p backups/scam_bot_pre_memory_<timestamp>.db data/scam_bot.db
   ```
   (Adjust source path to the actual production DB path/volume.)
3. Revert the code change to the pre-task commit/working tree, keeping any other
   uncommitted work. Do not run `git reset --hard` or delete volumes.
4. Remove or revert new env vars if added.
5. The five new tables are additive and harmless if left in the database. If a clean
   schema rollback is required, back up again first and drop only:
   `processed_messages`, `trusted_senders`, `memory_retention_policies`,
   `synthetic_session_memories`, `memory_summary_segments`.
6. Restart and verify `/health` and that existing conversations/messages still load.

---

# 8. Development Checkpoint (2026-12-23)

No deployment, push, merge, pull, reset, stash or overwrite was done. No production
environment variable was changed. All existing working-tree changes were left intact.

## 8.1 Exact Git state

- Current branch: `main`
- HEAD: `40f5039` (`Merge pull request #34 from Mattjhagen/freebuff/remove-public-phones`)
- Upstream: `origin/main` at the same commit (no ahead/behind reported)
- Local branches: only `main`
- Worktrees: one (`/home/matt/scam-bot`)
- Stash list: empty
- Premium branch lookup: **not found**. Neither a local branch nor an
  `origin/freebuff/packieai-premium-dashboard` ref exists. `git ls-remote --heads origin`
  returned no match for `premium`. No fetch or pull was run.
- Note: `origin/freebuff/dashboard-ui` exists, but it is not the named
  `freebuff/packieai-premium-dashboard` branch. Do not assume they are the same.

Exact `git status --porcelain=v1 -uall` output:

```
 M .env.example
 M conftest.py
 M docs/SYNTHETIC_PERSONAS.md
 M src/api/synthetic_routes.py
 M src/config.py
 M src/core/database.py
 M src/core/models.py
 M src/intelligence/phone_intel.py
 M src/main.py
 M src/memory/contact_memory.py
 M src/messaging/agent.py
 M src/static/index.html
 M src/synthetic/persona_manager.py
 M src/tests/test_platform.py
 M src/tests/test_synthetic.py
?? CHATGPT-HANDOFF-PHOTON-MEMORY.md
?? src/api/memory_routes.py
?? src/core/log_redaction.py
?? src/memory/policy.py
?? src/tests/test_photon_memory.py
```

## 8.2 Files changed by the memory implementation

New files:
- `src/api/memory_routes.py` — authenticated memory overview, trusted senders,
  retention, per-contact deletion, recall probe.
- `src/memory/policy.py` — trusted sender, retention, scoped deletion, probe logic.
- `src/core/log_redaction.py` — phone masking in logs.
- `src/tests/test_photon_memory.py` — 12 memory/messaging tests.
- `CHATGPT-HANDOFF-PHOTON-MEMORY.md` — this handoff.

Modified files (memory portion):
- `src/core/models.py` — five additive models/tables.
- `src/memory/contact_memory.py` — project scoping, rolling summary segments,
  serialization additions (`project_id`, `summary_segments`, fact `source_type`).
- `src/messaging/agent.py` — conversation lock, project scoping, trusted sender check,
  durable `ProcessedMessage` dedupe, native photo delivery, masked log handles.
  This file also contains pre-existing phone-intel sync code (`phone_intel.sync_phone`
  block); that block was already in the working tree and is not part of memory.
- `src/config.py` — new memory/retention/image/log settings.
- `src/main.py` — memory router registration and `install_log_redaction()`.
  It also contains pre-existing phone-intel startup sync lines.
- `conftest.py` — cleanup of the five new tables; also clears CF Access test env vars.
- `.env.example` — documents the new memory/retention/image/log settings.
- `src/api/synthetic_routes.py` — two new simulation-memory routes; session delete
  now also removes `SyntheticSessionMemory`.
- `src/synthetic/persona_manager.py` — session memory persistence/reset/delete helpers.
  This file also contains pre-existing synthetic-data transparency changes
  (`provider_succeeded`, `data_source`, `address_source`, `profile_fields_source`).
- `src/static/index.html` — memory inspector, trusted sender, retention, probe, delete
  controls. This file also contains pre-existing synthetic-persona transparency UI
  changes (`syntheticProviderResult`, `syntheticDataSource`, `loadSynthetic`,
  `generateSynthetic`, `viewSynthetic`).

Pre-existing working-tree changes not created by the memory task (leave untouched):
- `docs/SYNTHETIC_PERSONAS.md`
- `src/core/database.py` — adds SQLite `timeout: 30` (pre-existing; helps lock waits).
- `src/intelligence/phone_intel.py`
- `src/tests/test_platform.py`
- `src/tests/test_synthetic.py`
- Phone-intel startup/ingestion lines inside `src/main.py` and `src/messaging/agent.py`.
- Synthetic transparency changes inside `src/static/index.html` and
  `src/synthetic/persona_manager.py`.

## 8.3 Database schema and migration requirements

No existing table or column was altered, dropped or renamed. Five additive tables are
created by the existing `Base.metadata.create_all()` in `src/core/database.py::init_db()`
at startup:

1. `memory_summary_segments`
   - `id` PK, `contact_id` FK `contacts.id` (indexed), `start_message_id`,
     `end_message_id`, `message_count`, `summary` (Text, not null),
     `created_at`, `updated_at`.
2. `processed_messages`
   - `id` PK, `channel` (String 30, not null), `project_id` (String 120, not null),
     `external_id` (String 200, not null, indexed), `conversation_id` FK
     `conversations.id` (nullable, indexed), `message_id` FK
     `conversation_messages.id` (nullable), `created_at`.
   - Unique constraint `uq_processed_message_identity` on
     `(channel, project_id, external_id)`.
3. `trusted_senders`
   - `id` PK, `identifier` (String 200, not null), `normalized_identifier`
     (String 200, not null, indexed), `platform` (String 30, default `"*"`),
     `project_id` (String 120, default `""`), `label` (String 200),
     `enabled` (Boolean, default true), `created_by` (String 120),
     `created_at`.
   - Unique constraint `uq_trusted_sender` on
     `(normalized_identifier, platform, project_id)`.
4. `memory_retention_policies`
   - `id` PK, `message_retention_days` (Integer, default 0),
     `fact_retention_days` (Integer, default 0), `deletion_enabled` (Boolean,
     default true), `updated_by` (String 120), `updated_at`.
5. `synthetic_session_memories`
   - `id` PK, `session_id` FK `synthetic_test_sessions.id` (unique, not null,
     indexed), `persona_id` FK `synthetic_personas.id` (not null, indexed),
     `persona_key` (String 120), `summary` (Text), `facts_json` (JSON, default list),
     `state_json` (JSON, default dict), `turn_count` (Integer, default 0),
     `updated_at`.

Migration requirement:
- The project documents and uses `create_all()` with no Alembic migrations
  (`docs/PLATFORM.md`). `alembic/versions/` has only the initial schema revision.
- No migration script is required for the current startup path; new tables are created
  automatically on first start after deploy.
- To roll back the schema later, back up first and drop only the five new tables.
- Still create a fresh production DB backup before deploy.
- Legacy contacts/conversations with no `project_id` in `metadata_json` adopt the first
  incoming project on their next message. No data backfill is required.

## 8.4 New and changed API endpoints

All new endpoints use the existing `X-API-Key` header auth
(`API_KEY_HEADER` -> `_require_api_key`). In production a missing `API_KEY` returns 503
(not open access), and a wrong/missing key returns 403. All `/api/...` paths also pass
through the Cloudflare Access middleware when the Access gate is enabled; they are not
in `PUBLIC_PREFIXES`.

### New memory routes (`src/api/memory_routes.py`)

1. `GET /api/memory/overview`
   - Request: no body.
   - Response 200:
     `{contacts, memories, facts, summary_segments, retention: <policy>, trusted_senders: [<sender>], note}`
2. `GET /api/memory/trusted-senders`
   - Response 200: `{items: [{id, identifier, normalized_identifier, platform,
     project_id, label, enabled, created_by, created_at}]}`
3. `POST /api/memory/trusted-senders` (201)
   - Request JSON: `{identifier: string (required), platform?: string (default "*"),
     project_id?: string|null, label?: string|null, created_by?: string}`
   - Response 201: trusted sender object plus `identifier_masked`.
   - Duplicate `(normalized_identifier, platform, project_id)` updates the existing row.
   - 422 when `identifier` is empty.
4. `DELETE /api/memory/trusted-senders/{sender_id}`
   - Response 200: `{deleted: true, id}`; 404 when not found.
5. `GET /api/memory/retention`
   - Response 200: `{id, message_retention_days, fact_retention_days,
     deletion_enabled, updated_by, updated_at, note}`
6. `PUT /api/memory/retention`
   - Request JSON: `{message_retention_days?: int>=0, fact_retention_days?: int>=0,
     deletion_enabled?: bool, updated_by?: string}`
   - Response 200: updated policy object. Negative or non-integer days -> 422.
7. `POST /api/memory/retention/run`
   - Request JSON: `{dry_run?: bool (default false)}`
   - Response 200: `{ran, dry_run, policy, deleted: {messages, facts,
     summary_segments}, cutoff_message_days, cutoff_fact_days}`.
   - When deletion is disabled: `{ran: false, reason: "deletion disabled", policy,
     deleted: {}}`.
   - 500 on failure (error detail includes exception type only).
8. `DELETE /api/contacts/{contact_id}/memory`
   - Query params: `delete_messages` (bool, default false),
     `delete_classifications` (bool, default false),
     `delete_contact` (bool, default false).
   - Response 200: `{contact_id, deleted: {facts, summary_segments, memories,
     messages, classifications, conversations}, kept_case}`; 404 if contact missing.
9. `POST /api/memory/testing/probe`
   - Request JSON: `{contact_id: int (required), query?: string}`
   - Response 200: `{contact_id, contact_uid, platform, project_id, query,
     has_history, returning, recent_message_count, relevant_history_count,
     summary_present, contact_statements[], packieai_statements[],
     shared_indicators[], isolation_ok, leaks: [{kind, value}], memory,
     classification, test_only: true}`
   - 422 for missing/non-integer `contact_id`; 404 when contact missing.

### New synthetic simulation routes (`src/api/synthetic_routes.py`)

10. `POST /api/synthetic/sessions/{session_id}/messages` (201)
    - Request JSON: `{role?: "user"|"assistant" (default "user"), text: string
      (required), persona_key?: string}`
    - Response 201: session object `{id, session_uid, persona_id, title, messages,
      memory, is_synthetic, label, synthetic_label, created_at, updated_at}` where
      `memory` is the session-memory object below.
    - 422 for invalid role, empty text or missing persona; 404 for missing session.
11. `GET /api/synthetic/sessions/{session_id}/memory`
    - Response 200: `{session_id, session_uid, persona_id, persona_key, summary,
      facts: [{role, fact, source_message_index, source_text, persona_id,
      created_at}], state: {synthetic, label, display_name, persona_uid,
      persona_id, conversation_style, address, turn_count, last_role}, turn_count,
      updated_at, is_synthetic, label}`; 404 for missing session.

### Existing endpoints with changed responses/behavior

- `GET /api/contacts/{contact_id}` and `GET /api/contacts/{contact_id}/memory`:
  `serialize_memory` now returns `project_id`, `summary_segments`, and fact
  `source_type` in `facts.all`. Existing fields are preserved.
- `DELETE /api/synthetic/sessions/{session_id}`: now also deletes the session's
  `SyntheticSessionMemory` row before deleting the session.
- Synthetic persona responses also include pre-existing transparency fields, not memory.

## 8.5 Dashboard and JavaScript changes

`src/static/index.html` memory additions:
- Contacts tab: two new cards — **Trusted Senders** (identifier/platform/label inputs,
  add button, table) and **Data Retention & Deletion** (message/fact day inputs, save,
  dry run, run-now buttons, status text).
- Contact detail view: shows project id, rolling summary segments table, remembered facts
  table with type/confidence/source message, and an **Authorized testing controls** box
  with recall probe and delete-memory buttons plus result area.
- `showTab('contacts')` now also calls `loadMemoryPolicy()`.

JavaScript functions added:
- `probeContactMemory(contactId)` — calls `POST /api/memory/testing/probe` and shows
  history/returning/relevant/isolation status. Read-only; no message sent.
- `deleteContactMemory(contactId)` — confirmation prompts; calls
  `DELETE /api/contacts/{id}/memory?delete_messages=...`; refreshes contact/list.
- `loadMemoryPolicy()` — loads trusted senders and retention policy; fills inputs,
  renders trusted sender table.
- `addTrustedSender()` — posts identifier/platform/label; refreshes policy/list.
- `deleteTrustedSender(id)` — confirms and deletes trusted sender; refreshes.
- `saveRetention()` — PUTs message/fact retention days.
- `runRetention(dryRun)` — confirms destructive run; posts `{dry_run}`; shows counts.

JavaScript functions modified:
- `showTab(name, el)` — contacts tab also loads memory policy.
- `openContact(contactId)` — renders the new memory fields/tables/controls.
- NOT memory: `loadSynthetic`, `generateSynthetic`, `viewSynthetic`,
  `syntheticProviderResult`, `syntheticDataSource` are pre-existing synthetic transparency
  changes.

## 8.6 Twilio test failures investigation

Failing tests (all in `src/tests/test_api.py`):
- `test_voice_webhook_known_scam` — got 403 instead of 200.
- `test_voice_webhook_unknown` — got 403 instead of 200.
- `test_export_call_transcript` — got 404 instead of 200 because the voice webhook
  call was rejected (no call record created).

Cause confirmed:
- `src/tests/test_api.py::_twilio_sig` signs `http://testserver/telephony/voice`.
- `src/api/routes.py::_validate_twilio_request` uses
  `https://<settings.PUBLIC_HOST>/telephony/voice` whenever `PUBLIC_HOST` is set.
- Local `.env` sets `PUBLIC_HOST`. Twilio signature validation therefore fails for
  these test requests. This is a local test/env mismatch, not a memory regression.

Verification without changing production environment variables:
- Ran the 3 tests with only the process-local override `PUBLIC_HOST=`:
  **3 passed**.
- Ran `test_voice_webhook_known_scam` with no override: **1 failed (403)**, matching
  the diagnosis.
- `.env` was not modified.

Possible future test-only fix (not applied): make `_twilio_sig` sign the URL that the
validator expects, or monkeypatch `settings.PUBLIC_HOST = ""` in the test fixture.
Do not change production `PUBLIC_HOST`.

## 8.7 Repeated test verification

- `test_memory_isolated_by_contact_platform_and_project` run 5 times: **5/5 passed**.
- `test_concurrent_incoming_messages_are_serialized` run 3 times: **3/3 passed**.
- `src/tests/test_photon_memory.py`: **12 passed**.
- Focused suite (`test_photon_memory.py`, `test_memory.py`, `test_honeypot.py`,
  `test_synthetic.py`): **66 passed**.
- Full suite (`.venv/bin/python -m pytest -q`): **205 passed, 2 skipped, 3 failed**.
  The only failures are the three Twilio tests above.

## 8.8 Concurrency protections in production configuration

Checked production deploy files:
- `Dockerfile`: `uvicorn src.main:app ...` with no `--workers` flag -> one worker process,
  one event loop.
- `deploy/docker-compose.prod.yml` and `deploy/docker-compose.tunnel.yml`: single
  `scam-bot` service, same uvicorn command with no `--workers`, SQLite file on the
  persistent `scambot-data` volume.
- `deploy/systemd/scambot.service`: single uvicorn process, loopback port.

Conclusion for the intended production deployment:
- Per-conversation `asyncio.Lock` serializes messages for one chat within the single
  uvicorn worker/event loop. This covers the intended topology.
- Durable `ProcessedMessage` unique key on `(channel, project_id, external_id)` gives
  cross-restart dedupe and guards duplicate provider message IDs.
- SQLite `timeout: 30` is present in the current working tree's `database.py`
  (pre-existing change) and helps concurrent write waits.
- Limitation: the asyncio lock is in-memory and does not coordinate across multiple
  uvicorn workers or multiple app replicas. If deployment is ever scaled to more than
  one worker/replica, add a database- or Redis-based lock or keep one worker. The
  current production configs use one worker.

## 8.9 Authorization confirmed

Code inspection:
- Every new `/api/memory/...` route depends on `_auth`, which calls
  `_require_api_key(api_key)` from `src/api/routes.py`.
- New `/api/synthetic/sessions/{id}/messages` and `/api/synthetic/sessions/{id}/memory`
  also depend on `_auth`.
- In production, `API_KEY` must be set (otherwise 503) and a wrong/missing key returns
  403.
- Cloudflare Access middleware gates all `/api/...` paths when enabled; only `/health`,
  `/webhooks/`, `/t/`, `/telephony/`, `/d/`, `/api/public/` are public prefixes.

Runtime check (temporary SQLite DB, no auth header):
- All 11 new/changed endpoints returned **403**: overview, trusted senders list/add/delete,
  retention get/put/run, contact memory delete, memory probe, synthetic session
  message add, synthetic session memory get.
- Existing test `test_configurable_trusted_sender_and_auth` also asserts unauthenticated
  GET `/api/memory/trusted-senders` is 403.

Note: In non-production test/dev mode with an empty `API_KEY`, `_require_api_key`
allows requests by design. Production requires `API_KEY` and returns 503 if it is missing.

## 8.10 Safe integration plan with `freebuff/packieai-premium-dashboard`

**Not performed.** The branch is not present locally or on `origin` at inspection time.
No integration, fetch, merge, pull or commit was done. This plan is for approval first.

1. Confirm the exact branch exists and where it lives. After approval, fetch the ref
   without changing the working tree (for example `git fetch origin
   freebuff/packieai-premium-dashboard:refs/remotes/origin/freebuff/packieai-premium-dashboard`).
   If the branch is only on the Mac, push/fetch it from there through a separate,
   explicitly approved step. Do not pull it into `main`.
2. Protect current local work before any Git operation:
   - Save a backup of the current working tree/diff (patch file plus copies of the
     untracked memory files) in `backups/`.
   - Do not reset, stash, clean, overwrite or discard any existing changes.
   - Keep the pre-existing unrelated changes separate from the memory work.
3. Inspect the premium branch diff against `40f5039` (or its actual merge base):
   - List changed files, especially `src/static/index.html`, CSS/template files,
     routes, models and tests.
   - Identify schema changes on either side and check for table/column conflicts.
   - If both sides change `src/core/models.py`, keep all additive tables and confirm no
     column or constraint name clashes.
4. Create a clean integration branch from `main` only after approval,
   e.g. `freebuff/memory-premium-integration`. Commit memory work selectively on that
   branch:
   - Include the memory files and only the memory portions of mixed files
     (`agent.py`, `main.py`, `index.html`, `persona_manager.py`, `conftest.py`).
   - Do not include the pre-existing phone-intel or synthetic-transparency changes
     unless the user separately approves them.
5. Integrate in two layers:
   - Backend first: models, memory modules, policy/routes, config, logging, main router,
     synthetic session memory. Run the focused memory suite and schema/startup check.
   - Frontend second: preserve the premium dashboard redesign and re-apply the memory
     inspector/trusted sender/retention controls to the premium layout. Resolve
     `src/static/index.html` conflicts by hand; do not overwrite premium UI.
6. Verify both tracks together:
   - Run memory tests, premium dashboard tests, and the focused suite; run full suite and
     document the known 3 Twilio test failures or fix them test-only.
   - Confirm `/health`, dashboard load, memory inspector, trusted senders, retention dry
     run and recall probe in a browser before any deploy.
   - Check no credentials, Cloudflare config, webhook signatures or Docker volumes were
     changed.
7. Do not deploy during integration. Backup the production DB immediately before any
   future approved deploy. Keep rollback steps from section 7.

## 8.11 Remaining blockers / requirements before integration or deploy

1. User approval is still required for any Git operations, integration or deployment.
2. `freebuff/packieai-premium-dashboard` is currently unavailable locally/remotely;
   locate/fetch it before integration.
3. Memory changes are now committed locally on `freebuff/packieai-persistent-memory`;
   unrelated pre-existing changes remain uncommitted in the working tree. See section 9.
4. The 3 local Twilio/public-host test failures remain in the default local test run;
   they are unrelated and pass with `PUBLIC_HOST=`; fix test-only or document.
5. Fresh production DB backup is required before deploy.
6. Native Photon image attachment send is verified only with a mocked client; test one
   live send after deploy or use `PHOTON_IMAGE_DELIVERY=link` first.
7. Dashboard UI was not visually reviewed in a browser.
8. Concurrency lock is in-process only; keep one uvicorn worker or add a shared lock
   before scaling out.

# 9. Git Checkpoint Results (2026-12-23)

## 9.1 Branch and commit

- Base: `main` at `40f5039`.
- Local feature branch created: `freebuff/packieai-persistent-memory`.
- Implementation commit: `ab8e6c6` — `Add persistent Photon conversation memory and controls`.
- This section is added in a follow-up documentation commit on the same branch.
- No push, merge or deploy was done. The running production container was not touched.

## 9.2 Backup created before staging

- Path: `backups/git-checkpoint-20261223T230054Z/` (permissions restricted; untracked;
  not committed).
- Contents: `full-working-tree.patch` (all tracked changes at checkpoint),
  `staged.patch`, `status.txt`, `HEAD.txt`, `branches.txt`, `changed-paths.txt`,
  `files/` copies of all 20 modified/untracked source files at checkpoint,
  `memory-only/` reconstructed memory-only versions of mixed files, and per-file
  `.diff` / `.memory-only.diff` reviews.
- The backup does not include `.env`, database backups, production data, credentials,
  virtual environments or runtime artifacts.

## 9.3 Staged and committed memory files (15)

- `.env.example` (memory settings and comments only)
- `CHATGPT-HANDOFF-PHOTON-MEMORY.md`
- `conftest.py` (new-table test cleanup and test environment isolation)
- `src/api/memory_routes.py` (new)
- `src/api/synthetic_routes.py` (synthetic session memory routes and delete cleanup)
- `src/config.py` (memory settings)
- `src/core/log_redaction.py` (new)
- `src/core/models.py` (5 additive memory tables)
- `src/main.py` (memory router and log redaction only)
- `src/memory/contact_memory.py` (project scoping, rolling segments, serialization)
- `src/memory/policy.py` (new)
- `src/messaging/agent.py` (memory-only changes: locks, project scope, dedupe, trusted
  senders, photo delivery, masked logs; no phone-intel ingestion)
- `src/static/index.html` (memory cards, inspector, probe/delete and retention JS only;
  no synthetic-transparency UI changes)
- `src/synthetic/persona_manager.py` (session memory only; no synthetic-transparency
  fields)
- `src/tests/test_photon_memory.py` (new)

Mixed files were staged with memory-only blob versions. The working-tree files were
left unchanged and still contain the unrelated changes.

## 9.4 Unrelated pre-existing changes left uncommitted

Whole files left unstaged:
- `docs/SYNTHETIC_PERSONAS.md`
- `src/core/database.py` (SQLite timeout)
- `src/intelligence/phone_intel.py`
- `src/tests/test_platform.py`
- `src/tests/test_synthetic.py`

Mixed files with only their unrelated hunks left unstaged:
- `src/main.py` (phone-intel startup sync)
- `src/messaging/agent.py` (phone-intel import and ingestion sync)
- `src/synthetic/persona_manager.py` (synthetic transparency fields)
- `src/static/index.html` (synthetic transparency UI and helpers)

## 9.5 Secret and personal-data review of staged diff

- Staged diff checked before commit: no credential/API key/token/password patterns,
  no private keys, no database connection strings.
- No real email addresses found. Long digit matches were only fake 555 test numbers in
  `src/tests/test_photon_memory.py` (`+14025550188`, `415-555-0199`).
- No `.env`, `.db`, SQLite file, backup, virtual environment, `__pycache__`, or runtime
  artifact was staged. `.env.example` is the tracked template and contains only
  non-secret memory defaults.
- `git diff --cached --check` passed. Staging mixed files did not change working-tree
  files.

## 9.6 Tests run after commit

- Working tree: `.venv/bin/python -m pytest -q src/tests/test_photon_memory.py
  src/tests/test_memory.py src/tests/test_honeypot.py` -> **54 passed**.
- Working tree: `.venv/bin/python -m pytest -q src/tests/test_synthetic.py` ->
  **12 passed**.
- Committed snapshot (`git archive ab8e6c6`, no unrelated working-tree changes):
  the same four focused files -> **66 passed**.
- Full suite was not rerun in this checkpoint. The previous full-suite result remains
  205 passed, 2 skipped, 3 failed (the known Twilio `PUBLIC_HOST` test mismatch).

## 9.7 Remaining uncommitted changes after checkpoint

Branch: `freebuff/packieai-persistent-memory` (implementation commit `ab8e6c6`,
plus this documentation commit).

Modified unstaged files:
- `docs/SYNTHETIC_PERSONAS.md`
- `src/core/database.py`
- `src/intelligence/phone_intel.py`
- `src/main.py`
- `src/messaging/agent.py`
- `src/static/index.html`
- `src/synthetic/persona_manager.py`
- `src/tests/test_platform.py`
- `src/tests/test_synthetic.py`

Untracked files: only the intentionally untracked backup directory
`backups/git-checkpoint-20261223T230054Z/`. No untracked memory implementation
files remain. No staged changes are pending.
