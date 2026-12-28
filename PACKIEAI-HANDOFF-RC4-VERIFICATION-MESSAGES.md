# PackieAI RC4 Handoff - Verification Messages and Protected Code Access

Date: 2026-12-28
Branch: `development/packieai-rc4` (local only; not pushed, merged or deployed)
Base HEAD: `589c040eee1d3287de2f33d440c36a900ed28737`

> **Follow-up 2026-12-28:** the isolated RC4 integration and deployment-readiness
> review is appended in section 8. Local follow-up commits after the baseline
> `3c73a8b88b4d066c54c1bc6d1968e0dab5be7fc8` were not pushed;
> `origin/development/packieai-rc4` remained at `3c73a8b88b4d066c54c1bc6d1968e0dab5be7fc8`.

Commits on this branch after `589c040`:

- `1bcf137d625d3d4e75f88f3c9d9dd65ea2d82174` - verification handling and protected operator access
- `189c06fd80f72ddaccbfe8f92f7159cfd299281e` - tests and alert coverage
- `5d7a7dcfb9681c6126f281301a1d984651842fa1` - initial handoff
- `344012bb465ed3bbdf38589cc1c96aa84fa5c93e` - audit fixes, expanded tests and dashboard review state
- Handoff update commit: this file; see `git log -1 --format=%H` on the branch.

No production access, live provider message, live push, real-device test, push, merge
or deploy was done. All tests and browser checks use synthetic messages and mocked
Photon, AI and push providers. PackieAI never uses or submits a verification code
automatically.

## 1. Photon findings and provider limits

Current official Photon documentation reviewed:

- List filtered verification codes:
  https://photon.codes/docs/beta/api-reference/verification-codes/list-filtered-verification-codes
  (the old `/docs/beta/api/platforms/list-filtered-verification-codes` URL now returns 404)
- WhatsApp channels: https://photon.codes/docs/beta/messaging/whatsapp
- WhatsApp Business: https://photon.codes/docs/beta/messaging/whatsapp-business
- SMS best practices: https://photon.codes/docs/beta/messaging/sms/best-practices

Current filtered-OTP contract:

- Endpoint: `GET /v1/projects/{projectId}/platforms/filtered-otp`, plus `/count` and
  per-resource paths. It requires the `platforms:read` permission.
- The `platform` enum accepts only `imessage` or `whatsapp`. SMS is rejected with 422
  and is excluded from filtered lists and counts.
- Entries expose exactly `handle`, `platform`, `receivedAt` and `resourceId`. The API
  never returns the code.
- No webhook or event delivers a filtered code. Filtering is provider-side.
- iMessage lines filter OTPs, including SMS messages received on iMessage lines.
  Personal WhatsApp lines filter OTPs. Dedicated-line filtered-code metadata can be
  checked without obtaining the code.
- Ordinary Photon SMS numbers generally do not filter OTPs. Short-code send/receive is
  unsupported. WhatsApp Business registration OTPs on Photon SMS numbers are hidden
  from inbox, history and events and reserved for Photon setup.

Distinguish the two paths:

- **Provider-filtered message:** Photon removes the code before webhook delivery (or
  never delivers the message). PackieAI has no record, alert, code or audit row. The
  `filtered-otp` endpoint only provides metadata about such arrivals and PackieAI does
  not poll or ingest it.
- **Webhook-delivered message:** The message reaches PackieAI. The RC4 path sanitizes,
  classifies, stores encrypted code material only for operator reveal/copy, and blocks
  AI reply and sink leakage. This is the only path this implementation handles.

Adding a "filtered code arrived (code unavailable)" metadata view would be a separate
follow-up. Short-code sends are not delivered by Photon, and business WhatsApp
registration codes are hidden.

## 2. Audit findings fixed in `344012b`

### Classification and message text

- Broadened verification wording and credential-action detection so unfamiliar sign-in
  wording (for example "use this one-time password", "login code", "reset password
  with ...") does not bypass classification.
- Added extraction for alphanumeric and 3-digit code candidates, plus a numeric-only
  generic "code" ambiguity rule. Ordinary text such as "My membership code is
  ZEBRA365." stays `none`, so normal AI behavior is preserved.
- Verification-like messages with no extractable code now replace all message text with
  `[verification message hidden]` instead of keeping possible code text.
- Redaction is boundary-safe and uses the same classifier as inbound handling, including
  log masking.

### Inbound sinks and side effects

- Moved `intel.register_contact` and contact creation after the verification exit.
  Verification-only conversations now create no contact, contact memory, memory fact,
  intelligence entity, AI generation job or outbox message.
- Verification messages are excluded from AI conversation history, contact history and
  memory retrieval (history and keyword search), not only memory ingestion.
- Worker retry errors are sanitized; logs record only the exception type and never the
  exception text or traceback. If a verification message has no extractable code, the
  log filter hides the whole line rather than guessing.
- Verified synthetic sinks: raw webhook event storage, retries/redelivery errors, logs,
  alerts and push payloads, analytics/attribution (none written), evidence, conversation
  history, transcript/contact/bundle/evidence exports, memory/retrieval rebuild paths.
  No code appears in any of these sinks in the tests.

### Encryption and unavailable/changed keys

- List serialization now checks decryptability. If the encryption key is missing or has
  changed, the list reports `code_available: false` and
  `code_status: encryption_unavailable`; reveal returns 503 and audits
  `decrypt_failed`.
- At capture, missing encryption stores no plaintext and records
  `code_status: encryption_unavailable`.
- No automatic use, submission or rotation/re-encryption path exists.

### Dashboard review state

- After an ambiguous verification message is marked reviewed, the card now shows
  `Ambiguous verification message (reviewed)` with a muted badge instead of the stale
  `Needs operator review` label, and the Mark reviewed button is removed.

## 3. Implementation summary

### Classification and no-reply path

- `src/messaging/verification.py` classifies each delivered inbound message before
  contact memory, intelligence, AI generation, outbox or any reply path.
- Classes: `confirmed`, `suspected`, `ambiguous`, `none`.
  - Explicit verification-code wording with a code candidate is `confirmed`.
  - Explicit verification-code wording without an extractable code, or verification
    actions with a code candidate, is `suspected`.
  - A bare code with no verification wording, or a generic "code" word with a numeric
    candidate, is `ambiguous`; these require operator review.
  - Normal messages continue through the existing AI/persona path. Generic "verify your
    account" scam bait without verification-code wording does not suppress replies.
- Every verification class never generates or sends an AI reply, never creates an AI
  job or outbox row, and skips memory, intel, attribution and analytics paths.

### Redaction and data flow

- `src/api/messaging_routes.py` calls the pre-storage sanitizer. Raw webhook text is
  classified and redacted before the `WebhookEvent` row is stored. A code found in the
  event is held only in an internal encrypted `_packieai_verification` marker until the
  background worker processes the event, then the marker is stripped. A preprocessing
  failure returns 503 so the provider can retry; failed background processing keeps no
  code in the stored error or logs and redelivery succeeds.
- `ConversationMessage.text` and content metadata store only redacted text or the full
  verification placeholder. Metadata links the verification record and sets
  `suppress_memory`.
- `src/messaging/agent.py` leaves the verification path before contact/intel creation,
  attribution, response claim, AI generation, outbox and reply. Evidence stores redacted
  text; no code is stored in the conversation.
- `src/memory/retrieval.py` excludes suppressed/verification messages from both prompt
  history and keyword retrieval.
- Evidence vault and public showcase feeds redact verification codes. Logs use
  `src/core/log_redaction.py` (`mask_verification_codes`), now classifier-based.
- Operator alerts and PWA payloads use the generic `verification_message` event.
  `push.serialize_alert` includes alert metadata but never the code, message text,
  handle or other lock-screen content. Metadata contains only the verification UID,
  classification, review flag, conversation ID and project ID.

### Encryption, access control and retention

- Codes are stored only in `verification_messages.code_encrypted`, encrypted with a
  Fernet key derived from `SETTINGS_SECRET_KEY` using domain context
  `packieai-verification-codes:`. Production requires a `SETTINGS_SECRET_KEY` of at
  least 32 characters. Development/testing may use a local fallback.
- Access is scoped to the exact `project_id` and to owners captured in
  `verification_message_owners`. Owners are snapshotted from configured notification
  owners at capture time (falling back to the shared `api-key-operator` owner). This is
  owner isolation from the existing push model, not per-project operator roles.
- `src/api/verification_routes.py` exposes:
  - `GET /api/verification-messages?project_id=...` - safe metadata only; never returns
    a code.
  - `POST /api/verification-messages/{verification_uid}/reveal` with
    `{"project_id": "...", "action": "reveal"|"copy"}` - returns an available code only
    after authorization and writes an audit row (`revealed` or `copied`). The dashboard
    Copy button uses this endpoint with `action: "copy"`.
  - `POST /api/verification-messages/{verification_uid}/review` with
    `{"project_id": "..."}` - marks a review-required record reviewed and audits it.
- Endpoints use existing API-key / Cloudflare Access authentication and CSRF
  protection, and send `Cache-Control: no-store`. Cross-user or cross-project attempts
  return 404 and write an `access_denied` audit row. Expired or unavailable codes return
  410/409 and are audited. Reveal never sends or submits the code to a provider.
- Retention is `VERIFICATION_CODE_RETENTION_SECONDS`, default 300, clamped to 30-3600
  seconds (`src/config.py`, `.env.example`). Expired encrypted codes are erased and
  audited on list/reveal, and the notification worker leader loop purges them
  periodically. Expired rows remain as redacted metadata with `code_status = expired`.

### Dashboard and PWA

- `src/static/index.html` has an authenticated Inbox verification card showing
  classification, review state, code availability and expiry. Reveal/Copy call the
  protected endpoint only on operator action; Mark reviewed updates review state.
  Revealed code state is cleared on refresh and never included in the list payload.
- The existing alert Open button opens the related verification record in the Inbox.
- Service worker notification text remains generic; lock-screen payloads never contain
  codes or message content.

## 4. Continuity test fix

`test_availability_postpones_due_action_and_whatsapp_window_expiry_never_sends` in
`src/tests/test_rc4_conversation_continuity.py` hardcoded `2026-01-15`, which is now in
the past, so the first postponed action became due during the later WhatsApp check. The
test now uses a date two days ahead of the current UTC date and computes the expected
`09:00 America/New_York` result with `ZoneInfo`. The intended assertions are unchanged:
zero sends, one scheduled result, the exact postponed due time, then the WhatsApp expiry
check. The test passes individually and in the full suite without deselection.

## 5. Schema changes

No schema changes were made by the audit fix. The three RC4 tables added earlier remain
in `src/core/models.py` and `src/core/schema.py` (`VERIFICATION_ADDED_TABLES`); no
Alembic migration was added. Startup schema creation adds them to existing databases.

- `verification_messages`: UID, project/conversation/inbound-message/source identifiers,
  channel, classification, reason codes, review state, encrypted code, code status/error,
  purge timestamp, expiry and timestamps.
- `verification_message_owners`: verification ID, owner, project ID and capture time;
  unique per verification/owner.
- `verification_access_logs`: verification UID, project ID, owner, action, detail and
  timestamp for capture, reveal/copy, review, expiry, denied access and decryption errors.

Schema test unchanged in count: 43 RC3 + 8 RC4 + 1 hardening + 3 verification = **55
tables**; `missing_verification_tables` is checked as empty.

## 6. Tests and checks

`src/tests/test_rc4_verification_messages.py` now has **39 tests** (synthetic messages,
mocked Photon/AI/push). Coverage includes:

- classifier cases, including unfamiliar, mixed, alphanumeric, 3-digit and ordinary
  text; unextractable verification text becomes the full placeholder;
- raw event sanitization, no plaintext code in stored events/messages, marker round trip
  and removal;
- confirmed verification creates no AI reply/job/outbox/contact/memory/intel/analytics,
  and leaks no code into evidence, alerts, logs, exports or history;
- suspected and ambiguous messages get no reply; ambiguous requires review;
- verification alert/PWA notification text never contains the code or handle;
- operator reveal/copy authorization, auditing, no automatic submission, and
  unavailable/expired behavior;
- duplicate webhook and repeated text do not duplicate records or alerts;
- cross-user and cross-project list/reveal/review access denied and audited, including
  API-key gate behavior;
- retention cleanup, expired-code erasure, non-revealable expired codes and audit;
- missing encryption key stores no plaintext; changed encryption key marks codes
  unavailable in list and audits `decrypt_failed` on reveal;
- log filter, public feed, memory backfill, AI history and retrieval redaction/exclusion;
- failed verification processing keeps no code in error/logs and redelivery retry
  succeeds;
- schema addition and 55-table count.

Commands and results on this branch:

```text
../scam-bot/.venv/bin/python -m pytest src/tests/test_rc4_verification_messages.py -q -rs --tb=short --disable-warnings
39 passed

../scam-bot/.venv/bin/python -m pytest -q -rs --tb=short --disable-warnings
433 passed, 3 skipped, 15 warnings in 63.99s
```

The 3 skips are the live Groq tests (missing live key/flag) and the live Modal provider
test (missing live flag/config). The previously deselected continuity test now runs and
passes in the full suite.

### Synthetic browser session

A temporary local harness (not committed; removed after testing) seeded synthetic
confirmed and ambiguous inbound verification messages, a synthetic six-digit code and a
synthetic alphanumeric/ambiguous case with two synthetic Cloudflare identities. It used
the real dashboard and API. The preview proxy rewrites `Host`; the harness accepted the
preview-host `Origin` only for that proxy case. Production CSRF validation code was not
changed; cookie/header token checks stayed active.

Observed results:

- **Desktop (1400x950):** Inbox opened; before reveal the verification card showed no
  code and had no code in the page. Reveal code displayed the synthetic code and toast
  `Verification code revealed. Access was audited.` Copy code wrote the same synthetic
  code to the clipboard, showed `Verification code copied. Manual operator use only.`
  and kept it in the card. `verification_access_logs` recorded `revealed` and `copied`
  for `owner-a@example.com`.
- **Ambiguous card:** showed `Needs operator review`, no code before reveal, and Mark
  reviewed produced toast `Verification message marked reviewed.` with a `reviewed`
  audit row. After the review-state UI fix, reload showed `Ambiguous verification
  message (reviewed)`, no stale `Needs operator review`, no Mark reviewed button and no
  leaked code.
- **Mobile (390x844):** Inbox and conversation opened; verification card and 44px-high
  Reveal/Copy buttons were visible inside the viewport; `scrollWidth` was 381 against
  `innerWidth` 390 (no page horizontal overflow); no code leaked before reveal.
- **Owner B authorization failure:** with a valid synthetic Cloudflare identity for an
  owner not in the capture snapshot, the list returned 0 items, the card had no
  verification controls or code, direct reveal returned 404, and the server logged
  `access_denied` / `owner_not_authorized` for `owner-b@example.com`.
- **Expired session:** after removing `owner-a` from the synthetic active tokens while
  the card was open, clicking Reveal showed toast `Could not reveal verification code:
  Your session expired or is not authorized. Sign in again.`, displayed the session
  expired banner, and revealed no code.

A browser screenshot was not taken; the checks above are DOM, API, clipboard and
database observations in the synthetic browser session.

## 7. Remaining limits

- **Classification is a heuristic, not a guarantee.** It is English-centric and uses
  finite keyword and candidate patterns. Obfuscated, split, misspelled, encoded or
  non-English code messages, and codes with no recognizable verification wording, may be
  classified `none` and continue through normal handling. PackieAI does not claim it can
  identify all possible codes.
- **Intentional generic-code limitation.** Bare alphanumeric codes without verification
  wording (for example a membership or order code) stay `none` to preserve normal AI
  behavior. Generic "code" wording is treated as ambiguous only for numeric candidates.
- **False positives are possible.** Ordinary bank/support messages that contain
  verification-like wording, or an order/checkout message with a numeric code and the
  word "code", can be hidden or held for operator review and receive no AI reply. A
  verification-like message with no extractable code is fully hidden rather than stored
  as text.
- **Provider-filtered codes are invisible by design.** No view, record or alert exists
  for metadata-only `filtered-otp` arrivals; only codes in delivered webhook messages
  are handled. SMS filtering remains provider-dependent; short codes are not delivered
  by Photon, and business WhatsApp registration codes are hidden.
- **Log masking is best-effort outside known codes.** For extracted codes the exact
  candidate is masked; verification-like lines with no extractable code are fully
  hidden. Non-verification log lines are not rewritten.
- **API-key access is a shared admin owner, not per-user isolation.** Per-operator
  separation relies on verified Cloudflare Access identity. Owner access is a snapshot
  of configured notification owners at capture time; later owner changes do not rewrite
  existing records, and multiple configured owners can see the same project's records.
- **Key changes are not rotated.** Changing `SETTINGS_SECRET_KEY` makes existing
  encrypted codes undecryptable. List reports `code_available: false` /
  `code_status: encryption_unavailable`; reveal returns 503 and audits `decrypt_failed`.
  No key-rotation or re-encryption flow was added.
- **Retention cleanup keeps metadata.** Expired codes are erased, but redacted
  verification metadata and audit rows remain until existing retention/cleanup policy is
  extended.
- **Coverage limits:** no live Photon, live push, real-device, screenshot, production
  migration or multi-process worker test was run. Browser checks used the synthetic
  preview harness and mocked identity; the temporary harness was removed.

## 8. Follow-up - isolated integration and deployment-readiness review (2026-12-28)

This follow-up used only synthetic contacts, messages, verification codes, test
credentials and mocked providers. No production service, live database, live Photon,
live OpenAI/Groq/Ollama, live Modal, live Web Push or real device was contacted. No
push, merge, deploy or production change was made; no real messages or secrets are
included in this handoff.

### 8.1 Verified repository state

- Branch: `development/packieai-rc4`; origin: `https://github.com/Mattjhagen/scam-bot.git`.
- Pre-work HEAD: `3c73a8b88b4d066c54c1bc6d1968e0dab5be7fc8`; remote branch was the same
  commit at the start of the work. Working tree was clean.
- Local RC4 history verified: `1bcf137`, `189c06f`, `5d7a7dc`, `344012b`, `3c73a8b`.
- Follow-up changes are local commits after `3c73a8b` (code/env fix, integration smoke
test, verification-test fix, handoff); see `git log --oneline 3c73a8b..HEAD`. They
were not pushed. The working tree was clean after the handoff commit.

### 8.2 Isolated environment and application run

All local test data and temporary artifacts were kept in the gitignored directory
`scam-bot-rc2/data/rc4_integration_test/`. The Python runtime was
`../scam-bot/.venv/bin/python`. Tests ran with `ENV=testing`, an isolated SQLite
`DATABASE_URL`, `API_KEY=test-api-key`, a synthetic `SETTINGS_SECRET_KEY` of 40
characters, and recording/evidence/export/attachment/report/backup directories
redirected into that folder. No live provider flags or live credentials were set.

Application startup check (synthetic API key/webhook secret, worker loops disabled):

```bash
cd /workspace/chats/b81734d163f872217f9b89a3/scam-bot-rc2
ISO="$PWD/data/rc4_integration_test"
env ENV=testing DATABASE_URL="sqlite:///$ISO/app.db" API_KEY="synthetic-api-key" \
  SETTINGS_SECRET_KEY="$(printf 's%.0s' {1..40})" \
  RECORDING_DIR="$ISO/recordings" EVIDENCE_DIR="$ISO/evidence" EXPORT_DIR="$ISO/exports" \
  ATTACHMENT_DIR="$ISO/attachments" REPORT_DIR="$ISO/reports" BACKUP_DIR="$ISO/backups" \
  PHOTON_WEBHOOK_SECRET="<local-synthetic-webhook-secret>" \
  PUSH_NOTIFICATIONS_ENABLED=false OUTBOX_WORKER_ENABLED=false \
  AI_GENERATION_WORKER_ENABLED=false FOLLOWUP_WORKER_ENABLED=false \
  PUSH_WORKER_ENABLED=false GEOIP_ENABLED=false \
  ../scam-bot/.venv/bin/python -m uvicorn src.main:app --host 127.0.0.1 --port 8011
```

Observed: `GET /health` returned 200 with `status=healthy`, `service=PackieAI`,
`version=1.0.0`, `database=ok`; `/dashboard/` returned 200; authenticated
`/api/notifications`, `/api/ai/providers` and `/api/conversations` returned 200.
Startup logged `Worker leader lease acquired: True`, seeds 12 entries and 5 personas,
and zero recovery counts. The server was stopped afterwards.

### 8.3 RC3-to-RC4 upgrade and rollback

Representative RC3 baseline: local `data/rc31_ui.db` (copied, never used in place).
It had 43 tables, no `alembic_version`, 0 users and 0 retention-policy rows, and 4
existing synthetic security-event rows. No message content was read or printed.
Synthetic rows were seeded into the copy (one user, one marked security event, one
retention policy) before testing.

Repeatable isolated check:

```bash
cd /workspace/chats/b81734d163f872217f9b89a3/scam-bot-rc2
../scam-bot/.venv/bin/python data/rc4_integration_test/rc3_upgrade_rollback_check.py
```

Observed (`RC3_CHECK_EXIT:0`):

- Before: **43 tables**, no `alembic_version`, synthetic rows present.
- After current `init_db()`: **55 tables** (43 RC3 + 8 RC4 + 1 hardening + 3
  verification); new tables: `outbox_messages`, `ai_generation_jobs`,
  `ai_provider_states`, `conversation_memory_facts`, `conversation_scheduled_actions`,
  `push_subscriptions`, `notification_settings`, `operator_alerts`, `runtime_leases`,
  `verification_messages`, `verification_message_owners`, `verification_access_logs`.
- All 43 RC3 tables kept their exact column lists; seeded rows remained intact; still
  no `alembic_version`. `init_db()` compatibility report: `{"upgraded": [], "notes": []}`;
  a second `ensure_schema_compatibility()` returned `upgraded: []`.
- Rollback A (restore pre-upgrade backup copy): **43 tables**, columns unchanged,
  synthetic rows intact, no `alembic_version`.
- Rollback B (archived RC3 code `7056b1a682191bc80edf0f25bb8634844c2fb8ed` running
  its `init_db()` on a copy of the upgraded database): `RC3_INIT_DB_OK`; the database
  stayed at **55 tables** with synthetic rows intact. Old code ignores additive tables,
  so code rollback does not require dropping them.
- Limitations: this is an empty local RC3 UI baseline, not a production backup. A real
  deployment needs an approved backup copy and restore drill, key escrow for
  `SETTINGS_SECRET_KEY`, and schema preflight. `create_all()` adds missing tables but
  cannot repair arbitrary column drift on existing tables; do not drop RC4 tables during
  code rollback (that deletes subscriptions, alerts, jobs and outbox history).
- Alembic: the repo has an old scaffold and only revision `0c9487f0df41`
  (`alembic/versions/0c9487f0df41_initial_schema.py`, dated 2026-10-15), not an
  RC3-to-RC4 migration chain. Startup does not invoke Alembic and creates no
  `alembic_version` table. The current upgrade path is startup `create_all()` plus
  `ensure_schema_compatibility()`.

### 8.4 Combined feature exercise

Added `src/tests/test_rc4_integration_smoke.py` (4 synthetic tests):

1. **Combined Inbox/outbox/verification/notifications/memory flow.** AI inbound webhook
   creates a reply, submitted outbox row and submitted generation job; a synthetic
   Photon delivery event moves it to `delivered`. Switching to manual mode makes a
   later inbound message skip AI generation and outbound send. A manual composer
   message is accepted as submitted/accepted-not-delivered and becomes delivered after
   its delivery event. Memory facts (synthetic name and interests) are stored and the
   next AI prompt includes facts from both before and during manual mode. A synthetic
   verification message creates no AI job, outbox row, contact/memory or reply; list
   hides the code, reveal returns it to the authorized operator, and dispatched push
   payloads contain no code, handle or sample text. Quiet-hours settings, silence set
   and clear, notification status, subscription privacy and test alert all pass.
2. **Modal provider path.** With all five Modal settings set to synthetic values and
   only `ModalAdapter` mocked with `httpx.MockTransport`, the webhook follows a 303
   continuation as POST then GET, sends all three required headers, records a submitted
   `modal` job, writes one outbox row and returns health without credentials or a live
   probe.
3. **Operator-review alert.** `set_operator_review()` records one owner-scoped
   `needs_human_review` alert with the job project ID and creates no outbox row.
4. **`.env.example` regression check.** No literal `\n` escape text remains;
   `PUSH_CLAIM_SECONDS`, `VERIFICATION_CODE_RETENTION_SECONDS`, Modal fields and
   `SETTINGS_SECRET_KEY` are documented.

Focused run:

```bash
cd /workspace/chats/b81734d163f872217f9b89a3/scam-bot-rc2
ISO="$PWD/data/rc4_integration_test"
ENV=testing DATABASE_URL="sqlite:///$ISO/pytest_verify.db" API_KEY=test-api-key \
  SETTINGS_SECRET_KEY="$(printf 's%.0s' {1..40})" \
  RECORDING_DIR="$ISO/recordings" EVIDENCE_DIR="$ISO/evidence" EXPORT_DIR="$ISO/exports" \
  ATTACHMENT_DIR="$ISO/attachments" REPORT_DIR="$ISO/reports" BACKUP_DIR="$ISO/backups" \
  ../scam-bot/.venv/bin/python -m pytest src/tests/test_rc4_verification_messages.py \
  src/tests/test_rc4_integration_smoke.py -q -rs --tb=short --disable-warnings
# 43 passed, 1 warning in 6.25s
```

Full suite:

```bash
cd /workspace/chats/b81734d163f872217f9b89a3/scam-bot-rc2
ISO="$PWD/data/rc4_integration_test"
ENV=testing DATABASE_URL="sqlite:///$ISO/pytest_full3.db" API_KEY=test-api-key \
  SETTINGS_SECRET_KEY="$(printf 's%.0s' {1..40})" \
  RECORDING_DIR="$ISO/recordings" EVIDENCE_DIR="$ISO/evidence" EXPORT_DIR="$ISO/exports" \
  ATTACHMENT_DIR="$ISO/attachments" REPORT_DIR="$ISO/reports" BACKUP_DIR="$ISO/backups" \
  ../scam-bot/.venv/bin/python -m pytest -q -rs --tb=short --disable-warnings
# 437 passed, 3 skipped, 3 warnings in 60.94s; PYTEST_EXIT:0
```

Skips are the two opt-in live Groq tests (no live key/flag) and the opt-in live Modal
endpoint test (`AI_MODAL_LIVE_TEST` not set); no live provider was called.

#### Gaps found and fixed in this follow-up

- **`.env.example` malformed line 141.** Real newlines had been replaced by literal
  `\n` text, merging `PUSH_CLAIM_SECONDS=120`, the retention comment and
  `VERIFICATION_CODE_RETENTION_SECONDS=300` into one 235-character value. Fixed to
  separate lines; covered by the regression check above.
- **Missing operator-review alerts.** `set_operator_review()`, startup review recovery
  and the budget-alert path used `job.project_id`, but `AIGenerationJob` has no such
  attribute/column; the exception was swallowed. Fixed with
  `provider_manager._job_project_id(job)` reading the project ID already stored in job
  metadata. Regression test and production-style check now observe the alert row.
- **Flaky 3-digit verification test.** The full suite found `123` matching random
  UUID/ciphertext text inside serialized blobs. The test now checks structured text
  fields for short numeric codes and full blobs for codes of 4+ characters; this is a
test-assertion correction, not a product redaction change.

No other functional gaps appeared in the combined flow: AI/manual handoff, manual
composer, outbox status, delivery events, verification blocking/reveal, notification
controls, memory continuity and the Modal mocked path all passed together.

### 8.5 Modal provider wiring and remaining configuration

The code is wired to use Modal for reply generation:

- `modal_client.modal_any_config()` is true when any of `AI_MODAL_BASE_URL`,
  `AI_MODAL_MODEL`, `AI_MODAL_VLLM_API_KEY`, `AI_MODAL_PROXY_TOKEN_ID`,
  `AI_MODAL_PROXY_TOKEN_SECRET` is set. `provider_for_new_job()` returns `modal` when
  any is set, else `legacy` only when `AI_LEGACY_GENERATION_ENABLED` is true; otherwise
  it returns `modal` and fails closed. All five values are required for a usable call.
- With no Modal configuration, `ENV=testing/test/development` keeps the legacy helper
  path. In production, no Modal configuration creates a `modal` job that ends in
  `operator_review` with `modal_not_configured`; no legacy generation, Photon send or
  outbox row occurs (verified with a synthetic production-mode webhook). A partial
  configuration also fails closed as misconfigured.
- Complete configuration sends `Authorization`, `Modal-Key` and `Modal-Secret` to the
  HTTPS OpenAI-compatible endpoint, follows 303 only as a bounded GET continuation,
  and uses retry/circuit/budget logic. Health is local-state only: `live_probe=false`.
- Production-style synthetic check result: webhook 200; legacy generator calls 0;
  Photon sends 0; job `('modal', 'operator_review', 'modal_not_configured')`; outbox 0;
  a project-scoped review alert was recorded (push status `suppressed` because push was
disabled in that isolated run); Modal health `status=not_configured`, `configured=false`,
  `usable=false`; no synthetic API key/secret appeared in the health response.

Remaining Modal work before live use:

1. Obtain the real endpoint URL and model name from Addendum 9 (not present in this
   checkout; none was hardcoded) and set `AI_MODAL_BASE_URL` and `AI_MODAL_MODEL`.
2. Set the three credentials only in server-side secrets/env: `AI_MODAL_VLLM_API_KEY`,
   `AI_MODAL_PROXY_TOKEN_ID`, `AI_MODAL_PROXY_TOKEN_SECRET`. Leave them blank in `.env.example`.
3. Confirm externally that the Modal deployment keeps `min_containers=0`; no Modal
   deployment file is present in this repo and health checks never wake a GPU.
4. Run the opt-in live smoke only after separate approval with
   `AI_MODAL_LIVE_TEST=1` and real server-side configuration; verify a real 303
   continuation, cold-start/deadline behavior, real usage/billing and a non-secret log
   check. This was not run here.
5. Groq and Ollama fallbacks remain disabled/unapproved and were not tested live.

### 8.6 Single-worker restriction and deployment blockers

Confirmed in code and handoffs: background workers check the `worker_leader` lease in
`runtime_leases`; conversation locks, outbox claims and generation handoff use database
leases. Tests exercise independent connections/threads, **not separate OS processes or
replicas**. SQLite has one writer, and the leader guard cannot detect a process that is
paused, partitioned from the database or running old code. **Multi-worker deployment
remains unsupported/blocked; keep exactly one worker/leader.**

Prioritized blockers and next steps:

1. **P0 - Complete Modal configuration and approve live verification.** Without the
   endpoint/model and three credentials, production holds every AI reply for operator
   review. Do not enable automatic replies until the opt-in live smoke and a synthetic
   canary pass against the real deployment.
2. **P0 - Keep single-worker deployment / decide scaling path.** Do not deploy multiple
   app workers or replicas on SQLite. If >1 worker is needed, first run a separate
   multi-process deployment test or migrate database/locking to a supported multi-writer
   engine and re-verify idempotency and leases.
3. **P0 - Approve backup, restore and schema-runbook for the real database.** Existing
   tests and the isolated check cover an empty local RC3 baseline only. Before deploy:
   take a verified backup of the approved RC3 database, test restore, verify 43 RC3
   tables/columns, preflight drift, and store `SETTINGS_SECRET_KEY` with the backup.
   The Alembic scaffold has no RC4 migration chain; either add a reviewed migration/
   baseline-stamp plan or document and rehearse the existing startup additive upgrade.
4. **P0 - Real-device/live-provider checks remain unverified.** No live Photon, Modal,
   Groq/Ollama, Web Push, Cloudflare Access, HTTPS or real iPhone/Android test was run.
   Push `sent` means service acceptance, not device display. Use the existing mobile
   push checklist separately after deploy approval.
5. **P1 - Verify production environment documentation and startup checks.** Confirm
   production values for Twilio, `PUBLIC_HOST`, `OPENAI_API_KEY`, `API_KEY`,
   `SETTINGS_SECRET_KEY`, `PHOTON_WEBHOOK_SECRET`, VAPID keys/subject and Cloudflare
   Access. `.env.example` is now syntactically clean. Startup errors/warnings must be
   reviewed in the deploy log without printing secrets.
6. **P1 - Confirm operational limits with the operator.** API-key callers share one
   owner; per-operator isolation needs verified Cloudflare Access. There are no
   per-project operator roles, no alert purge policy, and key changes make existing
   encrypted subscriptions/codes/AI keys unreadable until the old key is restored.
   Document recovery/rotation with the database backup.
7. **P2 - Verification-message follow-ups.** The classifier remains heuristic and
   English-centric; provider-filtered OTP metadata is not ingested; retention cleanup
   keeps redacted metadata/audit rows. These are documented limits, not new regressions.
