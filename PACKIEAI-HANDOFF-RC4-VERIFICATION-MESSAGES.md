# PackieAI RC4 Handoff - Verification Messages and Protected Code Access

Date: 2026-12-28
Branch: `development/packieai-rc4` (local only; not pushed, merged or deployed)
Base HEAD: `589c040eee1d3287de2f33d440c36a900ed28737`
Implementation commit: `1bcf137d625d3d4e75f88f3c9d9dd65ea2d82174`
Tests commit: `189c06fd80f72ddaccbfe8f92f7159cfd299281e`
Handoff commit: this file; see `git log -1 --format=%H` on the branch.

No production access, live provider message, live push, real-device test, push, merge
or deploy was done. All tests use synthetic messages and mocked Photon, AI and push
providers. PackieAI never uses or submits a verification code automatically.

## 1. Photon findings and provider limits

Official Photon documentation reviewed:

- List filtered verification codes:
  https://photon.codes/docs/beta/api/platforms/list-filtered-verification-codes
- WhatsApp channels:
  https://photon.codes/docs/beta/messaging/whatsapp
- WhatsApp Business:
  https://photon.codes/docs/beta/messaging/whatsapp-business
- SMS best practices:
  https://photon.codes/docs/beta/messaging/sms/best-practices

Findings:

- Photon does **not** expose filtered verification codes through a separate event or
  an API that returns the code. `GET /v1/projects/{projectId}/platforms/filtered-otp`
  (plus `/count` and per-resource paths) only records that a code reached a dedicated
  line. Entries contain metadata such as the receiving `handle`, `platform`,
  `receivedAt` and `resourceId` - never the code. It requires the `platforms:read`
  permission and is for spotting a quiet-but-working line, not for reading codes.
- Dedicated iMessage and personal WhatsApp lines filter inbound one-time codes before
  delivery to webhooks. A code filtered there never reaches PackieAI, so PackieAI
  cannot alert, store, reveal or copy it.
- SMS numbers generally do not filter these messages, so SMS codes can arrive as normal
  inbound messages and be handled by this path. Photon's filtered-OTP endpoints do not
  cover SMS.
- SMS short codes are unsupported by Photon; codes sent from short codes will not be
  delivered.
- WhatsApp Business registration codes are reserved and hidden; they are not delivered
  as normal messages.
- Therefore this implementation only handles codes that actually arrive in a delivered
  message. It does not assume every code arrives, and it does not poll or ingest the
  filtered-OTP metadata endpoints. A filtered-out code produces no PackieAI record or
  alert. Adding a "filtered code arrived (code unavailable)" audit view would be a
  separate follow-up.

## 2. Implementation

### Classification and no-reply path

- New `src/messaging/verification.py` classifies each delivered inbound message before
  contact memory, intelligence, AI generation, outbox or any reply path.
- Classes: `confirmed`, `suspected`, `ambiguous`, `none`.
  - Explicit verification-code wording with a code candidate is `confirmed`.
  - Explicit verification-code wording without an extractable code, or verification
    actions with a code candidate, is `suspected`.
  - A bare code with no verification wording, or a generic "code" word with a numeric
    candidate, is `ambiguous`; these go to operator review.
  - Normal messages continue through the existing AI/persona path. "Verify your
    account" style scam bait without verification-code wording does not suppress replies.
- Every verification class (`confirmed`, `suspected`, `ambiguous`) never generates or
  sends an AI reply, never creates an AI job or outbox row, and records
  `review_required` for ambiguous messages. Operator review can mark them reviewed.

### Redaction and data flow

- `src/api/messaging_routes.py` calls the pre-storage sanitizer. Raw webhook text is
  classified and redacted before the `WebhookEvent` row is stored. A code found in the
  event is held only in an internal encrypted `_packieai_verification` marker until the
  background worker processes the event, then the marker is stripped.
- `ConversationMessage.text` and content metadata store only redacted text, replacing
  each detected code with `[verification code hidden]`. The message metadata links to
  the verification record and sets `suppress_memory`.
- `src/messaging/agent.py` leaves the verification path before memory, intel,
  attribution, response claim, AI generation, outbox and reply. Evidence stores the
  redacted text; no code is stored in the conversation.
- Contact memory and conversation memory skip messages with `suppress_memory` or a
  `verification_uid`, including history/backfill paths.
- Evidence vault and public showcase feeds redact verification codes. The verification
  branch writes no analytics or attribution records. Logs use the existing redaction
  filter, extended in `src/core/log_redaction.py` with `mask_verification_codes`;
  verification logs contain classification and availability only.
- Operator alerts and PWA payloads use the generic `verification_message` event.
  `push.serialize_alert` includes alert metadata but never the code, message text,
  handle or other lock-screen content. Alert metadata contains only the verification
  UID, classification, review flag, conversation ID and project ID.

### Encryption, access control and retention

- Codes are stored only in `verification_messages.code_encrypted`, encrypted with a
  Fernet key derived from `SETTINGS_SECRET_KEY` using domain context
  `packieai-verification-codes:`. Production requires a `SETTINGS_SECRET_KEY` of at
  least 32 characters. Development/testing may use a local fallback.
- If encryption is unavailable in production, no plaintext is stored and the row keeps
  `code_status = encryption_unavailable`; the redacted message and alert remain.
- Access is scoped to the exact `project_id` and to owners captured in
  `verification_message_owners`. Owners are snapshotted from configured notification
  owners at capture time (falling back to the shared `api-key-operator` owner). This is
  owner isolation from the existing push model, not per-project operator roles.
- `src/api/verification_routes.py` exposes:
  - `GET /api/verification-messages?project_id=...` - list safe metadata only; never
    returns a code.
  - `POST /api/verification-messages/{verification_uid}/reveal` with
    `{"project_id": "...", "action": "reveal"|"copy"}` - returns an available code only
    after authorization and writes an audit row (`revealed` or `copied`).
  - `POST /api/verification-messages/{verification_uid}/review` with
    `{"project_id": "..."}` - marks a review-required record reviewed and audits it.
- Endpoints use the existing API-key / Cloudflare Access authentication and CSRF
  protection, and send `Cache-Control: no-store`. Cross-user or cross-project attempts
  return 404 and write an `access_denied` audit row. Expired or unavailable codes return
  410/409 and are audited. Reveal never sends or submits the code to any provider.
- Retention is `VERIFICATION_CODE_RETENTION_SECONDS`, default 300, clamped to 30-3600
  seconds (`src/config.py`, `.env.example`). Expired encrypted codes are erased and
  audited on list/reveal, and the notification worker leader loop purges them
  periodically. Expired rows remain as redacted metadata with `code_status = expired`.
- No automatic code-use or code-submission path exists.

### Dashboard and PWA

- `src/static/index.html` adds an authenticated Inbox verification card. It shows
  classification, code availability, review state and expiry; Reveal/Copy buttons call
  the protected endpoints only on operator action, and Mark reviewed updates review
  state. Revealed code state is cleared on refresh and the code is never included in the
  list payload.
- The existing alert Open button opens the related verification record in the Inbox.
- Service worker notification text remains generic; lock-screen payloads never contain
  codes or message content.

## 3. Schema changes

Added 3 tables in `src/core/models.py` and `src/core/schema.py`
(`VERIFICATION_ADDED_TABLES`); no Alembic migration was added. Startup schema creation
adds them to existing databases.

- `verification_messages`: UID, project/conversation/inbound-message/source identifiers,
  channel, classification, reason codes, review state, encrypted code, code status/error,
  purge timestamp, expiry and timestamps.
- `verification_message_owners`: verification ID, owner, project ID and capture time;
  unique per verification/owner.
- `verification_access_logs`: verification UID, project ID, owner, action, detail and
  timestamp for capture, reveal/copy, review, expiry, denied access and decryption errors.

Schema test updated: 43 RC3 + 8 RC4 + 1 hardening + 3 verification = **55 tables**;
`missing_verification_tables` is checked as empty.

## 4. Tests and checks

New file: `src/tests/test_rc4_verification_messages.py` (synthetic messages, mocked
Photon/AI/push; no live service). It has 24 tests covering:

- classifier confirmed/suspected/ambiguous/none cases and code extraction;
- raw event sanitization, no plaintext code in stored events or messages, marker round
  trip and removal;
- confirmed message produces no AI reply, no AI job, no outbox row, no memory/intel/
  analytics leak, redacted message/evidence and generic alert with no lock-screen code;
- suspected and ambiguous messages get no reply; ambiguous requires review;
- verification alert/PWA notification text never contains the code or handle;
- operator reveal/copy requires authorization, is audited, returns only the requested
  code, and no automatic submission path is used;
- duplicate webhook and repeated text do not duplicate records or alerts;
- cross-user and cross-project list/reveal/review access denied and audited, including
  API-key gate behavior;
- configured retention, expired-code erasure, non-revealable expired codes and audit;
- missing encryption key stores no plaintext and reports `encryption_unavailable`;
- log filter, public feed and memory backfill redaction;
- schema addition and 55-table count.

Commands and results on this branch:

```text
../scam-bot/.venv/bin/python -m pytest src/tests/test_rc4_verification_messages.py -q -rs --tb=short --disable-warnings
24 passed

../scam-bot/.venv/bin/python -m pytest \
  src/tests/test_rc4_verification_messages.py \
  src/tests/test_rc4_hardening.py \
  src/tests/test_rc4_pwa_push.py \
  src/tests/test_honeypot.py \
  src/tests/test_photon_memory.py \
  src/tests/test_memory.py \
  src/tests/test_rc4_memory.py \
  src/tests/test_rc4_conversation_continuity.py \
  src/tests/test_rc4_inbox_control.py \
  src/tests/test_rc2_hardening.py \
  --deselect src/tests/test_rc4_conversation_continuity.py::test_availability_postpones_due_action_and_whatsapp_window_expiry_never_sends \
  -q -rs --tb=short --disable-warnings
156 passed, 1 deselected
```

Existing tests updated for intended behavior:

- `test_rc4_hardening.py` schema count/loop includes verification tables.
- `test_rc4_pwa_push.py` expects only the dedicated `verification_message` alert for a
  verification-style message, not also a generic incoming alert.

Known pre-existing failure, not caused by this change: the deselected
`test_availability_postpones_due_action_and_whatsapp_window_expiry_never_sends` test
also fails on untouched base commit `589c040` when run in a clean worktree. Its fixed
`2026-01-15` date is now in the past, so the postponed action from the first part is
due during the second part's "now" check. It was not modified in this task.

The full repository suite was not run this turn. Python inline JS syntax check on the
dashboard script passed earlier in development; no browser UI automation was run.

## 5. Remaining limits

- Filtered Photon codes are invisible to PackieAI by design. There is no view or alert
  for metadata-only `filtered-otp` arrivals; only codes in delivered messages are
  handled.
- SMS and other unfiltered delivery remain provider-dependent; short codes are not
  delivered by Photon, and business WhatsApp registration codes are hidden.
- Classification is heuristic and English-centric. Obfuscated, split, misspelled or
  non-English code messages may be classified `none` and continue to normal handling.
  Ambiguous matches are intentionally conservative and require operator review.
- API-key access is a shared admin owner, not per-user isolation. Per-operator
  separation relies on verified Cloudflare Access identity. Owner access is a snapshot
  at capture time; later owner changes do not rewrite existing records.
- Changing `SETTINGS_SECRET_KEY` makes existing encrypted codes undecryptable. Reveal
  then returns 503 and writes a `decrypt_failed` audit row; no key-rotation or
  re-encryption flow was added.
- Expired codes are erased, but redacted verification metadata and audit rows remain
  until existing retention/cleanup policy is extended.
- No live Photon, push, real-device, browser end-to-end, multi-process worker or
  production migration test was performed.
