# PackieAI RC4 Handoff - Verification Messages and Protected Code Access

Date: 2026-12-28
Branch: `development/packieai-rc4` (local only; not pushed, merged or deployed)
Base HEAD: `589c040eee1d3287de2f33d440c36a900ed28737`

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
