# PackieAI RC2 — Final Release Hardening Handoff

Date: 2026-12-23
Worktree: `/Users/matt/Developer/PackieAI-RC2`
Branch: `integration/packieai-rc2`
Status: **Local release-hardening checkpoint complete. Not pushed, not deployed, no production or R510 access, no source branch changes.**

---

## 1. Exact branch and commit hashes

| Item | Value |
| --- | --- |
| Host | `Mattys-MacBook-Air-862.local` (local MacBook, not R510) |
| Working directory | `/Users/matt/Developer/PackieAI-RC2` |
| Branch | `integration/packieai-rc2` |
| Original expected HEAD | `9da1c9d00a16719a7f75281e28c64468b5eab6ee` |
| Starting HEAD at verification | `63ddaa44202d4e87c05d7a564b354edcf130385b` |
| Integration merge commit | `2912ca1f33ba6ae7f38b502a086b68f2af4a1b5a` (parents `441b0ac`, `41ea063`) |
| Starting HEAD parent | `9da1c9d00a16719a7f75281e28c64468b5eab6ee` |
| Release-hardening commit | Commit that adds this file; see `git log -1 --format=%H -- CHATGPT-HANDOFF-PACKIEAI-RC2-HARDENING.md` |

Environment check result before any change:

- Hostname, working directory, branch and handoff file matched.
- `git status --porcelain=v1` showed only ` D Scam-calls/.gitignore` (the documented macOS case collision).
- HEAD was `63ddaa4`, one commit after the expected `9da1c9d`. The commit was inspected (`git diff --name-status 9da1c9d 63ddaa4`): it is a direct descendant and changes only `CHATGPT-HANDOFF-PACKIEAI-RC2.md` (+184/-264). Per owner confirmation, `63ddaa4` was accepted as the RC2 starting checkpoint. History was not reset.
- `441b0ac` is **not** assumed to be the production baseline.

Nothing was pushed, deployed, stashed, rebased, reset or cleaned. Other worktrees and source branches were not touched.

---

## 2. Changed files in the release-hardening commit

Removed tracked paths:

- `Scam-Calls`
- `Scam-calls/.gitignore`

Added:

- `scam-calls/.gitignore`
- `scam-calls/README.md`
- `src/tests/test_rc2_hardening.py`
- `CHATGPT-HANDOFF-PACKIEAI-RC2-HARDENING.md`

Modified:

- `src/memory/contact_memory.py`
- `src/memory/policy.py`
- `src/messaging/agent.py`
- `src/api/messaging_routes.py`
- `src/main.py`
- `src/static/index.html`
- `src/tests/test_photon_memory.py`

No database, secret, `.env`, message export, backup, screenshot or runtime artifact is committed.

---

## 3. Task 1 — Naming collision resolution

Findings:

- Both tracked paths contained a single newline byte (same blob `8b137891791fe96927ad78e64b0aad7bded08bdc`).
- History: `1310b3c Create Scam-Calls` and `1467fc3 Create .gitignore` (merged by `247e119`). The second commit added `Scam-calls/.gitignore`, showing intent to have a folder with a `.gitignore`.
- No code or configuration referenced either path (`git grep -i "scam-calls"` outside handoff docs returned no matches).
- On macOS (case-insensitive) the two names collide; Git could not check out both. On Linux they would be two unrelated entries.

Resolution:

- Replaced both empty placeholders with one distinct lowercase folder `scam-calls/`.
- `scam-calls/.gitignore` keeps local recordings out of Git (`*`, `!.gitignore`, `!README.md`).
- `scam-calls/README.md` documents the folder purpose.
- Verified `git ls-files` has zero case-insensitive duplicate paths (checked by lowercasing all tracked paths).
- Compatible with macOS and Linux case handling. Worktree is clean after the commit.

---

## 4. Task 2 — Legacy memory isolation review

Defects found before the fix:

1. `contact_memory.get_or_create_contact` silently adopted a legacy contact (no recorded project) into the first incoming Photon project.
2. `agent._handle_photon_event_inner` silently assigned a legacy conversation (no recorded project) to the next incoming project.
3. `contact_memory.contact_conversations` matched unlinked legacy conversations by handle + channel only, ignoring project. It could also attach a conversation linked to another contact, and mutated `metadata_json`.
4. `contact_memory.backfill_missing_contacts` called `normalize_project(None)`, which could attach legacy conversations to the configured default project.
5. `policy.is_trusted_sender` treated empty `TrustedSender.project_id` as wildcard for every project.
6. The legacy message-id dedupe query in `agent.py` searched all projects by `external_id`, so the same provider message id in another project returned the first project's conversation id.
7. `policy.probe_contact_memory` and `serialize_memory` displayed the configured default project for unassigned legacy contacts.

Fixes (fail-closed):

- Added `recorded_project(metadata)` to read only the project actually recorded on a record.
- `normalize_project(None)` still uses `PHOTON_PROJECT_ID`; explicit `""` stays unassigned.
- Contact matching requires exact recorded project equality. Legacy unassigned contacts are never adopted into a named project. If duplicate ambiguous legacy contacts exist for the same handle/platform/project, a new isolated contact is created.
- Conversation matching requires exact recorded project equality. Legacy unassigned conversations are never assigned to an incoming project.
- `contact_conversations` returns only conversations linked to that contact or legacy matches with equal handle, platform and recorded project. It no longer steals conversations owned by another contact and no longer mutates metadata.
- `backfill_missing_contacts` uses the conversation's recorded project, not the default project.
- Trusted sender rows require exact project equality. `platform="*"` still matches any platform within the same project. Deployment-level `PHOTON_TRUSTED_HANDLES` and registered `User` entries remain global operator allowlists by design (documented limitation).
- Dashboard trusted sender form now has an exact Photon project ID field and sends `project_id`.
- Message-id legacy dedupe is scoped to the same channel and recorded project.
- Serialization and probe report only the recorded project.

Regression tests added in `src/tests/test_rc2_hardening.py`:

- `test_legacy_contact_and_conversation_not_adopted_by_project`
- `test_ambiguous_duplicate_legacy_contacts_fail_closed`
- `test_legacy_conversations_and_deletion_stay_in_project_boundary`
- `test_trusted_sender_cannot_cross_project_boundaries`
- `test_same_provider_message_id_is_isolated_by_project`

Existing `test_configurable_trusted_sender_and_auth` was updated to specify `project_id="pho_prj_mem2"` for its trusted sender. Assertions were not weakened; the stricter project policy required an explicit project.

---

## 5. Task 3 — Migration rehearsal (isolated synthetic databases only)

Baseline schema source: commit `40f5039` (`src/core/models.py`), which has 38 tables and none of the five new memory tables. Synthetic fixture contained 1 contact with memory/facts/classification, 2 conversations, 5 messages, 1 case, 1 evidence item, and 1 conversation link. No production database was accessed.

Procedure and results (all files under `/tmp`, not committed):

1. Created baseline SQLite database from baseline models and seeded historical records. Baseline counts: contacts=1, contact_memories=1, memory_facts=1, scam_classifications=1, conversations=2, conversation_messages=5, cases=1, evidence_items=1.
2. Created a consistent backup with the SQLite online backup API. Backup `PRAGMA integrity_check` = `ok`.
3. Started RC2 (app lifespan via `TestClient`, `init_db()` / `create_all()`) against a copy of the legacy database in two separate processes.
   - Run 1: HTTP 200 `/health` (`service=PackieAI`, `database=ok`), seed added 12, personas added 5.
   - Run 2: HTTP 200, seed added 0, personas added 0.
4. Results:
   - All five additive tables created: `memory_summary_segments`, `processed_messages`, `trusted_senders`, `memory_retention_policies`, `synthetic_session_memories`.
   - All historical counts unchanged after both startups.
   - Repeated startup idempotent (same counts, `processed_messages` = 0).
   - `PRAGMA integrity_check` = `ok`.
   - Legacy contact metadata unchanged (no project silently assigned).
5. Restored the backup into a separate database file: counts matched baseline exactly, restored database contained only baseline tables, integrity check = `ok`.

Migration implication: startup `create_all()` creates the five additive tables automatically. No Alembic revision was added. If production uses Alembic exclusively, generate an additive revision for the five tables before deploy. Backups and restoration work with the additive schema.

---

## 6. Task 4 — Message processing reliability review

Inspected durable dedupe (`ProcessedMessage` unique `(channel, project_id, external_id)`), webhook event dedupe, per-conversation `asyncio.Lock`, `process_webhook_event_async`, and outbound Photon idempotency keys. All tests use mocked providers only.

Verified defects and fixes:

1. **Accepted event failed processing, then provider redelivery was dropped.** The webhook route returned `duplicate: true` for any existing `WebhookEvent`, even when `processed=false` after a failure. Fixed: redelivery of an unprocessed message event schedules processing again. Durable dedupe still prevents duplicate inbound processing/replies.
2. **Crash/restart between webhook acceptance and background processing left the event permanently unprocessed.** Added `resume_pending_webhook_events()` in `agent.py`, started as a background task in the app lifespan. It processes unprocessed message webhook events (up to 50 oldest per startup).
3. **Cross-project message-id dedupe collision** (see Task 2 item 6): fixed by scoping to channel + recorded project.

Tests added:

- `test_failed_webhook_event_is_retried_on_provider_redelivery`
- `test_resume_pending_webhook_events_after_restart`
- `test_same_provider_message_id_is_isolated_by_project`

Remaining reliability scenarios and architectural limitations (not fully fixed):

- **No exactly-once guarantee.** Outbound delivery is not in the same transaction as the database commit.
  - Reply sent, then DB commit fails/crashes before recording: provider retry can re-process the message. Duplicate response is prevented only if Photon honors the `Idempotency-Key` (`reply-<inbound id>`, `photo-<inbound id>`). A local transactional outbox is not implemented.
  - Outbound `send_text` fails with `PhotonError`: the inbound message is still committed and deduped, no outbound record is written, and the reply is not automatically retried. Operator review or a future retry queue is required.
  - Text duplicate window only covers text messages; attachment/voice duplicates rely on provider message id / `ProcessedMessage`.
  - Conversation lock is in-process per event loop. It serializes one uvicorn worker only. Multiple workers/replicas would need a database or Redis lock.
  - Failed events are retried on provider redelivery or app restart only; there is no periodic retry scheduler. `resume_pending_webhook_events` handles the first 50 per startup.

---

## 7. Task 5 — Security review

Reviewed without weakening existing controls:

- **Photon webhook signature:** HMAC-SHA256 over `webhook-id.timestamp.raw_body`, timestamp tolerance 300s, constant-time compare; production rejects unsigned webhooks unless `ALLOW_UNSIGNED_WEBHOOKS=true`; malformed/oversized JSON depth rejected; failures logged. Preserved.
- **API authentication:** `X-API-Key` via `_require_api_key`; production missing key returns 503, wrong/missing key returns 403; all memory, synthetic-memory, trusted-sender, retention and deletion routes depend on it. Preserved.
- **Cloudflare Access:** middleware gates dashboard/API when `CF_ACCESS_TEAM_DOMAIN` and `CF_ACCESS_AUD` are set, with production dashboard blocked if gate is not configured; only health/webhooks/tracked-links/telephony/public are public prefixes. Preserved.
- **Log redaction:** phone masking filter installed at startup; routine agent logs masked; stored records unchanged. Preserved.
- **Contact/project memory isolation:** strengthened as described in Task 2 (fail-closed legacy handling, exact project equality for trusted sender rows and dedupe). No cross-project silent adoption remains.
- **Retention/deletion:** retention removes only old messages/facts/segments, never cases or evidence; per-contact deletion uses project-scoped conversation lookup. Verified by tests and browser checks.
- **Synthetic simulation isolation:** synthetic memories stay in `synthetic_session_memories`, separate from real contacts/conversations/cases/evidence; routes authenticated. Preserved.
- **Credentials:** `.env.example` has non-secret defaults only; AI provider keys are Fernet-encrypted in DB and masked in API responses; no credential values added or exposed in this change or handoff. API key remains in browser `localStorage` as an existing design choice.
- **Native attachment delivery/fallback:** upload/send failure falls back to tracked link text; neutral `IMG_<number>.jpg` filename; idempotency key on send; failures logged by exception type only. Preserved; live Photon attachment still requires one authorized post-deploy check or `PHOTON_IMAGE_DELIVERY=link`.
- **Stored XSS in conversation/memory rendering:** reviewed escape usage (`esc()`) in memory inspector, trusted sender table, retention and Inbox thread/bubbles. Browser test seeded `<img src=x onerror=...>` payloads in contact name, summary, fact, and message; no payload executed and no injected elements were created in memory inspector or conversation thread.
- **PWA caching:** service worker caches only `/dashboard` shell/static assets (network-first), not `/api` responses. Browser check confirmed cache `packieai-shell-v2`, active service worker, and offline shell reload. No authenticated API data is cached by the service worker.

No deceptive tracking, unauthorized collection or authentication bypass was added.

---

## 8. Task 6 — Deployment and rollback preparation (not executed)

No R510 command was run. Production deployment is **not authorized**.

### 8.1 Pre-deploy discovery (read-only, run on R510 only after approval)

Do not assume `441b0ac` is the production baseline. First record actual state, without printing secret values:

```bash
# Running container and image
docker ps --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}'
docker inspect <container> --format 'image={{.Image}} ref={{.Config.Image}} cmd={{json .Config.Cmd}}'
docker inspect <container> --format '{{json .Mounts}}'

# App directory / deployed Git commit (from compose working dir label if present)
docker inspect <container> --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}'
# In the actual app dir:
git rev-parse HEAD && git status --short && git log -1 --oneline
# If deployed from an image without Git metadata, record image ID + digest and compare with built commit.

# Database path and Docker volume
docker inspect <container> --format '{{range .Config.Env}}{{println .}}{{end}}' | cut -d= -f1   # variable names only
docker inspect <container> --format '{{range .Mounts}}{{.Type}} {{.Name}} {{.Destination}}{{println}}{{end}}'
docker volume inspect <volume-name>

# Worker count and startup behavior
docker inspect <container> --format '{{json .Config.Cmd}}'
docker top <container> -eo pid,args
# Confirm one uvicorn process with no --workers > 1. If systemd: systemctl cat scambot; ps -ef | grep uvicorn

# Startup/migration behavior in the actually deployed image
# Inspect image entrypoint/cmd and check whether alembic_version table exists in the DB (read-only).
```

Required environment variable **names** to confirm (never echo values; list names only with `cut -d= -f1` / compose inspection):

`ENV`, `DOMAIN`, `PUBLIC_HOST`, `TRACKED_LINK_BASE`, `API_KEY`, `OPENAI_API_KEY`, `OPENAI_*`, `PHOTON_API_KEY`, `PHOTON_PROJECT_ID`, `PHOTON_WEBHOOK_SECRET`, `PHOTON_TRUSTED_HANDLES`, `PHOTON_IMAGE_DELIVERY`, `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_PHONE_NUMBER`, `TTS_PROVIDER`, `EDGE_TTS_VOICE`, `STT_PROVIDER`, `REQUIREMENTS`, `REDIS_URL`, `DATABASE_URL`, `CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD`, `SETTINGS_SECRET_KEY`, `LOG_MASK_PHONE_NUMBERS`, `ALLOW_UNSIGNED_WEBHOOKS`, `TRUST_PROXY_HEADERS`, `MEMORY_ENABLED`, `MEMORY_MESSAGE_RETENTION_DAYS`, `MEMORY_FACT_RETENTION_DAYS`, `MEMORY_RECENT_MESSAGES`, `MEMORY_SEGMENT_MESSAGES`, `MEMORY_ROLLING_SEGMENTS`, `HONEYPOT_*`, `TRACKED_PREVIEW`, `TUNNEL_TOKEN` (if tunnel stack), and other keys present in the deployment `.env` (names only).

Determine and record:

- Actual running container name and image ID/digest.
- Currently deployed Git commit (or image provenance if no Git checkout).
- SQLite DB path inside container/volume (compose default `sqlite:////app/data/scam_bot.db`, volume `scambot-data`) and confirm by mount + env name.
- Application worker count (must be one).
- Existing startup behavior: current code calls `validate_startup()` in production, then `init_db()` (`Base.metadata.create_all()`), `seed_database`, `seed_personas`. Check whether production separately runs Alembic and whether `alembic_version` exists.

### 8.2 Required pre-deploy backup

Immediately before any approved deployment, create a consistent, integrity-checked production database backup. Never deploy without it.

1. Record backup timestamp, current image ID, deployed commit, and container name.
2. Run the existing encrypted backup (`deploy/backup.sh` with `BACKUP_PASSPHRASE` supplied through the shell environment; never print it) **or** take a raw SQLite online backup from the running container/volume.
3. Verify the backup: decrypt/list archive or run `PRAGMA integrity_check` on the raw SQLite copy, record SHA-256 checksum, and store it outside the container/volume with restricted permissions.
4. Keep both raw and encrypted copies until post-deploy verification succeeds.

### 8.3 Deployment procedure (future approved run only; single-worker)

1. Obtain explicit owner approval and push/checkout the approved commit on the R510 (not part of this task).
2. Complete pre-deploy discovery, confirm the previous production baseline (do not assume `441b0ac`), and complete/verify the backup.
3. Build the new image from the approved commit, recording the previous image ID/tag for code rollback.
4. Rebuild and recreate only the `scam-bot` app container with **one worker** (keep `uvicorn src.main:app --host 0.0.0.0 --port 8000` without `--workers`; keep one replica). Leave Redis, Caddy/cloudflared, volumes and `.env` untouched. Keep the existing `command`/`limits`/network settings from the actual production compose/systemd unit.
5. On startup confirm the five additive tables exist (`memory_summary_segments`, `processed_messages`, `trusted_senders`, `memory_retention_policies`, `synthetic_session_memories`). If production uses Alembic, apply the additive migration first and verify `alembic_version`.
6. Verify `/health` returns `service: PackieAI` and `database: ok`; `/dashboard/`, `/dashboard/sw.js`, `/dashboard/manifest.webmanifest` and icons return 200 (behind Cloudflare Access).
7. Verify unauthenticated `/api/memory/*` routes return 403 (or 503 if API key misconfigured) and authenticated calls return 200. Verify existing conversations, cases, evidence and facts still load.
8. Verify retention/deletion and trusted sender controls in the dashboard work; confirm data counts did not drop unexpectedly.

### 8.4 Post-deploy Photon messaging and persistent memory verification

Use only an authorized test conversation (owner-controlled test handle registered or trusted for the deployed Photon project); do not message a real scammer and do not send real external calls.

1. Confirm Photon webhook points to `https://<PUBLIC_HOST>/webhooks/photon` and logs show signature verification accepted.
2. Send an authorized test message from the owner test handle to the Photon number.
3. Verify in the authenticated dashboard/API: a `ConversationMessage` inbound row and outbound reply appear; a `Contact` record exists for the correct Photon project (`metadata_json.project_id`); `GET /api/contacts/{id}/memory` shows long-term summary, remembered fact(s) with source message id, and message history.
4. Run `POST /api/memory/testing/probe` for that contact and confirm `isolation_ok: true` and no message is sent.
5. Send a second authorized message and confirm the reply uses remembered context; optionally test a distinct project/handle and confirm memory is not shared.
6. If the dashboard trusted sender table is used, add the owner test handle with the exact deployed Photon project id, confirm the plain trusted reply, then remove it and confirm persona mode resumes on the next message.
7. Verify one native Photon image attachment send works, or set `PHOTON_IMAGE_DELIVERY=link` and verify the tracked-link fallback.

### 8.5 Rollback procedure

1. **Prefer code-only rollback when database compatibility permits.** All five new tables are additive and ignored by older code. If post-deploy symptoms are code-related and data is intact:
   - Stop/restart only the `scam-bot` container using the previously recorded image ID/tag (or checkout the previously recorded production commit, **not assumed to be `441b0ac`**).
   - Keep the database, volume, `.env`, Redis and proxy untouched. New tables may remain.
   - Verify `/health`, dashboard, existing conversations/cases/evidence and memory endpoint auth.
2. **Database restoration requires explicit owner approval** and loses data written after deployment.
   - Before restoring, make a safety backup of the current database (consistent SQLite backup + integrity check).
   - Account for all messages/facts/conversations/cases/evidence received after deployment; export or record them if needed. Restoring the pre-deploy backup overwrites that window.
   - With explicit approval only: stop only `scam-bot`, restore the pre-deploy backup using `deploy/restore.sh` into the data directory (or the raw SQLite backup method), verify `PRAGMA integrity_check`, start `scam-bot`, and verify health/data plus post-deploy message gap.
3. **Schema cleanup only if ever required:** after another verified backup and explicit approval, drop only the five new tables. Never run `docker compose down -v`, never delete Docker volumes or Caddy data. Never force-push, hard reset or clean the repository.

---

## 9. Task 7 — Regression verification

All checks used synthetic fixtures and mocked external providers. No real messages, calls, SMS or attachments were sent. No test or security control was weakened.

### Automated tests

- Command: `.venv/bin/python -m pytest src/tests -q`
- Result: **225 passed, 2 skipped, 0 failed**, 1 warning (deprecation), 10.68 s.
- Skipped: 2 optional live Groq tests (`GROQ_API_KEY` not set).
- New hardening tests: **7 passed** in `src/tests/test_rc2_hardening.py`.
- Focused memory/hardening run (`test_rc2_hardening.py`, `test_photon_memory.py`, `test_memory.py`): **39 passed**.

### Browser checks

Tool: Playwright Chromium against local `uvicorn` with isolated synthetic SQLite DB and synthetic seeded contact/memory/conversation (no external calls). Desktop 1440×900 and mobile 390×844; dark and light themes. Stored XSS sentinels were seeded in contact name, summary, fact, and message.

**Result: 48 passed, 0 failed.** Covered:

- Desktop dashboard load; unauthenticated `/api/contacts` returned 403.
- API key entered through Settings and saved in browser storage.
- Contact memory inspector on desktop and mobile: long-term summary, rolling segments, remembered facts with source messages, authorized testing controls, seeded facts, light/dark themes.
- Stored XSS payloads not executed and not rendered as HTML in memory inspector or conversation thread.
- Recall probe returned `Isolation check: OK` and stated no message was sent.
- Delete-memory confirmation dialog title; Cancel kept memory intact.
- Trusted sender add with exact project field, remove confirmation dialog (Cancel kept row, Confirm removed row).
- Retention fields loaded, dry run via UI, run confirmation dialog (Cancel), retention detail shown.
- Conversation rendering in Inbox: seeded inbound/outbound messages, message count, escaped HTML.
- Desktop/mobile dark/light themes, zero horizontal overflow on tested mobile pages, mobile drawer.
- PWA: service worker active, cache `packieai-shell-v2` present, `/dashboard/` shell cached, offline reload served PackieAI shell.
- No authenticated console/page errors on desktop; no console/page errors on mobile. (Initial unauthenticated load intentionally logs 403s before the API key is entered; those were not counted after authentication.)

JavaScript syntax check: `node --check` passed for inline dashboard script and `src/static/sw.js`.

---

## 10. Remaining limitations and blockers

- **No exactly-once delivery guarantee**; see Task 4 limitations (outbox gap, send-failure no-retry, in-process lock, retry only on provider redelivery/restart, resume limited to 50 oldest events per startup).
- **No Alembic revision** for the five additive tables. Startup `create_all()` handles them; if production uses Alembic exclusively, generate and review an additive migration before deploy.
- **Legacy unassigned records remain unassigned.** They are no longer silently adopted. If an operator wants to explicitly attach legacy data to a project, that requires a deliberate future migration/relink feature.
- **Deployment-level trust is global:** `PHOTON_TRUSTED_HANDLES` and registered `User` entries are global operator allowlists; only dashboard-managed `TrustedSender` rows are project-scoped.
- **Production baseline unknown:** actual running commit/image must be discovered on the R510 before deployment; `441b0ac` is not assumed.
- **Live Photon native attachment** verified only with mocks; test one authorized attachment after deploy or use `PHOTON_IMAGE_DELIVERY=link`.
- **Existing RC2 observations remain:** synthetic session memory has backend routes/isolation but no dedicated UI panel; premium dashboard has a pre-existing duplicate `id="reveal-toggle"` (static header and dynamic thread header); `phone_intel` sync race on hand-seeded databases remains outside this change; API key remains in `localStorage`; Live Operations uses polling; large histories need server-side pagination.

---

## 11. Recommendation on production readiness

- **Local release-hardening checkpoint:** complete and verified locally, with no push/deploy performed.
- **Production deployment:** **not authorized in this task.** Do **not** deploy until the owner:
  1. Reviews and approves this commit and the R510 pre-deploy discovery results (actual commit/image, DB path/volume, worker count, env names, Alembic usage).
  2. Confirms deployment remains single-worker.
  3. Takes and verifies a consistent, integrity-checked production database backup immediately before deployment.
  4. Approves pushing/merging the commit to the deployment source.
  5. Completes the authorized post-deploy Photon/memory verification in section 8.4.

With those steps, the code is suitable for a controlled single-worker production rollout with code-only rollback as the first rollback path and owner-approved database restoration only if data is damaged. Exactly-once outbound messaging must not be claimed.

---

## 12. Commands reference

```bash
# Git state
git branch --show-current
git log --oneline --decorate -5
git status --short

# Automated verification (isolated test DB)
.venv/bin/python -m pytest src/tests -q
.venv/bin/python -m pytest src/tests/test_rc2_hardening.py src/tests/test_photon_memory.py src/tests/test_memory.py -q

# JavaScript syntax
node --check src/static/sw.js
```

**Stop here. Local release-hardening checkpoint complete. No push, no deployment, no R510 or production access.**
