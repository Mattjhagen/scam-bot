# PackieAI RC4 Handoff - Worker Safety, Push Authorization and Hardening

Date: 2026-12-28
Branch: `development/packieai-rc4` (local only; not pushed, merged or deployed)
Base HEAD: `487e23e54fcb1c01a4dd33e36c7bb7c1ff9477a1`
Branch tip before this handoff commit: `c7f4ba4b240e373a6800582038af3f9d5ae4b0f6`

## 1. Commits

| Commit | Summary |
| --- | --- |
| `4b53fad0ad8ebce931c865f6f2dafdf7f1613376` | Harden RC4 worker leases, owner-scoped push, keys and delivery |
| `cf9200716007ce3fa1e58fabbaef510909b14430` | Harden PWA cache cleanup, updates and offline sign-out retry |
| `a036f37846b699591b6f5d01d430c8e81a975d27` | Add RC4 hardening tests for leases, owners, push keys and schema |
| `c7f4ba4b240e373a6800582038af3f9d5ae4b0f6` | Limit production push startup checks to configured push deployments |
| Handoff commit (this file) | See `git log -1 --format=%H` on the branch and the final task report |

The live R510 deployment stays on RC3. No production access, live message, live provider,
live push service, real-device test, push, merge or deploy was done.

## 2. What changed (plain English)

### Phase 1 - Worker and lease safety

- New `runtime_leases` table and `src/core/db_lease.py`. Conversation dispatch, Manual
  switches, manual sends, scheduled follow-ups, generation handoff and generation jobs
  use database-backed leases, not only in-process asyncio locks.
- Outbox startup/periodic recovery clears **only expired** leases. A live lease held by
  another worker is never cleared, even if an old caller passes `clear_leases=True`.
- Outbox dispatch renews its claim lease while the provider call is in flight. Before
  applying a result it checks that the same attempt still owns the claim. A cancel/Manual
  switch that races an in-flight provider call is reported as **unknown, may still
  arrive**, never as cancelled silently.
- Manual mode switch holds the same database conversation lock as dispatch. Queued
  automated rows are cancelled; a row with a live dispatch lease is not cancelled and is
  reported in `already_submitted` with `may_still_be_delivered: true`. A dispatch already
  in flight finishes first and is then reported as submitted / may still arrive.
- AI generation recovery only inspects running jobs with an expired/missing lease and
  clears only expired queued leases. `_claim_job` checks lease expiry. Generation handoff
  commits pending context writes before taking the database outbox lock.
- Scheduled follow-ups use the same database conversation lock and worker leader guard.
- Background workers check a database **worker leader lease** before each pass. One live
  process runs worker loops; other processes stay alive for API requests but idle their
  workers. The guard cannot detect a process that is paused, partitioned from the database
  or running old code, and it is not a substitute for deployment checks. **Multi-worker
  deployment remains blocked/not supported** until separate-process deployment testing is
  done. Tests use independent database connections and threads, not separate OS processes.

### Phase 2 - Push ownership and authorization

- `notification_settings` and `operator_alerts` now have an `owner` column. Settings,
  silence, quiet hours, event preferences, alerts, read state, subscriptions and push
  dispatch are all scoped to the server-derived owner.
- Owner comes only from verified Cloudflare Access identity (`owner_from_request`), or
  from the API-key path (`api-key-operator`). A client-supplied `owner` field is ignored.
- System events fan out one owner-scoped alert row per known owner (an owner with a
  settings row or an active device). Dedupe keys are owner-scoped. Suppression is checked
  per owner at creation and again at dispatch.
- Silence applies to every active device of the same owner and does not mute other owners.
- **API-key-only access is a shared admin owner, not per-user isolation.** With Cloudflare
  Access enabled, a bare API key does not bypass the Access gate. When the gate is off,
  all API-key callers share `api-key-operator`; they cannot read or change Cloudflare
  operator rows, and Cloudflare operators cannot read API-key rows. Use Cloudflare Access
  for per-operator data. Existing Cloudflare Access and CSRF checks were not weakened.
- **Project-level authorization differs from owner isolation.** Existing project fields
  (`project_id`) separate conversation/outbox/memory records by project. Notification
  owner isolation separates operators (and their devices/settings/alerts). This change
  does not add per-project operator roles.

### Phase 3 - Push secrets and encryption

- Push subscription secrets now use a dedicated Fernet key derived from
  `SETTINGS_SECRET_KEY` (domain-separated from AI settings keys).
- In production, `SETTINGS_SECRET_KEY` must be present and at least
  `PUSH_SECRET_MIN_LENGTH` (default 32) characters. There is no hardcoded or `API_KEY`
  fallback in production. Development/testing may fall back and reports
  `insecure_fallback: true`.
- `validate_startup_configuration()` returns error codes only (no secret values). In
  production, startup fails with a clear error if push is enabled and the key or VAPID
  configuration is unsafe, or if existing encrypted subscriptions cannot be decrypted.
  Non-  production logs a warning. A production deployment with no VAPID keys and no stored
  subscriptions has push off and is not blocked at startup.
- A changed key never deletes or replaces subscriptions. Dispatch leaves the device row
  active, marks the alert `failed` with `subscription_key_error`, and startup diagnostics
  return `existing_subscription_key_mismatch`. Recovery: restore the old
  `SETTINGS_SECRET_KEY` with the database backup, or rotate deliberately (remove and
  re-enable each device after saving the new key). Keep the key with database backups.
- VAPID validation checks the private key loads, the configured public key matches the
  public key derived from the private key, and the contact subject is a real mailbox or
  HTTPS URL (not `.local`). Diagnostics contain status codes only.
- The private VAPID key stays server-side. The public VAPID key is derived from the
  private key and served only to authenticated dashboards. No endpoint, browser key,
  private key or subscription secret is logged or returned to other owners.

### Phase 4 - Push delivery reliability

- `notification_worker_loop` runs `dispatch_pending_alerts` in a worker thread via
  `asyncio.to_thread`; the test endpoint runs in the existing sync threadpool.
- Each alert is claimed atomically (`push_status='dispatching'`, claim token, claim
  expiry) before any device send. Concurrent workers cannot send the same alert twice.
- An expired dispatch claim is marked `failed` with `dispatch_interrupted_unknown` and is
  **not resent automatically**, because Web Push has no idempotency key.
- Device sends use a bounded `ThreadPoolExecutor` (`PUSH_MAX_CONCURRENCY`), bounded
  per-device timeout (`PUSH_SEND_TIMEOUT_SECONDS`, connect timeout) and isolated error
  handling. 404/410 disables only that device and erases its secrets; other devices still
  get the alert. Key/decrypt errors never disable a device.
- Alert history is preserved while silenced (status `suppressed`). `sent` means the push
  service returned 2xx; responses and docs clearly state this is service acceptance, not
  confirmed device display (`delivery_confirmed: false`, `delivery_note`).

### Phase 5 - Service worker and offline behavior

- Activation deletes only caches whose names start with `packieai-` and are not the
  current cache. Unrelated origin caches are left alone.
- Install no longer calls `skipWaiting()` immediately. The new worker waits; the dashboard
  shows the update banner from `waiting`/`updatefound`, and `applyAppUpdate()` posts
  `SKIP_WAITING` before reloading. `controllerchange` reloads only when an update is being
  applied. Open tabs are not broken by an unannounced swap.
- Cache allowlist is unchanged: shell, manifest, favicon and icons only. API, auth,
  conversations, verification codes, evidence and downloads stay out of Cache Storage.
- Offline guards still prevent false success and never replay actions on reconnect.
- Sign-out still tries to delete the server device row. If offline, the session expired,
  or the request fails, the subscription id is stored in `packieai_pending_unsubscribe`
  and retried after the next authenticated load (404 removes it as already gone). The
  handoff states clearly that server removal is best effort until retry or push-service
  404/410.

### Phase 6 - Schema and compatibility

Actual model table count is now **52** (51 before this work plus `runtime_leases`).

RC3 had 43 tables (listed in `src/core/schema.py` and the RC3 final handoff). RC4 adds:

1. `outbox_messages` (earlier RC4)
2. `ai_generation_jobs` (earlier RC4)
3. `ai_provider_states` (earlier RC4)
4. `conversation_memory_facts` (earlier RC4)
5. `conversation_scheduled_actions` (earlier RC4)
6. `push_subscriptions` (earlier RC4)
7. `notification_settings` (earlier RC4; now has `owner`)
8. `operator_alerts` (earlier RC4; now has `owner`, `push_claim_token`, `push_claim_until`)
9. `runtime_leases` (this hardening work)

All 43 RC3 table names are preserved. No RC3 table or column is removed or renamed.

`create_all()` (called by `init_db()` at startup) creates missing tables and indexes on
those new tables. It does **not** alter existing tables. A new idempotent helper
`ensure_schema_compatibility()` adds the new push columns/indexes to an older local RC4
push table without deleting rows; legacy single-row settings and global alerts are
assigned to `api-key-operator`. It does not repair arbitrary column drift on other tables.
No Alembic revision, stamp or migration command was used or run. No `alembic_version`
table is created.

Synthetic tests confirm:
- an RC3-like 43-table database upgrades to 52 tables, keeps seeded rows and adds no
  `alembic_version`;
- `create_all()` alone cannot add a missing column to an existing table;
- the compatibility helper is idempotent and preserves legacy settings/alert rows.

Backup, restore and rollback:
- Take a verified SQLite backup and test restore before deployment.
- Preserve `SETTINGS_SECRET_KEY` with the backup; changing it makes stored subscriptions
  (and AI keys) unreadable.
- Code rollback can leave the additive tables in place because old code ignores them.
  Do not drop new tables as a rollback step: that deletes subscriptions, settings, alert
  history, generated jobs and outbox records. Restore the database backup if DDL fails
  partway. SQLite DDL is not fully transactional.

## 3. Files changed

New:
- `src/core/db_lease.py` - database leases, distributed conversation locks, worker leader guard.
- `src/core/schema.py` - RC3/RC4 table comparison, additive legacy push upgrade, report.
- `src/tests/test_rc4_hardening.py` - 19 synthetic hardening tests.
- `PACKIEAI-HANDOFF-RC4-HARDENING.md` - this handoff.

Modified:
- `src/core/models.py` - `RuntimeLease`; owner/claim columns on push tables.
- `src/core/database.py` - SQLite busy timeout, startup schema helper call.
- `src/config.py`, `.env.example` - new push timeout/concurrency/claim/secret settings;
  production startup checks.
- `src/messaging/outbox.py` - expired-only recovery, lease renewal, result fencing,
  database conversation lock, leader guard.
- `src/messaging/inbox_control.py` - database lock, in-flight lease reporting, commit
  before lock.
- `src/messaging/scheduler.py`, `src/ai/provider_manager.py`, `src/messaging/agent.py` -
  database locks, live-lease-safe recovery, lease-aware claim, leader guard, commit before
  lock.
- `src/notifications/push.py` - owner scoping, dedicated encryption key, VAPID validation,
  claimed off-loop dispatch, bounded device concurrency, truthful delivery fields.
- `src/api/notification_routes.py` - server-derived owner on every notification route.
- `src/main.py` - startup schema log, push configuration check, worker leader lease.
- `src/static/sw.js`, `src/static/index.html` - cache prefix cleanup, waiting-worker
  update flow, offline/expired sign-out retry.
- `src/tests/test_rc4_outbox.py` - recovery test updated to require live-lease preservation.

## 4. Tests and results

Focused hardening file:

```
../scam-bot/.venv/bin/python -m pytest src/tests/test_rc4_hardening.py -q -rs --tb=short --disable-warnings
19 passed, 1 warning
```

Broad focused regression set (new hardening tests plus push, outbox, inbox controls, AI
provider, continuity, settings, dashboard UI, hardening and RC3.1 auth):

```
../scam-bot/.venv/bin/python -m pytest src/tests/test_rc4_hardening.py src/tests/test_rc4_pwa_push.py \
  src/tests/test_rc4_outbox.py src/tests/test_rc4_inbox_control.py src/tests/test_rc4_ai_provider.py \
  src/tests/test_rc4_conversation_continuity.py src/tests/test_settings.py src/tests/test_dashboard_ui.py \
  src/tests/test_hardening.py src/tests/test_rc3_1_auth.py -q -rs --tb=short --disable-warnings
142 passed, 1 skipped, 1 warning in 237.23s
```

Full suite:

```
../scam-bot/.venv/bin/python -m pytest src/tests -q -rs --tb=short --disable-warnings
394 passed, 3 skipped, 15 warnings in 569.48s (0:09:29)
PYTEST_EXIT=0
```

After the production startup scoping fix, `test_rc3_1_twilio_security.py::test_missing_production_credentials_fail_startup` plus the 19 hardening tests passed (20 passed).

The first full run found that the new production push startup check was too broad for a
production deployment with push unconfigured. Commit `c7f4ba4` limits startup errors to
deployments with VAPID keys or stored push subscriptions. The clean full run above is
after that fix.

Skipped tests: existing live-provider opt-in tests (Groq live opener, persona live Groq,
Modal live endpoint); no live provider was called. No live push service, real device or
Cloudflare Access login was tested.

New tests cover: exclusive claims across independent connections; live vs expired outbox
lease recovery; concurrent dispatch sends once; Manual switch cancellation; live in-flight
lease reporting; Manual switch waiting for in-flight dispatch; cancel-during-send reported
as unknown/may still arrive; worker leader lease; generation live-lease recovery and
exclusive claim; two-owner API isolation for settings, silence, alerts, read state and
dispatch; API-key shared-owner policy and Access gate; missing/short/changed
`SETTINGS_SECRET_KEY`; no subscription discard on key change; VAPID pair/subject
diagnostics without key disclosure; concurrent push alert claims and expired claims;
history/acknowledgment fields; service-worker cache isolation and waiting update; offline
sign-out retry markers; synthetic RC3 upgrade and legacy push column upgrade.

## 5. Dependencies and runtime configuration

No new package dependency was added. Existing `cryptography`, `httpx`, `PyJWT` and
standard-library modules are used.

New/changed environment variables:
- `SETTINGS_SECRET_KEY` - production push requires a stable dedicated value of at least 32
  characters. No production fallback.
- `PUSH_SECRET_MIN_LENGTH` (default `32`)
- `PUSH_SEND_TIMEOUT_SECONDS` (default `10`), `PUSH_CONNECT_TIMEOUT_SECONDS` (default `5`)
- `PUSH_MAX_CONCURRENCY` (default `4`)
- `PUSH_CLAIM_SECONDS` (default `120`)
- Existing `PUSH_VAPID_PUBLIC_KEY`, `PUSH_VAPID_PRIVATE_KEY`, `PUSH_VAPID_SUBJECT`,
  `PUSH_WORKER_ENABLED`, `PUSH_POLL_SECONDS`, `PUSH_BATCH_SIZE` remain.

Deployment steps before enabling push: set the dedicated `SETTINGS_SECRET_KEY`, a real
VAPID contact subject, a matching VAPID pair and HTTPS. Keep one worker/leader. Confirm
the database backup/restore and schema preflight. Do not enable multi-worker deployment.

## 6. Remaining risks and limits

- Multi-worker use is **not supported**. The database leader lease and distributed locks
  are designed for safety, but tests use threads/independent connections, not separate OS
  processes or a multi-replica deployment. Keep a single replica worker.
- The leader guard cannot detect a process that is paused, loses database connectivity, or
  runs old code. SQLite is a single-writer database; lock waits can fail under heavy load.
- Expired push dispatch claims are marked failed instead of retried. An operator must send
  another test/event; this favors no duplicate push over guaranteed delivery.
- Web Push delivery is best effort. `sent` means push-service acceptance only. Device
  display, lock-screen behavior, OS battery settings and browser permission are outside
  app control.
- Push key rotation requires restoring the old key or deliberately re-enabling each
  device. There is no automatic re-encryption tool.
- No alert retention/purge policy exists yet.
- Owner-scoped alerts fan out to known owners (settings row or active subscription). An
  operator who has never opened notifications or registered a device is not a known owner
  until their first authenticated notification API call.
- Project-level authorization is still the existing project field model; there are no
  per-project operator roles.
- API-key-only callers share one owner and are not isolated per user.
- No real iPhone/Android test, live push-service test, real Cloudflare Access test or
  visual review was done. Push delivery remains unverified.
- No Alembic migration revision was added; startup uses `create_all()` plus the small
  additive compatibility helper.

## 7. Real iPhone and Android push test checklist (future, separate approval)

Use a deployed test host with synthetic data only; do not send live messages.

1. Set a stable dedicated `SETTINGS_SECRET_KEY` (32+ chars), matching VAPID pair, real
   VAPID mailbox subject, HTTPS and Cloudflare Access. Keep one worker.
2. Back up the database and preserve the secret with the backup. Confirm startup passes
   push configuration checks.
3. iPhone (iOS 16.4+): sign in through Cloudflare Access, Share > Add to Home Screen,
   open the installed app, grant permission from a user gesture, enable the device.
4. Android Chrome/Edge: install, grant permission, enable the device.
5. Confirm the device appears once and browser permission is shown separately from device
   registration.
6. Change master, event preferences, quick silence (1h/8h/24h), custom silence,
   indefinite silence and quiet hours in a non-UTC zone; confirm the banner/end time and
   immediate turn-back-on.
7. Trigger each event type with synthetic data. Confirm generic copy only: no message
   text, phone number, verification code or case detail on lock screen or notification
   center.
8. Tap a notification signed in and signed out. Confirm it opens only the same-origin
   dashboard view after authentication.
9. Confirm a second operator account cannot see or change the first operator's devices,
   settings, alerts, reads or silence, and that silence on one owner does not mute the
   other.
10. Remove a device; confirm its row is inactive and secrets erased, and repeat sends do
    not deliver. Sign out online and offline/session-expired; confirm pending server removal
    retries after sign-in and report truthfully until then.
11. Go offline; confirm no false success and no replay on reconnect. Deploy a shell update;
    confirm the update banner appears, applying it reloads cleanly, and unrelated origin
    caches are not deleted.
12. Inspect Cache Storage: only allowlisted shell/manifest/icon assets. No `/api` data,
    conversation text, codes, evidence or downloads.

Do not mark push as verified from synthetic tests.
