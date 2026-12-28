# PackieAI RC4 Pre-Deployment Audit - PWA and Push Notifications

Date: 2026-12-28
Branch: `development/packieai-rc4`
Full HEAD: `2bdfedc82c60ebcc584bcf2459482123f5d3acbb`
Mode: read-only audit. No application code, production system, remote branch or
deployment was changed. No secret value or push endpoint is recorded in this document.

## 1. Decision summary

**Backup status: not backed up.** All RC4 work is uncommitted and no remote branch
contains HEAD. Commit and back up the branch before any further deployment work.

**Deployment status: not ready.** Do not deploy for multiple operators until finding F1
is fixed or the deployment is explicitly restricted to one operator. Complete the other
findings, backup/restore check and real-device checks before enabling push.

No real-device push test, live Cloudflare Access test or live push-service test was done.
Push delivery is **not verified**.

## 2. Repository checkpoint

- Current branch: `development/packieai-rc4`.
- Full HEAD commit: `2bdfedc82c60ebcc584bcf2459482123f5d3acbb`
  (`Document RC4 messaging reliability and Inbox human intervention handoff`).
- Working tree: dirty at audit start. 15 tracked files were modified and 16 untracked
  files existed (28 `git status --short` entries because two untracked directories
  collapse). This audit adds one untracked handoff file; final state is 15 modified and
  17 untracked files (29 `git status --short` entries).
- Untracked files include the three RC4 handoffs, `src/notifications/`, `src/api/notification_routes.py`,
  the AI provider/continuity modules/tests, and `src/tests/test_rc4_pwa_push.py`.
  Modified files include `src/core/models.py`, `src/config.py`, `src/main.py`,
  `src/messaging/agent.py`, `src/messaging/outbox.py`, `src/static/index.html`,
  `src/static/manifest.webmanifest`, `src/static/sw.js`, `.env.example` and the
  cross-channel memory test.
- `git diff --check`: clean.
- PWA/push commit IDs: **none**. All PWA/push changes are uncommitted on top of HEAD.
- Earlier commits that touched the dashboard PWA baseline:
  - `ecd93d6427a7c620c5001824f92a448eb5b35a3e` - Make dashboard an installable PWA with alerts for new hits
  - `33bd513b8498a978b7286f9022bcbfcc26ffc41a` - Redesign dashboard as premium PackieAI security console
  - `8425a079bab58e8a617fcbfd3addddb235315ae9` - Make PackieAI the permanent product name
  - `2f3e7383bdabda244ec354e47a106bc4d7d31f6c` - Complete RC1 verification fixes and capture console screenshots
- Remote branches: `origin/main`, `origin/integration/packieai-rc2`,
  `dashboard-export/freebuff/packieai-premium-dashboard`. No remote branch contains
  `development/packieai-rc4` or HEAD. No push or fetch was done.
- `.env` is not present in the working tree; `.env.example` has blank secret fields.
  `data/` is ignored and was not used as production data.

## 3. Database and upgrade path

### 3.1 Actual table history and comparison with RC3

The RC3 final handoff (`CHATGPT-HANDOFF-PACKIEAI-RC3-FINAL.md`) documents a 43-table
schema (including the legacy `notifications` table), `create_all()` startup and no
Alembic migration. The actual model counts match this:

| Snapshot | Table count | Notes |
| --- | --- | --- |
| RC3 (`7056b1a`) | 43 | Includes legacy `notifications` |
| RC4 base HEAD (`2bdfedc`) | 44 | Adds `outbox_messages` only (`31ac2bc`) |
| Current uncommitted RC4 | 51 | Adds 7 tables on top of HEAD; 8 tables over RC3 |

The 7 tables added by the current uncommitted RC4 work:

1. `ai_generation_jobs` (AI provider work)
2. `ai_provider_states` (AI provider work)
3. `conversation_memory_facts` (continuity work)
4. `conversation_scheduled_actions` (continuity work)
5. `push_subscriptions` (this PWA/push work)
6. `notification_settings` (this PWA/push work)
7. `operator_alerts` (this PWA/push work)

The full 51-table list is the RC3 43-table set plus `outbox_messages`, the four AI/continuity
tables above, and the three push tables. No existing model columns were removed or altered
by the current diff; `git diff 7056b1a HEAD -- src/core/models.py` shows only the addition
of `OutboxMessage`, and `git diff HEAD -- src/core/models.py` shows only the seven added
models.

### 3.2 Push tables: columns, indexes and constraints

`push_subscriptions`
- Columns: `id` (PK), `subscription_id` (unique, not null), `owner` (not null, default `''`,
  indexed), `endpoint_hash` (unique, not null), `endpoint_encrypted`, `p256dh_encrypted`,
  `auth_encrypted`, `label` (not null, default `Browser device`), `user_agent`,
  `created_at`, `updated_at`, `last_seen_at`, `last_success_at`, `last_failure_at`,
  `failure_count` (not null, default 0), `disabled_at`, `disabled_reason`.
- Unique indexes: `ix_push_subscriptions_subscription_id`,
  `ix_push_subscriptions_endpoint_hash`. Other indexes: `ix_push_subscriptions_id`,
  `ix_push_subscriptions_owner`. Constraint: primary key only. No foreign key.
- The endpoint and both browser keys are encrypted; API serialization omits them and removal
  nulls them. `endpoint_hash` is a deterministic lookup hash.

`notification_settings`
- Single-row table: `id` (PK, code uses `id=1`), `master_enabled` (not null, default true),
  `event_preferences` (JSON), `silenced_until`, `silenced_indefinitely` (not null, default
  false), `silence_started_at`, `silence_reason`, `quiet_hours_enabled` (not null, default
  false), `quiet_start` (default `22:00`), `quiet_end` (default `07:00`), `timezone`
  (default `UTC`), `updated_at`, `updated_by`.
- Indexes: primary key only. No owner column or foreign key. All settings, silence and
  quiet hours are shared by every authenticated operator and every registered device.

`operator_alerts`
- Columns: `id` (PK), `alert_id` (unique, not null), `event_type` (not null, indexed),
  `title`, `body`, `url` (default `/dashboard/`), `conversation_id` (nullable, indexed,
  no foreign key), `project_id` (not null, default `''`, indexed), `dedupe_key` (nullable,
  unique constraint), `push_status` (not null, default `pending`, indexed), `push_reason`,
  `push_attempted_at`, `push_success_count`, `push_failure_count`, `created_at` (indexed),
  `read_at` (indexed), `metadata_json` (JSON).
- Unique indexes: `ix_operator_alerts_alert_id`; unique constraint on `dedupe_key`. Other
  indexes: `ix_operator_alerts_id`, `ix_operator_alerts_event_type`,
  `ix_operator_alerts_conversation_id`, `ix_operator_alerts_project_id`,
  `ix_operator_alerts_push_status`, `ix_operator_alerts_created_at`,
  `ix_operator_alerts_read_at`. No foreign key; no owner column. Alert history is global.

### 3.3 How an RC3 database acquires the changes

Startup calls `init_db()` in `src/main.py` (lifespan), which calls
`Base.metadata.create_all(bind=engine)` in `src/core/database.py`. No migration runs at
startup. `alembic/versions/` contains only the initial revision
`0c9487f0df41_initial_schema.py`; no RC4 revision exists.

An existing RC3 database that starts this code will get missing tables created, including
the push tables (and the other RC4 tables if the full uncommitted branch is deployed).
`create_all()` creates missing tables and indexes on those tables. It does not alter
existing tables, columns, indexes or constraints.

Isolated synthetic check (`ENV=testing`, temporary local SQLite file, deleted after use):
creating the current metadata made 51 tables; dropping the three push tables left 48; a
second `create_all()` restored 51 tables. No production or production copy was used.

Risks and backup rules:
- **Schema drift risk (Medium):** `create_all()` cannot repair existing-table drift or add
  a missing column/index to an existing table. Preflight-check the production schema
  against the expected RC3/current definitions before deployment.
- **Backup required (High operational):** take a verified database backup and test restore
  before deploying. Preserve `SETTINGS_SECRET_KEY` (or the exact existing `API_KEY` fallback)
  with the backup; changing it makes stored subscription credentials unreadable.
- **Rollback limitation:** reverting code while leaving the new tables is harmless because
  old code ignores them. Dropping the new tables deletes subscriptions, notification
  settings and alert history. SQLite DDL is non-transactional; restore the database backup
  if DDL fails partway.
- **Alembic deferred:** the RC3 handoff deferred RC4 migration tooling. The current branch
  still has no RC4 migrations. If the deployment process requires migrations, add and
  verify approved revisions before applying to an existing database.

## 4. Authentication and subscription ownership

### 4.1 How the owner is established

`owner_from_request(request)` in `src/notifications/push.py` resolves the owner on the
server:
1. `request.state.cf_access_email`, set by `cloudflare_access_middleware` from a verified
   Cloudflare Access JWT (`verify_access_jwt` checks signature, audience, issuer, expiry
   and required claims against the team JWKS);
2. if that is absent, verified Access context claims (`email`, then `sub`, then
   `common_name`) only when `has_verified_access()` is true;
3. otherwise `api-key-operator`.

It does not read an owner header or other client-supplied owner value. API-key callers
(`X-API-Key`) all map to `api-key-operator`; they have no distinct per-user identity.
Cloudflare Access is fail-closed when enabled; in production without an API key, verified
Access is required. Existing CSRF protection applies to state-changing methods for
verified browser sessions.

### 4.2 What is isolated and what is not

- Subscriptions: `list_subscriptions`, registration conflict checks and
  `remove_subscription` filter by the authenticated owner. Another verified operator
  cannot list, delete or silently re-register an active device owned by a different
  operator. API responses omit endpoint and browser keys. Existing synthetic tests cover
  two-operator device isolation and owner-scoped removal.
- **F1 - Global settings, silence, alert history and broadcast (High for multi-operator;
  Medium for single-operator with an explicit policy).** `notification_settings` is one
  row (`id=1`), `operator_alerts` has no owner, and `dispatch_pending_alerts()` selects
  every active subscription with no owner filter. Any authenticated dashboard user can:
  read all alerts, mark any alert read, change master/silence/quiet-hours/event
  preferences for everyone, send a test alert, and cause broadcast to every registered
  operator device. The existing dashboard is globally scoped, so this may be acceptable
  for a one-operator deployment, but it is not per-user isolation. Remediation: enforce
  and document a single-operator Access policy, or add an owner key to settings/alerts
  and filter settings, alerts, reads, dispatch and device selection by verified owner.
- **F2 - API-key callers share one owner (Medium).** All API-key clients are
  `api-key-operator`; they can list, register and delete devices owned through API-key
  access. This is expected for a shared admin key but must not be described as per-user
  isolation. Remediation: use Cloudflare Access identities for operators; keep the API
  key as a server/admin credential only.
- **Silence across devices:** yes, silence, quiet hours, master and event preferences are
  global rows and apply to every device of every owner, not per verified owner or per
  device. Remediation is the same as F1; add a per-owner settings row if multi-operator.

## 5. Web Push keys and secrets

- **Public VAPID key:** `GET /api/notifications` returns `server.vapid_public_key` only
  when `push_configured()` is true. `vapid_public_key()` returns configured
  `PUSH_VAPID_PUBLIC_KEY`, or derives it from the private key when the public value is
  empty. The public key is also sent in the normal VAPID `Authorization: vapid ..., k=...`
  header to the push service.
- **Private VAPID key:** loaded only on the server from `PUSH_VAPID_PRIVATE_KEY` (PEM or
  base64url scalar). It is not returned by any API, included in static files, or logged.
  `.env.example` leaves the field blank. The CLI `python -m src.notifications.push keys`
  prints a new private key to stdout by design; handle that output as a secret and never
  paste it into logs or chat.
- **Subscription encryption:** endpoint, `p256dh` and `auth` are encrypted with
  `ai_config.encrypt_key` / Fernet before storage. The key is derived from
  `SETTINGS_SECRET_KEY`, then `API_KEY`, then the hardcoded fallback
  `packieai-local-settings`. Removal erases the encrypted fields; API serialization omits
  them; logs contain only alert DB IDs, exception class names and generic warnings.
- **Repository/static exposure:** no private VAPID key, subscription endpoint or browser
  push key was found in `src/static/index.html`, manifest, service worker, favicon or
  cached icon files. The dashboard still uses the existing browser localStorage API-key
  entry when Cloudflare Access is not in use; that is existing dashboard behavior, not a
  push secret, and should not be used on shared devices.
- **F3 - Encryption key dependency and fallback (Medium).** If `SETTINGS_SECRET_KEY` and
  `API_KEY` are both empty, encryption falls back to a hardcoded value. Rotating the key
  or restoring a backup under a different key makes stored subscriptions undecryptable;
  dispatch disables them as `missing_credentials`. Remediation: require a stable dedicated
  `SETTINGS_SECRET_KEY` in production, validate it at startup, include it in backup/secret
  escrow, and document key-rotation recovery.
- **F4 - VAPID pair/subject validation gap (Low/Medium).** `push_configured()` checks that
  the private key loads, a public key exists and a subject is non-empty, but does not
  prove the configured public key matches the private key. The default subject is
  `mailto:admin@packieai.local`. A mismatch or `.local` subject can appear configured
  while push services reject sends. Remediation: derive and compare the public key at
  startup, require a real operator contact in production and log no key material.
- **F5 - Blocking dispatch and multi-replica duplicate risk (Medium).** The async worker
  calls synchronous `dispatch_pending_alerts()` on the event loop; `send_web_push` uses
  synchronous `httpx.post` with a 10-second timeout per device. The test endpoint also
  dispatches inside the request. A slow/unavailable push service can block dashboard
  requests. There is no pending-row claim/lease, so multiple app replicas can dispatch the
  same pending alert. Remediation: run sends in a worker thread with bounded concurrency
  and add an atomic claim/lease, or enforce one worker replica and document it.
- **F6 - Sign-out server cleanup is best effort (Low).** If the subscription DELETE fails
  offline, after session expiry, or local subscription ID is missing, sign-out still
  clears local state and redirects, while the server row can remain active until a push
  service returns 404/410. Remediation: retry cleanup when authenticated again or expire
  owner registrations on sign-out/session revocation; qualify the claim that sign-out
  always removes the server registration.

## 6. Service worker, offline and update behavior

- Cache list is confined to `/dashboard/`, `/dashboard/manifest.webmanifest`,
  `/dashboard/favicon.svg`, `/dashboard/icon-192.png`, `/dashboard/icon-512.png` and
  `/dashboard/apple-touch-icon.png`. `/dashboard/index.html` is also recognized as shell.
- Fetch handler ignores non-GET, cross-origin, `/api`, `/webhooks`, `/t/`, `/d/` and all
  non-dashboard paths. Navigation is network-first with `cache: 'no-store'`; shell assets
  refresh from network and only those allowlisted paths are written to cache. No
  conversation, message, evidence, verification-code, authenticated API response or
  download is cached by the service worker. Browser cache inspection during the earlier
  headless run showed only the six shell paths before and after API use.
- Cached shell files are the static dashboard shell, manifest, favicon and icons. They
  contain no API key, VAPID private key, subscription endpoint, conversation content or
  user-specific data. `/dashboard/` is the same static shell for all users; runtime data
  is fetched through authenticated API calls and is not put in Cache Storage.
- Offline guards block non-GET API calls, manual sends and mode changes before fetch and
  keep drafts. Network-error messages say the request may not have reached the server.
  Reconnecting does not replay actions. Earlier headless browser checking confirmed the
  server stayed in AI mode with 0 outbox rows and no new messages after an offline send
  attempt. In that browser automation, `context.setOffline(true)` did not update
  `navigator.onLine`; the offline UI path was then checked by setting it false and
  dispatching the offline event. This is partly simulated, not a real phone test.
- Session expiry: 401 and Cloudflare-gated 403 show the session banner and sign-in text;
  sign-out clears local keys/session storage and unsubscribes the browser subscription.
  See F6 for the best-effort server cleanup gap.
- **F7 - Update banner and cache deletion (Low/Medium).** The service worker calls
  `self.skipWaiting()` during install, so the waiting-worker state that shows the update
  banner is normally skipped. Navigation is network-first and periodic `reg.update()`
  runs, but open tabs can keep old inline JS until reload/controller change. Also,
  activation deletes every cache on the origin whose name is not `packieai-shell-v3`, not
  only PackieAI caches. Remediation: avoid immediate skip-waiting (or show the prompt on
  `updatefound` before activation), reload on controller change, and delete only
  PackieAI cache names. No real deployment update test was done.

## 7. Verification evidence and limits

Latest recorded full-suite command (run before this read-only audit; log
`/tmp/pwa_full.log`):

```
../scam-bot/.venv/bin/python -m pytest src/tests -q -rs --tb=short --disable-warnings
375 passed, 3 skipped, 15 warnings in 364.19s (0:06:04)
PYTEST_EXIT=0
```

The three skips are existing opt-in live-provider tests (Groq opener, persona live Groq,
Modal live endpoint). No live provider was called.

`src/tests/test_rc4_pwa_push.py` has 21 synthetic tests covering manifest/mobile static
rules, offline/session/sign-out strings, API auth/CSRF, silence/quiet hours/preferences,
encryption, VAPID/decryption round-trip, mocked sender, privacy of alerts and event hooks.
The new tests do not cover global settings/broadcast or owner isolation for settings and
alerts; that gap is F1/F2.

Headless cloud browser check (earlier, with synthetic local data at 390 x 844):
manifest fields, service-worker controller/version and shell-only Cache Storage; six
dashboard views with no horizontal page overflow; 44px key controls; notification
settings, 1-hour silence banner and immediate Turn back on; mocked 401 session banner;
offline send/mode guards with no server replay after reconnect. It was not a visual
review on a physical phone, not an install-to-Home-Screen test, not a real permission
prompt and not a push delivery test. The offline navigator/event state was partly
simulated.

**Real iPhone and Android requirements (not yet tested on real devices):**
- HTTPS public hostname; Cloudflare Access sign-in and logout must work from the
  installed app.
- iPhone/iPad: Safari 16.4+ (or newer); Share > Add to Home Screen; open the installed
  app; grant notification permission from a user gesture in its settings. iOS push is for
  Home Screen web apps, not a normal Safari tab.
- Android: Chrome/Edge (or another supporting browser); install from the browser menu;
  grant notification permission when prompted; enable the device in dashboard Settings.
- Server prerequisites: VAPID public/private keys and a real VAPID subject, worker enabled,
  outbound HTTPS to supported push services, stable `SETTINGS_SECRET_KEY`, Cloudflare
  Access team domain/audience, CSRF configuration, database backup and restore check.
- Real-device checks must cover install, permission granted/denied, device registration
  and removal, silence expiry, quiet-hours boundary, event preferences, each event type,
  lock-screen privacy, click-through after auth, offline/reconnect, sign-out, session
  expiry and update after a test deployment.

Known delivery/privacy limits: push is best effort and depends on device settings, browser
support, connectivity and the push service. Notification copy is fixed generic text with
no message text, phone number, verification code or case detail; OS lock-screen previews
are still controlled by the device. Alert history has no retention/purge policy yet. The
manifest uses the existing 512 icon for both `any` and `maskable`.

## 8. Recommended next steps (in order)

1. Commit all current RC4 work on a clearly named commit, then create and push a backup
   branch only when authorized. Confirm the backup points to the exact commit and includes
   all untracked files. Do not deploy yet.
2. Decide the operator model. For one operator, enforce a single-operator Cloudflare Access
   policy and document that settings/silence/alerts are shared. For multiple operators,
   fix F1/F2 by adding verified-owner keys to settings and alerts and filtering dispatch,
   reads and preferences.
3. Fix F3/F4: require a stable dedicated `SETTINGS_SECRET_KEY`, validate the VAPID key pair
   and subject at startup, and add backup/rotation instructions.
4. Fix F5: move push sending off the event loop, add bounded concurrency and an atomic
   pending-alert claim (or enforce one worker replica in deployment).
5. Fix F6/F7: improve sign-out cleanup and make service-worker update/cache deletion safe.
6. Take a verified database backup and test restore. Preflight-check the RC3 production
   schema against the expected 43 tables before applying the 51-table RC4 schema; add
   approved Alembic revisions if required by the deployment process.
7. Run the real iPhone and Android checks in section 7. Keep push marked unverified until
   they pass.

## 9. Corrections to the earlier PWA/push handoff

`PACKIEAI-HANDOFF-RC4-MOBILE-PWA-PUSH.md` overstates or omits these points; treat this
audit as the current correction:
- RC3 had 43 tables including legacy `notifications`; base HEAD had 44; current is 51.
  The earlier statement that the 47 count omitted only `notifications` is incorrect.
- Subscription ownership is per verified owner, but settings, silence, quiet hours, alert
  history and broadcast are global; API-key callers share `api-key-operator`.
- Sign-out server deletion is best effort and can fail offline or after session expiry.
- Immediate `skipWaiting()` makes the waiting-worker update banner unlikely; activation
  deletes all non-current caches on the origin, not only PackieAI caches.
- VAPID pair mismatch/subject and encryption-key fallback need explicit validation and
  production configuration.

No code was changed during this audit. No push, merge, deploy or production access was
done.
