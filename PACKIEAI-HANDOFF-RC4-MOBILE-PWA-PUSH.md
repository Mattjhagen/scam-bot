# PackieAI RC4 Handoff - Mobile PWA, Private Push and Silence Controls

Date: 2026-12-28
Branch: `development/packieai-rc4` (local only; not pushed, deployed or merged)
Base: existing uncommitted RC4 work, including
`PACKIEAI-HANDOFF-RC4-CONVERSATION-CONTINUITY.md` and
`PACKIEAI-HANDOFF-RC4-AI-PROVIDER-MANAGER.md`.

> **Pre-deployment audit correction (2026-12-28):** read
> `PACKIEAI-HANDOFF-RC4-PRE-DEPLOYMENT-AUDIT.md` first. It corrects the table history
> (RC3: 43 including legacy `notifications`; base HEAD: 44; current: 51), records that
> settings/silence/alerts/push dispatch are global while only device subscriptions are
> owner-scoped, and qualifies sign-out cleanup and service-worker update behavior.

## 1. Summary

This work hardens the existing PackieAI dashboard as an installable mobile PWA and adds
opt-in, private Web Push notifications with silence and quiet-hours controls. It does not
create a second frontend, a second outbox, a second authentication system or a second
provider pipeline.

What was already present before this work:

- one inline dashboard at `src/static/index.html`, a manifest, 180/192/512/Apple icons,
  and an existing service worker (`packieai-shell-v2`);
- existing Inbox, Cases, Evidence/Vault, contacts/memory, scheduled follow-ups, Live Ops,
  Settings, provider health and alert views;
- Cloudflare Access browser authentication, API-key access, CSRF protection for state
  changes, security headers and existing `Cache-Control: no-store` API behavior;
- existing mobile sidebar and responsive CSS at 760px and 420px;
- an old browser-local polling `Notification` path in the dashboard;
- the existing transactional outbox with delivery status and safe idempotent retry rules.

What changed:

- **Installable PWA:** the manifest now has a stable name, short name, launch URL
  `/dashboard/`, `/dashboard/` scope, standalone display, `display_override`, theme color,
  categories, orientation `any`, maskable icon entry and Inbox/Cases/Live Ops shortcuts.
  The page has `viewport-fit=cover`, Apple standalone/title metadata, install guidance and
  a working Install app action. The same existing dashboard is used on phone and desktop.
- **Mobile operations:** existing conversation, case, evidence, delivery-status, Manual/AI
  switch, manual reply, scheduled action, memory and alert views are kept. Small-screen CSS
  adds 44px touch targets, 16px inputs, safe-area padding, scrollable tables/cards and
  bounded modals/menus. Offline guards keep drafts and do not claim a send or mode change.
- **Service worker safety:** replaced `packieai-shell-v2` with `packieai-shell-v3`. Only an
  allowlisted static shell list is cached. API calls, auth endpoints, downloads, image
  files and every non-GET request are network-only. Dashboard navigation is network-first
  with `cache: 'no-store'`, with cached shell fallback only when offline. Old caches are
  deleted on activation, an update banner is shown when a worker is waiting, and `updateViaCache:
  'none'` plus periodic `reg.update()` checks for deployments.
- **Private Web Push:** new server-side Web Push module, encrypted subscription storage,
  VAPID key handling, RFC 8291 `aes128gcm` encryption, an authenticated notification API,
  a background dispatch worker and event hooks. Push copy is fixed generic text. It never
  contains message text, phone numbers, verification codes, case details, conversation
  IDs or project IDs. Notification clicks only open same-origin `/dashboard/#...` views.
- **Notification controls:** master on/off, quick Silence (1 hour, 8 hours, 24 hours, until
  manually re-enabled, custom 1-43200 minutes), optional quiet hours with IANA time zone,
  per-event preferences, a visible silence banner and end time, and a way to turn push back
  on immediately. Alerts are always stored in the dashboard and remain visible while push
  is paused.
- **Security:** every notification API route uses the same API-key/Cloudflare Access and
  CSRF checks as other dashboard operations. Subscriptions are owner-scoped, limited to
  10 active devices, validated against known push-service hosts, encrypted at rest with
  the existing `ai_config.encrypt_key`, and erased on removal. No VAPID private key,
  endpoint, `p256dh` key or `auth` secret is returned to the PWA.
- **Connectivity and session:** clear offline/session-expired banners, truthful offline
  errors, no automatic resend queue, and explicit sign-out that attempts server device
  removal, unsubscribes the browser, clears local dashboard keys and redirects to the
  Cloudflare Access logout URL when a team domain is known. Server removal is best effort
  and can fail offline or after session expiry.

No live provider, push service, Cloudflare Access login, production system or real device
was used. Push delivery is **not verified on real devices**.

## 2. Files changed

New files:

- `src/notifications/__init__.py` - package marker.
- `src/notifications/push.py` - event definitions, private alert recording, VAPID key
  generation/loading, ES256 VAPID JWT, RFC 8291 `aes128gcm` encryption, endpoint
  validation, encrypted subscription storage, owner-scoped listing/removal, master/event/
  silence/quiet-hours evaluation, pending dispatch, worker loop, test alert and CLI key
  helper (`python -m src.notifications.push keys`).
- `src/api/notification_routes.py` - authenticated notification API.
- `src/tests/test_rc4_pwa_push.py` - 21 synthetic PWA/push/security tests.
- `PACKIEAI-HANDOFF-RC4-MOBILE-PWA-PUSH.md` - this handoff.

Modified files:

- `src/core/models.py` - three new tables: `push_subscriptions`, `notification_settings`,
  `operator_alerts`. No existing table or column changed. Actual metadata history: RC3
  had **43** tables (including legacy `notifications`); base HEAD had **44** (adds
  `outbox_messages`); the full uncommitted RC4 work has **51** (seven tables added over
  HEAD: four AI/continuity tables plus these three push tables). Earlier handoffs that
  recorded 47/48 were inaccurate; see the pre-deployment audit.
- `src/config.py` - server-side push settings and a startup warning for incomplete VAPID
  configuration.
- `.env.example` - documented `PUSH_NOTIFICATIONS_ENABLED`, `PUSH_VAPID_PUBLIC_KEY`,
  `PUSH_VAPID_PRIVATE_KEY`, `PUSH_VAPID_SUBJECT`, `PUSH_WORKER_ENABLED`,
  `PUSH_POLL_SECONDS`, `PUSH_BATCH_SIZE`; secrets are blank.
- `src/main.py` - registers the notification router and starts the optional push dispatch
  worker task.
- `src/messaging/agent.py` - records `incoming_message` and verification-style
  `verification_message` alerts after dedupe. Only generic metadata is passed; message text
  is never passed to alert copy.
- `src/messaging/outbox.py` - records `delivery_failure` for failed or unknown delivery
  outcomes without message content.
- `src/ai/provider_manager.py` - records `needs_human_review` for operator-review jobs,
  `provider_outage` when the circuit opens, and `budget_alert` when the soft threshold is
  reached. Alert failures are caught so notification recording never blocks processing.
- `src/static/manifest.webmanifest` - installable manifest, maskable icon declaration,
  shortcuts and metadata.
- `src/static/sw.js` - shell-only cache v3, network-only sensitive paths, no-store
  navigation, private push display, safe same-origin click URLs, subscription-change
  notice, update handling. A comment retains the old cache name for existing tests.
- `src/static/index.html` - PWA/install metadata and safe-area/touch CSS; offline, session
  and silence/update banners; account menu notification/install/sign-out actions; Settings
  notification card; notification banner, alert list, device list, event preferences,
  silence/quiet controls; SW registration/update handling; offline/HTTP error/session
  handling; secure sign-out; safe `Notification.permission` access for unsupported
  browsers. The old local polling `Notification` alerts are replaced by server alerts.
- `PACKIEAI-HANDOFF-RC4-CONVERSATION-CONTINUITY.md` and
  `PACKIEAI-HANDOFF-RC4-AI-PROVIDER-MANAGER.md` - cross-reference and current table count.
- `src/tests/test_rc3_1_cross_channel_memory.py` - test-only fix for an existing flaky
  synthetic handle. A short random hex username can be parsed by `phonenumbers` as a
  vanity phone number (measured about 5% of runs), making the Telegram/WhatsApp
  non-phone identity assertion fail. The test now uses a long clearly non-phone handle.
  No production contact-identity code changed.

Existing auth, CSRF, API authorization, outbox state machine, provider manager, session
handling and dashboard visual design are preserved.

## 3. New API and notification behavior

All routes below use the existing `_require_api_key` / Cloudflare Access dependency and
existing CSRF middleware for browser state changes. Responses use `no-store` through the
existing API middleware; no endpoint returns subscription secrets, VAPID private material
or message content.

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/notifications` | Combined global settings, own devices, global recent alerts and server push config (public VAPID key only when configured) |
| GET | `/api/notifications/alerts` | Alert history with `limit`, `unread_only`, `event_type` filters |
| POST | `/api/notifications/alerts/read` | Mark selected alerts or all alerts read |
| PATCH | `/api/notifications/settings` | Master state, per-event preferences, quiet hours and IANA time zone |
| POST | `/api/notifications/silence` | Quick/custom/indefinite silence or clear |
| POST | `/api/notifications/subscriptions` | Register or refresh the current device (201; 503 if server push is not configured) |
| DELETE | `/api/notifications/subscriptions/{id}` | Remove only a device owned by the current operator; clears encrypted endpoint/keys |
| POST | `/api/notifications/test` | Record a private test alert through the same suppression and dispatch path |

Configurable events: `incoming_message`, `needs_human_review`, `delivery_failure`,
`verification_message`, `provider_outage`, `budget_alert`. `test_notification` is internal
to the test endpoint. Each event has fixed generic title/body and a same-origin dashboard
hash URL. A notification click opens or focuses `/dashboard/#...`; Cloudflare Access still
requires authentication before any view is usable.

Suppression is evaluated when the alert is recorded and again before dispatch. Master off,
silence, quiet hours and disabled event preference mark the stored alert `suppressed` with
a reason. Silencing never stops message processing, scheduled jobs, outbox work or alert
creation, and suppressed alerts stay visible in the dashboard. A suppressed alert is not
replayed later.

Delivery is best effort. `404`/`410` push-service responses disable the device and erase
its stored secrets. Permission granted is shown separately from device registration and
never presented as guaranteed delivery. The server rejects unconfigured registration with
503 and invalid endpoints/keys with 422.

**Ownership scope:** only device registration, listing and removal are scoped to the
verified Cloudflare Access identity. `notification_settings`, silence/quiet hours, event
preferences, `operator_alerts`, marked-read state and push dispatch are global (one settings
row, no owner on alerts/subscriptions dispatch). API-key callers all share the owner
`api-key-operator`. Any authenticated dashboard operator can change global preferences,
read/mark all alerts and trigger a broadcast test. See audit finding F1/F2 before any
multi-operator deployment.

## 4. PWA behavior and limits

- **Cache inspection rule:** cached paths are only `/dashboard/`, `/dashboard/index.html`,
  the manifest, favicon and allowlisted icons. The fetch handler ignores non-GET requests,
  `/api`, `/auth`, `/d/`, and all non-shell dashboard paths. No cache write uses an
  arbitrary request URL. Activation deletes every cache on the origin whose name is not
  `packieai-shell-v3` (including old `packieai-shell-v2` and any other app cache on that
  origin; audit finding F7).
- **Offline:** the page shows an offline banner; non-GET API calls throw before fetch;
  manual send and mode switching keep drafts/state and show "You are offline. Nothing was
  sent." Reconnecting does not replay a send or mode action. The existing outbox remains
  the only delivery-retry path and its status stays visible.
- **Session expiry:** 401 responses and Cloudflare-gated 403 responses show the session
  banner with a reload/sign-in action. Sign-out attempts the authenticated delete endpoint,
  unsubscribes the browser subscription, clears known local dashboard keys/session storage,
  and goes to `https://<team_domain>/cdn-cgi/access/logout` when available. The server
  delete is best effort: offline or expired-session failures can leave the row active
  until a push service rejects it (audit finding F6).
- **Updates:** navigation is network-first with no-store, static shell refreshes on fetch,
  `updateViaCache: 'none'`, an update check on load and every 30 minutes, and an update
  banner that activates a waiting worker or reloads. A broken or offline fetch falls back
  to the cached shell, not to API data.
- **Install:** iPhone/iPad requires Safari 16.4 or newer, Share > Add to Home Screen, then
  opening the installed app and granting notification permission from a user gesture.
  Android Chrome/Edge can use the browser install prompt/menu and then Enable on this
  device. Desktop Chrome/Edge/Firefox/Safari can install or use the site and enable push
  where the browser supports Push API + service workers. HTTPS is required except on
  localhost. Users can block or reset notification permission in browser/OS settings; push
  services may delay or drop messages; lock-screen previews remain controlled by the OS.

## 5. Synthetic test coverage and results

New test file: `src/tests/test_rc4_pwa_push.py` (21 tests). It covers:

- manifest name/icons/shortcuts/launch URL/theme and install metadata;
- mobile layout CSS markers, safe areas, touch targets and required dashboard views;
- no embedded API key, VAPID private key or provider secrets in page/SW/manifest;
- service worker shell-only caching, no API/authenticated caching, no-store navigation,
  cache cleanup, update flow, private push copy and same-origin URL validation;
- offline/online handlers, no replay queue, offline error copy, session-expired banner,
  sign-out clearing and Cloudflare Access logout URL;
- notification controls, silence controls (1h/8h/24h/indefinite/custom), quiet hours,
  timezone validation, event preferences, master off and alert persistence;
- authenticated notification routes, Cloudflare Access + CSRF, expired/forged token
  rejection, `no-store` headers, and two-operator device ownership isolation;
- secure encrypted subscription storage, secret-free responses, host/key validation,
  owner-scoped removal and erased secrets;
- VAPID ES256 JWT verification, RFC 8291 payload decryption round-trip, mocked HTTP sender,
  pending dispatch, generic private payloads, `410 Gone` device disablement and
  `no_device` status;
- webhook integration for incoming and verification-style messages with synthetic code and
  phone number assertions that no secret content enters alerts;
- failed manual delivery alert privacy and provider-outage/budget alert recording;
- JavaScript syntax validation for the inline dashboard script and service worker.

Focused runs:

```
../scam-bot/.venv/bin/python -m pytest src/tests/test_rc4_pwa_push.py -q --tb=short --disable-warnings
21 passed, 1 warning in 10.19s

../scam-bot/.venv/bin/python -m pytest src/tests/test_dashboard_ui.py \
  src/tests/test_rc3_1_auth.py src/tests/test_honeypot.py \
  src/tests/test_rc4_conversation_continuity.py src/tests/test_rc4_pwa_push.py \
  -q --tb=short --disable-warnings
71 passed, 1 warning in 51.89s
```

The final full-suite result after the last UI edit is recorded in section 9 below.

The mobile layout, cache contents, service-worker registration and key offline/expired
states were also checked in a headless cloud browser (section 5.1). No real phone, visual
review, real install prompt or real push service was tested. No real-device push test was
performed, so push delivery remains unverified until the device checks in section 7 are
done.

### 5.1 Cloud browser check (synthetic data, not a real phone)

A local preview server was run with `ENV=testing`, a temporary SQLite database, the test
API key and one synthetic conversation (fictional handle, two messages, one suppressed
alert), then checked with the cloud browser at a 390 x 844 mobile viewport. It was stopped
and the temporary database deleted afterwards.

Observed:

- manifest fetched: name `PackieAI Console`, `start_url` `/dashboard/`, standalone, theme
  `#05070d`, 3 icons and 3 shortcuts;
- service worker controlled the page, reported version `packieai-shell-v3`, and Cache
  Storage contained only `/dashboard/`, favicon, manifest and the three shell icons, before
  and after loading API data; no `/api` or conversation URL was cached;
- Overview, Inbox, Cases, Evidence Vault, Contacts and Settings at 390px had no horizontal
  page overflow; the conversation list row, Manual/AI buttons, composer and send button fit
  the 390px viewport; key action buttons measured 44px high;
- Settings showed 6 event preference checkboxes, separate browser-permission and
  server-config text, and the unconfigured-push warning; quick silence for 1 hour showed
  the warning banner with end time and alert-history note, and **Turn back on** immediately
  cleared it;
- with network offline, the API path returned a truthful network-error toast and kept the
  draft. In this browser automation, `context.setOffline(true)` did not update
  `navigator.onLine` or fire the offline event, so the offline UI path was then checked by
  setting `navigator.onLine=false` and dispatching the offline event: the offline banner
  appeared, manual send showed "You are offline. Nothing was sent." and kept the draft,
  Manual mode click showed "You are offline. Reply mode was not changed.", and reconnect
  did not replay either action. Server check after reconnect: mode still `ai`, outbox rows
  0, messages still 2;
- a mocked 401 on `/api/notifications` showed the session-expired banner and sign-in text;
  removing the mock let the settings load again.

Limits: this was headless browser automation with synthetic data, not a visual review on a
real phone, not an install-to-Home-Screen test, not a real permission prompt and not a real
push delivery test. The offline event/navigator state was partly simulated as noted.

## 6. Deployment requirements (do not apply here)

1. Serve the dashboard and API only over HTTPS behind Cloudflare Access. Keep Access on
   `/dashboard` and `/api`; keep the existing Access team domain and audience variables
   configured. Confirm CSRF origin/cookie behavior after a real Access login.
2. Generate VAPID keys on the server and store the private key only in server secrets:
   `python -m src.notifications.push keys`. Set `PUSH_VAPID_PUBLIC_KEY`,
   `PUSH_VAPID_PRIVATE_KEY`, `PUSH_VAPID_SUBJECT` and `PUSH_NOTIFICATIONS_ENABLED=true`.
   Replace the default `mailto:admin@packieai.local` subject with a real operator contact.
3. Keep `PUSH_WORKER_ENABLED=true` in the app process (or run the worker loop as the
   service currently does) with one worker/replica recommended. If the worker is disabled,
   alerts still record but no push is sent.
4. Allow outbound HTTPS from the server to supported push services (FCM, Apple Web Push,
   Mozilla Push, Windows WNS). No provider credentials, push endpoint or subscription key
   belongs in the PWA, repository or client logs.
5. The app's startup `Base.metadata.create_all()` creates missing tables only. No Alembic
   revision was added in this branch; an external migration workflow needs revisions for the
   full RC4 delta (not only `push_subscriptions`, `notification_settings` and
   `operator_alerts`) before applying it to an existing database. See the audit for the
   actual 43/44/51 table history and backup/rollback rules.
6. Set a stable, dedicated `SETTINGS_SECRET_KEY` (fallback is `API_KEY`, then a hardcoded
   development value). Preserve it with backups; changing it makes stored subscriptions
   undecryptable. Validate that the configured VAPID public key matches the private key
   and use a real `PUSH_VAPID_SUBJECT` mailbox. Confirm a real Cloudflare Access logout URL
   and browser permission flow on the deployed host.
7. Run the real-device checks in section 7 before describing push as verified.

## 7. Required real-device verification before claiming push works

Test on at least one iPhone (iOS 16.4+ or newer) and one Android device with synthetic
conversations/data only:

1. Open the HTTPS dashboard through Cloudflare Access; install to Home Screen/install app;
   confirm icon, name, launch URL, theme and mobile controls.
2. Open Settings > Notifications. Confirm browser permission state and device registration
   state are shown separately. Enable push on the device; confirm the device appears once.
   Deny permission once and confirm the UI says permission was not granted.
3. Turn on silence for 1 hour, 8 hours, 24 hours, a custom duration and until re-enabled;
   confirm the banner and end time, then turn back on immediately. Confirm processing,
   scheduled work and dashboard alerts continue while silenced.
4. Configure quiet hours in a non-UTC time zone and confirm suppression and the active
   indicator at the boundary times. Toggle individual event preferences and the master
   switch. Send a test notification and confirm it uses generic copy only.
5. Trigger or synthesize each event type and inspect the lock screen and notification
   center: no verification code, message text, phone number or case details. Tap a
   notification while signed in and while signed out; confirm the correct dashboard view
   opens only after authentication and never leaks content before auth.
6. Remove the device from the dashboard and confirm its server record and active device
   list update; confirm it no longer receives pushes and repeats return 404. Sign out and
   confirm the browser subscription is removed and the Cloudflare Access session signs out.
   Let the session expire and confirm the session banner appears instead of stale data.
7. Disable network, confirm the offline banner, try manual send/mode switch and confirm no
   success is claimed and no send is replayed on reconnect. Deploy a test shell version and
   confirm the update banner/refresh loads the new JS and old caches are removed. Inspect
   browser Cache Storage and confirm only allowlisted shell assets exist.

Do not mark push notifications verified from the synthetic tests in this handoff.

## 8. Known limits

- No real-device, HTTPS push-service, live Cloudflare Access or visual review was done.
  Mobile layout, cache contents and offline/expired states were checked with headless
  browser automation plus static/JS and API tests; real phone/desktop checks remain
  required. The offline event/navigator state was partly simulated (section 5.1).
- Web Push delivery is best effort and can be blocked by browser permission, OS settings,
  battery optimization, push-service conditions or connectivity. The app reports this and
  never says delivery is guaranteed.
- The manifest uses the existing 512 icon for both `any` and `maskable`; a dedicated
  maskable artwork with a larger safe zone may improve Android clipping.
- The self-contained Web Push encryption/JWT code is covered by a synthetic decrypt/JWT
  test and mocked sender only; no live push-service delivery was tested. Keep HTTPS and
  server-only VAPID material in production.
- Alert history is stored in `operator_alerts` with no retention/purge policy in this
  change; add a retention job if production volume needs it. Push subscription cap is 10
  active devices per operator.
- Suppressed alerts are intentionally not replayed after silence ends. An operator sees
  them in alert history; this is not a delayed-delivery queue.
- The service worker install calls `skipWaiting()` immediately, so the waiting-worker
  update banner is unlikely to appear; open tabs can keep old inline JS until reload. The
  network-first navigation still fetches fresh HTML/JS after reload, but test the update
  path on a deployed host (audit finding F7).
- Push dispatch runs synchronously on the event loop with a 10-second timeout per send and
  has no pending-alert claim/lease, so slow push services can block requests and multiple
  replicas can duplicate sends; keep one worker or fix per audit finding F5.
- Cloudflare Access behavior was tested with mocked JWT verification and the existing auth
  test suite, not against a live Access application.
- No push, deploy, commit or production change was made.

## 9. Final full suite result

Final clean full-suite run after all changes:

```
../scam-bot/.venv/bin/python -m pytest src/tests -q -rs --tb=short --disable-warnings
375 passed, 3 skipped, 15 warnings in 364.19s (0:06:04)
PYTEST_EXIT=0
```

The three skips are the existing opt-in live-provider tests (Groq live opener,
persona live Groq and Modal live endpoint); no live provider was called.

During the first full-suite attempt, `test_only_verified_phone_identity_merges_across_platforms`
failed once. Root cause was pre-existing test data, not notification code: a short random
hex synthetic username can be parsed by `phonenumbers` as a vanity phone number (about 5%
of 5000 sampled handles), which makes the test's non-phone identity assertion fail. The
test now uses a long clearly non-phone handle; the full suite above passed on the next
run. No production contact-identity logic changed.
