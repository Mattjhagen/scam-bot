# PackieAI Console — Release Candidate 1 (RC1) Handoff

Date: 2026-12-23
Branch: `freebuff/packieai-premium-dashboard`
Repository: `scam-bot/`
Status: **Verification complete. RC1 is ready for owner approval. Not pushed, not merged, not deployed.**

---

## 1. Release readiness verdict

**RC1 is ready for the R510 deployment, subject to owner approval.**

- Memory isolation is **reliable**. The intermittent test failure was a **test-data collision**, not a production leak. See section 4.
- Complete Python suite: **206 passed, 2 skipped, 0 failed**.
- Every dashboard page passes on desktop, tablet and mobile, in light and dark themes.
- Unauthenticated and authenticated access behave correctly.
- The PWA service worker uses a network-first strategy, refreshes the offline shell on navigation and removes old caches. Verified in a real browser, including an offline reload.
- No database schema, Docker volume, environment variable, Photon, webhook, Cloudflare or Caddy changes are included in this RC.
- The fixes below were made during verification. No new features were added.

### Fixes made during RC1 verification (commit `2f3e738`)

| File | Fix |
| --- | --- |
| `src/tests/test_memory.py` | Replaced the single shared sentinel word with a unique sentinel. Added direct isolation assertions (see section 4). |
| `conftest.py` | Test teardown now deletes rows from **all** tables instead of a fixed list. Prevents cross-test state leaks. |
| `src/static/index.html` | Auth error toast now says the API key is set **in Settings** (was "at the top right"). Overview KPI grid fits 7 cards on one desktop row. Opening a case scrolls its detail card into view. |
| `src/static/sw.js` | Only cache OK responses. On navigation, also refresh the `/dashboard/` offline shell so a URL with `#hash` cannot leave a stale shell. |
| `docs/ui-redesign/rc1/` | 63 updated screenshots (dark, light, interactive states, responsive). |

---

## 2. Git branch and commit status

- Branch: `freebuff/packieai-premium-dashboard`
- Base: `main` at `40f5039`
- Commits on branch:

| Commit | Summary |
| --- | --- |
| `33bd513` | Redesign dashboard as premium PackieAI security console |
| `8425a07` | Make PackieAI the permanent product name |
| `abd2e5f` | Fix UI/API mismatches found in support audit |
| `5ec9609` | Add copy/paste handoff for ChatGPT and refresh handoff facts |
| `2f3e738` | **RC1:** verification fixes and 63 screenshots |
| (next commit) | This handoff file: `CHATGPT-HANDOFF-PACKIEAI-RC1.md` |

- **Pushed:** no. **Merged:** no. **Deployed:** no.
- **Push blocker:** the connected GitHub app points to `Mattjhagen/PackieAI`, not `Mattjhagen/scam-bot`. Commits stay local until the owner pushes or grants access to the right repository.
- Working tree is clean after the handoff commit. `.venv/`, `data/` and test caches are not tracked.

---

## 3. Complete test results

Test command:

```bash
cd scam-bot
PATH=/tmp/ffmpeg-bin:$PATH .venv/bin/python -m pytest src/tests -q
```

| Run | Result |
| --- | --- |
| Final full suite (after all RC1 code fixes) | **206 passed, 2 skipped, 1 warning, 18.59 s** |
| Earlier full suite, 3 consecutive runs | 206 passed, 2 skipped, 0 failed (each run) |
| `test_memory.py` full file, 5 runs | 20 passed each run |
| `test_contact_isolation` alone | **40 consecutive passes** before fixes were finalized, plus **10/10 passes** after the final commit |
| Audio-related tests (`-k "ffmpeg or mulaw or tts or audio or transcrib"`) | 25 passed |

- Skipped tests: 2 optional live Groq tests that need `GROQ_API_KEY` (not set in this environment).
- Warning: Python `audioop` deprecation (harmless). Redis is not present locally, so the app uses its in-memory fallback.
- Test environment FFmpeg: real static `ffmpeg` and `ffprobe` binaries (BtbN latest linux64-gpl build) were installed in `/tmp/ffmpeg-bin`. With real binaries on `PATH`, both previously failing audio tests pass (`test_synthesize_tts_to_mulaw_format`, `test_tts_cache_mulaw_not_confused_with_mp3`). The old failure came from a fake `ffprobe` symlink that pointed at `ffmpeg`. The binaries are a test-environment dependency and are not committed.
- JavaScript syntax: inline dashboard script passes `node --check`; `src/static/sw.js` passes `node --check`.

---

## 4. Memory isolation investigation

### Root cause

The failure was **not** a production memory-isolation defect and **not** shared test state.

`test_contact_isolation` used the word `"Frank"` as a sentinel. It checked that contact B's prompt did not contain contact A's sentinel. The application generates a synthetic fake identity for each contact (`src/messaging/fake_identity.py`, using handle + channel + persona as seed). `MALE_NAMES` contains `("Frank", "Dolan")`. About 8% of male-persona handles resolve to **"Frank Dolan"**, so contact B's own prompt could contain `"Frank"` as part of B's fake identity. The assertion then failed with output like:

```
'Frank' is contained here:
Full name: Frank Dolan
Address: 6890 Willow Blvd, Duluth, MN 55802
```

Deterministic proof: a sweep over 600 seeds found 49 male-pool handles that produce "Frank" (for example `+14025550000|imessage` -> Frank Dolan) and 0 in the female pool. That matches the intermittent failure rate.

### Production isolation check

The production code scopes data per contact:

- `get_or_create_contact` normalizes handle + platform.
- `Conversation.metadata_json.contact_id` links conversations to one contact.
- `contact_conversations` filters by `contact_id` (legacy rows fall back to normalized handle + channel).
- `retrieve_context`, `MemoryFact`, `ContactMemory`, `_contact_history`, `_add_fact`, `rebuild_summary`, `serialize_memory` and `backfill_missing_contacts` all scope by `contact_id`.
- `_generate_persona_reply` reads history for that contact only.

No production isolation defect was found.

### Test changes (assertions strengthened, not weakened)

- New unique sentinel: `"Zebediah Quillfeather"`, which cannot be generated by the fake identity generator.
- Added direct assertions that contact B's prompt memory block, DB facts, summaries, short-term memory, retrieval context, conversation ownership and contact API responses contain **none** of contact A's data, while A still reads its own data.
- `conftest.py` teardown now wipes every table in reverse `Base.metadata.sorted_tables` order, then reseeds scam numbers and personas. This removes any cross-test contamination for contacts, memory, cases, evidence and classifications.
- The test is not skipped and no assertion was relaxed.

**Conclusion: memory isolation is reliable and the release is not blocked by it.**

---

## 5. Browser, responsive and PWA verification

Tested against the latest commit with a real uvicorn server (`src.main:app`) on port 3000 and a seeded verification database (`data/rc_verify.db`, 8 conversations, 5 scam conversations, 20 intel entities, 1 case with 2 linked conversations, notes, evidence, 20 scam numbers, 5 personas, 1 user).

### Authentication

| State | Result |
| --- | --- |
| Unauthenticated `/dashboard/` | Page loads. Health pill shows `System healthy`. No API key in header. Overview KPIs show `-`. API calls return 403. Toast says to set the API key in Settings. |
| Authenticated (API key saved in Settings) | Overview KPIs show real values (`8, 5, 1, 20, 0, 5, 1`). Integrations pill shows `4/6 integrations`. Inbox loads 8 conversations. Cases, evidence, intel and setup load. |

### Navigation and layout matrix

21 destinations checked: Overview, Live Operations, Inbox, Cases, Scam Numbers, Contacts, Intelligence, Relationship Graph, Evidence Vault, Personas, Synthetic Personas, Number Pools, Distribution, Users, Reports, Community, Exports, Scam Report Form, Security, Integrations & Setup, Settings.

| View | Theme | Pages | Result |
| --- | --- | --- | --- |
| Desktop 1440x900 (screenshots) | Dark | 21/21 | Correct active tab/title, no horizontal overflow, no console/page errors, no failed API requests |
| Desktop 1440x900 (screenshots) | Light | 21/21 | Correct active tab/title, no horizontal overflow, no errors, light background |
| Tablet 834x1112 | Dark + Light | 21 + 21 | Correct tab, max overflow 0, no errors |
| Mobile 390x844 | Dark + Light | 21 + 21 | Correct tab, max overflow 0, no errors |
| Mobile drawer | Dark | - | Opens, closes after navigation, targets correct tab; Administration items need a scroll inside the drawer |
| Light mobile overview (screenshot) | Light | 1 | Correct light surfaces, no overflow |

### Interactive checks

- **Command palette (Ctrl+K):** opens, search `integr` returns `Integrations & Setup` as first result, Escape closes it.
- **Notifications:** opens, shows 13 items, closes with outside click/Escape.
- **Quick actions:** opens with 4 items.
- **Account menu:** opens and closes.
- **Inbox:** first conversation loads in about 1.8 s (2 messages, 7 context sections). Masked header `••• ••• 0118`; "Reveal identifiers" shows `+19175550118`; toggling hides it again.
- **Cases:** opening `CASE-2026-0009: IRS impersonation call campaign` scrolls the detail card into view (card top = 76 px below topbar), shows 3 tables, 5 evidence rows, and a 7-step lifecycle strip (`new` done, `reviewing` current, 5 later steps).
- **Integrations & Setup:** 9 health cards, 6 integration config rows.
- **Live Operations:** 12 events shown, status `Live · polling 10s`, 3 filters. The stream included expected `auth_failed` events from the unauthenticated test.
- **Console errors / failed API requests:** none on authenticated pages. Only the preview proxy blocked `manifest.webmanifest` for the `<link>` fetch; the service worker still registered and cached it.

### PWA service worker — stale asset check

- Registration is active in the browser at scope `/dashboard/`, script `/dashboard/sw.js`; cache keys after activation: only `packieai-shell-v2` (old caches deleted).
- `sw.js` uses **network-first** for `/dashboard` pages. On an OK response it caches the page and, for navigations, refreshes the `/dashboard/` shell entry. It never serves the cache while the network works.
- Live check after clearing caches, unregistering the old worker and reloading:
  - `cacheKeys = ["packieai-shell-v2"]`
  - cached `/dashboard/` bytes = served index bytes = 375610, byte-for-byte match
  - cached shell contains the latest HTML markers and does **not** contain `ScamBot`
  - navigation to `/dashboard/#inbox` still kept `/dashboard/` current
- Offline test (browser set offline, reload): the app shell still loaded with title `Inbox · PackieAI` and full dashboard markup.
- Logic test with mocked caches/fetch: old `scambot-shell-v1` deleted on activate; online request returns network response and updates the shell; offline request returns the fresh cached shell, never the old v1 shell.
- Direct server checks (local uvicorn): `/dashboard/sw.js`, `/dashboard/manifest.webmanifest` and icons return 200. Through the preview proxy, plain unauthenticated `curl` of these subresources returns 403, but in-page fetch with credentials returns 200. This is a preview-proxy behavior, not an app bug. **On production, verify these URLs with normal `curl` after deploy** (commands in section 8).

---

## 6. Visual quality assurance

Reviewed at 1440x900 in dark and light, plus tablet and mobile. Issues found and fixed:

1. Auth error toast pointed to "the top right" for the API key, but the key lives in Settings. Copy fixed.
2. Overview KPI row left one card alone on a second row at 1440. Grid minimum reduced from 168 px to 150 px, so all 7 cards fit on one row; tablet/mobile still wrap cleanly.
3. Opening a case from the Cases list showed the detail card below the full case list with no visible change. The card now scrolls into view and has top scroll margin for the sticky topbar.
4. Service worker could leave a stale `/dashboard/` shell when navigations carried a `#hash`. Navigation now refreshes the shell entry, and error responses are not cached.

No other confirmed visual defects were found. Checked screenshots show consistent cards, tables, badges, spacing, truncated long values, empty states, readable light-theme surfaces and working mobile layout.

### Updated screenshots (63 files, `docs/ui-redesign/rc1/`)

- Dark, all 21 pages: `dark/<page>.png` (overview, showcase, inbox, cases, scam-numbers, contacts, intel, graph, vault, personas, synthetic, pools, distribution, users, reports, community, export, report, security, setup, settings)
- Light, all 21 pages: `light/<page>.png`
- Interactive states: `command-palette.png`, `notifications.png`, `quick-actions.png`, `account-menu.png`, `inbox-selected.png`, `inbox-revealed.png`, `cases-detail.png`, `setup-health.png`, `live-operations.png`
- Responsive: `responsive/overview-tablet.png`, `inbox-tablet.png`, `cases-tablet.png`, `live-operations-tablet.png`, `setup-tablet.png`, `overview-mobile.png`, `overview-mobile-light.png`, `mobile-navigation.png`, `inbox-mobile.png`, `cases-mobile.png`, `live-operations-mobile.png`, `setup-mobile.png`

Preview files: [dark overview](docs/ui-redesign/rc1/dark/overview.png), [light overview](docs/ui-redesign/rc1/light/overview.png), [inbox selected](docs/ui-redesign/rc1/inbox-selected.png), [case detail](docs/ui-redesign/rc1/cases-detail.png), [mobile overview](docs/ui-redesign/rc1/responsive/overview-mobile.png), [mobile drawer](docs/ui-redesign/rc1/responsive/mobile-navigation.png).

---

## 7. Remaining blockers and limits

No code or data blockers for RC1. Limits to know before deploy:

1. **Not pushed.** The connected GitHub app targets `Mattjhagen/PackieAI`, not `Mattjhagen/scam-bot`. Owner must push the branch and merge (after approval). Deploy commands below expect the candidate commit on the R510 checkout.
2. **Not deployed.** Deployment waits for explicit owner approval.
3. **Visual testing data is seeded.** Screenshots and counts come from a synthetic verification database, not production data. Production content (longer notes, more evidence, real persona text) was not visually reviewed.
4. **Preview proxy limits.** The Freebuff preview host returned 403 for direct curl of `/dashboard/sw.js`, `manifest.webmanifest` and icons, and for the manifest `<link>` in the page. In-page fetches and the service worker worked (HTTP 200). Verify those URLs on the real domain after deploy.
5. **FFmpeg in tests only.** The audio tests need real `ffmpeg`/`ffprobe` on `PATH`; they were supplied from `/tmp/ffmpeg-bin` in this environment. The production container config is unchanged by this RC.

---

## 8. Exact deployment commands (Dell R510, Caddy stack)

> Run only after the owner approves and the RC1 commit is available to the R510 checkout. These commands do **not** change `.env`, compose files, volumes, Caddy data, Redis, Photon, webhooks, Cloudflare or credentials. They do **not** delete any volume. Never run `docker compose down -v`.

```bash
# 0. On the R510, enter the repo (usual path: ~/scam-bot or /opt/scambot)
cd ~/scam-bot
git fetch origin
git status --short
git log --oneline -3

# 1. Define the compose command for the stack in use
COMPOSE="docker compose -f deploy/docker-compose.prod.yml --env-file .env"
# If the R510 uses Cloudflare Tunnel instead of Caddy, use:
# COMPOSE="docker compose -f deploy/docker-compose.tunnel.yml --env-file .env"

# 2. Record current state (read-only)
$COMPOSE ps
docker volume ls | grep scambot-data
docker image inspect $($COMPOSE images -q scam-bot) --format '{{.Id}} {{.Created}}' | tee backups/scam-bot-image-before-rc1.txt

# 3. Back up before any change
VOL=$(docker volume ls -q --filter name=scambot-data | head -1)
echo "Volume: $VOL"
mkdir -p backups
# 3a. Online-safe encrypted backup (SQLite backup API; includes .env, evidence, recordings, reports, attachments, exports)
sudo env DATA_DIR="/var/lib/docker/volumes/$VOL/_data" \
  DB_PATH="/var/lib/docker/volumes/$VOL/_data/scam_bot.db" \
  BACKUP_PASSPHRASE='<strong passphrase>' \
  bash deploy/backup.sh
# 3b. Second raw copy of the whole volume (kept in repo backups/)
docker run --rm -v "$VOL":/data -v "$PWD/backups":/backup alpine \
  sh -c 'tar czf /backup/scambot-data-$(date +%F-%H%M%S).tgz -C /data .'
ls -lh backups/
# 3c. Save the current .env as a reference copy (do not edit it)
cp -a .env ".env.pre-rc1.$(date +%F).bak" && chmod 600 .env.pre-rc1.*.bak

# 4. Check out the approved RC1 commit (replace with the pushed commit hash, expected 2f3e738 or later)
git checkout <rc1-commit-hash>
git log --oneline -1

# 5. Build and restart ONLY the app container. Caddy/redis and all volumes stay untouched.
$COMPOSE build scam-bot
$COMPOSE up -d --no-deps scam-bot

# 6. Verify service health and logs
$COMPOSE ps
$COMPOSE logs --tail=80 scam-bot
curl -fsS https://scam.packieai.help/health
```

Expected: `scam-bot` is `Up`, Redis and Caddy/cloudflared remain `Up`, `/health` returns `{"status":"healthy","service":"PackieAI",...}`.

### Post-deploy checks (production domain)

```bash
curl -fsS https://scam.packieai.help/health
curl -s -o /dev/null -w 'dashboard=%{http_code}\n' https://scam.packieai.help/dashboard/
curl -s -o /dev/null -w 'sw=%{http_code}\n' https://scam.packieai.help/dashboard/sw.js
curl -s -o /dev/null -w 'manifest=%{http_code}\n' https://scam.packieai.help/dashboard/manifest.webmanifest
curl -s -o /dev/null -w 'icon=%{http_code}\n' https://scam.packieai.help/dashboard/icon-192.png
curl -s https://scam.packieai.help/dashboard/sw.js | grep -n "packieai-shell-v2"
curl -s -o /dev/null -w 'unauth_api=%{http_code}\n' https://scam.packieai.help/api/overview
```

Expected: health 200, dashboard/sw/manifest/icon 200, `packieai-shell-v2` present, unauthenticated `/api/overview` 403.

Then in a browser: open `/dashboard/`, enter the production `API_KEY` in Settings, refresh, and confirm Overview, Inbox, Cases, Evidence Vault and Setup load with real data. Confirm Photon webhook and Twilio webhooks still point to the same URLs and that one test message is received.

---

## 9. Exact rollback commands

No database schema or data migration is part of RC1. Rolling back the app code keeps all data. Roll back data only if an incident corrupts it.

### 9a. App code rollback (normal case, keeps all data and volumes)

```bash
cd ~/scam-bot
COMPOSE="docker compose -f deploy/docker-compose.prod.yml --env-file .env"
# Tunnel stack: use deploy/docker-compose.tunnel.yml instead

git checkout 5ec9609
git log --oneline -1
$COMPOSE build scam-bot
$COMPOSE up -d --no-deps scam-bot
$COMPOSE ps
$COMPOSE logs --tail=60 scam-bot
curl -fsS https://scam.packieai.help/health
```

If `.env` was changed during deploy, compare against `.env.pre-rc1.*.bak` and restore your previous values by hand. Do not overwrite `.env` blindly.

### 9b. Data rollback (only if data is damaged; destructive to current data)

```bash
cd ~/scam-bot
COMPOSE="docker compose -f deploy/docker-compose.prod.yml --env-file .env"
VOL=$(docker volume ls -q --filter name=scambot-data | head -1)
SNAP="/var/lib/docker/volumes/$VOL/_data"

# 1. Stop only the app so the database is not written during restore
$COMPOSE stop scam-bot

# 2. Make a safety copy of the current (bad or suspect) data before overwriting it
sudo env DATA_DIR="$SNAP" DB_PATH="$SNAP/scam_bot.db" \
  BACKUP_PASSPHRASE='<strong passphrase>' bash deploy/backup.sh

# 3. Restore the pre-deploy encrypted backup (checksum + SQLite integrity checked by the script)
sudo env DATA_DIR="$SNAP" \
  BACKUP_PASSPHRASE='<strong passphrase>' \
  RESTORE_CONFIRM=yes \
  bash deploy/restore.sh backups/packieai-backup-<YYYYMMDD-HHMMSS>.tar.gz.enc

# 4. Start the app again
$COMPOSE start scam-bot
$COMPOSE logs --tail=60 scam-bot
curl -fsS https://scam.packieai.help/health
```

Notes:
- `restore.sh` writes the archived `.env` to `$SNAP/restored.env` and **does not apply it**. Compare by hand if needed.
- Raw volume fallback (only if the encrypted backup cannot be read): stop `scam-bot`, copy the current volume aside, then extract `backups/scambot-data-<timestamp>.tgz` into `/var/lib/docker/volumes/$VOL/_data` with a temporary alpine container that mounts the volume. Never delete the volume itself.
- Forbidden in all cases: `docker compose down -v`, `docker volume rm`, `docker system prune --volumes`, deleting `deploy_caddy-data` or `deploy_caddy-config`.

---

## 10. Production acceptance checklist

Mark each item on the R510 after deploy.

- [ ] Owner approved deployment; RC1 commit pushed and present in the R510 checkout.
- [ ] Pre-deploy encrypted backup completed and verified; raw volume backup exists; `.env` reference copy saved; previous image ID recorded.
- [ ] `scam-bot` container is healthy; Redis and Caddy/cloudflared were not recreated or stopped.
- [ ] `/health` returns `status: healthy`, service `PackieAI`, database `ok`.
- [ ] `/dashboard/` returns 200 over HTTPS; `/dashboard/sw.js`, `/dashboard/manifest.webmanifest` and icons return 200 via normal `curl`.
- [ ] Dashboard loads; unauthenticated API calls return 403; no API key is shown before sign-in.
- [ ] Production `API_KEY` saved in Settings works; Overview shows real totals; Inbox, Cases, Evidence Vault, Contacts, Intelligence and Setup load real data.
- [ ] All 21 navigation destinations open in desktop dark and light without console errors or failed API requests.
- [ ] Tablet and mobile layouts have no horizontal overflow; the mobile navigation drawer opens, scrolls and navigates.
- [ ] Overview KPIs show real data on one row on desktop.
- [ ] Opening a case scrolls to the case detail card with the 7-step lifecycle strip.
- [ ] Service worker is active at `/dashboard/`; cache contains only `packieai-shell-v2`; cached shell matches served HTML; an offline reload still shows the dashboard shell.
- [ ] Existing database contents are intact: previous conversations, cases, evidence, facts, personas, users and notes are present.
- [ ] Docker volumes `deploy_scambot-data`, `deploy_caddy-data`, `deploy_caddy-config` (as applicable) are unchanged and present.
- [ ] `.env` values are unchanged: `API_KEY`, `PHOTON_API_KEY`, `PHOTON_PROJECT_ID`, `PHOTON_WEBHOOK_SECRET`, Twilio values, `TTS_PROVIDER`, `STT_PROVIDER`, `DOMAIN`, `PUBLIC_HOST`, `TRACKED_LINK_BASE`.
- [ ] Photon webhook (`/webhooks/photon`) still accepts a test event with its webhook secret.
- [ ] Twilio voice and media-stream webhooks still work.
- [ ] Cloudflare Access / tunnel configuration still protects the dashboard as before.
- [ ] Credentials were not printed, committed or changed.
- [ ] Rollback commands above were reviewed and the pre-deploy backup file name is recorded in the deployment log.

---

## 11. Commands and artifacts reference

```bash
# Tests (FFmpeg binaries must be on PATH)
cd scam-bot
PATH=/tmp/ffmpeg-bin:$PATH .venv/bin/python -m pytest src/tests -q
PATH=/tmp/ffmpeg-bin:$PATH .venv/bin/python -m pytest src/tests/test_memory.py -q

# Start local verification server (seeded DB, port 3000)
DATABASE_URL=sqlite:///./data/rc_verify.db API_KEY=rc-api-key ENV=development \
SEND_SMS_NOTES=false RECORD_CALLS=false PHOTON_API_KEY=pho_sk_test \
PHOTON_PROJECT_ID=pho_prj_test PHOTON_WEBHOOK_SECRET=whsec_rc_test \
PUBLIC_HOST=scam.example.test TTS_PROVIDER=gtts STT_PROVIDER=local \
PATH=/tmp/ffmpeg-bin:$PATH \
.venv/bin/uvicorn src.main:app --host 0.0.0.0 --port 3000
```

Artifacts:
- Screenshots: `docs/ui-redesign/rc1/` (63 PNG files)
- Seeded verification DB: `data/rc_verify.db` (gitignored, not committed)
- This handoff: `CHATGPT-HANDOFF-PACKIEAI-RC1.md`
- Previous redesign handoff: `CHATGPT-HANDOFF-PACKIEAI-UI.md`

**Stop here. Await owner approval before push, merge or R510 deployment.**
