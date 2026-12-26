# PackieAI RC3 — Phase 1 Handoff (Phone Intelligence Race + Dashboard Duplicate ID)

Date: 2026-12-26
Environment: cloud development VM, isolated worktree `scam-bot-rc2/`
Branch: `development/packieai-rc3`
Status: **Phase 1 complete. Local commits only. No push, merge, deploy, production access or R510 changes.**

---

## 1. Branch and commit checkpoint

| Item | Value |
| --- | --- |
| Starting commit (RC2) | `b6082b0b1911c5bdd4506ef4d9ed8df63b745487` |
| Development branch | `development/packieai-rc3` |
| Phone-intelligence fix commit | `39424698b70e93c304e5e6534b67f6ca5461fa0a` |
| Dashboard duplicate-ID fix commit | `a735b27abd30f51899bba3b5fc76448d3edc1499` |
| Original premium dashboard branch | Preserved, unchanged (`freebuff/packieai-premium-dashboard` at `441b0ac`) |
| RC2 integration ref | Preserved, unchanged (`b6082b0`) |
| `main` | Preserved, unchanged (`40f5039`) |
| Remotes | No push performed |

The RC2 worktree was clean and detached at `b6082b0b1911c5bdd4506ef4d9ed8df63b745487` before branching. The new branch was created from that commit. No application work was committed on a detached HEAD.

### Changed files

Phone-intelligence fix (`3942469`):
- `src/intelligence/phone_intel.py`
- `src/tests/test_phone_intel_concurrency.py` (new)

Dashboard fix (`a735b27`):
- `src/static/index.html`
- `src/tests/test_dashboard_ui.py`

Handoff file: `CHATGPT-HANDOFF-PACKIEAI-RC3-PHASE1.md` (committed separately as a docs checkpoint).

---

## 2. Task 1 — Phone intelligence concurrency fix

### 2.1 Root cause

`sync_phone()` in `src/intelligence/phone_intel.py` used a check-then-insert pattern:

1. Query `PhoneIntel` by `phone_number`.
2. If no row exists, create `PhoneIntel(phone_number=key)` and add it.
3. Update fields and call `db.flush()`.

`PhoneIntel.phone_number` has a database `UNIQUE` constraint (`src/core/models.py:402`). Two concurrent requests can both see no row, both add the same key, and race to insert. One succeeds. The other receives:

```text
IntegrityError: UNIQUE constraint failed: phone_intel.phone_number
```

The exception was not caught in the phone-intelligence path. It propagated out of the route and produced an HTTP 500. Because the failed insert poisoned the SQLAlchemy transaction, the losing request could not simply continue without rollback.

The race is reachable from authenticated phone-intelligence paths:

- `GET /api/intel/overview` → `list_phones()` → `sync_phone()` for every known phone indicator.
- `GET /api/intel/phones` → `list_phones()`.
- `GET /api/intel/export.csv?kind=phones` → `list_phones()`.
- `POST /api/intel/phone/enrich` → `enrich_phone()` → `sync_phone()`.

A single uvicorn worker does not fully remove the race because synchronous FastAPI routes run in a thread pool and requests can overlap.

### 2.2 Reproduction before the fix

An isolated synthetic SQLite database was used. Two sessions synchronized with a barrier called `sync_phone()` for the same new synthetic phone number.

Pre-fix result across 10 iterations:

```text
error_results = 10
phone_rows = 10
```

Every iteration produced one successful insert and one `IntegrityError` in the other session.

A deterministic regression test was added first. Pre-fix focused run:

```text
3 failed, 1 passed
```

The deterministic concurrency test failed with `IntegrityError: UNIQUE constraint failed: phone_intel.phone_number`, and the session-recovery test failed with the same error. The existing-record test initially exposed a test-side timezone comparison issue (SQLite returns a naive datetime); the assertion was corrected to compare the stored UTC time correctly. The test then passed after the product fix.

### 2.3 Implementation

Added `_get_or_create_phone_row(db, key)` in `src/intelligence/phone_intel.py`:

1. Query the row first. Return it if present.
2. If missing, open a SQLAlchemy savepoint with `with db.begin_nested():`, create the row, add it, and `flush()`.
3. If `IntegrityError` occurs, the savepoint is rolled back automatically. Only the failed insert is undone. The caller's outer transaction and earlier work are not rolled back.
4. Re-query the row with `.with_for_update()` so a concurrent committed row is read on engines with snapshot reads; if no row is found, re-raise the error rather than suppressing it.
5. Return the existing row to the normal `sync_phone()` update logic.

`sync_phone()` now calls this helper instead of doing its own query/create block. It still updates the same fields and returns the same `PhoneIntel` row. No API route, authentication check, rate limit, log redaction, memory policy or project-isolation code was changed.

Key properties:
- Unique constraint is preserved.
- No `IntegrityError` is silently swallowed.
- No full-session rollback is required.
- Existing rows are reused by ID, not replaced.
- Existing `carrier`, `number_type`, `provider`, `looked_up_at` and existing `meta_json` keys are preserved by the normal update logic.
- The caller's transaction remains usable after a collision.

### 2.4 Regression tests

New file: `src/tests/test_phone_intel_concurrency.py`

Tests:
1. `test_concurrent_phone_sync_creates_one_row_without_unique_error`
   - Seeds a synthetic conversation and phone indicator.
   - Holds both writers just before the `phone_intel` `INSERT` so both have already missed the row.
   - Verifies both sessions succeed, return the same row ID, and only one row exists.
2. `test_concurrent_phone_sync_preserves_existing_record`
   - Pre-creates a phone-intel row with synthetic carrier, provider, lookup time and metadata.
   - Seeds conversation messages and a scam-number report count.
   - Runs concurrent syncs and verifies one row, same ID, preserved lookup fields, preserved metadata and correct counts.
   - Verifies conversation project metadata is unchanged.
3. `test_phone_sync_collision_uses_savepoint_and_leaves_session_usable`
   - Forces the deterministic collision.
   - Verifies a `SAVEPOINT` and `ROLLBACK TO SAVEPOINT` occurred.
   - Adds a new security-event row after the collision, commits both sessions, and verifies both rows persist and each session can query again.
4. `test_phones_endpoint_requires_auth_and_has_no_duplicates`
   - Confirms unauthenticated and wrong-key requests return 403.
   - Confirms an authenticated `/api/intel/phones` request returns one record.

Results:
- Focused phone tests after fix: **4 passed**.
- Phone concurrency + platform tests: **27 passed**.
- Repeated 20-round synthetic concurrency script after fix: **0 error rounds, 20 phone rows, no duplicates**.
- Full suite after final changes: **230 passed, 2 skipped, 0 failed**.

### 2.5 SQLite and database-engine assessment

Tested at runtime:
- SQLite with the repository test database.
- Concurrent missing-row creation.
- Concurrent existing-row update.
- Savepoint rollback and subsequent commit/query in the same session.

Other engines:
- The fix uses standard SQLAlchemy `begin_nested()`/savepoint and `with_for_update()`, not SQLite-specific SQL.
- Dialect compilation checks:
  - SQLite omits `FOR UPDATE` (no-op).
  - PostgreSQL emits `FOR UPDATE`.
  - MySQL emits `FOR UPDATE`.
- PostgreSQL/MySQL drivers and servers are not installed in this environment, so those engines were **not** exercised at runtime.
- On MySQL/InnoDB with snapshot reads, the locking read is intended to read the latest committed winner row. Before claiming support for a non-SQLite production database, run a real concurrent integration test with that engine and driver.
- SQLite writes are still serialized. A heavy multi-writer backlog can produce ordinary SQLite lock contention; this fix specifically removes the duplicate-key transaction failure and leaves one application worker as the safe deployment model.

### 2.6 Security and isolation check

The fix changes only phone-intel row creation:
- All `/api/intel/*` routes still use the existing API-key dependency. The new test checks 403 without a valid key.
- No response field, log line, redaction rule or privacy control changed.
- No contact, conversation, memory, project metadata or trust-scope logic changed.
- Existing RC2 project-isolation, memory, hardening and authentication tests remain in the full passing suite.

---

## 3. Task 2 — Dashboard duplicate ID

### 3.1 Root cause

`src/static/index.html` had two buttons with `id="reveal-toggle"`:

- Static Inbox header button at line 1072.
- Dynamic conversation-thread button returned by `revealButton()` at line 3902.

Both buttons called `toggleReveal()`. `toggleReveal()` updated only `document.getElementById('reveal-toggle')`, which returns the first matching element. Duplicate IDs violate HTML, can confuse assistive technology and make label updates target the wrong control.

A full scan of the dashboard found 272 `id` attributes and no other duplicates.

### 3.2 Implementation

Minimal change in `src/static/index.html`:
- Static Inbox button: `id="reveal-toggle-inbox"`, class includes `reveal-toggle`.
- Dynamic thread button: `id="reveal-toggle-thread"`, class includes `reveal-toggle`.
- `toggleReveal()` now updates all `.reveal-toggle` buttons with:

```js
document.querySelectorAll('.reveal-toggle').forEach(function (btn) {
    btn.textContent = PACKIE.inbox.reveal ? 'Hide identifiers' : 'Reveal identifiers';
});
```

Both buttons keep `onclick="toggleReveal()"`, the same title and the same reveal/hide behavior. Identifier masking remains on by default. Conversation list and thread title still use the existing `maskIdentifier()` function.

### 3.3 Regression test

Added `test_dashboard_ids_are_unique_and_reveal_controls_use_distinct_ids` in `src/tests/test_dashboard_ui.py`:
- Scans every dashboard ID and asserts no duplicates.
- Asserts the old `id="reveal-toggle"` is gone.
- Asserts both new IDs exist and `.reveal-toggle` is used for shared updates.

Result: dashboard + phone focused run **17 passed**.

---

## 4. Task 3 — Verification

### 4.1 Automated tests

Final command:

```bash
cd /workspace/chats/b81734d163f872217f9b89a3/scam-bot-rc2
PATH=/opt/freebuff/ffmpeg/bin:$PATH \
  ../scam-bot/.venv/bin/python -m pytest src/tests -q
```

Final result:

```text
230 passed, 2 skipped, 1 warning in 30.29s
```

Exit status: `0`.

- Skips: 2 optional live Groq tests (`GROQ_LIVE_TEST`/`GROQ_API_KEY` not set).
- Warning: Python `audioop` deprecation warning.
- All tests use synthetic SQLite fixtures and mocked external providers.
- No real messages, calls, SMS, attachments or external AI requests were sent.

### 4.2 JavaScript syntax checks

- Inline dashboard script: `node --check -` passed (exit 0).
- Service worker: `node --check src/static/sw.js` passed (exit 0).

### 4.3 Browser checks (Playwright)

Environment: isolated synthetic server, synthetic SQLite database `/tmp/rc3_browser.db`, synthetic contact handle `+12025550123`, no external services.

Checked combinations:
- Desktop 1440×900, dark theme.
- Desktop 1440×900, light theme.
- Mobile 390×844, dark theme.
- Mobile 390×844, light theme.

Results: **0 errors across all four combinations**.

Verified:
- Both reveal controls exist and are visible in the Inbox view.
- IDs are unique after rendering the conversation thread (`duplicateIds: []`).
- Both buttons carry the `reveal-toggle` class (2 controls).
- Initial state is masked: list handle and thread title show `••• ••• 0123`.
- Both buttons read `Reveal identifiers` initially.
- Clicking the static Inbox button updates both buttons to `Hide identifiers` and shows the full synthetic handle in the list and thread plus full thread title.
- Clicking the thread button updates both buttons back to `Reveal identifiers` and masks both list and thread again.
- Theme selection through the account menu switched from dark to light; all reloaded dark/light combinations rendered in the expected theme.
- No horizontal overflow on desktop or mobile at the tested widths.
- No duplicate IDs before or after toggling.

No application code or visual redesign beyond the duplicate-ID fix was done. The full broader browser matrix was not rerun in this phase (only the relevant Inbox/reveal/theme checks).

### 4.4 Diff, whitespace and sensitive-data checks

- `git diff --check` before commits: exit 0.
- `git diff --cached --check` before each commit: exit 0.
- All changed/new files checked for trailing whitespace: 0 lines.
- Secret-pattern scan over changed/new files: 0 matches.
- Secret-pattern scan over added lines: 0 matches.
- Patterns checked included API-key-like strings, GitHub tokens, Photon webhook secrets, AWS access key shapes, private-key headers, bearer strings, password assignments and API-key assignments.
- Changed files contain no database files, `.env` files, logs, archives or private data. The new tests use synthetic phone numbers, synthetic text and the existing test-only API key.

---

## 5. Remaining limitations and out of scope

Not implemented in Phase 1, as instructed:
- No transactional outbox.
- No outbound message retry worker.
- No Alembic migration.
- No synthetic memory management UI.
- No unrelated dashboard redesign or refactoring.

Known limits after this phase:
- Phone-intel concurrency is verified on SQLite. Other engines need runtime integration testing before production use.
- SQLite write serialization remains; keep one application worker unless a cross-process lock is added.
- `list_phones()` still updates all known phone indicators in one request transaction; large datasets may need a future optimization, but no behavior was changed.
- Existing RC2 limitations remain: exactly-once delivery is not claimed, native Photon attachment was verified with mocks only in prior work, and legacy unassigned memory records stay unassigned by design.
- No production or R510 work was done.
- No GitHub push, merge into `main`, or deployment was done.

---

## 6. Recommended next steps

1. Review the two Phase 1 commits on `development/packieai-rc3`.
2. In a later approved phase, continue with the P1 RC3 work:
   - Transactional outbox and outbound retry worker.
   - Migration ownership decision and additive Alembic revisions.
3. Later improvement:
   - Synthetic memory management UI.
4. Before any production rollout, run the R510 pre-deploy discovery, verified backup and single-worker checks separately.

---

## 7. Commands reference

```bash
cd /workspace/chats/b81734d163f872217f9b89a3/scam-bot-rc2
git branch --show-current                 # development/packieai-rc3
git log --oneline -3                      # dashboard fix, phone fix, RC2 base
git status --short                        # clean after handoff commit

# Focused regression
PATH=/opt/freebuff/ffmpeg/bin:$PATH \
  ../scam-bot/.venv/bin/python -m pytest \
  src/tests/test_phone_intel_concurrency.py src/tests/test_platform.py -q

# Dashboard regression
PATH=/opt/freebuff/ffmpeg/bin:$PATH \
  ../scam-bot/.venv/bin/python -m pytest src/tests/test_dashboard_ui.py -q

# Complete suite
PATH=/opt/freebuff/ffmpeg/bin:$PATH \
  ../scam-bot/.venv/bin/python -m pytest src/tests -q
```

**Stop here. Phase 1 complete. Local branch only.**
