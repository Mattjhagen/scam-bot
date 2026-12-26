# PackieAI RC3 — Phase 2 Handoff: Database Migration Compatibility

Date: 2026-12-26
Status: **Architectural blocker recorded in Phase 2. Accepted in RC3 Phase 3; migration work deferred to RC4. No migration revision was added.**

Phase 3 note: the RC3 owners accepted these findings. RC3 does not implement Alembic catch-up revisions or an adoption mechanism. The architecture in section 3 is deferred to a separate RC4 development cycle.

The existing Alembic setup is only partially implemented and its revision history is inconsistent with the current SQLAlchemy models and with databases created by the application. The project rules say to report this condition and propose an architecture before introducing a new framework or revision. I did not stamp any database and did not create or alter any schema in the project.

---

## 1. Environment verification

Verified before any audit work or writes:

| Check | Expected | Actual | Result |
| --- | --- | --- | --- |
| Worktree | `scam-bot-rc2/` | `scam-bot-rc2/` | Match |
| Branch | `development/packieai-rc3` | `development/packieai-rc3` | Match |
| HEAD | `e94b462dd266c045a3dd38ec4c5f0e3ec9a61648` | `e94b462dd266c045a3dd38ec4c5f0e3ec9a61648` | Match |
| Working tree | clean | clean | Match |
| Baseline suite | 230 passed, 2 skipped, 0 failed | 230 passed, 2 skipped, 1 warning in 68.12s | Match |

The baseline command was:

```bash
PATH=/opt/freebuff/ffmpeg/bin:$PATH \
  ../scam-bot/.venv/bin/python -m pytest src/tests -q
```

Baseline exit status: `0`. The warning is the existing Python `audioop` deprecation warning. The 2 skipped tests are optional live Groq tests.

No unexpected differences were found. No production, R510, deployment, remote push or branch changes were made.

---

## 2. Task 1 — Migration architecture audit

### Verdict

**Alembic is partially implemented, inactive at runtime, and its revision history is inconsistent with the models.**

### Findings

| Area | Finding | Evidence |
| --- | --- | --- |
| Dependencies | Alembic is declared in project dependencies, but is not installed in the current shared virtual environment. | `requirements.txt`, `requirements-lite.txt` and `pyproject.toml` include `alembic>=1.12.0`; `pip show alembic` reports not found. A temporary copy was installed under `/tmp/rc3-phase2-audit/deps` only for this audit. |
| Alembic config | The online migration path does not use `settings.DATABASE_URL`. | `alembic.ini` has `sqlalchemy.url = sqlite:///./data/scam_bot.db`. `alembic/env.py` uses `get_url()` (settings) only for offline mode. Online mode calls `engine_from_config` with the `alembic.ini` URL. |
| Revision graph | One root revision only. No branch, no later revision. | `alembic history` output: `<base> -> 0c9487f0df41 (head), Initial schema`. |
| Revision coverage | The only revision creates 6 legacy tables. Models define 43 tables. | `0c9487f0df41` creates `scam_numbers`, `users`, `call_records`, `scam_reports`, `notifications`, `user_notes`. 37 model tables are absent from the revision. None of the five RC2 memory tables is present in the revision. |
| Startup initialization | The application still creates the schema with SQLAlchemy `create_all()`. | `src/main.py` lifespan calls `init_db()`; `src/core/database.py` `init_db()` calls `Base.metadata.create_all(bind=engine)`. |
| Deployment startup | No container or service entrypoint runs Alembic. | `Dockerfile` ends with `CMD ["uvicorn", ...]`; no `ENTRYPOINT`. Both compose files use a `uvicorn` command only. `deploy/systemd/scambot.service` uses `ExecStart=...uvicorn...`. |
| Deployment docs | No migration step is documented. | `deploy/README.md` installs and starts the app with Docker Compose or systemd; it gives no `alembic` command and no version check. |
| Project docs | The docs explicitly describe `create_all`, not Alembic. | `docs/PLATFORM.md` says: "created with `Base.metadata.create_all` (no Alembic migrations)". `docs/MEMORY.md` says memory tables are "created by `create_all`". |
| Existing schema upgrade path | Only additive `create_all()` on startup. No versioned upgrade mechanism, no migration history table in normal operation, no schema compatibility check. | `init_db()` and test `conftest.py` call `create_all()`. No `alembic_version` handling exists in application code. |

### Diagnostic execution results

All diagnostics used isolated synthetic SQLite files under `/tmp/rc3-phase2-audit/`. No project database was changed. Alembic was loaded from the temporary `/tmp` install.

1. **Fresh database with Alembic only**

   Running `upgrade head` against a new SQLite file created:

   ```text
   alembic_version, call_records, notifications, scam_numbers, scam_reports, user_notes, users
   ```

   Total: 7 tables (6 legacy + `alembic_version`). The database is missing 37 of the 43 model tables. Application startup `create_all()` would still be required to make it complete.

2. **Database created by `create_all()` with the five memory tables present**

   Running `database.init_db()` created 43 tables. The database had no `alembic_version` table. All five RC2 memory tables were present.

   Running `alembic upgrade head` on that database failed with:

   ```text
   OperationalError: (sqlite3.OperationalError) table scam_numbers already exists
   ```

   Alembic created an empty `alembic_version` table before the failure. It left 0 rows in that table. The database then had 44 tables (43 application tables + empty `alembic_version`).

3. **Online database URL handling**

   With `DATABASE_URL=sqlite:////tmp/rc3-phase2-audit/intended.db` and the repository `alembic.ini`, online `upgrade head` tried to open `./data/scam_bot.db` from the working directory instead of the environment URL. It failed with `unable to open database file`. The intended database was not created. This confirms that online Alembic ignores `DATABASE_URL`.

4. **Integrity after diagnostic failure**

   Both the fresh Alembic database and the `create_all()` database returned `PRAGMA integrity_check` = `ok` and no `PRAGMA foreign_key_check` rows.

---

## 3. Task 2 — Migration design decision

### What was not done

- No new Alembic revision was created.
- No existing revision was edited.
- No database was stamped.
- No `create_all()` call was removed.
- No model, route, startup, Docker, compose or systemd file was changed.
- No downgrade was executed.
- No production or R510 work was done.

### Why a revision was not added

Adding a revision now would be unsafe for these reasons:

1. The only revision creates 6 tables and cannot apply to any existing `create_all()` database because its first table already exists.
2. A new memory-table revision chained to `0c9487f0df41` would still not give a complete fresh install without `create_all()`.
3. Existing RC2/RC3 databases have all five memory tables but no Alembic revision record. A plain `upgrade` would fail on the initial revision, and a plain `stamp` would record a revision without checking columns, indexes, constraints, defaults or foreign keys.
4. Online Alembic targets the wrong database URL when `DATABASE_URL` differs from `alembic.ini`.
5. Runtime startup and deployment do not run or check migrations, so adding migration files alone would not make production upgrades safe.

This matches the task rule: if the revision history is inconsistent, report findings and propose an architecture before introducing a new framework.

### Existing RC2 memory table requirements to preserve

These definitions must be represented exactly when an approved migration is built:

| Table | Key schema requirements from `src/core/models.py` |
| --- | --- |
| `memory_summary_segments` | `id` PK indexed; `contact_id` FK to `contacts.id`, not null, indexed; `start_message_id`, `end_message_id` nullable integers; `message_count` default 0; `summary` text not null; `created_at`, `updated_at` datetimes. |
| `processed_messages` | `id` PK indexed; unique constraint `uq_processed_message_identity(channel, project_id, external_id)`; `channel` default `imessage`; `project_id` default empty string; `external_id` indexed not null; `conversation_id` FK to `conversations.id` nullable indexed; `message_id` FK to `conversation_messages.id` nullable; `created_at`. |
| `trusted_senders` | `id` PK indexed; unique constraint `uq_trusted_sender(normalized_identifier, platform, project_id)`; `identifier` not null; `normalized_identifier` indexed not null; `platform` default `*`; `project_id` default empty string; `label` nullable; `enabled` default true; `created_by` default `dashboard`; `created_at`. |
| `memory_retention_policies` | `id` PK indexed; `message_retention_days` default 0; `fact_retention_days` default 0; `deletion_enabled` default true; `updated_by` default `dashboard`; `updated_at`. |
| `synthetic_session_memories` | `id` PK indexed; `session_id` FK to `synthetic_test_sessions.id`, unique, not null, indexed; `persona_id` FK to `synthetic_personas.id`, not null, indexed; `persona_key` nullable; `summary` nullable; `facts_json` default list; `state_json` default dict; `turn_count` default 0; `updated_at`. |

Project-isolation requirements from the models must stay in place, especially the composite unique constraints that include `project_id` on `processed_messages` and `trusted_senders`, and the contact/session foreign keys.

### Proposed migration architecture

Recommended option: **adopt a complete Alembic baseline chain, use verified adoption for existing databases, and keep migrations as an explicit pre-deployment step.**

1. **Fix migration configuration first**
   - Make `alembic/env.py` use one explicit target URL in both online and offline modes. Prefer `DATABASE_URL` / `settings.DATABASE_URL`, with an optional `-x db_url=...` override for tests and operator use.
   - Add a guard that refuses an empty or unintended production target during tests, or requires an explicit flag for destructive operations.
   - Add `render_as_batch=True` for SQLite so future table alterations work safely.
   - Keep one head only.

2. **Make the revision chain describe the real schema**
   - Preserve `0c9487f0df41` as the historical root.
   - Add ordered catch-up revisions for the 32 model tables that exist before the five memory tables. Verify whether the 6 root tables still match the current model definitions; if they do not, add a corrective additive revision rather than editing old history.
   - Add one additive revision for the five RC2 memory tables. This revision should create tables and indexes only; it must not drop or rewrite existing tables.
   - Fresh install result: empty database -> complete 43-table schema (with `alembic_version`) using `alembic upgrade head` only. No `create_all()` needed.

3. **Add a verified adoption command for existing `create_all()` databases**
   - Do not auto-stamp on startup.
   - The command first inspects the live database with SQLAlchemy and compares it with the expected schema snapshot for the target revision: table names, column names, types, nullability, defaults, primary keys, unique constraints, indexes and foreign keys.
   - Existing pre-RC2 database without the five memory tables: if the schema matches the pre-memory revision exactly, stamp that revision, then run `upgrade head` to add the five tables. If it matches but already has the five tables, verify the full head schema before stamping head.
   - Existing RC2/RC3 database that already has the five tables but no Alembic record: verify the full schema matches head, then record head. This is a checked adoption, not a blind stamp. If any table, column, index, constraint or foreign key differs, stop with a detailed diff report and make no changes.
   - Fresh empty database: run `upgrade head` directly.
   - Partial schema or unknown schema: stop. Do not guess, drop, or silently repair.

4. **Define deployment and startup behavior**
   - Keep a backup-first, explicit migration step before starting the new app version, for example a one-shot compose job or operator command: `alembic upgrade head` or the verified adoption command.
   - After adoption, remove the need for implicit startup `create_all()` in production. Either replace it with a fail-fast schema-version check at startup or keep `create_all()` only for development/tests. Do not run automatic destructive migrations at app startup.
   - Document these steps in `deploy/README.md` and update `docs/PLATFORM.md` / `docs/MEMORY.md` so they no longer say there are no migrations.

5. **Add migration tests before enabling production use**
   - Use isolated temporary SQLite databases per test. Never use the live data directory.
   - Cover all 11 required scenarios: fresh install; legacy RC1 upgrade; RC2 already `create_all()`; RC3 upgrade; repeated `upgrade head`; historical row preservation; indexes/constraints; integrity checks; failed/interrupted recovery; app startup after migration; backup and restore.
   - Add explicit tests for existing five tables with no Alembic record: matching schema adopts only after verification; mismatched schema fails without stamping or deleting data.
   - Test that an interrupted or failed upgrade does not silently leave a false head revision. Clean up an empty `alembic_version` artifact or report it clearly.

### RC4 migration architecture checklist (deferred; not implemented in RC3)

- [ ] **Correct online and offline database URL handling:** both modes must use the same explicit target URL, with safe test and operator overrides.
- [ ] **Preserve existing Alembic revision:** keep `0c9487f0df41` as the historical root and never edit released history.
- [ ] **Ordered catch-up revisions:** add additive steps for the missing pre-memory tables before the memory tables.
- [ ] **Additive memory table migration:** one versioned revision for `memory_summary_segments`, `processed_messages`, `trusted_senders`, `memory_retention_policies` and `synthetic_session_memories`, preserving every index, constraint, foreign key and default.
- [ ] **Verified existing-schema adoption:** inspect tables, columns, types, nullability, defaults, primary keys, unique constraints, indexes and foreign keys before any stamp; adopt matching schemas and never silently stamp the five-table layout.
- [ ] **Backup-first migration execution:** require a verified backup and restore drill before an explicit, maintenance-window migration step; do not auto-migrate at application startup.
- [ ] **Schema mismatch detection:** stop with a clear diff and make no schema or version change when the live schema does not match the expected revision.
- [ ] **Interrupted migration recovery:** define recovery for failures and partial DDL, including cleanup or explicit reporting of an empty `alembic_version` table; rely on backup plus preflight checks because SQLite DDL can be non-transactional.
- [ ] **Required migration compatibility tests:** isolated SQLite tests for fresh install, RC1 upgrade, RC2 `create_all()` database, RC3 upgrade, repeated upgrade, historical record preservation, index/constraint preservation, integrity and foreign-key checks, failed/interrupted recovery, app startup after migration, backup/restore, and verified adoption of existing five tables with no Alembic record.

---

## 4. Task 3 — Compatibility testing status

Because no compatible migration revision exists, the full migration compatibility suite cannot pass yet. These are the audit results against the current architecture:

| # | Required scenario | Current status | Result / reason |
| --- | --- | --- | --- |
| 1 | Fresh database installation | Blocked | Alembic-only fresh database has 6 legacy tables + `alembic_version`, not 43 model tables. |
| 2 | Legacy RC1 database upgrade | Blocked | No complete RC1 baseline. The only revision starts by creating tables that already exist. |
| 3 | RC2 database already upgraded through `create_all()` | Failed safely | `upgrade head` fails with `table scam_numbers already exists`; leaves empty `alembic_version`. No data was dropped. |
| 4 | RC3 database upgrade | Blocked | No revision exists for the five memory tables; existing RC3 DB has the same `create_all()` adoption problem. |
| 5 | Repeated migration execution | Not run | No compatible revision. |
| 6 | Historical record preservation | Diagnostic only | After seeding a synthetic user and a synthetic retention-policy row in a `create_all()` DB, the failed upgrade preserved both rows and their values. No successful migration path exists to verify. |
| 7 | Existing indexes and constraints | Not validated for migration | No migration exists. Model definitions were not changed. Diagnostic DB integrity passed. |
| 8 | Database integrity checks | Partial audit passed | `PRAGMA integrity_check` returned `ok` and `PRAGMA foreign_key_check` returned no rows on fresh and `create_all()` diagnostic DBs. |
| 9 | Interrupted or failed migration recovery | Finding recorded | Failed upgrade leaves an empty `alembic_version` table with 0 rows. A recovery workflow and tests are needed. |
| 10 | Application startup after migration | Not run | No compatible migration. Normal startup still uses `create_all()`. |
| 11 | Backup and restoration | Not run for migration | Existing `deploy/backup.sh` and `deploy/restore.sh` were inspected, not executed against a migrated database. A real backup/restore drill is required before production migration. |

---

## 5. Task 4 — Regression and hygiene checks

| Check | Result |
| --- | --- |
| Baseline/full regression suite | 230 passed, 2 skipped, 1 warning in 68.12s; exit 0 |
| New migration tests | Not added; no compatible migration architecture |
| Baseline SQLite test database | Full suite passed using existing synthetic fixtures |
| Diagnostic SQLite integrity | `ok` on fresh Alembic DB and `create_all()` DB |
| Diagnostic foreign-key check | 0 violations on both diagnostic DBs |
| Application code diff | None; no tracked project files changed |
| Git whitespace check | `git diff --check` exit 0 (no tracked code diff); handoff file trailing-whitespace scan: 0 lines |
| Secret/sensitive-data scan | 0 matches in handoff file; no changed tracked code files to scan |
| Real messages, calls, vendors | None; all diagnostic data is synthetic |

### Existing data preservation result

A synthetic diagnostic `create_all()` database was seeded with:

- `users`: `+12025550199`, `Synthetic User`, `synthetic@example.invalid`
- `memory_retention_policies`: message retention 7, fact retention 14, updated by `synthetic-audit`

Running the current Alembic `upgrade head` failed on `scam_numbers` already existing. After the failure:

- Both synthetic rows still existed with unchanged values.
- `alembic_version` existed with 0 rows.
- `PRAGMA integrity_check` returned `ok`.
- `PRAGMA foreign_key_check` returned 0 rows.

This shows the current failure path did not destroy existing rows in this test. It does not prove a real migration is safe, because no real migration revision exists yet.

---

## 6. Changed files and revision identifiers

### Changed project files

- `CHATGPT-HANDOFF-PACKIEAI-RC3-PHASE2.md` (this handoff only; untracked at checkpoint)

### Application, migration and model files

None. No migration revision was added. No model, route, startup, Docker, compose, systemd or test file was changed.

### Revision identifiers

| Item | Value |
| --- | --- |
| Existing root/head revision | `0c9487f0df41` (Initial schema, down_revision `None`) |
| New revision | None created |
| Database stamp executed | None |

### Current commit SHA

`e94b462dd266c045a3dd38ec4c5f0e3ec9a61648` (Phase 1 handoff commit; unchanged).

No local commit was created in Phase 2 because the migration architecture is not compatible and the migration test suite could not pass. The handoff file is exported in the worktree for review.

Temporary audit artifacts live only under `/tmp/rc3-phase2-audit/` and `/tmp/rc3_phase2_baseline.log`; they are not part of the repository.

---

## 7. Production migration prerequisites

Before any production migration is implemented or run:

1. Approve the migration architecture and baseline plan in this handoff.
2. Fix online `alembic/env.py` URL handling and confirm that tests cannot target production by accident.
3. Pin and install Alembic in the deployment image/venv from an approved lockfile. The shared development venv did not contain Alembic during this audit, even though requirements list it.
4. Verify the exact current production schema against the model metadata before choosing baseline stamps. Do not assume production has the RC2 memory tables, Alembic tables, or the same indexes.
5. Take a verified backup with `deploy/backup.sh` and prove restoration with `deploy/restore.sh` into a scratch location.
6. Run the migration or adoption command against a copy of the production database first, then compare table/row counts, schema fingerprints, `PRAGMA integrity_check`, `PRAGMA foreign_key_check` and application startup.
7. Stop writes or run a maintenance window; keep one application worker for SQLite. Do not run the migration while multiple writers are active.
8. Keep credentials and production paths out of logs and migrations. No production or R510 access was used in this phase.
9. Obtain separate approval before any production or R510 execution.

---

## 8. Rollback limitations

- No downgrade was executed or tested.
- The five tables contain memory and project-isolation data. A destructive downgrade that drops these tables would lose records. It should not be run in production.
- Safe rollback at this stage is code-only: stop the new app, restore the previous application version and leave additive tables in place, provided the old code does not depend on them. If the schema change failed midway, restore the verified pre-migration backup instead of attempting ad hoc table drops.
- A future migration must explicitly document downgrade behavior, and any downgrade that drops tables or removes data should be blocked or require a separate approved procedure.
- Because SQLite DDL can be non-transactional, failed migration recovery must rely on a backup plus a preflight schema check, not only on a database transaction rollback.

---

## 9. Remaining blockers

1. **Incomplete revision history:** only 6 of 43 model tables are covered.
2. **No baseline for existing `create_all()` databases:** initial revision fails on the first existing table.
3. **No adoption path for five pre-existing memory tables:** a blind stamp would hide schema drift; a verified schema-comparison workflow is needed first.
4. **Wrong online database target:** `alembic/env.py` online mode ignores `DATABASE_URL`.
5. **Runtime does not use Alembic:** startup uses `create_all()` and deployment commands start Uvicorn directly.
6. **Empty `alembic_version` artifact on failed upgrade:** observed on a `create_all()` diagnostic DB.
7. **No migration-specific tests or backup/restore drill yet:** blocked until the architecture is approved and implemented.
8. **Alembic missing from the current shared venv:** requirements declare it, but Phase 2 used a temporary `/tmp` install for audit only.

**Decision requested:** approve the proposed baseline chain plus verified-adoption architecture, or choose a different migration strategy. Do not run Alembic against production or R510 until that decision is made.

**Stop point: Phase 2 stopped on an architectural blocker. No migration revision, no stamp, no destructive downgrade, no deployment, no push and no production access.**
