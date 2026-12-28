# PackieAI RC4 Handoff - AI Provider Manager

Date: 2026-12-27
Branch: `development/packieai-rc4` (local only; not pushed, merged or deployed)
Base HEAD: `2bdfedc` (RC4 messaging / outbox / Inbox handoff)

> Follow-up RC4 work adds conversation continuity, durable conversation memory,
> conversational style and scheduled follow-ups. See
> `PACKIEAI-HANDOFF-RC4-CONVERSATION-CONTINUITY.md`. That work adds two more tables
> (`conversation_memory_facts`, `conversation_scheduled_actions`), taking the total from
> 45 to 47; no existing table or column changes.
>
> Later mobile PWA and private push work adds three more tables
> (`push_subscriptions`, `notification_settings`, `operator_alerts`). The actual
> `Base.metadata` table count is now **51** (48 before that work; this handoff's 47 count
> omitted the existing legacy `notifications` table). See
> `PACKIEAI-HANDOFF-RC4-MOBILE-PWA-PUSH.md`.

## 1. Summary

This work adds the RC4 AI provider manager on top of the existing generation, memory
and transactional outbox code. It does **not** create a second outbox and does not
replace completed RC4 work.

- Modal is the primary provider through its existing OpenAI-compatible endpoint.
- Generation jobs are durable, persisted before any provider call, and resumed after a
  restart.
- A Modal 303 response is handled as a continuation of the same request (GET only).
- Confirmed failures, unknown outcomes, bounded retries, backoff and a persistent
  circuit breaker are separate.
- An operator-configurable soft spending threshold blocks new Modal jobs when reached.
- Health, queue depth, latency, estimated usage and operator-review jobs are shown in
  the authenticated dashboard/API. Health never sends a live request to Modal.
- Groq and Ollama are defined as disabled adapters. They are not approved and never run.
- All tests use synthetic messages and mocked providers. No real Modal, Groq or Ollama
  call was made. No production system was touched.

### Addendum 9 availability (read this first)

**Addendum 9 is not present in this checkout or workspace.** No file, git commit or
workspace document with that name was found. Because of that, this change does not
hardcode an endpoint or model and does not invent values. It reads them from
server-side configuration:

- `AI_MODAL_BASE_URL`
- `AI_MODAL_MODEL`

Copy those two values from Addendum 9 into `.env`, project secrets or the secret store
before enabling Modal. All three credentials are also read only from server-side
configuration. No endpoint, model or credential is taken from dashboard JavaScript,
repository files, logs, exception messages or test output.

## 2. Files changed

New files:

- `src/ai/__init__.py` - package marker.
- `src/ai/modal_client.py` - Modal OpenAI-compatible HTTP client, all three required
  headers, 303 continuation, redirect allow-list, usage extraction, cost estimation,
  disabled Groq/Ollama adapters.
- `src/ai/provider_manager.py` - durable job state machine, bounded retries/backoff,
  circuit breaker, soft budget, approved fallback chain, health and serialization.
- `src/api/ai_routes.py` - authenticated health, job list/retry/cancel and Modal budget
  endpoints.
- `src/tests/test_rc4_ai_provider.py` - new provider-manager tests.
- `PACKIEAI-HANDOFF-RC4-AI-PROVIDER-MANAGER.md` - this handoff.

Modified files:

- `src/core/models.py` - new `AIGenerationJob` and `AIProviderState` models/tables.
- `src/config.py` - server-side Modal, retry, circuit, budget and rate settings; startup
  warning for an incomplete Modal configuration.
- `src/main.py` - startup job recovery, resume task, generation worker task, AI router.
- `src/messaging/agent.py` - creates the durable job before generation, runs Modal jobs
  through the manager, keeps the existing generation helper for the non-Modal
  compatibility path, and performs the safe handoff to the existing outbox. Manual
  mode and stale-draft checks run again under the per-conversation outbox lock before
  enqueue.
- `src/static/index.html` - Settings card for provider health, queue depth, latency,
  estimated usage, soft threshold, and recent job/review controls. It contains no
  credentials or provider request code.
- `.env.example` - documented configuration variables with blank secrets.

Unchanged existing pieces: `src/messaging/outbox.py`, `outbox_messages` table and its
API stay the single delivery outbox. `src/core/ai_config.py` remains for the legacy
non-Modal path. Existing RC4 memory and Inbox behavior is preserved.

## 3. Job lifecycle and behavior

### 3.1 Durable jobs

Table `ai_generation_jobs` stores one job per `(conversation_id, source_message_id)`:

- `job_id` - stable unique ID (`gen_<uuid>`).
- `conversation_id`, `source_message_id`.
- `provider` (requested: `modal`, `legacy`, or `static`) and `actual_provider`.
- `state`: `queued`, `running`, `retry_wait`, `drafted`, `submitted`, `operator_review`,
  `cancelled`, `stale`.
- `outcome`: `success`, `confirmed_failure`, or `unknown`.
- `attempt_count`, `max_attempts`, `attempt_started_at`, `request_started_at`, lease,
  next-attempt time, created/updated/drafted/validated/finished timestamps.
- draft text/source, fallback flag, sanitized error code/text, operator reason, latency,
  token counts, estimated cost and breakdown, metadata JSON.

The handler commits the inbound message, memory, response claim and job **before** any
provider request. A provider attempt is also committed as `running` with
`request_started_at` before the HTTP call. The stable job ID is separate from the
existing outbox `reply-{inbound}` idempotency key.

### 3.2 Resume, recovery and serialization

- Startup calls `recover_generation_jobs()`:
  - `queued`, `retry_wait` and `drafted` jobs stay resumable.
  - A job left in `running` after a restart **before** `request_started_at` is requeued.
  - A job left in `running` **after** `request_started_at` has an unknown outcome. It is
    moved to `operator_review` and is **not** retried automatically.
- Startup starts `resume_pending_generation_jobs()` and a polling worker. The worker
  loop is skipped in `testing`/`test`; the resume function can still be called in tests.
- Generation is serialized per conversation with a per-event-loop lock shared by the
  inline webhook path and the resume worker. This is an in-process lock; the existing
  single-worker deployment rule still applies.

### 3.3 Safe handoff to the existing outbox

After generation and validation, the draft goes through the existing outbox only after:

1. A fresh read of the conversation shows AI mode is still active.
2. No newer inbound message exists for the conversation.
3. The outbox row is inserted with the existing `reply-{inbound}` idempotency key and
   the job is marked `submitted` in the same transaction.

If the conversation switched to Manual, the job becomes `cancelled`. If a newer inbound
exists, the job becomes `stale`. Neither case creates an outbox row or sends a message.
Repeated processing, duplicate webhooks and a restart after enqueue cannot create a
second reply.

Manual messages and their delivery outcomes stay in conversation history and in the
context sent to the provider (existing history formatting is used).

### 3.4 Modal client, 303 and credentials

- Request endpoint: `AI_MODAL_BASE_URL` plus `/chat/completions` unless the value already
  ends with `/chat/completions`.
- Required headers on the request and on an allowed redirect continuation:
  - `Authorization: Bearer <AI_MODAL_VLLM_API_KEY>`
  - `Modal-Key: <AI_MODAL_PROXY_TOKEN_ID>`
  - `Modal-Secret: <AI_MODAL_PROXY_TOKEN_SECRET>`
- The client uses `httpx.AsyncClient` with `follow_redirects=False`, `trust_env=False`.
- **303 handling:** the response is treated as continuation of the same request. The
  client follows with **GET only** (never a new POST) to the `Location` value. Redirect
  hops are bounded by `AI_MODAL_MAX_REDIRECTS` (default 3).
- **Redirect allow-list:** target must be HTTPS, port 443, no userinfo, not a
  localhost/private/metadata/link-local host, and its host must be the initial endpoint
  host or a host in `AI_MODAL_ALLOWED_REDIRECT_HOSTS` (exact or `*.suffix` wildcard).
  An unallowed target is not followed and credentials are never forwarded to it. The
  result is an `unknown` outcome for operator review.
- 307/308 and other 3xx responses are not followed and are `unknown` outcomes.
- Only HTTPS base URLs are accepted. Base URLs with embedded credentials, private hosts
  or non-443 ports are rejected.
- No credential or message content is logged, stored in job error fields, or returned by
  API responses. Error text uses fixed templates and HTTP status or exception type only.

### 3.5 Confirmed failure vs unknown outcome, retries, circuit breaker

- **Confirmed failure:** connection failure before send, HTTP 401/403, other 4xx,
  HTTP 429, HTTP 408, 5xx, or an HTTP 200 with an unusable/empty reply.
  - 401/403, 400/404/422, misconfiguration and insecure URL are non-retryable. They open
    the circuit immediately and hold the job for operator review.
  - 429, 408, 5xx, empty/invalid 200 and connect failures are retried with bounded
    attempts (`AI_MODAL_MAX_ATTEMPTS`, default 3) and exponential backoff
    (`AI_MODAL_BACKOFF_BASE_SECONDS` -> `AI_MODAL_BACKOFF_MAX_SECONDS`).
  - After the attempt bound or when the circuit opens, the job goes to operator review
    if no approved fallback exists.
- **Unknown outcome:** client deadline expiry, read/write/transport error after a request
  may have been sent, unknown redirect, or unexpected status. These are **not retried
  automatically**. A deadline may try approved fallback; other unknown outcomes do not.
- **Circuit breaker:** state is stored in `ai_provider_states`. After
  `AI_MODAL_CIRCUIT_FAILURE_THRESHOLD` failures (default 3) the circuit opens for
  `AI_MODAL_CIRCUIT_OPEN_SECONDS` (default 60). While open, new jobs do not call Modal.
  After the open window, one half-open trial is allowed; success closes the circuit.
- **Late-result guard:** before a result is applied, the job must still be `running` for
  the same attempt. A job already cancelled, stale, fallback-completed or otherwise
  moved discards the late result. The fallback flow waits for/cancels the timed-out
  primary call; no second reply can be created.

### 3.6 Fallback

- Fallback is permitted only after confirmed provider unavailability or a configured
  deadline.
- The fallback list contains only approved adapters. Real `groq` and `ollama` adapters
  are defined in `modal_client.py` but have `approved = False`; their environment flags
  do not enable them in RC4. They remain disabled until availability, configuration,
  privacy terms and tests are verified.
- If no approved provider works, the job stays in `operator_review`. No reply is
  invented and no outbox row is created.
- The handoff records `actual_provider`, `used_fallback`, and primary outcome metadata.

### 3.7 Budget, estimation and observability

- `AI_MODAL_SOFT_BUDGET_USD` and the dashboard/API override set the soft threshold.
  `0` disables it. New Modal calls stop when estimated spend is **greater than or equal
  to** the threshold (boundary tested). Existing spend is the sum of estimated Modal
  job costs since the last local counter reset.
- **Modal billing is authoritative.** Every API/dashboard cost value is labelled as an
  estimate. Job estimates can include GPU, CPU, memory, startup and queue seconds where
  the provider reports them (JSON usage, `modal_usage`/`modal`, or `x-modal-*` headers),
  plus prompt/completion tokens. If GPU seconds are missing and a GPU rate is set, wall
  clock time is used as a labelled upper-bound estimate. CPU/memory/startup are `null`
  when not available.
- Estimation rates default to `0`, so estimates stay at `$0` until rates are configured.
- Provider health is read from stored attempts only. `live_probe` is always `false`; no
  health request is sent to Modal. Deployment must still keep Modal
  `min_containers=0` separately; this repository contains no Modal deployment file.
- The health response shows provider status (Modal plus disabled Groq/Ollama), circuit
  state, queue counts/depth, awaiting handoff, operator review, latency (last/avg/p95),
  estimated usage, budget state and recent jobs without message content.

## 4. Schema implications

Two new tables are added; no existing table or column is changed.

| Table | Purpose | Key constraints/indexes |
|---|---|---|
| `ai_generation_jobs` | One durable generation job per inbound source message | Unique `job_id`; unique `(conversation_id, source_message_id)` named `uq_ai_generation_source`; FKs to `conversations.id` and `conversation_messages.id`; indexes on job, conversation, source message, provider, state, outcome, next attempt, created_at |
| `ai_provider_states` | Persistent circuit breaker state and operator budget policy per provider | Unique/indexed `provider` |

- Table count goes from 43 to 45 at this stage; the later continuity handoff adds two more
  tables, for 47 recorded at that stage; the actual model count after the later PWA/push
  work is 51 tables (48 before those three new tables).
- Existing RC3/RC4 data and `outbox_messages` are unchanged. No backfill is required.
- Startup uses the existing `Base.metadata.create_all()` in `init_db()`, so both tables
  are created automatically on the first RC4 start against an existing SQLite database.
  A failure to create the tables fails startup as before.
- Alembic was not changed (the repository has no outbox revision either and runtime does
  not run Alembic). If an external workflow uses Alembic migrations, add a revision for
  these two tables before applying it there.
- JSON columns hold job metadata, cost breakdown and transitions; no extra JSON keys are
  required in existing conversation tables.

## 5. Configuration instructions

Set these in `.env`, project secrets or a secret store. Never commit real values.

| Variable | Default | Notes |
|---|---|---|
| `AI_MODAL_BASE_URL` | empty | Copy the Addendum 9 endpoint. OpenAI-compatible base; `/chat/completions` is appended unless already present. HTTPS only. |
| `AI_MODAL_MODEL` | empty | Copy the Addendum 9 model. |
| `AI_MODAL_VLLM_API_KEY` | empty | Server-side vLLM bearer key. |
| `AI_MODAL_PROXY_TOKEN_ID` | empty | Server-side Modal proxy token ID. |
| `AI_MODAL_PROXY_TOKEN_SECRET` | empty | Server-side Modal proxy token secret. |
| `AI_MODAL_ALLOWED_REDIRECT_HOSTS` | empty | Extra allowed 303 continuation hosts, comma-separated. Initial host is always allowed. Wildcards like `*.modal.run` are accepted. |
| `AI_MODAL_MAX_REDIRECTS` | `3` | Continuation hop bound. |
| `AI_MODAL_DEADLINE_SECONDS` | `300` | Testing start only; does not cover the observed 25-minute GPU scheduling delay. A timeout is an unknown outcome. |
| `AI_MODAL_MAX_ATTEMPTS` | `3` | Bounded attempts per generation cycle. Validation retry resets the cycle; total attempts are still bounded by validation tries. |
| `AI_MODAL_BACKOFF_BASE_SECONDS` / `AI_MODAL_BACKOFF_MAX_SECONDS` | `2` / `30` | Exponential backoff for confirmed retryable failures only. |
| `AI_MODAL_CIRCUIT_FAILURE_THRESHOLD` / `AI_MODAL_CIRCUIT_OPEN_SECONDS` | `3` / `60` | Circuit breaker. |
| `AI_MODAL_SOFT_BUDGET_USD` | `0` | Soft threshold in USD; `0` disables. Dashboard/API override takes precedence. |
| `AI_MODAL_GPU_USD_PER_SECOND`, `AI_MODAL_CPU_USD_PER_SECOND`, `AI_MODAL_MEMORY_USD_PER_GB_SECOND`, `AI_MODAL_STARTUP_USD_PER_SECOND`, `AI_MODAL_QUEUE_USD_PER_SECOND` | `0` | Optional estimate rates. |
| `AI_MODAL_INPUT_USD_PER_1M_TOKENS`, `AI_MODAL_OUTPUT_USD_PER_1M_TOKENS` | `0` | Optional token estimate rates. |
| `AI_FALLBACK_GROQ_ENABLED`, `AI_FALLBACK_OLLAMA_ENABLED` | `false` | Defined but not approved; flags do not enable unverified adapters in RC4. |
| `AI_GENERATION_WORKER_ENABLED` | `true` | Background resume/retry worker. Skipped in testing. |
| `AI_GENERATION_POLL_SECONDS` / `AI_GENERATION_BATCH_SIZE` | `5` / `10` | Worker polling and batch size. |
| `AI_LEGACY_GENERATION_ENABLED` | auto: true in testing/test/development, false in production | When Modal is not configured at all, dev/test keeps the old generation path. Production defaults to strict Modal-only and holds jobs for operator review. |

**Operator steps**

1. Copy `AI_MODAL_BASE_URL` and `AI_MODAL_MODEL` from Addendum 9, plus the three
   credentials, into server-side configuration or the secret store. Do not put them in
   the dashboard or repository.
2. Add any 303 continuation host to `AI_MODAL_ALLOWED_REDIRECT_HOSTS` only after
   verifying it. The endpoint host is allowed by default.
3. Decide the deadline. `300` is the testing default; the observed 25-minute GPU
   scheduling delay is longer.
4. Set estimate rates and a soft threshold if cost control is wanted. The threshold can
   also be saved in Settings -> AI Provider Manager. The cost numbers are estimates;
   check Modal billing for real spend.
5. Keep the deployment at one worker/replica (existing RC4 rule) and keep Modal
   `min_containers=0` in the Modal deployment. This app sends no health probes.
6. Use the dashboard Settings card **AI Provider Manager** or these authenticated
   endpoints:
   - `GET /api/ai/providers` (aliases: `/api/ai/providers/health`, `/api/ai/health`)
   - `GET /api/ai/jobs?state=operator_review&conversation_id=...`
   - `POST /api/ai/jobs/{job_id}/retry` (only `operator_review`; queues again, does not
     send directly)
   - `POST /api/ai/jobs/{job_id}/cancel`
   - `POST`/`PATCH /api/ai/providers/modal/budget` with
     `{"soft_budget_usd": 10}`, `{"reset_usage": true}`, or `{"clear_override": true}`

## 6. Tests

Command:

```
../scam-bot/.venv/bin/python -m pytest src/tests/test_rc4_ai_provider.py -q --tb=short --disable-warnings
```

Result: **17 passed, 1 skipped** (40.76s earlier run; 16.89s after final edits; the
skipped test is the optional live deployed-endpoint smoke test). Full suite result is
recorded in section 7 after the clean run.

Covered by `test_rc4_ai_provider.py`:

- 303 continuation uses GET (not a new POST), follows allowed HTTPS host, sends all
  three headers on both requests, and extracts GPU/CPU/memory/startup/token usage.
- 303 to an untrusted host, plain HTTP, or a non-443 port is not followed and gets no
  credentials; redirect loop is bounded.
- Insecure base URL never calls; invalid credentials (401) are a confirmed non-retryable
  failure, open the circuit, block the next job with no call, and never leak secrets or
  message content into logs/errors/health/dashboard.
- Confirmed 503 failures retry with backoff only up to the bound, then open the circuit;
  the next job is held for review with no call.
- Deadline expiry is an unknown outcome, is not auto-retried, invents no reply, permits
  an approved fallback after the deadline, and produces exactly one fallback reply.
- Non-deadline transport unknown does not use fallback.
- Disabled Groq/Ollama never run; approved fallback works after confirmed unavailability.
- Soft budget boundary: the job that reaches the threshold is allowed; the next new job
  is blocked with no Modal call; operator API can raise the threshold or reset the
  estimate; auth and invalid values are enforced; estimated usage is labelled and Modal
  billing is authoritative.
- Restart recovery resumes queued/due/drafted jobs once, while an in-flight job becomes
  unknown and held for operator review with no outbox row.
- Manual-mode changes and newer inbound messages cancel/stale drafts with no outbox row.
- Full webhook flow: 303 cold start, manual message delivery outcome preserved in the
  provider prompt, exact duplicate webhook gives one generation and one send, and logs
  contain no message content or secrets.
- Health API auth, provider statuses, queue, latency and estimated usage with
  `live_probe: false`; dashboard contains no credential variables.

Not tested live: no real Modal, Groq or Ollama call was made. The optional live test is
skipped unless `AI_MODAL_LIVE_TEST=1` and all server-side Modal settings (endpoint,
model, three credentials) are present. Redirect tests use the real
`httpx.AsyncClient` with an in-process `MockTransport`, not a deployed HTTPS endpoint.

## 7. Full suite result

Clean full-suite run after the job-path change:

```
../scam-bot/.venv/bin/python -m pytest src/tests -q -rs --tb=short --disable-warnings
341 passed, 1 failed, 3 skipped in 489.77s
```

The one failure was `test_webhook_reply_creates_durable_outbox_and_delivery_event_updates_it`
in `src/tests/test_rc4_outbox.py`: the outbound history read a stale cached outbox state
(`queued`) instead of the dispatched state (`submitted`). The fix expires the cached row
with `populate_existing()` before linking the outbound history. The legacy compatibility
helper log line was also changed to log only the exception type.

Focused recheck after that fix:

```
../scam-bot/.venv/bin/python -m pytest \
  src/tests/test_rc4_outbox.py::test_webhook_reply_creates_durable_outbox_and_delivery_event_updates_it \
  src/tests/test_rc4_ai_provider.py src/tests/test_settings.py -q --tb=short --disable-warnings
28 passed, 1 skipped in 57.83s
```

Skipped in the full run:
- `test_ftc_openers_live.py`: `GROQ_API_KEY not set`.
- `test_persona.py`: live Groq test disabled.
- `test_rc4_ai_provider.py`: optional live Modal endpoint test (needs `AI_MODAL_LIVE_TEST=1`
  and complete server-side Modal settings).

The full suite was not run again after the one-line state-refresh fix; only the failing
test plus the new provider and settings test files were rerun.

## 8. Known limits

- Addendum 9 is missing from this checkout; endpoint/model values must be supplied from
  it in server-side configuration.
- No live deployed Modal endpoint or redirect was verified. All provider behavior is
  synthetic/mocked.
- Groq and Ollama are disabled and unapproved; fallback works only with a verified,
  approved adapter. In production with only Modal configured, a Modal failure or open
  circuit leads to operator review, not an automatic second provider.
- Per-conversation generation locks and the outbox lock are in-process only. Keep one
  worker/replica; multi-worker coordination was not added.
- An in-flight job at restart, a timeout, or another unknown outcome is held for operator
  review. Operator retry can call the provider again; the outbox idempotency key and
  state checks still prevent a duplicate send from the same job.
- The soft budget is an application estimate built from job rows and configured rates;
  it does not read Modal billing in real time and only resets locally. Default rates are
  `0` until configured.
- Cost components are present only when provided by Modal response usage/metadata or
  configured rates; GPU wall-clock fallback is an upper-bound estimate, not a billing
  value.
- The legacy non-Modal path (auto-enabled in testing/development, disabled in production
  by default) retains the old generation/fallback behavior and is not managed by Modal
  retry/circuit/budget logic.
- No Alembic revision was added; startup `create_all()` creates the two tables. The
  repository contains no Modal deployment file to change; keep `min_containers=0` in
  the external Modal deployment.
- No health request is sent to Modal, so health status is "configured" until an actual
  recorded attempt succeeds; "configured" is not a live probe.

## 9. Safety statement

No push, merge, deploy, production change, real charge, or live provider call was made.
All commits, if requested later, stay local to `development/packieai-rc4`.
