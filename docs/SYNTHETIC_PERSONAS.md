# Synthetic Personas (development, QA and demo data)

This feature creates fictional test identities for development, QA testing, demos, testing
conversational memory and testing persona consistency. It also helps protect the operator's
personal information because test conversations never need a real address.

All generated records are labeled **SYNTHETIC - NOT REAL DATA**. They are stored in separate
tables (`synthetic_personas`, `synthetic_test_sessions`) and are never linked to real
`Contact`, `Conversation`, `EvidenceItem`, `IntelEntity` or `Case` records.

Never use synthetic identities for:
- Financial applications, loans, credit or payments.
- KYC or identity verification.
- Account registration on real services.
- Impersonating a real person or contacting real people.

## 1. Provider verification result (FakeAddressGenerator.com)

Checked on 2026-12-21:

| Item | Result |
| --- | --- |
| Documentation page | https://www.fakeaddressgenerator.com/api is reachable. It shows only the request format and a notice that all data is synthetic and for testing only. |
| Documented endpoint | `GET /api/testing/address` |
| Documented request | `{"type": "synthetic_testing_data", "country": "United States", "usage": "testing_only"}` |
| Documented authentication | None documented. The adapter sends no API key and no undocumented headers. |
| Documented response schema | **Not published.** The docs page does not list response fields. |
| Live request from this server | `HTTP 403`, `content-type: text/html`, `cf-mitigated: challenge`, HTML page `Just a moment...` (Cloudflare managed challenge). No JSON was returned. |

### What this means

- The response schema could **not** be verified from the docs or from a live call.
- The adapter does not assume required fields. It stores the raw JSON when the provider returns
  JSON, and maps only key names that are actually present (common address-style names such as
  `name`, `street`/`address`, `city`, `state`, `zip`/`postal_code`, `country`, `email`).
- If the provider returns JSON with no recognized keys, the persona is still created, raw JSON is
  preserved, address fields stay empty, and the note says the schema was not recognized.
- If the provider is blocked, down, slow, disabled or returns non-JSON, the persona is created with
  `provider_status` set to the real result (`blocked_by_cloudflare_challenge`, `unavailable`,
  `error`, `invalid_response`, `disabled`) and **no address is invented**.
- The live endpoint may become reachable later (for example from another network or if the site
  removes the challenge). No code change is needed: the adapter will parse returned JSON and label
  it synthetic. Use **Generate test persona** (or **Generate without provider call**) and check the provider status shown.

## 2. Configuration (environment variables)

| Variable | Default | Meaning |
| --- | --- | --- |
| `FAKEADDRESSGENERATOR_ENABLED` | `true` | Allow the provider adapter to make requests. `false` gives `status: disabled`. |
| `FAKEADDRESSGENERATOR_BASE_URL` | `https://www.fakeaddressgenerator.com` | Provider host. The adapter appends the documented `/api/testing/address` path. |
| `FAKEADDRESSGENERATOR_TIMEOUT` | `10` | Request timeout in seconds. |
| `FAKEADDRESSGENERATOR_CACHE_TTL` | `600` | In-memory cache for successful responses per country (seconds; `0` disables). Failures are never cached. |

No API credentials are required or invented. The country input is sent only inside the JSON body;
it never changes the request URL.

## 3. Synthetic persona model (`synthetic_personas`)

| Field | Notes |
| --- | --- |
| `persona_uid` | Stable ID (`SYN-...`), kept across resets and restarts. |
| `display_name` | Fictional name (provider name when present, otherwise a local synthetic name). |
| `country` | Requested country. |
| `address_json` | Synthetic address from provider, or empty. Marked `is_synthetic`, labeled, and noted as **not a verified residential address**. |
| `background` | Fictional local background text. |
| `interests_json` | Fictional local interests. |
| `conversation_style` | Fictional local style description. |
| `config_json` | Synthetic flags, allowed uses, forbidden uses, provider status/note, `address_is_verified_residential: false`. |
| `provider`, `provider_status`, `provider_raw_json` | Provider name, last status, raw JSON when returned. |
| `synthetic_label` | Always `SYNTHETIC - NOT REAL DATA`. |
| `created_at`, `updated_at` | Timestamps. |

Test conversations are stored in `synthetic_test_sessions` (`session_uid`, `persona_id`, `title`,
`messages_json`, synthetic label). They are not `Conversation` records and never appear in the
Inbox, Contacts, Cases, Evidence Vault or reports.

### Persona consistency

The persona record is stored in the database. Its name, background, interests, style, address and
config are loaded from the same row for every message and after restarts. Reset keeps the same
`persona_uid` and regenerates details; delete removes only the synthetic row and its test sessions.
Local fields are chosen deterministically from a seed when a `seed` is supplied.

## 4. API endpoints (`src/api/synthetic_routes.py`, require `X-API-Key`)

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/synthetic/provider` | Provider configuration, documented request, verification findings. |
| GET | `/api/synthetic/personas?limit=&offset=` | List synthetic personas with labels and sessions. |
| POST | `/api/synthetic/personas` | Body `{country?, seed?, skip_provider?}`. Calls provider (unless skipped), creates a labeled persona even if the provider fails. |
| GET | `/api/synthetic/personas/{id}` | Full persona including raw provider response. |
| POST | `/api/synthetic/personas/{id}/reset` | Regenerate fictional details, keep `persona_uid`, clear test session messages. |
| DELETE | `/api/synthetic/personas/{id}` | Delete persona and its test sessions only. |
| POST | `/api/synthetic/personas/{id}/assign` | Body `{title?, session_id?}`. Create or reuse a synthetic test conversation for this persona. |
| GET | `/api/synthetic/sessions` | List synthetic test conversations. |
| DELETE | `/api/synthetic/sessions/{id}` | Delete one synthetic test conversation. |

## 5. Dashboard

New **Synthetic Personas** tab: provider status and verification note, Generate test persona
(with optional seed or "without provider call"), table of records with SYNTHETIC badge, View
(full record, raw provider JSON, assigned test sessions), Assign test conversation, Reset, Delete.

## 6. Tests (`src/tests/test_synthetic.py`)

- Provider status reports `response_schema_verified: false` and the live 403 finding.
- Successful documented request (mocked JSON): fields parsed, label preserved, raw JSON kept, no
  Authorization header sent, second call served from cache.
- Missing fields: no error, no invented fields, missing list.
- Unrecognized schema: raw preserved, no guessed fields.
- Provider downtime: timeout, HTTP 500, non-JSON, disabled, and Cloudflare 403 challenge handled
  with `ok: false` and no data invented.
- Persona create via API with provider address; assign test session; reset keeps UID; delete
  removes only synthetic records.
- Persona created gracefully when provider is down (no address).
- Isolation: contacts, cases, conversations, messages, evidence and intel counts do not change
  after create/assign/reset/delete; persona not reachable through case or contact APIs.
- Consistency after app restart: same persona details, labels, address and session link.
- Auth required on synthetic endpoints; input validation.

## 7. Limitations

- The live FakeAddressGenerator.com endpoint is currently blocked by a Cloudflare challenge from
  this server, so live synthetic addresses cannot be retrieved here right now. Personas still work
  with local fictional details and clearly show the provider status.
- No official response schema is documented, so field mapping is best-effort and only uses key
  names actually present.
- Test conversations store metadata only; they do not run the LLM chat loop yet.
- The Synthetic Personas tab was syntax-checked, not viewed in a browser.
