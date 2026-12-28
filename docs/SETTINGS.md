# Dashboard Access, Persistent API Key and AI Provider Settings

## 1. Gate the dashboard with a Cloudflare email code

Cloudflare Access sends a one-time code to an allowed email address. The user types
the code, then Cloudflare sets a signed session cookie (`CF_Authorization`) and adds
the `Cf-Access-Jwt-Assertion` header to requests that reach PackieAI.

### Cloudflare dashboard steps (one time)

1. Open Cloudflare dashboard -> **Zero Trust** -> **Settings** -> **Authentication** ->
   **Login methods**. Make sure **One-time PIN** is enabled. This is the email code login.
2. Go to **Access** -> **Applications** -> **Add an application** -> **Self-hosted**.
3. Application name: `PackieAI Dashboard`. Session duration: your choice (for example 1 week).
4. Add two public hostnames / paths:
   - `scam.packieai.help` with path `dashboard`
   - `scam.packieai.help` with path `api`
   Leave `/webhooks/*`, `/t/*`, `/telephony/*` and `/health` out of Access.
   Reason: Photon, Twilio and tracked-link visitors do not have an email session.
5. Add a policy: Action **Allow**, Include **Emails** -> your email address (add more if needed).
   Under login methods, use **One-time PIN** only.
6. Save. Open the application **Overview** and copy the **Application Audience (AUD) Tag**.
7. Find your team domain: **Settings** -> **Custom Pages** or the Zero Trust URL,
   for example `myteam.cloudflareaccess.com`.
8. On the server `.env` add and redeploy:
   ```
   CF_ACCESS_TEAM_DOMAIN=myteam.cloudflareaccess.com
   CF_ACCESS_AUD=<the AUD tag>
   ```
9. Open `https://scam.packieai.help/dashboard/` in a browser. Cloudflare asks for your email,
   sends a code, then opens the dashboard. `Settings` shows the signed-in email.

### What the app itself enforces

When `CF_ACCESS_TEAM_DOMAIN` and `CF_ACCESS_AUD` are both set, middleware in
`src/core/cf_access.py` verifies the Cloudflare JWT (RS256, issuer, audience, expiry, team public keys)
on every path except `/health`, `/webhooks/*`, `/t/*`, `/telephony/*`.
Requests without a valid token get HTTP 403 (JSON for `/api`, an HTML notice for pages).
This is a second layer in case a request reaches the app without Cloudflare Access.
The normal Cloudflare edge check also runs as configured in step 2.

Webhook signature checks and the `X-API-Key` check still apply as before.
When both env vars are empty the gate is off (useful for local development).

## 2. Persistent dashboard API key

- The dashboard API key is stored in the browser (`localStorage`, key `packieai_api_key`). The console still reads the older `scambot_api_key` key once and then saves under `packieai_api_key`.
  It stays between sessions and after a reload on the same browser and device.
- Update it in the header **Save key** box or in **Settings -> Access & Dashboard API Key**.
- **Clear from this browser** removes it. Clearing site data also removes it.
- The key is sent as `X-API-Key` on API calls. It is not stored on the server and not shown
  in any API response.
- Multiple users can use different browsers, or the same shared key.

## 3. AI provider settings (OpenAI-compatible format)

**Settings -> AI Providers** stores one or more OpenAI-compatible endpoints in the new
`ai_configs` table and lets you choose the active one.

Presets:

| Provider | Base URL | API key |
| --- | --- | --- |
| Groq | `https://api.groq.com/openai/v1` | required |
| OpenAI | `https://api.openai.com/v1` | required |
| OpenRouter | `https://openrouter.ai/api/v1` | required |
| Together AI | `https://api.together.xyz/v1` | required |
| Ollama (local) | `http://host.docker.internal:11434/v1` (or `http://<lan-ip>:11434/v1`) | leave blank (placeholder `ollama` is sent) |
| Custom | any `http(s)://.../v1` | optional |

Fields: Provider, Display name, Base URL, API key, Model.

- **Test connection** calls `GET <base-url>/models` with `Authorization: Bearer <key>`.
  It shows HTTP status and fills the model list from the server answer. False or empty
  answers are reported as failures; no fake success.
- **Save provider** stores it. A new provider becomes active by default.
- **Use** activates an existing provider; **Edit** updates name / URL / model / key
  (leave key blank to keep the saved one); **Delete** removes it.
- The active provider is used for honeypot text replies and voice/telephony LLM generation
  prompt, reply and stream functions in `src/nlp/generate_reply.py`.
- If no provider is saved or active, PackieAI uses the `.env` values
  (`OPENAI_BASE_URL`, `OPENAI_API_KEY`, `OPENAI_MODEL`).

### Key storage

- API keys are encrypted at rest with Fernet (AES) before they go into the database.
- The encryption key is derived from `SETTINGS_SECRET_KEY` when set, otherwise from `API_KEY`.
- Keys are never returned by the API. The dashboard shows only a masked value (last 4 characters).
- If you change `API_KEY` (and have no `SETTINGS_SECRET_KEY`), old stored AI keys cannot be
  decrypted. Re-enter those keys in Settings. Set `SETTINGS_SECRET_KEY` to a long random value
  to keep AI keys stable when you rotate `API_KEY`.

### Security notes

- Settings endpoints require `X-API-Key` and are also behind the Cloudflare Access gate when enabled.
- The server makes requests to the Base URL you enter (admin-controlled). Use only servers you trust.
- Credentials in the Base URL are rejected; put keys in the API key field.

## 4. API endpoints

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/auth/me` | Cloudflare Access identity (email, team) or `gate_enabled: false`. Gated by Access when enabled; no API key needed. |
| GET | `/api/settings/ai` | Providers (masked keys), active provider, presets, `.env` fallback summary. |
| POST | `/api/settings/ai` | Add provider: `name`, `provider`, `base_url`, `model`, `api_key`, `activate`. |
| PATCH | `/api/settings/ai/{id}` | Update provider fields; non-empty `api_key` replaces the stored key. |
| POST | `/api/settings/ai/{id}/activate` | Make this provider active. |
| DELETE | `/api/settings/ai/{id}` | Delete provider and its stored key. |
| POST | `/api/settings/ai/test` | Test fields or existing `id` against `GET /models`. |

## 5. New environment variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `CF_ACCESS_TEAM_DOMAIN` | empty | Cloudflare Access team domain, e.g. `myteam.cloudflareaccess.com`. |
| `CF_ACCESS_AUD` | empty | Application Audience (AUD) tag of the Access application. |
| `SETTINGS_SECRET_KEY` | empty | Extra secret for encrypting stored AI provider keys (falls back to `API_KEY`). |

New dependencies: `PyJWT` and `cryptography` (in `requirements.txt` and `requirements-lite.txt`).

## 6. Tests (`src/tests/test_settings.py`)

- Email gate off by default.
- Gate on: API, settings and dashboard pages return 403 without a verified token; valid
  header or cookie token allowed; `/api/auth/me` returns the email; public `/health` and
  webhooks are not blocked.
- Real RS256 verification with a test key: valid token accepted; wrong audience, wrong
  issuer, expired token and garbage token rejected.
- AI key encryption, masking and decrypt failure.
- Provider add/list/activate/edit/delete; secret never appears in API responses.
- Ollama-style provider without key (placeholder used).
- Validation errors (missing key for Groq, bad provider, bad URL, credentials in URL, missing model).
- Connection test success and HTTP failure.
- Active provider overrides `.env` for reply generation; deletion falls back to `.env`.

## 7. Limitations

- The AI Providers page was not viewed in a real browser here; check it after deploy.
- The live Cloudflare Access login flow needs your Cloudflare account and email; configure it
  with the steps above and confirm `Settings` shows your email.
- Changing `SETTINGS_SECRET_KEY` makes existing stored AI keys unreadable; re-enter them.
- AI settings apply to LLM text generation. Speech-to-text and text-to-speech providers keep
  their own `.env` settings.
