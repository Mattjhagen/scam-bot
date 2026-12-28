# PackieAI

Scam Intelligence & Threat Operations. PackieAI answers scam calls and texts with funny personas, wastes
scammers' time, and collects evidence (phone numbers, links, wallets, tracked-link
locations, transcripts, audio) that the owner can export and send to authorities.

## Features

### Text honeypot (iMessage, WhatsApp, SMS via Photon)
- Webhook `POST /webhooks/photon` receives Photon `message.received` events
  (signed with Standard Webhooks; duplicate deliveries are ignored).
- Every unknown sender is screened with a scam score (known scam numbers + scam
  phrase heuristics). Likely scams go to an AI persona; registered users and
  `PHOTON_TRUSTED_HANDLES` get a plain reply.
- Personas live in the database and are editable from the dashboard (create,
  edit, enable/disable, set default, delete). The hidden evidence-collection
  mission is added to every persona prompt automatically.
- Evidence extraction from every message: phone numbers, URLs, emails, BTC/ETH/
  TRON wallets, Cash App tags, bank account + routing numbers, payment methods.
- Tracked evidence links: when a scammer asks for a photo/card/statement (or at
  set turns), the bot sends a short `/t/<token>` link. Opening it logs IP,
  device/browser, language, referrer and coarse area (Cloudflare headers or
  IP geolocation). Link-preview bots are flagged and kept out of location data.
- Scammer pools: `GET /api/intel/pools` groups handles that share a link,
  wallet, callback number, or the same opening script.
- WhatsApp works through the same Photon project and handler. Connect WhatsApp
  in the Photon dashboard and the same persona logic replies there.

### Voice honeypot (Twilio + STT + TTS)
- `POST /telephony/voice` answers suspected scam calls, streams audio over
  WebSocket, transcribes it, and lets a persona talk back (existing flow).
- Speech-to-text: `STT_PROVIDER=local` (faster-whisper) or `openai` (hosted).
- Text-to-speech: `TTS_PROVIDER=edge | elevenlabs | polly | gtts | kokoro | piper` (free default `edge`).
- `POST /telephony/transfer` returns TwiML that dials `TRANSFER_NUMBER`
  (second honeypot line or a human). Point a Twilio number's webhook here to
  forward calls.
- Dashboard audio export renders a conversation to audio with the configured
  TTS provider, and inbound voice notes can be downloaded via
  `GET /api/attachments/{attachment_id}`.

### Admin console (`/dashboard/`)
- API-key login box (saved in the browser, sent as `X-API-Key`).
- Overview stats, honeypot inbox with full transcript, evidence, tracked-link
  hits, and persona switching per conversation.
- Personas, users (add/remove), scam numbers, scammer pools, exports, and an
  integration status page that shows what is configured (never shows secrets).

## Setup

```bash
cp .env.example .env
# Fill in the values below, then:
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn src.main:app --host 0.0.0.0 --port 8000
```

Open `http://localhost:8000/dashboard/` and enter your `API_KEY`.

### 1. Texting: Photon (iMessage + WhatsApp)
1. Create a project at https://app.photon.codes, connect iMessage (shared or
   dedicated line) and send the agent number a message.
2. Create a project API key (`pho_sk_...`) and set `PHOTON_API_KEY`,
   `PHOTON_PROJECT_ID`.
3. In **Webhooks**, add a destination: `https://<PUBLIC_HOST>/webhooks/photon`,
   API version `2026-07-01`, event `message.received`. Save its `whsec_...`
   signing secret as `PHOTON_WEBHOOK_SECRET`.
4. For WhatsApp, connect WhatsApp in the same project. No code change is needed.

### 2. Calling + texting on phone numbers: Twilio
1. Buy a number in Twilio (https://console.twilio.com).
2. Set `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_PHONE_NUMBER`.
3. On the number, set the Voice webhook to
   `https://<PUBLIC_HOST>/telephony/voice` (POST).
4. Optional: set `TRANSFER_NUMBER` and point a forwarding number's webhook to
   `https://<PUBLIC_HOST>/telephony/transfer`.

### 3. Voice API + TTS API
- LLM + hosted transcription: `OPENAI_API_KEY` (set `STT_PROVIDER=openai` to
  use the hosted speech-to-text API; `local` needs no key).
- Free options: LLM + Whisper on Groq's free plan (`OPENAI_BASE_URL=https://api.groq.com/openai/v1`),
  TTS with `TTS_PROVIDER=edge` (free Microsoft voices, no key) or `gtts`, and
  local `faster-whisper` / `piper`. Paid: ElevenLabs (`ELEVENLABS_API_KEY`,
  `ELEVENLABS_VOICE_ID`).
- Full free-stack list and the business plan: [docs/BUSINESS_PLAN.md](docs/BUSINESS_PLAN.md).

### 4. Tracked links
Set `PUBLIC_HOST` (public HTTPS domain or tunnel) so `/t/<token>` links are
reachable. `GEOIP_ENABLED=true` adds coarse city/ISP info via ip-api.com.

## API (API key via `X-API-Key`)

| Endpoint | Purpose |
| --- | --- |
| `POST /webhooks/photon` | Photon events (signature verified) |
| `GET /t/{token}`, `/t/{token}.png` | Tracked evidence link + pixel |
| `GET/POST /api/personas`, `PATCH/DELETE /api/personas/{id}` | Manage personas |
| `GET /api/users`, `POST /api/users`, `PATCH/DELETE /api/users/{id}` | Manage users |
| `GET /api/conversations`, `GET/PATCH /api/conversations/{id}` | Inbox + persona switch |
| `GET /api/intel`, `GET /api/intel/pools` | Evidence + scammer pools |
| `GET /api/conversations/{id}/transcript.txt` | Transcript |
| `GET /api/conversations/{id}/audio` | TTS audio of the conversation |
| `GET /api/conversations/{id}/bundle.zip` | Evidence bundle for authorities |
| `GET /api/export/scammers.csv` | CSV of scammers + evidence + locations |
| `GET /api/attachments/{id}` | Download an inbound voice note / attachment |
| `GET /api/integrations`, `GET /api/stats` | Setup status + counts |
| `POST /telephony/voice`, `/telephony/transfer`, `/telephony/media-stream` | Twilio |
| `GET /health` | Health check |

## Intelligence & Evidence Platform

PackieAI now adds an evidence-preservation and scam-intelligence layer on top of the honeypot:

- **Evidence Vault**: original messages, files and tracking events stored once by SHA-256, with access log, chain of custody, verification and ZIP export with `manifest.json`.
- **Intelligence**: phone normalization and optional carrier lookup, SSRF-safe domain/URL inspection with optional VirusTotal / URLhaus / urlscan adapters, wallet indicators with explorer links.
- **Relationship graph**: evidence-backed links between phones, domains, wallets, payments, conversations and cases, each with a confidence label.
- **Case management**: cases with statuses, linked conversations, notes, evidence and timeline.
- **PDF reports**: 16-section report with evidence classification (verified observations, third-party intelligence, AI assessments, unconfirmed leads) and a SHA-256 manifest. Nothing is sent automatically.
- **Community intelligence**: voluntary submissions marked as unverified, with dedupe, report counts and moderation.
- **Dashboard**: new tabs Intel, Graph, Evidence Vault, Cases, Reports, Community.

New API routes live in `src/api/platform_routes.py` and use the existing `X-API-Key`. New env vars are in `.env.example` (`EVIDENCE_DIR`, `REPORT_DIR`, `INTEL_SAFE_FETCH`, `VIRUSTOTAL_API_KEY`, `URLSCAN_API_KEY`, `URLHAUS_ENABLED`, `COMMUNITY_SUBMISSIONS_ENABLED`).

Full details, API reference and limitations: [docs/PLATFORM.md](docs/PLATFORM.md).

## Conversational intelligence & persistent memory

- **Victim-only persona**: PackieAI always answers as a potential victim, never as investigator or scammer.
- **Scam classification**: multi-label engine (romance, financial, money transfer, impersonation, phishing, employment, marketplace, extortion, charity/emergency, other) with confidence, supporting evidence and history.
- **Per-contact memory**: every phone number/handle gets its own persistent contact record, memory, classification and investigation case. Memory never leaks between contacts.
- **Context-aware replies**: the AI remembers what the contact said and what PackieAI itself said, handles returning contacts after weeks, and validates every draft reply before sending.
- **Dashboard**: new Contacts tab with contact profile, memory, classification history, filtered message history and linked case.

Details and API: [docs/MEMORY.md](docs/MEMORY.md). New env vars are in `.env.example` (`MEMORY_*`, `HONEYPOT_DUPLICATE_WINDOW_SECONDS`, `REPLY_MAX_TRIES`).

## Dashboard access & AI settings

- **Cloudflare email-code gate**: set `CF_ACCESS_TEAM_DOMAIN` and `CF_ACCESS_AUD` to require a Cloudflare Access one-time email code for the dashboard and API. Webhooks, tracked links and `/health` stay public.
- **Persistent API key**: the dashboard keeps your `X-API-Key` in this browser between sessions. Update or clear it in the header or in **Settings**.
- **AI Providers (Settings tab)**: add OpenAI-compatible servers (Groq, OpenAI, OpenRouter, Together, Ollama, custom), test the connection, edit, activate or delete. Keys are encrypted at rest and never shown again. The active provider overrides `.env` AI settings for replies.

Setup steps and API reference: [docs/SETTINGS.md](docs/SETTINGS.md).

## Security hardening

- **Audit report and runbook**: [docs/SECURITY.md](docs/SECURITY.md) lists findings, what was fixed in code, and the exact server checks (firewall, SSH, backups, restore test) you must run on the live host.
- **Read-only server audit**: `sudo DOMAIN=your.domain bash deploy/audit-server.sh` (never prints secret values).
- **Encrypted backups**: `BACKUP_PASSPHRASE='...' bash deploy/backup.sh` and test with `deploy/restore.sh` into a scratch directory first.
- **App guards**: security headers/CSP, request-size limits, rate limiting, constant-time API key check, signed webhook enforcement in production, upload signature allowlist, SSRF guards, prompt-injection rules and output checks, security event log + **Security** dashboard tab.
- **Deploy configs**: hardened Caddyfile (headers, body cap), Docker Compose (private network, read-only app container, dropped capabilities, proxy IP pinning) and systemd unit (unprivileged user, filesystem/privilege restrictions).
- **Never trust the default `.env.example` values in production**: set a long random `API_KEY`, `PHOTON_WEBHOOK_SECRET`, Cloudflare Access (`CF_ACCESS_TEAM_DOMAIN`, `CF_ACCESS_AUD`) and `ENV=production`.

## Honeypot Distribution Center

- **Dashboard tab**: **HONEYPOT DISTRIBUTION** with Opportunity Discovery (cards with source links, score 0-100, reasons, disadvantages, recommended action, filters, manual add), Generated Scripts (copy/edit/regenerate), Distribution Tracker (manual campaign records, landing page, attributions, removal status) and Performance Analytics.
- **Honest research**: verified catalog checked on 2026-12-21 with source links. No external public directory/forum was verified to allow publishing a researcher's own honeypot number in advance, so those platforms are listed with their rules and rated **Not recommended** (score capped at 25). Owned properties (own research page, own GitHub repo) and research-partnership outreach are the recommended routes. AI suggestions are unverified until an admin checks them.
- **Seven script formats** include the dedicated `HONEYPOT_CONTACT_NUMBER`, identify a controlled scam-research line and pass a safety filter (no victim impersonation, no money/credential solicitation). AI is optional; safe templates are the fallback.
- **Never auto-publishes**: no endpoint submits or publishes anything. Placements are recorded manually.
- **Attribution**: dedicated campaign number, message reference code (`DC-XXXXXX`) or manual admin link only - never IP addresses. Attributed contacts stay connected to their contact, case, classification, messages, isolated memory, intel and evidence.
- **Docs**: [docs/DISTRIBUTION.md](docs/DISTRIBUTION.md).

## Synthetic test personas

- **Optional provider**: FakeAddressGenerator.com adapter (`GET /api/testing/address`). Docs publish the request only; no response schema or auth is documented. A live check on 2026-12-21 got a Cloudflare 403 challenge, so the adapter reports that honestly and never invents a result.
- **Synthetic Persona Manager**: separate tables (`synthetic_personas`, `synthetic_test_sessions`) that are never linked to real contacts, conversations, evidence or cases. Every record is labeled `SYNTHETIC - NOT REAL DATA`.
- **Dashboard**: new Synthetic Personas tab to generate, view, assign to test conversations, reset and delete test personas, and inspect provider status.
- **Never use** synthetic data for KYC, financial applications, account registration, identity verification or contacting real people.

Details, provider verification result, env vars and API: [docs/SYNTHETIC_PERSONAS.md](docs/SYNTHETIC_PERSONAS.md).

## Public site (`packieai.help`)

The rebuilt static landing page is in [`site/`](site/README.md) (`index.html`, `style.css`, `script.js`, `assets/favicon.svg`, `CNAME`). It shows the current platform: voice and text honeypots, AI personas, classification and memory, evidence vault and cases, intel graph, human-reviewed reports, and the Honeypot Distribution Center.

The live domain is hosted by GitHub Pages from `Mattjhagen/PackieAIStatic`. Copy the files from `site/` to the root of that repository to publish them. Preview locally with `python3 -m http.server 8080 --directory site`.

### Approved live feed (public showcase)

- The landing page has a **Live feed** section that reads `GET https://scam.packieai.help/api/public/showcase`. Only conversations approved by an admin in the dashboard appear. Nothing is auto-published.
- Open a conversation in **Inbox**, then use **Public live feed → Approve for live feed**. The **Live Feed** tab lists entries and lets you edit, refresh, remove, republish or delete them.
- **Phone-number rule:** research and personal phone numbers are never published on the public site. The server scrubs every phone number from public snapshots (messages, titles, summaries, indicators) and the browser scrubs again before rendering. Do not add a phone number or `tel:` link to `site/`.
- Public snapshots exclude conversation/contact/case IDs, peer handles, IPs, tracked-link tokens and tracking hits. `/api/public/` is exempt from Cloudflare Access, rate-limited in the public bucket and returns `X-Robots-Tag: noindex, nofollow`.
- **Docs**: [docs/SHOWCASE.md](docs/SHOWCASE.md).

## Testing

```bash
pip install -e .[test]
pytest
```

## Legal and safety

- Only run this on numbers and channels you own. Recording calls and messages
  can need consent from one or both parties depending on your state or country.
  Check your local law before recording.
- Never collect real card numbers, passwords, or victim identity documents.
  The personas are instructed to give only fake details.
- Tracked links log IP address and coarse location for evidence. Tell users
  about this in your privacy policy before you release the app.
- Evidence exports are for reports to authorities (e.g. FTC, IC3, local police).

## Deployment (Dell R510 or free cloud VM)
See [deploy/README.md](deploy/README.md) for the production Docker stack
(app + Redis + automatic HTTPS with Caddy or Cloudflare Tunnel), a light
requirements file for older CPUs, a systemd unit, and free-tier cloud options.

## Roadmap
- iOS and Android call-screening apps (screen calls on device, forward likely
  scams to the PackieAI number, listen to recorded conversations in the app).
- Public site and marketing campaign for PackieAI at https://packieai.help/.

## License

MIT
