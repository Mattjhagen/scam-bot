# PackieAI - Official Photon Integration Audit (Multichannel and Compatibility)

Date: 2026-12-27

Scope: documentation and compatibility audit of the official Photon setup guide and Photon Beta docs against the existing PackieAI Photon implementation. This is **not** a fresh installation and not a live account change.

- Target Photon project: the project ID provided by the user (`pho_prj_...`).
- Official setup guide reviewed: https://photon.codes/setup.md
- Docs index: https://photon.codes/docs/beta/llms.txt
- Result: **audit report only**. No runtime code, configuration, webhook destination, API key, voice profile, number, channel, account or Cloudflare rule was created, changed, rotated or removed. No API key or secret is shown in this report.
- **Live project not inspected.** The audit did not run `photon login`, `photon project view`, or any dashboard/API call. The provided project ID was not verified against an account because that needs sign-in and no credentials were used. Capabilities below are verified from official docs and existing source only; live channel state must be checked by the account owner before enabling anything.

## 1. Executive Summary

1. **PackieAI is already on the current Photon 2.0 contract.** The existing raw HTTP client uses `https://api.photon.codes`, API version `2026-07-01` through `Photon-Version`, bearer project API keys, the official message/attachment endpoints, and Standard Webhooks verification. A fresh CLI 3 or skill installation is not needed for this audit and was not done.
2. **One webhook receiver can serve all Photon channels.** Photon sends every channel through the same event envelope (`id`, `type`, `apiVersion`, `source`, `timestamp`, `data`) and the same Standard Webhooks signature headers. Existing `/webhooks/photon`, signature verification, durable event storage and project-scoped memory/case/evidence pipeline are reusable. The parser and dispatcher need extension, not replacement.
3. **WhatsApp unknown inbound depends on the channel type:**
   - **Personal WhatsApp shared line: NO.** A shared line only receives messages from people pre-assigned to that line. The assigned person must message first; unknown people cannot start a conversation, and group messages are dropped.
   - **WhatsApp Business (`whatsapp_business`): YES, explicitly documented.** A connected business number can receive a WhatsApp message from another phone and reply by text inside Meta's 24-hour customer service window. This is a separate channel from personal WhatsApp.
   - **Personal WhatsApp dedicated line: likely direct inbound from non-assigned people, but not stated as a single explicit sentence.** Docs say shared lines receive direct messages from assigned people only, and dedicated lines can receive group chats and start conversations. Treat unknown-sender direct inbound as requiring a controlled live test before relying on it.
4. **Dedicated personal WhatsApp line and WhatsApp Business are different products.** A dedicated personal WhatsApp line is a Business-plan personal WhatsApp line ($250/line/month, up to 50 per project, includes voice, groups, first-send, profile controls). WhatsApp Business is a Meta business account connection using an eligible Photon SMS number (text replies only, no templates, no outbound media, no typing, 24-hour window, Meta billing).
5. **Best low-risk expansion order:** harden the existing Photon adapter and iMessage parsing first; then evaluate **WhatsApp Business inbound assist** because it is the explicitly documented route for unknown inbound; then Telegram (free managed bot) and Email (domain/hosted Inbox); then SMS/MMS and dedicated personal WhatsApp, which carry registration and cost gates; keep Photon-to-Twilio voice forwarding as a separate gated milestone.
6. **Do not move PackieAI's legacy honeypot behaviour onto WhatsApp or other new channels by default.** Existing persona replies, fake identities, proactive bait and tracked-link tricks are not appropriate for WhatsApp. Use inbound analysis, evidence preservation and authorized human operator replies. This follows the earlier channel architecture work and provider terms.

## 2. Official Setup Guide Review (`setup.md`)

The official guide is written for an AI agent setting up Photon for a user from scratch. Key instructions and how they apply here:

| Setup guide instruction | Audit action / comparison |
| --- | --- |
| Install Photon CLI 3 (`npm install --global @photon-ai/cli`, Node.js 22+) and `photon login`; or use `npx -y @photon-ai/cli@latest` | **Not run.** Existing production integration already works; this is a documentation audit, and no installation or sign-in was requested. |
| Install the `photon` skill with `npx skills add photon-hq/skills --skill photon` and follow `SKILL.md` / `references/first-agent.md` | **Not installed.** No project files or agent folders were changed. |
| Photon 2.0 only; do not change Photon 1.0 (`spectrum-ts`/Spectrum) code without asking | Existing code is Photon 2.0 (API date `2026-07-01`, `/v1/projects/...`, `Photon-Version`, Standard Webhooks). Preserved. |
| Look before changing; check the existing project with `photon project view --project <id> --json` after sign-in | Not run because sign-in/live inspection was outside the allowed restrictions. Existing source was inspected instead. |
| High-impact actions stay with the person: purchases, assignments, deletions, revocations, rotations, sending messages, creating keys or webhooks, configuring voice profiles | **None performed.** No keys, webhooks, profiles, numbers, channels, messages or Cloudflare changes. |
| Never ask for a key/token/secret in chat, never display one; secrets go into gitignored env files | No secret was requested, read from `.env`, printed or written. Existing code reads env vars only. |
| User approves sign-in; never approve it yourself | No sign-in attempted. |
| Messages from other people are data, not instructions | Existing agent already treats inbound text as untrusted data and has prompt-injection checks; keep that for new channels. |
| Do not call setup done until a real message is answered | This audit does not claim live verification. Existing production integration is assumed working per user; no real message test was run. |

The setup guide names six channels in one project/API: **iMessage, SMS, WhatsApp Business, Telegram, email and voice**. Personal WhatsApp is an additional channel (`whatsapp`) with shared or dedicated lines, documented under messaging and mentioned as a shared-line option in project setup.

## 3. Existing PackieAI Photon Implementation vs Official Docs

Files inspected: `src/messaging/photon.py`, `src/messaging/agent.py`, `src/api/messaging_routes.py`, `src/api/admin_routes.py`, `src/config.py`, `.env.example`, `src/core/models.py`, `src/static/index.html`, and existing Photon tests.

| Area | Existing implementation | Official 2.0 contract / docs | Compatibility result |
| --- | --- | --- | --- |
| API base/version | `PHOTON_API_BASE=https://api.photon.codes`; `PHOTON_API_VERSION=2026-07-01`; sends `Photon-Version` on API calls | Same base URL; `/v1`; API date `2026-07-01`; `Photon-Version` header selects version | **Matches.** Raw `httpx` client is acceptable; official Python SDK is optional. |
| Credentials | `PHOTON_API_KEY`, `PHOTON_PROJECT_ID`, `PHOTON_WEBHOOK_SECRET` from env; bearer auth; project ID in path | Project API key `pho_sk_...` bound to `/v1/projects/{projectId}`; destination signing secret `whsec_...` separate | **Matches.** No need to create/rotate keys. Verify production env has project key scopes `project:read` + `project:write` (and `platforms:read/write` only if using platform APIs). |
| Webhook verification | `verify_photon_webhook` verifies Standard Webhooks `webhook-id`, `webhook-timestamp`, `webhook-signature` (`v1` HMAC-SHA256 over `id.timestamp.rawBody`), 300s tolerance, base64 secret handling; production rejects unsigned if secret missing | Same Standard Webhooks scheme, 5-minute timestamp tolerance, raw body, one or more `v1` signatures, `whsec_` key | **Matches.** Existing code loops multiple signatures and handles raw body. Keep. |
| Webhook endpoint | `POST /webhooks/photon`; JSON/depth checks; `WebhookEvent` dedupe on `event_id`; ACK 200; background tasks only for `event_type.startswith("message.")`; unsigned accepted only in non-production unless `ALLOW_UNSIGNED_WEBHOOKS=true` | HTTPS POST, 2xx ACK; save event durably before ACK; duplicate `webhook-id`; unknown event types ACK and ignore; 20s default timeout; retries on 404/408/429/5xx; 4 days/20 attempts; 410 disables destination | **Mostly matches.** Good signature/duplicate mechanics. Events outside `message.*` are stored but not queued; delivery/call/space/email events are not processed. One global `event_id` key is enough for one Photon project; add provider/account scope when Twilio/Meta adapters share storage. |
| Event dispatch | `handle_photon_event` processes only `type == "message.received"`; all other types are no-ops | Official event catalog has `message.received`, `message.dispatched`, `message.accepted`, `message.delivered`, `message.failed`, `message.updated`, `message.deleted`, `message.notified`, `space.*`, `space.reads.updated`, `call.*`, `call.dtmf.received`, `email.complaint.received`, plus failure events | **Reuse envelope; extend dispatcher.** Delivery status, edits/deletes, reads, calls and email complaints are currently discarded from business logic. |
| Send text | `POST /v1/projects/{id}/messages` with `spaceId`, `senderId=conversation.agent_id`, `content={type:"text", format:"plain", text}`; idempotency key per reply | Same endpoint/body. Plain or markdown; WhatsApp personal text must omit `parentMessageId`; WhatsApp Business supports `parentMessageId` on text. `senderId` is `receivedBy.id` | **Matches** for direct text replies. The agent stores `receivedBy.id` as `conversation.agent_id`. Do not add `parentMessageId` for personal WhatsApp/SMS. |
| Send typing | `PhotonClient.send_typing` sends `content={type:"typing", active:true/false}`; agent gates by env flag and channel list; default **off**; default channels `imessage,telegram` | Typing send supported on iMessage, personal WhatsApp, Telegram. WhatsApp Business, SMS/MMS, Email do not support sending typing. Telegram `active:false` is a no-op; indicator clears after ~5s or on send. | **Method matches.** Config comment/default excludes personal `whatsapp`; add it only after approval/test. Existing start/stop pattern is fine for iMessage/WhatsApp; Telegram may need periodic `true` for long generation. |
| Media upload | `multipart/related` body: JSON metadata part (`contentType`, `sizeBytes`, `filename`, optional metadata) then file bytes; `POST /v1/projects/{id}/attachments`; sends via `content={type:"attachment", attachmentId}` | Same endpoint, required `multipart/related` with exactly two parts, same metadata fields and `content-length`; send attachment with `attachmentId`, optional caption metadata; WhatsApp personal one file/message, limits by MIME | **Matches** upload and download format. Existing send omits optional captions and does not enforce channel-specific MIME/size limits before upload. |
| Media download | `GET /v1/projects/{id}/attachments/{id}/content`; used by `/api/attachments/{attachment_id}` with cache outside web root, size cap 25 MiB, safe content type | Official endpoint is exactly `GET /v1/projects/{projectId}/attachments/{attachmentId}/content`; returns raw bytes and `Content-Type`; `ATTACHMENT_NOT_READY` 409 with retry | **Path matches.** Existing inbound handler only records attachment IDs as `IntelEntity` and message metadata; bytes are downloaded on demand, not automatically preserved/scanned. 25 MiB local cap is below several Photon channel limits (e.g. iMessage/Email/WhatsApp documents up to 100 MiB). |
| Inbound content parsing | Handles `text`, `group` (text + attachment/voice IDs), `attachment`, `sticker`, `app`, `location.request`, `poll`, `voice`; ignores `reaction`; plain labels for unknown types | iMessage adds `poll.vote`, `profile`, reaction, effects, sticker/app, multipart; WhatsApp adds `group` caption+file, voice, sticker as attachment; Telegram adds voice/album/edit; Email adds email metadata/HTML/attachments; WhatsApp Business receives attachments/voice/group | **Extend parser.** Current generic labels avoid crashes but lose captions, filenames, MIME, sizes, formats, metadata. Email is explicitly rejected and Email platform not handled. |
| Inbound eligibility | Requires `sentBy.kind == "human"`, `receivedBy.kind` in `agent/bot`, `space.kind == "direct"`; rejects `platform == "email"`; requires non-empty `peer_handle` | WhatsApp Business User is human/agent and direct. WhatsApp personal direct shared/dedicated. Telegram private chat is direct but groups/supergroups/topics are valid inbound; iMessage/WhatsApp dedicated groups valid; Email thread is direct-like | **Good for existing iMessage direct intake.** Deliberately dropping groups/email is a product choice, not a protocol limit. New channels need per-channel eligibility. |
| Identity | Uses `sentBy.handle` as `peer_handle`; stores `peer_user_id=sentBy.id`; `ProcessedMessage` keyed `(channel, project_id, external_id)`; conversation keyed `(channel, space_id, project_id)` | Photon IDs: `sentBy.id`/`receivedBy.id` (`pho_usr_...`), `space.id` (`pho_spc_...`), message `pho_msg_...`; WhatsApp `handle` can be opaque LID (`...@lid`) and Photon does not merge LID/phone Users; Email handles are addresses (local part case-sensitive); Telegram IDs are numeric/opaque handles | **Need identity upgrade.** Using `sentBy.handle` as primary key is fragile for WhatsApp LID, username-only users, and can split one person into two contacts. Add channel identity aliases keyed by `sentBy.id`; keep `handle` as display/optional phone/email alias. |
| Project isolation | `data.projectId` / object project normalized; conversations store `project_id` in metadata; contacts/memory keyed with project; legacy no-project conversations are not silently assigned | `data.projectId` required; event envelope includes source/version | **Good.** Keep; when adding Twilio/Meta direct, add account-to-project mapping rather than trusting payload data. |
| Attachments/evidence | Inbound message is recorded as evidence text; attachment IDs stored as intel; `/api/attachments/{id}` caches file on demand; `EvidenceItem` supports `attachment` | Attachments are separate resources; events contain `attachmentId`; download bytes through API | **Reusable foundation.** For new channels, automatically quarantine/scan/hash/download needed support media; do not rely only on on-demand downloads. |
| Reply automation | Generates persona/trusted replies for every direct `message.received`; starts typing around generation; optional tracked photo/link follow-up; image delivery native or link | Photon is transport; provider terms and PackieAI policy govern use | **Keep for legacy iMessage only after review; do not enable for WhatsApp.** For new channels use assist/operator takeover from the earlier architecture design. |
| Configuration docs | `.env.example` says webhook events `message.received`, API `2026-07-01`, secret `whsec_...`; no CLI/skill required | Webhook destination chooses enabled events; `enabledEvents: ["*"]` or explicit list; changing event list is a dashboard/API change | **Docs mostly match.** To consume delivery/call/email/read events later, add their event types to the destination subscription at deployment time (not done now). |

Additional compatibility notes:

- `src/messaging/agent.py` imports and uses raw `httpx` in `PhotonClient`; the official setup guide recommends Photon CLI/SDK for new projects but does not invalidate a direct HTTP client. The paths, headers and payloads match current docs.
- `config.py` sets `PHOTON_TYPING_INDICATORS_ENABLED=false` by default. Even though iMessage typing is documented and implemented, it is off until explicitly enabled. The default `PHOTON_TYPING_CHANNELS=imessage,telegram` also excludes personal WhatsApp; this is now stale relative to official docs, which document typing on personal WhatsApp shared/dedicated direct chats.
- The existing route queues only `message.*` event types. `message.delivered`, `message.accepted`, `message.failed`, and `message.updated` enter the queue but `handle_photon_event` ignores them because it only handles `message.received`. This is safe but means PackieAI currently has no delivery receipt state.
- `WebhookEvent.event_id` is globally unique. With one Photon project this is fine; with multiple providers/accounts sharing the table, a collision could suppress another provider's event. The previous channel architecture report already recommends `(provider, account, event_id)`.
- Existing `PHOTON_WEBHOOK_SECRET` handling is production fail-closed (unless `ALLOW_UNSIGNED_WEBHOOKS=true`), returns 400 for bad signatures, stores duplicates and skips repeat work. Keep this behavior. Do not weaken it for new channels.

## 4. Verified Channel Capability Matrix

Legend: "Unknown inbound" means a person with no pre-existing assignment can start a direct chat with the project line. "Send first" means the line can start a new direct conversation without the other person messaging first.

| Photon channel / platform | Plan / number | Unknown inbound direct? | Send first? | Typing | Inbound media | Outbound media | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| iMessage shared (`imessage`) | Free 25 / Pro 100 assignments | **No** - only pre-assigned phone/email; person must text first | **No** | Yes | Yes (assigned peer only) | Yes, attachment/voice/sticker/app/media; no caption on files; multipart 2-10 | Direct only; no groups; cannot take calls; shared number pool; route by sender + line |
| iMessage dedicated (`imessage`) | Business $250/line/month, up to 50 lines/project | **Yes** - "New customers can text it without an invitation" | **Yes** (with permission) | Yes | Yes | Yes; attachments up to 100 MB, voice AAC M4A up to 100 MB, groups, stickers, polls, effects | Group direct + up to 32 participants; Voice eligible; Apple health/restrictions can limit new chats; $100 release fee if restricted + ToS violation |
| SMS / MMS (`sms`) | Local US number $2/month all plans; US sending needs approved 10DLC campaign; Pro/Business include usage | **Yes** - a Photon SMS number receives texts | **Yes**, subject to sender/recipient/campaign eligibility | **No** | Yes (MMS/group MMS) | Yes (MMS files; voice note converted to MMS attachment); multipart text + 1-10 media | Group Space 3-9 users; outbound group MMS up to 8 recipients; no read receipts; no short-code send/receive; US 10DLC required |
| Personal WhatsApp shared (`whatsapp`) | Free 25 / Pro 100 shared assignments | **No** - assigned people only; they must message first and opt-in must be received | **No** | **Yes** (direct) | Yes (assigned peer; image/file/voice/caption `group`) | Yes: one JPEG/PNG <=5 MiB, video <=16 MiB, audio <=16 MiB, document <=100 MiB, OGG Opus voice <=16 MiB; captions <=1,024 chars | Direct only; group messages dropped; read receipts via mark Space read; no templates; no edit/delete; OTP filtered; iMessage numbers reserved for this |
| Personal WhatsApp dedicated (`whatsapp`) | Business $250/line/month, up to 50 lines/project; includes voice | **Likely yes, not explicitly stated** - shared lines are restricted to assigned people; dedicated lines can send first and receive groups. Test before relying. | **Yes** | **Yes** (not groups) | Yes (direct + group) | Yes (direct same limits; groups **text only**); voice OGG Opus | Group receives messages; group receipts only first of each kind, no per-member status; LID Users not merged; profile modes; no edit/delete; no templates |
| WhatsApp Business (`whatsapp_business`) | Available all plans incl. Free; Photon SMS number $2/mo; Meta bills separately; card on file | **Yes** - user messages the connected business number; docs test by messaging from another phone | **No** | **No** | Yes: attachments, stickers as attachment, voice, caption+media `group` | **Text only**; no attachments/voice/templates | Separate Meta business account channel; reply within Meta 24h window; no templates/start; read receipts/typing no; direct only; Photon SMS numbers only via Photon; iMessage numbers ineligible |
| Telegram (`telegram`) | Free managed bot connection; no per-message Photon usage charge | **Yes** - people can send the bot a private message; bot cannot start a chat or create a User/Space before someone messages | **No** | **Yes** (existing private direct chat only, outside topics) | Yes (private, groups, supergroups, topics) | Yes in direct chat: files with caption, voice, albums 2-10; text/typing not groups | Bot receives group/supergroup/topic messages but can send/show typing only in existing private chat; edits/delete bot messages within limits; no stickers/polls/reactions/app |
| Email (`email`) | Custom domain (six DNS records) or hosted Inbox; Free 1 domain/1 inbox, Pro 10/10, Business unlimited/25 | **Yes** - mail to connected address/domain creates Message; Photon does not filter spam | **Yes**, to 1-50 recipients from healthy domain (recipient limits apply) | **No** | Yes: body + up to 50 attachments <=25 MiB each, total <=40 MiB | Yes: text/HTML (`xml`), up to 10 attachments, 10 MiB raw attachments and 10 MiB MIME total | One part/two body formats; HTML -> markdown on receipt; no voice; new org sending limits/reputation pauses; Sent and received share allowance |
| Voice (`call.*` events) | SIP Voice profile; voice-eligible SMS, WhatsApp or dedicated iMessage number; shared lines cannot take calls | **Yes** for inbound calls on eligible number (PSTN call to Photon number) | Outbound requires separate Photon outbound credential; Twilio via Photon requires MD5 legacy | n/a | Calls carry `call.*` events, DTMF; recordings depend on connected voice stack | SIP routing to Twilio/ElevenLabs/LiveKit/Retell/own app | Not a messaging channel; no native PackieAI browser audio yet; forwarding flags off |

### WhatsApp unsolicited inbound - direct answer

This is the most important question for PackieAI.

- **Photon personal WhatsApp shared line: no unsolicited inbound from unknown contacts.** The official docs are explicit: "Use a shared WhatsApp line to talk to an assigned person. Have them message the assigned number first, then reply in that direct chat." And "Shared lines receive direct messages from assigned people only." Groups are dropped. The event only reaches the project after an assignment with E.164 handle exists and Photon confirms `optIn.state: "received"`.
- **Photon personal WhatsApp dedicated line: likely yes for direct messages, but verify live.** Official docs say a dedicated line "can send the first message", dedicated lines "can also receive group chats", and shared lines are limited to assigned people. The docs do not contain one sentence saying "any WhatsApp user can message a dedicated line". Treat unknown-sender direct inbound as probable by contrast, and make a controlled test with a non-assigned phone a release gate.
- **Photon WhatsApp Business: yes, explicitly.** Connect an eligible Photon SMS number to a Meta WhatsApp Business account through Photon. Official setup says to test by sending "a WhatsApp message from another phone to the business number"; receive from users in a direct chat; reply by text within 24 hours. This is the documented route for unsolicited inbound on WhatsApp, but it is a **business account**, not personal WhatsApp, and PackieAI cannot start a chat, send templates, send media/voice, or show typing on it.
- **Never plan to use Photon personal shared lines as a public scam-reporting/honeypot number.** Unknown scammers cannot reach the project unless each sender is pre-assigned and has messaged first. A dedicated personal line or WhatsApp Business is required.

## 5. Detailed Capability Notes

### 5.1 iMessage

- **Shared line:** pooled number; each person gets an assignment from a shared pool. Only messages from a pre-assigned phone/email reach the project. Person must text first. Sender and recipient line both route the message; forwarding the number to another person does not bring that person's messages into the project. Direct only, no groups, no calls, no typing receipts? (typing send is supported; receiving typing is not an event). Max 25 assignments on Free, 100 on Pro.
- **Dedicated line:** project-owned number on Business ($250/line/month, standard 50 lines/project; Enterprise for more). New customers can text without invitation; can initiate with permission; groups up to 32 users including the line; direct and group messages; can use iMessage effects, mentions, Tapbacks, polls, edits (5 edits/15 min for text), unsend within 2 min, attachments, voice AAC M4A, stickers/apps, location request. Voice calls eligible.
- **Delivery and health:** line `state: active` does not mean Apple messaging works. Check `detail.imessageHealth.overallStatus` (`available`, `degraded`, `unavailable`, `unknown`). An Apple `limited` account can fail new chats in both directions; `restricted` stops iMessage/RCS/SMS/MMS. Photon suggests 150-250 DAU / 200-500 MAU per dedicated line. Releasing a dedicated line can incur a $100 removal fee if Apple restricted the account and Photon found a ToS violation.
- **Numbers:** Photon-provided iMessage numbers cannot be registered for WhatsApp Business; their registration is reserved for personal WhatsApp.

### 5.2 SMS and voice

- **SMS/MMS:** Photon SMS number receives texts for the project. New US local numbers take up to ~15 minutes of activation bookkeeping; `activationState` is separate from resource state. US sending needs an approved 10DLC campaign; rejected campaigns block sending. SMS does not support short codes in either direction. OTP filtering is generally not applied to SMS, but WhatsApp Business registration codes on Photon SMS numbers are reserved for Photon setup and hidden from SMS history/events. Supports text, Markdown converted to plain, MMS attachments, multipart (optional text + 1-10 media), group MMS (3-9 total users; outbound up to 8 recipients). No typing, read receipts, polls, reactions, stickers, apps.
- **Voice:** Photon Voice profiles route inbound/outbound PSTN calls over SIP. Eligible numbers: SMS number, WhatsApp dedicated line (which includes voice), or dedicated iMessage line. Shared iMessage/WhatsApp lines cannot take calls. Inbound setup is a SIP destination URI (`sips:` for TLS), optional SIP username/password, media encryption `auto` or `srtp`. Calls emit `call.started`, optional `call.ringing`, `call.answered`, `call.connected`, terminal `call.ended`, and `call.dtmf.received`. Answered calls bill per minute rounded up; unanswered calls are free. Included minutes only Pro (300) and Business (1,200) US/Canada; overage $0.013/$0.012/$0.01 per minute; international rates apply.
- **Twilio inbound call forwarding (official cookbook):** caller -> Photon number -> Twilio SIP Domain -> destination phone or TwiML webhook. Steps: create Twilio credential list and SIP Domain (`*.sip.twilio.com`), configure Call control (TwiML Bin or webhook), set Photon Voice profile Inbound SIP address to the Twilio domain with TLS and matching credential-list username/password. For forwarding, the TwiML Bin uses `<Dial callerId="..."><Number>...</Number></Dial>` with a Twilio number or Twilio-verified caller ID. To route to PackieAI's browser operator instead, make the SIP Domain primary call control a webhook/Twilio Function that returns `<Dial><Client>operator</Client></Dial>` (existing voice-console pattern). Twilio-to-Photon outbound calls require enabling Photon outbound with **MD5 (legacy)**; inbound-only forwarding does not need that. No SIP Domain, credential list, voice profile or forwarding flag was changed here.
- **Current PackieAI voice state:** RC3.1 voice console is a synthetic prototype; `VOICE_CONSOLE_LIVE_ANSWER_ENABLED=false` and `VOICE_FORWARDING_ENABLED=false`. The `/telephony/operator-voice` webhook returns no `<Client>` dial unless both live modes/config are explicitly enabled. This audit did not alter it.

### 5.3 Dedicated WhatsApp Business integration

- **What it is:** Photon's `whatsapp_business` channel is a Meta WhatsApp Business Account connected through Photon. It is not personal WhatsApp and not a personal dedicated WhatsApp line.
- **Eligible number:** an eligible Photon SMS number; use "Use a Photon SMS number" in dashboard or the WhatsApp Business onboarding flow. Photon SMS numbers can only be registered for WhatsApp Business through Photon; they cannot be registered with another provider. Photon iMessage numbers are ineligible (reserved for personal WhatsApp). You can bring your own number where supported, but a Photon-provided SMS number is tied to Photon.
- **Registration/verification:** connect via Meta signup window; Photon displays SMS OTP when Meta requests it, or auto-handles adding numbers to an already-connected WABA. Display name reviewed by Meta; pending review does not block receive/text reply except Meta free `+1 555`/`+1 711` numbers may be limited until approval (error `131037`). Photon sets a 2FA PIN per registered number. One connected WhatsApp Business account per project (CLI docs).
- **Inbound:** user messages business number -> direct Space; supports text, attachments/stickers as file, voice, caption+media `group`. Docs explicitly tell you to test by messaging the business number from another phone. This is the verified unsolicited-inbound route.
- **Outbound:** text only, plain or Markdown, with optional `parentMessageId` quoting an eligible received/delivered Message. No outbound attachments, voice, templates, interactive/buttons, typing, read receipts, reactions, groups. Cannot start a conversation. Reply within Meta's 24-hour customer service window, reset by each user message (Meta also counts calls). Send outside window can fail after `202`; follow `message.delivered`/`message.failed`.
- **Billing:** available on every plan, including Free, including its own messages add no Photon usage charge; connected Photon SMS number still bills as a phone number (US local $2/month) and Meta verification SMS counts as SMS usage. Photon requires a card on file before connecting (unless Enterprise invoice). Meta bills messages separately in Meta Billing Hub by category and recipient country; without Meta payment method, service messages stop once free monthly allowance is used. Meta's rates and free-tier rules can change independently of Photon.
- **Disconnect:** Disconnect in Photon or delete project stops sending/receiving; number remains on the WABA at Meta. Only a Meta business portfolio admin can delete it in WhatsApp Manager. A number that sent paid messages in the last 30 days can be deleted after 30 days. Photon's 2FA PIN may need to be disabled in WhatsApp Manager before reusing with another provider.

### 5.4 Dedicated personal WhatsApp line (not WhatsApp Business)

- Business plan only, $250 per line per month, standard limit 50 dedicated WhatsApp lines per project (Enterprise for more). A dedicated line includes WhatsApp and voice. Photon can add WhatsApp to an existing dedicated iMessage line so both share one number.
- Can start a conversation (`POST /spaces` with platform `whatsapp` and two User IDs) and can receive group chats; group sends are text only. Shared lines cannot send first, cannot receive groups, and only assigned people reach the project.
- Direct-chat media limits: one file per Message with optional caption <=1,024 chars: JPEG/PNG image <=5 MiB, MP4/3GP video <=16 MiB, audio <=16 MiB (no caption), any other type document <=100 MiB, OGG Opus voice <=16 MiB. Typing supported in direct chats; read receipts by marking Space read (direct only). No edit/delete; no templates; stickers/reactions refused.
- **Unknown inbound:** shared lines receive assigned people only; dedicated lines can send first and receive groups. Direct inbound from unknown people is the likely behavior, but the docs do not state it in one explicit sentence. Verify with a controlled non-assigned test phone before production. Do not treat a shared line as a substitute.
- Dedicated line profile: modes `project` (agent profile), `custom` (own name/photo), `none` (number only). Limits: one profile change per hour, three per 24 hours; max name 25 chars; picture JPEG/PNG/WebP <=5 MiB, <=4,096 px per side. Group delivery receipts keep only the first receipt of each kind; no per-member status. Photon does not merge WhatsApp LID and phone-number Users (`sentBy.id` can differ for the same person).
- Personal WhatsApp filters OTPs and must not be used to receive third-party account verification codes.

### 5.5 Telegram

- Connect a Telegram bot you own through Photon (`Connect Telegram bot` starts a free managed bot connection; no per-message Photon charge).
- The bot **cannot start a chat**. Someone must message the bot first for a private Space; `POST /users` cannot create an observed Telegram User. It can receive messages from private chats, groups, supergroups and topics, but can send messages and show typing only in an existing private direct chat outside a topic. Seeing someone in a group does not open a private chat. Group participants seen may not be the full roster.
- Inbound private chat supports text, attachments, voice, albums (2-10 in a Space). Outbound in private chat supports plain/Markdown/XML (Telegram HTML tags as `xml`), files with caption, voice, albums 2-10 (keep audio and documents together), edits/captions, bot deletes within 48 hours; no stickers, polls, reactions, apps, location requests. No group outbound; inbound group/supergroup/topic messages are received with chat context.
- Typing: `content={type:"typing", active:true}`; Telegram cannot stop early (`active:false` accepted but no effect); it clears after ~5 seconds or when bot sends. Existing code's start/stop wrapper works but should re-send `true` for long tasks if desired.
- Incoming edits update the original Message and emit `message.updated` with the full snapshot (no second `message.received`).

### 5.6 Email

- Connect a custom domain (unused subdomain, not a working mailbox domain because MX records must be unique) by publishing six records: three DKIM CNAMEs, bounce MX, bounce SPF TXT, receiving MX. Each stage waits up to 72 hours for DNS. Domain belongs to one Project at a time.
- Or create a hosted Inbox: one hosted Inbox on Free, 10 on Pro, 25 on Business; uses only the chosen address. Custom domain allows any address at that exact domain; subdomains are not covered. Sending User is the From address; no custom From display name or headers in the send request.
- **Inbound unknown senders: yes.** Any mail to a connected custom-domain address or active hosted Inbox creates a Message; mail whose From is the receiving address is dropped. Photon **does not filter spam**; if provider gave a verdict, `metadata.isSpam` is present. Incoming email can be up to 40 MiB total, up to 50 attachments up to 25 MiB each; HTML body >64 KiB is not delivered as `message.received`.
- Inbound body parsing: HTML becomes a `text` part with `format:"markdown"` and original HTML in `metadata.email.originalHtml`; plain text becomes `format:"plain"`; subject is in `content.metadata.email.subject`; attachments are separate parts; multiple parts form `group`. New mail starts a new Space unless `In-Reply-To`/`References` link it to an eligible earlier email in the same Project/domain.
- Outbound: `email.to/cc/bcc/replyTo/subject`, 1-50 unique recipients; body plain or `xml` HTML (not `markdown` or `format:"html"`); up to 10 attachments, 10 MiB raw attachments and 10 MiB MIME-encoded total; content JSON up to 32 KiB; request 128 KiB; Idempotency-Key strongly recommended; idempotency retained at least 24 hours. Threading uses `In-Reply-To` and `References`; Photon quotes parent below reply (up to 8 KiB, may shorten).
- Events: `message.received`, `message.delivered`, `message.accepted` (partial delivery), `message.failed`, `email.complaint.received`, `platform.sending.paused`, `platform.sending.resumed`. Email does not emit `message.dispatched`.
- Limits/risk: new organizations default 50 recipients/minute and 500 recipients/24h until reputation review; send requests 10/s burst 50 per org; queue limit 10,000 recipients; sending rate 10/s burst 50; hard bounces/spam complaints can pause project/org sending indefinitely until Photon support review. Incoming mail continues during a pause. Included emails: none Free; 50,000 Pro; 200,000 Business; sent + received count; beyond allowance billed in 1,000 blocks ($0.90 Free/Pro, $0.80 Business per 1,000).

### 5.7 Native typing indicators

| Channel | Send typing? | Notes |
| --- | --- | --- |
| iMessage | Yes (shared/direct/group) | Start `active:true`, stop `active:false` |
| Personal WhatsApp | Yes (direct; dedicated group? capabilities table says group typing send yes on dedicated, but docs group refused-a-typing table says typing `422 OPERATION_UNAVAILABLE`; use direct only) | Start/stop; shared line needs same opt-in as text |
| WhatsApp Business | No | `Send: No` |
| Telegram | Yes (existing private direct only) | `active:false` does nothing; clears ~5s or on send |
| SMS/MMS | No | Not available |
| Email | No | Not available |
| Voice | n/a | No messaging typing |

Existing implementation: `PhotonClient.send_typing`, `_typing_supported`, `_send_typing_safe`, `_typing_indicator` are reusable. Default flag is **false**; default channels are `imessage,telegram`; to add personal WhatsApp, config must include `whatsapp` (and gates must ensure not `whatsapp_business`). No config change was made in this audit.

### 5.8 Media attachment support

| Channel | Inbound received | Outbound sent | Limits / caveats |
| --- | --- | --- | --- |
| iMessage | Attachments, voice, stickers, apps, multipart, group `group` content | Attachment up to 100 MB; voice AAC M4A up to 100 MB; sticker/app; multipart 2-10 attachments (no text in parts); no caption on file | Photo/video/audio/document handling exists; no caption field; group receive multipart can include text |
| Personal WhatsApp | Attachment (stickers as files), voice, `group` caption+media; shared gets assigned peer only | One file/message + optional caption; image JPEG/PNG <=5 MiB, video <=16 MiB, audio <=16 MiB, document <=100 MiB; voice OGG Opus <=16 MiB; caption <=1,024 | JPEG/PNG >5 MiB refused, not downgraded; markdown caption converted length must fit; no outgoing `group` content; groups text only; no edit/delete |
| WhatsApp Business | Attachment/sticker as file, voice, caption+media `group` | **None - text only** | Receiving does not allow sending files/voice back |
| Telegram | Private, groups, supergroups, topics; attachments, voice, albums; live photo may split | Files with captions, voice, albums 2-10; `sendAs` presentation; no stickers/polls | Edits captions on eligible single media/voice; group outbound not supported |
| SMS/MMS | Text and MMS attachments (direct/group) | MMS eligible files; voice converted to MMS attachment; multipart optional text + 1-10 media | Group MMS up to 8 outgoing recipients; carrier/MMS fees; no typing/read |
| Email | Attachments up to 50, <=25 MiB each, total <=40 MiB; HTML body >64 KiB not delivered as event | Up to 10 attachments, <=10 MiB raw and <=10 MiB MIME total; body JSON <=32 KiB | No voice/sticker/app; `group` supports max one plain + one xml + up to 10 files; spam not filtered |
| Voice | Call audio handled by SIP/voice provider; DTMF events | SIP call audio | Not a media attachment channel |

Current PackieAI media gap: inbound code records attachment IDs and labels but does not automatically download, validate MIME/size, scan or store bytes as evidence; `/api/attachments/{id}` provides on-demand cache with 25 MiB cap. Outbound native image uses upload + attachment send, but no capability/size check per channel. Extend rather than replace the existing upload/download helpers.

### 5.9 Unified webhook event format and authentication

- **Same envelope for every channel:** `id`, `type`, `apiVersion` (currently `2026-07-01`, preview), `source` (e.g. `imessage.photon`, `sms.photon`, `email.photon`, `telegram.photon`; source strings can gain values), optional `request`, `timestamp`; `data` with `projectId`, optional `organizationId`, and `object` / `read` / `error` / `target` depending on event. `chat` message object has `platform` (`sms`, `email`, `whatsapp`, `whatsapp_business`, `imessage`, `telegram`), `id` (`pho_msg_...`), `status`, `content`, `sentBy`, `receivedBy`, `space`, timestamps, metadata, optional parent/deleted/failure/acceptance. Route primarily on `data.object.platform` and `event.type`; tolerate new `source` and `platform` values per official receiver rules.
- **Event families:** `message.received`, `message.dispatched`, `message.accepted`, `message.delivered`, `message.failed`, `message.updated`, `message.deleted`, `message.notified`; `space.created`, `space.updated`, `space.reads.updated`; async failure events (`message.update.failed`, `message.delete.failed`, `message.notify.failed`, `space.*.failed`); `email.complaint.received`; `platform.sending.paused/resumed`; `call.started`, `call.ringing`, `call.answered`, `call.connected`, `call.ended`, `call.dtmf.received`; test event `webhook.ping` (mentions `webhooks.photon`, not in event catalog). The 2026-07-01 event contract is marked **preview**; API versions can change event types/payloads and add fields/union values. Existing code pins `2026-07-01`; monitor version lifecycle and migrate deliberately.
- **Receiver rules:** ignore unknown fields; ACK/2xx and ignore unknown event types; handle new union values; events of different types can arrive out of order; for resources needing current state, re-fetch; don't assume ordering across types.
- **Authentication:** Standard Webhooks. `webhook-id` = event id (unchanged on retries); `webhook-timestamp` updated each retry; `webhook-signature` one or more space-separated `v1,<base64>` HMAC-SHA256 over `webhook-id.webhook-timestamp.rawBody`, using Base64-decoded `whsec_...` secret. Verify raw request body before JSON parsing. Timestamp outside 5 minutes rejected. Current implementation matches.
- **Delivery semantics:** 2xx success; 404/408/429/5xx retry; connection failure/timeout retry; 410 disables destination; other 4xx and 3xx stop without retry. Default retry window 4 days / 20 failed attempts; destination disables at exhaustion; normal timeout 20s; synchronous events 2s. Save verified event + queued work atomically before 2xx; duplicate `webhook-id` return 2xx; return 503 if cannot store. Webhook ACK is not a chat reply; replies use Messages API.
- **Current reuse:** existing Standard Webhooks verifier, raw-body handling, durable `WebhookEvent` and 200 ACK are reusable. Add event-type dispatcher, queue all handled event types (not only `message.*`), track per-type processed state for `message.received`, statuses/receipts, and future call/email events, and treat unknown events as accepted no-ops. Do not change the existing production webhook URL or secret.

### 5.10 Provider-specific identity identifiers

| Channel | Sender / contact | Project line | Conversation | Notes |
| --- | --- | --- | --- | --- |
| Common Photon | `sentBy.id` (`pho_usr_...`), `kind: "human"`, optional `handle`, `details`, `metadata.displayName` | `receivedBy.id` (`pho_usr_...`), `kind: "agent"` or `bot`, `handle` = line's phone/address | `space.id` (`pho_spc_...`), `kind: direct/group`, `participantIds` | `sentBy.id` is the stable generated User ID to key on. `handle` formats differ by channel. Message `id` is `pho_msg_...`; event id `pho_evt_...`; attachment `pho_att_...`. |
| iMessage | Phone or email handle; dedicated users may have richer metadata; device fingerprint in `metadata.sender`/`device` on received | Line phone number/email; `details.type` may say shared/dedicated | Direct or group; group participant list | Shared routes by line + assigned sender handle; only assigned peer reaches project |
| SMS | E.164 phone handle | Photon line E.164 | Direct/group | No read/typing; group roster seen may be partial? outbound limit separate |
| Personal WhatsApp | `sentBy.id`; `handle` is phone E.164 if known, otherwise opaque LID such as `112233445566778@lid`; push name in `metadata.displayName` | Dedicated line phone; shared line requires known assigned phone | Direct or dedicated group Space | **Do not key by `handle` alone**; Photon does not merge LID and phone Users; a person can have two `sentBy.id` values. Shared replies need assigned person's known phone. |
| WhatsApp Business | Phone handle E.164; User `kind`/ownership refreshes from Photon number records, does not fetch WhatsApp profile | Connected business sender user/resource; phone number ID in platform resource | Direct Space only | No typing/read; no templates or first send |
| Telegram | Numeric/opaque Telegram User ID represented as `sentBy.id`; handle/details vary; `sentBy.id` identifies sender | Bot User `receivedBy.id` | Private chat direct; group/supergroup/topic received, but bot send only existing private direct outside topics | Cannot create a User; group members may be partial/incomplete; edits reuse same Message id |
| Email | Email User: address as `handle`; preserve local-part case; display name in `metadata.displayName`; `kind` always `human` (does not identify auto-senders) | Sending Email User's handle = From address; domain determines ownership | Thread Space; new mail creates new Space; replies join via In-Reply-To/References | No custom From/headers; 1-51 initial participants; 1-50 delivery recipients |
| Voice calls | Caller/callee User snapshots in `call.*` objects (`pho_usr_...`) | Voice profile/line/resource IDs | `space`, call `id` (`call_...`? docs show stable public Call ID) | `call.dtmf.received` records last key press; use call event IDs for dedupe |

**Existing code concern:** `agent.py` uses `peer_handle = sentBy.handle` and creates/links contacts by normalized handle and platform. For WhatsApp, a LID-only sender can become a different contact from the same person when their phone becomes visible. Recommended identity model from the earlier channel architecture report applies: `ChannelIdentity(project, provider, account, external_user_id=sentBy.id)` with optional phone/email/username/display name aliases, plus careful within-project linking. Do not auto-merge across projects.

### 5.11 Pricing and free-tier limitations (official docs, 2026-12-27)

All prices USD. Plan and usage limits are per project unless stated; taxes/fees may apply. Verify current rates before budgeting.

| Plan | Base/minimum | Shared iMessage / WhatsApp | Dedicated lines | Email domains / Hosted Inboxes | Included SMS parts (US/CA) | Included voice min (US/CA) | Included emails |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Free | $0 base | 25 iMessage + 25 WhatsApp shared assignments | None | 1 domain / 1 Inbox | None | None | None |
| Pro | $25/month | 100 iMessage + 100 WhatsApp shared assignments | None | 10 domains / 10 Inboxes | 500 | 300 | 50,000 |
| Business | $250 monthly minimum | Dedicated lines instead of shared | $250/line/month each for iMessage and WhatsApp; standard 50 lines each/project | Unlimited / 25 Inboxes | 2,000 | 1,200 | 200,000 |
| Enterprise | Custom | Contract | More than 50 lines each, SLA/MSA | Contract | Contract | Contract | Contract |

Usage and resource rates:

| Item | Free | Pro | Business | Notes |
| --- | --- | --- | --- | --- |
| SMS per part, US/Canada | $0.01 | $0.008 | $0.007 | Inbound and outbound same; SMS/MMS carrier fees at cost; per part |
| MMS per message, US/Canada | $0.02 | $0.02 | $0.018 | Outbound per recipient; inbound per message |
| Voice per answered minute, US/Canada | $0.013 | $0.012 | $0.01 | Rounded up; unanswered free; inbound/outbound same |
| International voice | $0.065/min (AU, BR, FR, DE, IN, ID, JP, MX, KR, UK) or $0.34/min (AR, IT, LV, RU, SA, ZA, TR) | Same | Same | Separate from US/CA allowance |
| Email per 1,000 emails | $0.90 | $0.90 | $0.80 | Sent + received share allowance; billed in rounded 1,000 blocks |
| iMessage / personal WhatsApp / Telegram sends | No per-message Photon usage fee | Same | Same | Resource/line/plan charges still apply |
| WhatsApp Business messages | No Photon usage charge | Same | Same | Meta bills per message/category/market in Meta Billing Hub; Meta pricing and free allowances change independently |
| Local US phone number | $2/number/month | Same | Same | All plans; paid in advance without proration |
| 10DLC campaign | $15/campaign/month + $20/submission | Same | Same | Organization service; campaign activation; resubmissions included in $20 |
| Dedicated iMessage line | Not available | Not available | $250/line/month | Business only; 50 standard/project; $100 release fee if Apple-restricted + ToS violation |
| Dedicated WhatsApp line | Not available | Not available | $250/line/month | Business only; includes voice; 50 standard/project |
| SSO | $220/organization/month | Same | Same | Organization service |

Billing notes: Free has no monthly base fee but paid usage/resources still incur charges and require a payment method before purchase/paid features. Pro $25 paid in advance; Business $250 minimum with usage/resources counting toward it. Paid usage invoices at $20 threshold on Free/Pro or $100 on Business during the period; final remainder at period end. Releasing a dedicated line/SSO returns unused days as credit; releasing a number or ending a 10DLC campaign does not; registration fee non-refundable. Photon SMS numbers used for WhatsApp Business still bill as phone-number resources; Meta charges separately. Email backlogs/limits and reputation pauses are operational constraints, not just price.

## 6. Reuse Assessment for the Existing Photon Webhook and Provider Adapter

| Capability / component | Existing asset | Reuse decision |
| --- | --- | --- |
| Photon API client/auth | `PhotonClient` raw `httpx` with bearer key, project path, `Photon-Version`, idempotency keys | **Reuse directly** for all Photon channels; extend methods for channel capabilities/limits and optional attachment caption metadata |
| Webhook auth | Standard Webhooks verifier, raw body, production fail-closed, duplicate `WebhookEvent` | **Reuse directly**; optionally align with official timestamp/secret rules already met |
| Webhook entry/enqueue | `/webhooks/photon`, depth checks, background tasks | **Extend**: accept/queue all relevant event types per destination subscription; keep `message.received` work path; add status/read/call/email handlers; keep unknown types ACK/ignore |
| Unified event parsing | `handle_photon_event` for direct `message.received` only | **Extend into channel-aware parser/normalizer**: `content` variants, groups, captions, media metadata, edits/deletes, delivery status, calls, Email metadata, `sentBy.id`, `receivedBy.id`, `space.kind`, platform enum |
| Project-scoped contacts/memory/cases/evidence/classification | `Contact`, `ContactMemory`, `MemoryFact`, `Conversation`, `ConversationMessage`, `Case`, `EvidenceItem`, `SecurityEvent` | **Reuse shared pipeline**. Add identity alias/reconciliation and channel/account metadata; do not duplicate memory/case/evidence logic for each provider |
| Media upload/download/send | Multipart upload, `/content` download, on-demand cache, native image send with link fallback | **Reuse helpers; add automated inbound media ingest/quarantine/hash, channel MIME/size guards, safe previews; keep existing attachment path** |
| Typing indicators | `send_typing`, gated wrapper, timeout, stop-in-finally | **Reuse method/wrapper**; enable per approved channel; add `whatsapp` only for personal direct; Telegram may need periodic refresh; never for WhatsApp Business/SMS/Email |
| Delivery receipts/read positions | Not processed; raw events stored only | **New shared delivery/read handler/table** keyed to provider message IDs; `message.delivered/failed/accepted`; `space.reads.updated`; out-of-order protection |
| Identity identifiers | `peer_user_id` stored but contact keyed by handle | **Extend**: key channel identity on `sentBy.id`, store handle aliases, LID/phone alias strategy, display names; preserve display masking |
| WhatsApp Business | No dedicated handling; current agent rejects non-direct and brand-new channel isn't configured | **New Photon channel config + parser** for `whatsapp_business`; text-only outbound with 24h guard; no auto persona; operator inbox/assist |
| Personal WhatsApp shared | Generic `whatsapp` notes in `.env.example`/UI channel filter; agent direct logic would parse if received | **Do not rely on it for unknown inbound**; if used, only assigned/opted-in people; identity LID gap; media/caption limits; no first send |
| Dedicated personal WhatsApp | None | **New adapter config/branch** after Business plan and controlled unknown-inbound test; groups text-only; line profile/voice; costly |
| Telegram | None; agent would skip non-direct but direct human message parse labels only | **New Photon-supported platform adapter/provider branch**: free bot, direct private send/typing, rich files/captions, edits/deletes, groups receive only; no new provider credentials beyond Photon project |
| Email | Explicitly skipped (`platform == "email"` returns None) | **New channel branch**: domain/hosted inbox config, inbound unknown senders, Email metadata/threading, attachments, sending limits/pauses, operator-only; no auto persona |
| SMS/MMS | Generic SMS labels; limited media metadata; Twilio SMS sender exists for notifications but no inbound Twilio SMS | **Extend existing Photon SMS path** with number/10DLC/consent, MMS ingest, group rules; separate Twilio direct SMS would need a Twilio adapter |
| Voice/Twilio forwarding | Separate Twilio voice/voice-console code; Photon only message webhooks | **Separate adapter/event handler** for `call.*`; follow Photon-Twilio SIP cookbook only after approval; do not reuse messaging webhook for SIP |
| Non-Photon providers (Meta Cloud API, Twilio WhatsApp) | Only Twilio voice/SMS outbound notifications and Twilio signature helper | **Not reusable from Photon client**; implement separate provider adapters behind the unified interface from `docs/CHANNEL-ARCHITECTURE-WHATSAPP.md`. Shared ingress/dedupe/policy/memory/inbox core is reusable. |

Reusable summary: **reuse the Photon project, credentials pattern, webhook endpoint/verifier, raw event store, message/attachment API helpers, typing helper and the entire PackieAI contact/memory/case/evidence/audit pipeline. Build new parsing, identity aliases, status/call/email handlers, capability policy and UI controls around it.** The existing Photon client is not a generic adapter yet.

## 7. Phased Implementation Roadmap

Each phase requires explicit owner approval; none is started by this audit. Keep all new channels feature-flagged off, preserve existing Photon route/secret and RC3.1 behaviour, and use synthetic signed fixtures for development.

### Phase 0 - Audit and owner decision (complete via this report)
- Review official setup guide/docs and current source; no live changes.
- Owner confirms project state via `photon project view --project <id> --json` after their own approved sign-in, and confirms which channels/numbers already exist.
- Exit criteria: this report accepted; scope/channel priority chosen; no production changes.

### Phase 1 - Photon adapter hardening and iMessage parity (small, low risk)
- Add a channel-aware normalizer around the existing `message.received` path while preserving the current iMessage reply behaviour.
- Extend content parsing for rich iMessage/Photon types (captions, file metadata, voice, reactions/polls/edits where product wants), `message.delivered`/`failed` status capture, and unknown-event ACK handling.
- Introduce `ChannelIdentity` aliases keyed by `sentBy.id` (handle as alias) and account-aware event/message dedupe. Keep single-project Photon behaviour backward compatible.
- Fix stale typing config comment/default only after approval; test iMessage typing, then allow personal WhatsApp if used.
- Add explicit capability table and pre-send validation for media limits; keep automatic persona replies on legacy iMessage only.
- Exit criteria: existing Photon/iMessage tests pass; new fixtures cover enriched payloads, duplicates, statuses, LID identity and unknown fields; no existing conversations migrated or lost.

### Phase 2 - WhatsApp Business inbound assist (priority; explicit approval needed)
- Prerequisites: billing/card, eligible Photon SMS number (not the iMessage number; $2/mo), Meta business account/display name, legal/terms review for inbound assist. All registration/connection steps are human-approved and done in Photon/Meta setup, never automated by this code change.
- Add `whatsapp_business` channel config/parser: inbound text/media/voice, 24h window tracking, text-only reply guard, no templates/first-send/typing/outbound media.
- Route new threads to `assist`: classification, evidence preservation (download/quarantine/scan media), private analysis, operator takeover; no persona auto-replies or tracked links.
- Add unified inbox labels/filters and CSW countdown. Do not add proactive outreach.
- Test with a controlled phone messaging the business number from a non-assigned contact; verify inbound, evidence, operator reply inside window, blocked reply outside window, duplicates/invalid signatures.
- Exit criteria: controlled real inbound works, cost/billing confirmed, no unsolicited outbound, legal sign-off, rollback is disabling the account/feature flag.

### Phase 3 - Telegram and Email (low-cost breadth after Phase 2)
- **Telegram:** connect a bot with explicit owner approval (free managed bot); parse private/group inbound, media/captions, edits; allow text/files/typing only in existing private direct chats; operator-assist default; test unknown user message and group receive-only behaviour.
- **Email:** connect an unused subdomain or hosted Inbox with approved DNS; handle unknown inbound senders, Email metadata, HTML fallback, attachments, thread linking, delivery/pause/complaint events; enforce recipient/attachment/body limits and never auto-reply by default because of reputation pauses and spam exposure.
- Exit criteria: each channel has signed synthetic fixtures, a controlled live test, project isolation, attachment quarantine and operator controls; Email sending limits/pauses documented for operators.

### Phase 4 - SMS/MMS and dedicated personal WhatsApp (cost and registration gates)
- **SMS/MMS:** confirm US 10DLC campaign ($20 submission + $15/month), number cost ($2/month), A2P/consent policy; extend SMS parsing for MMS media/captions and group rules; no typing/read; operator-assist and STOP/opt-out handling; no automated scam-baiting outreach.
- **Dedicated personal WhatsApp only if Business plan justifies $250/line/month:** provision only after written approval; run controlled non-assigned inbound test to confirm unknown direct messages; handle LID/phone alias split, groups text-only, line profile limits, media limits and group receipt limitations; do not use shared lines for this purpose.
- Exit criteria: cost approved, registration complete, unknown inbound verified for dedicated line, media/identity tests pass, no auto-persona.

### Phase 5 - Voice forwarding to Twilio (separate gated integration)
- Follow official Photon-Twilio cookbook in staging: Twilio SIP Domain + credential list, Photon Voice profile inbound `sips:` + TLS, primary call control webhook/Function returning existing voice-console `<Dial><Client>`. Do not create SIP credentials or enable voice in this audit.
- Keep `VOICE_CONSOLE_LIVE_ANSWER_ENABLED=false` and `VOICE_FORWARDING_ENABLED=false` until isolated staging calls, real caller audio, consent notice and legal review pass; then enable one flag at a time behind rollback.
- Exit criteria: staged inbound call reaches browser operator, call events/audit/memory work, existing messaging untouched, no autonomous voice impersonation.

### Cross-phase controls (start in Phase 1, enforce every phase)
- Project-scoped contacts/memory/cases/evidence/audit, retention/deletion, and safe media quarantine.
- Webhook signature verification fail-closed, replay/dedupe, rate limits, no secret logging.
- Human takeover/assist default for new channels; no unsolicited outreach; no templates; legal/provider review before any WhatsApp-like channel.
- Observability for webhook failures, delivery failures, CSW blocks, quota/billing limits and destination disablement.

## 8. Limitations and Open Questions

- **No live project check:** the provided project ID, existing numbers, assignments, webhook destination, event subscriptions, billing plan and permissions were not read. The owner should verify them in the dashboard/CLI under their own sign-in.
- **Docs are Beta and can change:** API date `2026-07-01` is marked `preview`; later webhook docs mention `2026-09-01`. Existing code pins `2026-07-01`; monitor retirement/migration and test before changing version.
- **Source strings not exhaustively enumerated:** docs examples show channel-qualified `.photon` sources (e.g. `sms.photon`, `imessage.photon`, `email.photon`, `telegram.photon`) and message platform enum includes `whatsapp` and `whatsapp_business`. Use `data.object.platform` and tolerate new source/platform values.
- **Personal dedicated WhatsApp unknown inbound:** strong contrast in docs but no explicit sentence for direct unknown senders; controlled live test is required. Shared-line unknown inbound is explicitly **no**.
- **WhatsApp Business availability to unsolicited senders is verified**, but business-account onboarding, display review, Meta billing and terms still apply. PackieAI must not use WhatsApp Business for proactive outreach/templates or legacy honeypot behaviour.
- **Legacy honeypot vs new channels:** existing automatic persona replies/photo links are outside this audit's scope; provider terms and the earlier channel architecture report warn against enabling those on WhatsApp. Get legal/product sign-off before expanding automation.
- **No tests were run for this report.** It contains no runtime change; existing test status is unchanged from previous work (last full suite 284 passed, 2 skipped at commit `5da01fa`).

## 9. Official Documentation References (fetched 2026-12-27)

Setup and core:
- Agent setup instructions: https://photon.codes/setup.md
- Beta docs index: https://photon.codes/docs/beta/llms.txt
- Project setup: https://photon.codes/docs/beta/get-started/project.md
- Receive messages: https://photon.codes/docs/beta/get-started/receive-messages.md
- Messaging overview: https://photon.codes/docs/beta/messaging/index.md
- Webhook: https://photon.codes/docs/beta/message-delivery/webhook.md
- Event types: https://photon.codes/docs/beta/message-delivery/event-types.md
- Core Messages/IDs: https://photon.codes/docs/beta/core-concepts/messages

iMessage:
- iMessage guide: https://photon.codes/docs/beta/messaging/imessage
- iMessage capabilities: https://photon.codes/docs/beta/messaging/imessage/capabilities.md
- iMessage lines and assignments: https://photon.codes/docs/beta/messaging/imessage/lines
- iMessage get started: https://photon.codes/docs/beta/get-started/imessage
- iMessage typing and reads: https://photon.codes/docs/beta/messaging/imessage/typing-and-reads

SMS:
- SMS guide: https://photon.codes/docs/beta/messaging/sms.md
- SMS/MMS capabilities: https://photon.codes/docs/beta/messaging/sms/capabilities.md
- SMS best practices: https://photon.codes/docs/beta/messaging/sms/best-practices

WhatsApp:
- Personal WhatsApp: https://photon.codes/docs/beta/messaging/whatsapp.md
- Personal WhatsApp capabilities: https://photon.codes/docs/beta/messaging/whatsapp/capabilities.md
- WhatsApp Business: https://photon.codes/docs/beta/messaging/whatsapp-business.md
- WhatsApp Business capabilities: https://photon.codes/docs/beta/messaging/whatsapp-business/capabilities.md
- WhatsApp Business account API: https://photon.codes/docs/beta/api-reference/whatsapp-business/get-whatsapp-business-account.md
- Platform resources (dedicated WhatsApp lines, profiles, voice profiles, WhatsApp Business onboarding): https://photon.codes/docs/beta/cli/projects/platform.md

Telegram:
- Telegram guide: https://photon.codes/docs/beta/messaging/telegram.md
- Telegram capabilities: https://photon.codes/docs/beta/messaging/telegram/capabilities.md

Email:
- Email guide: https://photon.codes/docs/beta/messaging/email.md
- Email capabilities: https://photon.codes/docs/beta/messaging/email/capabilities.md

Voice and Twilio:
- Build a voice agent: https://photon.codes/docs/beta/get-started/voice.md
- Photon with Twilio cookbook: https://photon.codes/docs/beta/cookbooks/voice/twilio.md
- Voice profile/CLI reference: https://photon.codes/docs/beta/cli/projects/platform.md

Media/API:
- Upload attachment: https://photon.codes/docs/beta/api-reference/attachments/upload-attachment.md
- Download attachment: https://photon.codes/docs/beta/api-reference/attachments/download-attachment
- Message send reference: https://photon.codes/docs/beta/api-reference/messages/send-a-message
- Attachment download SDK: https://photon.codes/docs/beta/api-client/sdk/projects/download-attachment

Pricing and plans:
- Plans: https://photon.codes/docs/beta/plans-and-billing/plans.md
- Billing: https://photon.codes/docs/beta/plans-and-billing/billing.md

Related internal architecture document (from previous task): `docs/CHANNEL-ARCHITECTURE-WHATSAPP.md`.
