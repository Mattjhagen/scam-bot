# PackieAI Multichannel Architecture and WhatsApp Feasibility

Status: **Architecture and feasibility design only**. No runtime code, accounts, phone numbers, webhooks, Cloudflare rules or production credentials were created or changed. RC3.1 remains on the current baseline.

Date: 2026-12-27

## 1. Recommendation

1. **Use an inbound-first, official-provider design.** Keep unsolicited incoming message analysis, evidence preservation and authorized human operator replies. Do not initiate unsolicited outreach. Do not automate personal WhatsApp accounts.
2. **Separate WhatsApp "assist" mode from the legacy honeypot mode.** Existing persona replies, fake identities, proactive bait and tracked-link tricks must not be switched on for WhatsApp. Those patterns conflict with WhatsApp and provider terms and are not needed for inbound analysis. On WhatsApp, PackieAI should classify and preserve inbound messages, show evidence and draft advice to a human operator, and send only when an authorized operator explicitly clicks Send.
3. **Build one provider-neutral adapter layer before adding providers.** The same internal message, media, receipt, identity, rate-limit, dedupe, operator-takeover and audit contracts must serve Photon, Meta Cloud API and Twilio. The existing Photon route stays online during migration behind its current behavior.
4. **Preferred production WhatsApp adapter: Meta WhatsApp Business Cloud API (direct), subject to a written compliance/use-case sign-off.** It gives direct access to inbound messages, media download, delivery/read receipts, typing indicators and official pricing without a second per-message platform fee. It needs more setup work than Twilio or Photon.
5. **Twilio WhatsApp is the managed fallback.** Choose it if PackieAI wants one vendor, existing Twilio billing/support, or Twilio confirms the use case. It adds a USD 0.005 per-message Twilio fee on both inbound and outbound messages, on top of Meta fees, and its acceptable-use rules explicitly restrict simulated scams/phishing and do not clearly list anti-scam analysis as an approved use case.
6. **Photon WhatsApp Business is a narrow text pilot option, not the target production adapter.** It is an official Meta Business Technology Provider route and its WhatsApp Business channel adds no Photon usage charge (Meta bills PackieAI directly), but it can receive media/voice while sending text replies only, has no templates and no typing indicator, and replies must stay inside Meta's 24-hour window. Do not use Photon's personal-WhatsApp shared lines for a stranger-message honeypot: those lines are opt-in/linked and designed for known assigned contacts, not open inbound traffic.
7. **Block all proactive business-initiated WhatsApp messaging in v1.** No template campaigns, no marketing, no "start conversation" UI. A user messaging the business first opens a 24-hour customer service window; it is not opt-in for later proactive messages. Template sending can be added only after a separate legal, opt-in and provider-approval gate.

Recommended delivery order: **adapter core + Meta Cloud API inbound test -> inbound assist + unified inbox -> authorized operator replies/receipts/media -> optional Twilio or Photon adapter -> hardening and retention automation**. Milestones are in section 10.

## 2. Provider Comparison

Research date: 2026-12-27. Prices and policies change; re-check official rate cards, terms and console requirements before budgeting or registration.

| Topic | Photon WhatsApp | Meta WhatsApp Business Cloud API (direct) | Twilio WhatsApp |
|---|---|---|---|
| Official route | Meta Business Technology Provider for WhatsApp Business; separate personal/shared-line WhatsApp product | Meta's first-party Cloud API on a WhatsApp Business Account and business phone number | Meta Cloud API through Twilio's WhatsApp sender onboarding |
| Account registration | Connect a Photon SMS number in the dashboard and complete Meta signup; verify OTP; Photon can auto-verify extra numbers; display name reviewed by Meta; 2FA PIN set | Meta Business portfolio, developer app/use case, WhatsApp Business Account/Messaging account, add and verify phone number, then register it through an API call; display name; business verification is a scaling path | First sender through Console WhatsApp Self Sign-up (Continue with Facebook, link WABA, Meta business verification); verify number ownership with Meta OTP; display name; extra senders through Senders API |
| Phone-number rules | Photon SMS numbers can only connect to WhatsApp Business through Photon; iMessage numbers excluded. Personal channel uses assigned/linked handles | Number must be owned, have country/area code, receive SMS or voice calls, not be active on WhatsApp; eligible numbers with scaled capabilities | Twilio or non-Twilio number; must not already be registered with WhatsApp; must meet WhatsApp compatibility rules |
| Can PackieAI receive unsolicited inbound messages? | WhatsApp Business: yes, a connected number can receive messages from users (test by messaging it from another phone). Personal channel: only assigned/opted-in people; not an open stranger inbox | Yes; any WhatsApp user can message the business number in production and open the 24-hour service window | Yes for a production sender; **sandbox only** messages users who joined the sandbox, with strict trial limits |
| Inbound testing before production | WhatsApp Business connection with a test conversation from another phone; personal assignment requires the person to message first | Meta test phone number is auto-generated for development; production sends/receives need registered number | WhatsApp Sandbox (`+14155238886`, users must join); sandbox is not for production and has no custom templates |
| Free-form replies | Text replies only, inside the 24-hour customer service window. Cannot start a conversation or send templates | Inside the 24-hour window opened/reset by a user message or call. Outside it only approved templates | Inside the 24-hour window opened by the last inbound message. Outside it only approved Content Templates |
| Sending media | WhatsApp Business: **cannot send attachments or voice notes**; receives images/files/voice. Personal channel supports media but is not suitable for open stranger intake | Images, video, audio, documents and stickers supported within the window and within type/size limits | Media supported within the window; documents have no filename/caption support |
| Templates / proactive outreach | Not available on Photon's WhatsApp Business channel | Available to businesses, but only with opt-in and approved templates; PackieAI v1 blocks this | Content Templates available after sender/template approval; PackieAI v1 blocks this |
| Delivery receipts | `message.delivered` and `message.failed`; personal channel also supports read receipts | Status webhooks: sent, delivered, read, failed (read can arrive without a separate delivered event) | `StatusCallback`: queued, failed, sent, delivered, read |
| Typing indicators | WhatsApp Business: no. Personal channel: yes | Yes (supported; clears on reply or after about 25 seconds) | Yes, Public Beta (reference inbound message ID; auto-marks read; clears after delivery/about 25 seconds) |
| Contact identifiers | `sentBy.id` is the stable key; `handle` is E.164 when known or an opaque WhatsApp/LID handle; do not use `handle` as the key. WhatsApp Business is phone-handle based | Business-scoped user IDs (BSUID: `user_id`, `from_user_id`, `username`) are now included; `wa_id`/phone can be omitted for username-only users. Key on BSUID plus business account, keep phone as alias | Inbound webhooks expose the WhatsApp number and profile name (`From`/`WaId`-style fields). BSUID/username pass-through is not confirmed in the sources checked |
| Webhook authentication | Standard Webhooks: `webhook-id`, `webhook-timestamp`, `webhook-signature` (`v1,<base64>` HMAC-SHA256 over `id.timestamp.rawBody`); 5-minute replay window; dedupe by `webhook-id`. Legacy `X-Spectrum-Signature` exists | GET verify handshake (`hub.mode`, `hub.verify_token`, `hub.challenge`); POST `X-Hub-Signature-256: sha256=<hex>` HMAC-SHA256 over the raw payload using the app secret | `X-Twilio-Signature`: form-encoded POST plus URL, validated with Account Auth Token (legacy HMAC-SHA1) or a dedicated shared key (HMAC-SHA256/SHA1, recommended). No subscription handshake |
| Costs | WhatsApp Business messages add no Photon usage charge; Meta bills directly in Meta Billing Hub and a card is required before connecting. Photon personal/plan pricing is separate (Free 25 shared assignments; Pro USD 25/month for 100 shared; Business USD 250 monthly minimum with dedicated WhatsApp lines at USD 250/line/month, per indexed docs) | Per delivered outbound message by category and market; user-to-business inbound messages free. Per-message pricing since July 1, 2025. From October 1, 2026, service messages are charged after 1,000 free service messages per month per business phone number; templates have category/market rates. Verify current rate card | USD 0.005 per WhatsApp message inbound or outbound, plus Meta per-message fees passed through (utility/authentication start at about USD 0.0034; prices shown current as of September 2026). Example: 1,000 inbound + 1,000 service replies = USD 10 Twilio fees, plus any chargeable Meta service fees after the free allowance |
| Messaging limits | WhatsApp Business governed by Meta limits; Photon plan limits shared/dedicated lines | Portfolio-level: new business portfolio 250 unique users/24h outside the service window, 2,000 after a scaling path (for example business verification), then 10,000 / 100,000 / unlimited by automatic scaling. Throughput starts at 80 messages/s per number and can scale | Meta portfolio limits apply; display-name rejection can cap a sender at 250 business-initiated messages/24h |
| Human takeover | No native PackieAI integration; Photon Inbox exists as a separate hosted inbox | Meta Conversation Routing and handover webhooks exist (`control_passed` / `control_taken`); PackieAI can also own assignment in its own inbox | No native agent inbox in this integration; Flex Conversations/Studio handoff are separate products. PackieAI should own takeover in its dashboard |
| Fit for PackieAI | Good low-cost text-only pilot if already on Photon; not for full media replies, typing or templates | **Best target adapter**: complete inbound/media/receipt/typing support, direct billing, clear signature scheme, BSUID-aware design | Good managed alternative with existing Twilio security helpers; higher per-message cost and explicit AUP risk to clear first |

Cost illustration is not a quote. Meta's service-message charge varies by recipient market; use the current Meta USD rate card and verify whether a campaign, utility, authentication or service category applies.

## 3. Terms, Acceptable Use and Feasibility Risks

This is the largest feasibility issue, not the code.

- **Meta / WhatsApp Business:** only contact people with their phone number/username **and opt-in** for later messages; a user messaging first does not count as opt-in for future proactive messages. Deceiving, misleading, spamming or surprising users is prohibited. Policy violation categories include `SCAM` and `MISLEADING`, with escalating blocks and offboarding. WhatsApp Business Terms §4.1 also restricts using WhatsApp Business Platform Data to track, build or augment profiles on individual WhatsApp users beyond message threads, and restricts redistribution. This directly limits cross-case profiling, enrichment and some tracked-link baiting. Confirm with counsel how PackieAI's evidence and case records fit this restriction. Source: https://whatsappbusiness.com/policy , https://developers.facebook.com/documentation/business-messaging/whatsapp/getting-opt-in , https://developers.facebook.com/documentation/business-messaging/whatsapp/policy-enforcement-violations , https://www.facebook.com/legal/Meta-Terms-for-WhatsApp-Business-Platform
- **Twilio:** Messaging Policy (updated April 13, 2026) covers WhatsApp Business Platform and prohibits messages used for security testing, including simulated phishing and other social-engineering-like activities, plus unsolicited bulk messaging. Twilio's allowed-use-case guidance for WhatsApp lists notifications, customer care, 2FA and marketing; anti-scam investigation/scam-baiting is not clearly listed. Get written confirmation of the inbound-assist use case before enabling Twilio WhatsApp. Source: https://www.twilio.com/en-us/legal/messaging-policy , https://help.twilio.com/articles/360039737793-What-use-cases-and-businesses-are-allowed-to-use-WhatsApp-on-Twilio-
- **Photon:** Terms prohibit spam, unsolicited messaging, illegal/fraudulent/deceptive content, impersonation, fake or deceptive digital interactions, and evading safeguards. OTP filtering and third-party account verification restrictions apply to personal WhatsApp lines. Source: https://photon.codes/terms-of-services , https://photon.codes/docs/beta/messaging/whatsapp.md
- **Platform-safety limits for PackieAI:** none of the three vendors names "honeypot" or "scam-baiting" verbatim in the sources checked. Twilio's simulated-scam/social-engineering clause is the clearest blocker for proactive baiting; Meta's profile-building restriction and `SCAM`/`MISLEADING` categories constrain storing and reusing harvested data; Photon's deception/impersonation clauses constrain persona baiting. The defensible design is **inbound analysis plus factual, clearly disclosed operator assistance** inside the 24-hour window, with no proactive outreach, no fake identity and no unsupported personal-account automation. Legal and provider sign-off is a release gate.
- **Privacy and deletion:** provider terms do not replace privacy law. Use data minimization, purpose limitation, access control, retention limits and a documented deletion process. Store only what the investigation needs. Separate provider raw webhook retention from evidence records that may need preservation for reporting or legal hold.
- **Security:** verify every webhook with the raw body and constant-time compare; reject unsigned production requests; cap payload size/depth; dedupe provider retries; never log secrets, tokens, full phone numbers or media URLs in routine logs; download attacker media only to isolated storage with malware scanning; never execute or inline-render active content.

## 4. Current PackieAI Baseline and Gaps

Existing state relevant to the design:

- `src/messaging/photon.py` already implements Photon Standard Webhooks verification and text/typing/attachment send helpers. `src/api/messaging_routes.py` verifies signatures, stores `WebhookEvent` rows and queues `process_webhook_event_async`.
- `src/messaging/agent.py` parses Photon content, stores `Conversation`/`ConversationMessage`, uses `ProcessedMessage` for durable message dedupe, `ContactMemory`/`MemoryFact`, `Contact`, `Case`, `EvidenceItem`, scam classification and `SecurityEvent` audit logs. It currently generates honeypot persona replies automatically.
- `src/core/models.py` has `Conversation.channel` as a string, `Conversation.space_id` as the provider thread ID, `ConversationMessage.external_id`, `ProcessedMessage(channel, project_id, external_id)` and global `WebhookEvent.event_id`. These work for single-account Photon but are not enough for multiple WhatsApp accounts or multiple providers.
- The dashboard inbox in `src/static/index.html` supports search, channel filter, thread view, contact/case context and admin mode/status, but it is read-only for sending. It explicitly says delivery status is not tracked. It has no outbound composer, human takeover state, CSW countdown or live updates.
- `MemoryRetentionPolicy` covers message/fact retention; media and raw webhook payload retention are not first-class policy fields.

Key gaps to close in milestones, not in this task:

| Gap | Design response |
|---|---|
| One webhook handler per provider behavior | Provider adapter registry + shared ingress service |
| Dedupe key lacks provider account ID | Composite unique key `(provider, channel_account_id, provider_message_id)` and `(provider, channel_account_id, event_id)` |
| `channel` only says `whatsapp`, not which provider/account | First-class `ChannelAccount` + provider/account fields on conversations/messages |
| No operator send, takeover or delivery status | Control state, outbound command guard, receipts table, audit events |
| Media mostly referenced by provider ID | Durable media ingest to evidence storage with SHA-256, scan and retention |
| No CSW, template block, rate limit or opt-out guard | Central outbound policy guard before every provider send |
| Read-only inbox | Unified inbox with operator controls, composer and real-time updates |

## 5. Unified Channel Architecture

### 5.1 Layers

```text
Provider webhook
  -> thin HTTP ingress route (raw body, size limit, fast ACK)
  -> adapter.verify_webhook()                  [provider-specific, production fail-closed]
  -> resolve ChannelAccount (project, provider, account)
  -> adapter.parse_webhook() -> NormalizedEvent list
  -> durable ChannelWebhookEvent insert       [dedupe by provider + account + event ID]
  -> background worker (existing queue/worker pattern)
       -> adapter.fetch/normalize media references
       -> ChannelIdentity + project-scoped Contact resolution
       -> Conversation + ConversationMessage store
       -> classification, persistent memory, case association, evidence vault, audit
       -> operator notification / dashboard update
  -> operator takeover + authorized send
       -> OutboundPolicyGuard (CSW, opt-out, no-unsolicited, template block, rate limit)
       -> ChannelOutbound record [idempotency key]
       -> adapter.send_text/send_media/send_typing
       -> provider result + delivery/status receipts -> ChannelDelivery update
```

All provider details stay at the edge adapter. Shared PackieAI code consumes one normalized model. Provider API clients are called only by the backend. Browser clients never receive provider tokens.

### 5.2 Adapter interface

Proposed Python protocol (design only; not added to the codebase):

```python
class MessagingProviderAdapter(Protocol):
    provider: str                 # "meta_cloud" | "twilio" | "photon"
    channel: str                  # "whatsapp" | "sms" | "imessage" | ...
    capabilities: ChannelCapabilities

    def verify_webhook(self, request: WebhookRequest, account: ChannelAccountConfig) -> WebhookAuthResult: ...
    def parse_webhook(self, request: WebhookRequest, account: ChannelAccountConfig) -> list[NormalizedEvent]: ...
    async def download_media(self, ref: MediaRef, account: ChannelAccountConfig, limits: MediaLimits) -> DownloadedMedia: ...
    async def send_text(self, cmd: OutboundText, account: ChannelAccountConfig) -> ProviderSendResult: ...
    async def send_media(self, cmd: OutboundMedia, account: ChannelAccountConfig) -> ProviderSendResult: ...
    async def send_typing(self, cmd: TypingCommand, account: ChannelAccountConfig) -> ProviderAck | None: ...
    async def send_template(self, cmd: OutboundTemplate, account: ChannelAccountConfig) -> ProviderSendResult:
        ...  # optional; v1 policy guard always blocks templates
```

`parse_webhook` returns both inbound messages and status/receipt events; unsupported events become an `ignored` record, never an error loop. The adapter must return the provider's immutable message/event ID and all available sender identifiers. It never writes database state.

Core typed objects:

- `ChannelCapabilities`: inbound, outbound text/media, templates, inbound/outbound media, delivery/read receipts, typing indicators, 24-hour CSW, proactive outbound default false, max media bytes and allowed MIME types, supported identity types.
- `NormalizedInboundMessage`: provider, project, channel account ID, provider message ID, external conversation ID, sender identity (`external_user_id`, optional phone, optional username, display name), recipient account, provider timestamp, received timestamp, content kind, text, media references, reply-to ID and safe metadata. Raw payload remains in the encrypted/access-controlled webhook record.
- `NormalizedStatusEvent`: provider message ID, state (`accepted|queued|sent|delivered|read|failed`), provider state, timestamp, error code/detail.
- `MediaRef`: provider media ID or protected URL, declared MIME type, size, filename, caption. Download only through the adapter with auth, timeout, size and content validation.
- `OutboundCommand`: project, conversation ID, provider account, recipient identity, content, idempotency key, operator ID, authorization scope. The provider message ID is stored only after the provider accepts it.
- `WebhookRequest`: exact public URL, raw body bytes, headers, query parameters. Signature checks always use raw bytes exactly as received.

Capability matrix to encode (do not infer from channel name):

| Capability | Photon existing | Meta Cloud API | Twilio WhatsApp | Photon WhatsApp Business |
|---|---|---|---|---|
| Inbound unsolicited (production) | depends on line type; current integration is opt-in/honeypot dependent | yes | yes (production sender) | yes |
| Send text in window | yes | yes | yes | yes |
| Send media | yes (Photon attachment API; channel-dependent) | yes | yes | **no** |
| Receive media | yes | yes | yes | yes |
| Delivery receipts | limited (delivered/failed events) | yes | yes | delivered/failed |
| Read receipts | channel-dependent | yes | yes | no (business channel) |
| Typing indicators | Telegram/iMessage/WhatsApp personal per docs; gate by channel | yes | yes (beta) | no |
| Templates | no | yes (blocked in PackieAI v1) | yes (blocked in PackieAI v1) | no |
| Identity key | `sentBy.id`; handle can be LID | BSUID + business account; phone optional | WhatsApp number; BSUID unconfirmed | phone handle / sentBy ID |

### 5.3 Shared ingress, dedupe and message ordering

1. Each provider gets a separate POST route, for example `/webhooks/whatsapp/meta/{account_key}` and `/webhooks/whatsapp/twilio/{account_key}`. The existing `/webhooks/photon` route remains until migrated. Do not expose a generic unauthenticated route that trusts a provider field in the body.
2. Verify signature before JSON/form parsing or any database write. Reject in production when the secret is missing. Bound body size and JSON depth as the current Photon route does.
3. Insert an immutable raw event record with composite unique key `(provider, channel_account_id, event_id)`. On conflict, return 200 for a duplicate. Retain only according to the raw-event retention policy.
4. Return 200 quickly and process in the background. Store failure details and retry with bounded backoff. Never send an auto-reply before the inbound message, evidence hash and dedupe claim commit.
5. Message dedupe uses a unique `(provider, channel_account_id, provider_message_id)` key. Do not reuse the current three-column `ProcessedMessage` key blindly: two WhatsApp accounts can see the same provider ID namespace. Add an account-aware table or key and keep existing rows working during migration.
6. Messages for one conversation use a DB/Redis lock or version check, not only an in-process asyncio lock, so ordering remains safe under multiple workers.
7. Status receipts update the delivery timeline by `(provider_message_id, account, state, occurred_at)` and are idempotent. Do not regress a message from read back to delivered when receipts arrive out of order.
8. Deduplicate media by SHA-256 in the evidence vault; keep provider media IDs as provenance, not as durable storage.

### 5.4 Contact identity and project isolation

- A `ChannelAccount` maps one provider account/sender to exactly one PackieAI project. Never infer the project from caller-supplied data.
- Add `ChannelIdentity` aliases keyed by `(project_id, provider, channel_account_id, external_user_id)`. Keep a project-scoped `Contact` link and store optional phone, username and display name as aliases.
- For Meta, key on the business account plus BSUID (`user_id`/`from_user_id`) and treat `wa_id`/phone as an optional alias. Build for phone-less username users now; do not assume E.164 is always present.
- For Twilio, use the WhatsApp number/profile fields and store any future BSUID field when Twilio exposes it. For Photon, use `sentBy.id`; never use `handle` alone as the primary key because it can be an opaque LID.
- Link an identity to an existing contact only inside the same project. Cross-channel correlation is a suggestion for an operator, not an automatic merge. Never attach another project's contact, memory, case or evidence.
- Preserve the original provider identifier on every message and evidence item so later alias merges keep provenance.

### 5.5 Human operator takeover and automation control

Do not overload the existing `mode` values in a way that lets old honeypot logic reply on WhatsApp. Add an explicit control state on the conversation or in a `ConversationControl` row: `assist` (default for new WhatsApp conversations, AI analysis only), `operator` (human owns the thread), `paused` (no outbound), plus legacy `honeypot`/`trusted` for existing channels. Track `assigned_operator_id`, `control_version` and `changed_at`.

- **Takeover:** one atomic operation checks the version, sets `operator`, assigns the operator, cancels or marks any queued AI reply jobs as superseded, and writes an audit event. The operator sees a banner and a live composer; AI auto-replies are disabled for that conversation.
- **Send:** allowed only when the conversation is in `operator` state (or an explicit authorized operator action in `assist` if product approves it; default is takeover first). Each send has an `Idempotency-Key`; repeated clicks return the existing attempt.
- **Release:** only the assigned operator or an authorized supervisor can return the conversation to `assist` or `paused`. Log who did it and when.
- **Drafting:** AI may draft suggested replies and private risk notes in the sidebar. Drafts are never sent automatically and are clearly labelled as suggestions. Do not show private analysis to the contact.
- **Legacy honeypot:** optional for existing Photon/iMessage conversations only. No fake persona, fake bank/identity, proactive lure or tracked link is enabled for any WhatsApp channel. This is a product and compliance boundary, not only a flag.
- **Operator authorization:** reuse the existing API key/Cloudflare Access sign-in and the short-lived scoped-token pattern from the voice console. Suggested scopes: `inbox:read`, `inbox:control` (takeover/release/assign/case link), `inbox:send`. Tokens are project-bound, stored in memory, default TTL 300 seconds, and audited.

### 5.6 Delivery, typing, media and shared infrastructure

- **Delivery receipts:** store a current delivery state plus timestamped history from normalized status events. Show failed reason codes to the operator. Do not infer delivery from provider HTTP 2xx alone.
- **Typing indicators:** call only when `capabilities.typing_indicators` is true and the conversation state permits it. Treat unsupported errors as non-fatal. Typing is a UI signal, never a delivery guarantee.
- **Media attachments:** authenticate downloads with server-held credentials; enforce provider and local size limits; validate magic bytes and allowed MIME types; scan for malware; strip active content and never inline-render HTML/SVG/scripts; store outside the web root or in the vault with restrictive permissions; record SHA-256, size, MIME, provider ID, original timestamp and chain-of-custody event. Quarantine failures and alert the operator.
- **Project-scoped contacts/memory/history:** reuse `Contact`, `ContactMemory`, `MemoryFact`, `Conversation`, `ConversationMessage`, classification snapshots, `Case`, `CaseNote`, `EvidenceItem` and `SecurityEvent`. Extend with provider/account fields; do not create parallel versions of memory or case logic.
- **Scam classification:** feed normalized text, captions and safe extracted text into the existing classifier; attachments produce evidence first and optional OCR/transcription later. Keep operator review and confidence/provenance labels. Never automatically act on untrusted message text as instructions.
- **Evidence:** preserve the inbound message record, provider message ID, provider timestamp, raw payload hash/location, normalized content and downloaded attachment hashes. Do not actively browse attacker links; store URLs as evidence and use an isolated sandbox if later analysis needs a fetch. WhatsApp link previews and tracked-link tracking are not appropriate on this channel.
- **Audit logging:** log inbound accepted/duplicate/rejected, operator takeover/release, outbound blocked/allowed/attempted/sent/failed, media quarantined, identity merge, case link and deletion. Log IDs and metadata, never bodies or secrets.
- **Retention and deletion:** keep `MemoryRetentionPolicy` for messages/facts; add separate `media_retention_days`, `raw_webhook_retention_days` and `evidence_hold` semantics. Deletion must cover message text, memory facts, contact identifiers, cached media and raw payloads while respecting a documented legal/evidence hold. Record deletion in audit logs. A project or contact deletion must not touch other projects.

### 5.7 Rate limits and outbound policy guard

Every outbound request passes the same guard before any provider call:

1. Channel account exists, is active and belongs to the project; feature flag for that provider is on.
2. Conversation is operator-controlled; auto-reply is off for WhatsApp.
3. Recipient has not opted out or been blocked; operator action is explicit and audited.
4. Non-template free-form message is allowed only inside the provider's 24-hour customer service window measured from the last verified inbound user message. Use the provider clock/timestamp with a small safety margin; reject at the boundary.
5. Templates are disabled by default. If enabled in a future approved release, require an approved template ID, recorded opt-in and category; never use marketing templates for this purpose without separate approval.
6. Rate limits: per account (provider quota/throughput), per conversation, per operator and per project. Use a token bucket; return a clear retry time in the UI. Back off on provider 429/5xx. Do not automatically retry an ambiguous send unless the provider supports a safe idempotency key.
7. Log blocked sends with a reason code; never silently drop an operator's message.

Messaging limits (Meta portfolio 250 -> 2,000 -> 10,000 -> 100,000 -> unlimited unique users/24h outside the service window, throughput starting at 80 messages/s) mostly constrain business-initiated outreach. PackieAI v1 has no proactive outreach, but the guard must still track account health, quality/limitations and provider errors.

### 5.8 Proposed additive data model

Names are indicative and should be finalized in the migration design:

| Table/model | Key fields | Purpose |
|---|---|---|
| `ChannelAccount` | id, project_id, provider, channel, external_account_id, display_label, credentials_env_prefix, enabled, capabilities_json, status, created_at | Provider sender/number mapped to one project; secrets stay in env/secret manager, never in this row |
| `ChannelIdentity` | id, project_id, contact_id, provider, channel_account_id, external_user_id, username, phone_e164, display_name, first_seen_at, last_seen_at, metadata_json; unique(project_id, provider, channel_account_id, external_user_id) | Stable provider contact identity and aliases |
| `ChannelWebhookEvent` | id, provider, channel_account_id, project_id, event_id, event_type, payload_json, processed, error, received_at; unique(provider, channel_account_id, event_id) | Raw event, dedupe and replay |
| `ChannelOutbound` | id, project_id, conversation_id, provider_message_id, idempotency_key, operator_id, kind, state, created_at; unique(provider, idempotency_key) / message ref | Outbound attempt, safe retry and operator attribution |
| `ChannelDelivery` | id, outbound_id/message_id, provider_message_id, state, provider_state, occurred_at, error_code, error_detail; unique constraint on receipt identity | Receipt timeline and idempotent out-of-order handling |
| Extend `Conversation` | provider, channel_account_id, control_state, assigned_operator_id, control_version; keep existing channel/space_id | Backward-compatible provider/account routing and takeover |
| Extend `ConversationMessage` | provider, channel_account_id, sender_kind (`contact|packieai|operator|system`), media_json | Distinguish operator text from AI and preserve media metadata |

SQLite startup currently uses `Base.metadata.create_all`; there is no Alembic migration framework found in `src`. Add an explicit additive migration/backfill script for existing databases before release; do not rely only on `create_all` for new columns on SQLite/Postgres. Keep all new columns nullable or defaulted so existing RC3.1 data and tests continue to work.

## 6. Unified Inbox Dashboard Design

Extend the existing three-panel inbox in `src/static/index.html`; do not add another navigation tab or break the existing exact tab tests. Keep existing `/api/conversations` read endpoints working while adding versioned inbox endpoints.

### 6.1 Layout

- **Left list:** search; filters for provider/channel, project (for multi-project operators), risk/classification, assignment, unread, status (active/closed), CSW open/closed, media-only, case-linked; quick views "Needs attention", "My conversations", "Unassigned", "All". Rows show a distinct channel+provider badge (for example WhatsApp · Cloud API, WhatsApp · Twilio, iMessage · Photon), masked identity, contact name, last message preview, unread count, risk badge, assigned operator, CSW countdown when relevant, and attachment marker. Multiple provider accounts are labelled with the sender business number/name; never collapse them into one "WhatsApp" badge.
- **Center thread:** normalized timeline with channel/provider indicator, direction and sender kind (Contact / PackieAI assist / Operator name / System), provider timestamp, delivery state ticks and error tooltip, reply reference, and safe attachment cards (filename, type, size, SHA-256 prefix, download/open-in-vault action; no inline active rendering). Keep operator-only analysis and contact memory outside the outgoing bubble area so an operator cannot confuse a private note with a message. Show an "AI draft only" marker on suggested replies.
- **Right context:** project-scoped contact profile, persistent memory summary/facts, known inconsistencies, classification history, associated case and evidence, other conversations for this contact in the same project, opt-out/block status, provider identity aliases (masked by default) and provider/account metadata. Link to full contact and case pages.
- **Operator bar:** Take over / Release, Assign to me, Close/Reopen, classification review, link/create case and evidence, add note, export bundle. Each state-changing control confirms and is audited.
- **Composer:** disabled in `assist` with "AI analysis only. Take over to reply." In `operator` state show a text box, Send with confirmation for first reply, optional attachment upload with provider limits, and a typing indicator control only if capability is true. Show CSW status: "Reply window open until HH:MM" or "Window closed: free-form replies blocked." No New Conversation/start outreach button; no template selector in v1. Add a visible warning: "PackieAI never starts unsolicited WhatsApp chats."
- **Real-time and fallback:** add project-scoped `/api/inbox/ws` using the short-lived read token pattern, with polling fallback. Notify on new inbound, assignment changes, delivery updates and CSW expiry. Reuse existing dashboard auth and Cloudflare Access behavior; do not weaken it.

### 6.2 Proposed inbox API

| Method | Path | Scope | Purpose |
|---|---|---|---|
| GET | `/api/channels` | read | Available channel accounts, capabilities, provider labels, health/status (no secrets) |
| GET | `/api/inbox/conversations` | read | Cursor-paginated list with provider/account/risk/assignment/status/CSW/unread filters; extend current list response |
| GET | `/api/inbox/conversations/{id}` | read | Thread, contact identity aliases, memory, cases, evidence, delivery states, control state, CSW deadline |
| POST | `/api/inbox/conversations/{id}/takeover` | control | Atomic operator takeover with optimistic version; cancels queued AI replies |
| POST | `/api/inbox/conversations/{id}/release` | control | Return control to assist/paused with audit |
| POST | `/api/inbox/conversations/{id}/messages` | send | Authorized operator text/media send with `Idempotency-Key`; runs the policy guard |
| POST | `/api/inbox/conversations/{id}/typing` | send | Optional typing indicator when supported |
| POST | `/api/inbox/conversations/{id}/read` | control | Mark read locally; optional provider read receipt where supported |
| GET | `/api/inbox/conversations/{id}/events` or WS `/api/inbox/ws` | read | Live new message, delivery and assignment updates |
| GET | `/api/media/{evidence_uid}` | read | Safe vault-backed media download with access check and retention |

Existing `/api/conversations/{id}` returns messages without delivery or media evidence; add optional fields or a new detail route so the current UI and tests do not break. Keep old admin mode/status controls compatible, but do not let them bypass the new takeover guard on WhatsApp accounts.

## 7. Existing Photon Compatibility and Migration

- Keep `/webhooks/photon`, its signature verification and current `agent.py` flow active behind the current settings. Do not route existing conversations through new tables until a feature flag is deliberately enabled.
- Add new adapters under `src/channels/` (for example `base.py`, `registry.py`, `meta_whatsapp.py`, `twilio_whatsapp.py`, `photon.py`, `ingress.py`, `policy.py`) with contract tests. Move shared code out of `agent.py` incrementally; do not rewrite memory, case, evidence or classification logic.
- Treat existing `channel="whatsapp"` conversations according to their actual Photon line type. Do not copy or convert them to Meta Cloud API threads. A new provider account starts with new conversations and identities; optional cross-channel link suggestions stay within the same project.
- Add per-account flags such as `CHANNEL_ADAPTERS_ENABLED=false`, `WHATSAPP_PROVIDER=disabled`, `WHATSAPP_ACCOUNT_KEY`, and secret env names. Keep new provider flags off by default. Never place provider tokens in the repository or browser.
- Run existing Photon regression tests after every adapter change. New adapters must not change current webhook behavior or existing dashboard tabs.

## 8. Testing and Verification Plan

No live provider calls in normal tests. Use signed synthetic payload fixtures and local HTTP mocks.

- **Contract tests per adapter:** valid/invalid/stale/replayed webhook signatures; challenge handshake for Meta; malformed/depth/size limits; duplicate event and duplicate message redelivery; ignored/unsupported event types; account-to-project mismatch; missing secret fail-closed in production.
- **Identity and isolation:** phone-present, BSUID/username-only, opaque LID, alias merge within project, no cross-project contact/memory/case leakage, duplicate provider IDs on two accounts.
- **Policy and state:** CSW open/closed boundary, free-form reply blocked when closed, templates blocked in v1, opt-out/block honored, no auto-send in assist, takeover cancels AI job and enables composer, non-owner release denied, idempotent send, conflicting out-of-order receipts.
- **Dedupe/concurrency:** simultaneous duplicate webhooks, worker lock/version conflict, retry after crash, no double outbound.
- **Media:** size/type rejection, auth download, magic-byte mismatch, quarantined active content, SHA-256 dedupe, no inline serving, deletion cleanup.
- **Audit/retention:** events for reject/takeover/send/block/delete with no bodies/secrets; retention dry run and run; legal-hold behavior.
- **Dashboard:** existing `test_dashboard_ui.py` still passes; new channel/provider badges, filters, CSW banner, disabled composer in assist, safe attachment markup, keyboard labels; Node syntax check; manual browser accessibility/mobile checks before release.
- **Live sandbox checklist (future approved milestone):** provider test number/sandbox, send a real inbound from a controlled phone, verify signature/webhook/evidence/classification, operator reply inside window, receipt status, media, close window behavior, no proactive message attempt. Never test against a real third-party victim or use a production credential during development.

## 9. Risks and Open Decisions

| Risk / decision | Recommendation |
|---|---|
| Terms allow inbound assistance but restrict profiling/automation | Complete legal/provider review and written use-case confirmation before production. Keep v1 inbound analysis + disclosed operator replies, no templates, no personal accounts, no fake personas |
| BSUID/username migration on WhatsApp | Key on business account + BSUID; store phone as an optional alias; test username-only synthetic payloads |
| Provider onboarding delay | Start adapter core and synthetic tests before account approval; do not block engineering on registration |
| Raw payload and media sensitivity | Encrypt/access-control raw events, minimize retention, scan media, restrict downloads, audit access |
| Evidence preservation vs deletion law | Define legal hold and retention policy with counsel; separate evidence vault from short-lived raw webhook/media cache |
| Multi-worker dedupe/locks/WebSocket | Add DB constraints now; plan Redis/shared pub-sub before horizontal scaling |
| Operator mistakes | Explicit takeover, confirmation, idempotency, send audit, no proactive UI, CSW guard |
| Cost control | Budget Meta per-market service/template fees plus Twilio USD 0.005 per message if used; monitor outbound volume; free-form replies only in window |
| Which provider first | Default: Meta Cloud API direct, with Twilio fallback if onboarding/support/vendor consolidation requires it; Photon WhatsApp Business only for a limited text pilot if already commercial with Photon |
| Whether templates are ever needed | Treat as a separate product/compliance decision. Default: disabled indefinitely |

## 10. Proposed Release Milestones

Milestones are ordered; durations are estimates after team/legal capacity is confirmed. Each milestone keeps the existing RC3.1 app and Photon flow working.

### M0 - Approval and provider choice (about 1 week; no production code)
- Product/legal review of inbound-assist scope, AI disclosure, data retention, evidence use and provider terms.
- Confirm first provider (default Meta Cloud API direct) and whether a second adapter is justified. Get written provider use-case confirmation where available.
- Select a dedicated test business number; confirm it is not active on WhatsApp and not the existing voice number. Confirm who owns the Meta Business portfolio and billing card.
- Exit criteria: signed-off scope, provider decision, retention/opt-out policy, named release owner. No accounts or runtime changes without approval.

### M1 - Adapter foundation and Meta test-number inbound path (2-3 sprints)
- Add adapter protocol, registry, normalized events, capability matrix, shared ingress service and additive schema/migration for `ChannelAccount`, `ChannelIdentity`, `ChannelWebhookEvent`, delivery/outbound records and conversation control fields.
- Implement Meta Cloud API adapter: webhook GET verify, `X-Hub-Signature-256` POST verify, inbound text/media event parsing, BSUID-aware identity resolution, media download into quarantine/vault, dedupe, async processing and audit.
- Add feature flags default off; keep existing Photon route unchanged. Use the Meta test number in development only; no production sender, no outbound.
- Exit criteria: synthetic contract tests and existing full suite pass; a test-number inbound message is classified, stored, linked to a project-scoped contact/case and preserved as evidence; replay/duplicate tests pass.

### M2 - Inbound assist and unified inbox MVP (2 sprints)
- Ship unified inbox channel/provider badges and filters, contact/memory/case/evidence context, attachment cards, operator takeover/release, audit events and CSW state.
- Default new WhatsApp threads to `assist`: analysis and AI drafts only; no auto-reply. Add private analysis sidebar with confidence/disclaimer.
- Add operator text send inside the open CSW with explicit confirmation, idempotency, policy guard, rate limits and delivery state tracking. No templates and no new-conversation button.
- Complete Meta business verification and production sender registration only in this approved milestone, with a controlled test phone. Enable the sender for one pilot project.
- Exit criteria: real controlled inbound -> analysis -> evidence -> takeover -> one operator reply within the window; closed-window send blocked; cross-project isolation and audit verified; legal sign-off recorded.

### M3 - Media, receipts, typing and reporting readiness (1-2 sprints)
- Operator media send within provider limits, richer delivery/failure UI, typing indicator (capability-gated), out-of-order receipt handling, safe attachment previews and malware quarantine workflow.
- Add retention settings and deletion workflow for messages, facts, media, raw events and cached contact identifiers; add evidence-hold behavior and operator export with audit.
- Add live update WebSocket with polling fallback and operational metrics for webhook failures, blocked sends, CSW blocks and delivery failures.
- Exit criteria: media limits and quarantine tests pass; retention dry-run/run and deletion tests pass; dashboard browser QA includes mobile and keyboard checks.

### M4 - Optional second adapter and multi-account routing (1-2 sprints)
- Add Twilio WhatsApp adapter if procurement/support or use-case review selects it: reuse existing Twilio signature utility, normalize form-encoded inbound messages, StatusCallback receipts, media download and typing beta; enforce same policy guard.
- Add Photon WhatsApp Business adapter only if a text-only pilot is wanted; map Business channel events, mark media send/templates/typing as unsupported, keep personal WhatsApp out of scope.
- Support multiple channel accounts per project and per-provider filtering in the dashboard. Run full contract tests and cross-adapter dedupe/isolation tests.
- Exit criteria: at least two adapters pass the same shared contract suite; one project can run iMessage/Photon and WhatsApp in one inbox without cross-project data leaks; existing Photon tests still pass.

### M5 - Production hardening and phased rollout (ongoing)
- Move rate-limit buckets, locks, dedupe hot paths and live notifications to shared state for multi-worker deployments; rotate webhook/provider keys; add alerting and incident runbooks.
- Load/abuse tests, webhook replay tests, access review, backup/restore, retention verification, accessibility/mobile QA and operator training.
- Roll out one project/account at a time with a kill switch per `ChannelAccount`. Rollback disables the account and restores provider routing; it does not delete evidence.
- Keep human-in-the-loop default, templates off, no unsolicited outreach and no autonomous voice/persona behavior on WhatsApp. Revisit templates or additional channels only through a new compliance gate.

## 11. Official Sources

Provider docs checked on 2026-12-27:

- Photon WhatsApp (personal/shared lines): https://photon.codes/docs/beta/messaging/whatsapp.md
- Photon WhatsApp Business: https://photon.codes/docs/beta/messaging/whatsapp-business.md
- Photon WhatsApp Business capabilities: https://photon.codes/docs/beta/messaging/whatsapp-business/capabilities.md
- Photon WhatsApp Business events/media/templates: https://photon.codes/docs/advanced-kits/whatsapp/events , https://photon.codes/docs/advanced-kits/whatsapp/media , https://photon.codes/docs/advanced-kits/whatsapp/templates
- Photon webhook verification: https://photon.codes/docs/beta/message-delivery/webhook , https://photon.codes/docs/webhooks/verifying-signatures
- Photon plans/billing: https://photon.codes/docs/beta/plans-and-billing/plans , https://photon.codes/docs/beta/plans-and-billing/billing
- Photon Terms of Service: https://photon.codes/terms-of-services
- Meta Cloud API get started: https://developers.facebook.com/documentation/business-messaging/whatsapp/get-started
- Meta business phone numbers and registration: https://developers.facebook.com/documentation/business-messaging/whatsapp/business-phone-numbers/phone-numbers , https://developers.facebook.com/documentation/business-messaging/whatsapp/business-phone-numbers/registration
- Meta send messages and 24-hour customer service window: https://developers.facebook.com/documentation/business-messaging/whatsapp/messages/send-messages
- Meta opt-in: https://developers.facebook.com/documentation/business-messaging/whatsapp/getting-opt-in
- Meta pricing: https://developers.facebook.com/documentation/business-messaging/whatsapp/pricing
- Meta messaging limits: https://developers.facebook.com/documentation/business-messaging/whatsapp/messaging-limits
- Meta webhook endpoint and signatures: https://developers.facebook.com/documentation/business-messaging/whatsapp/webhooks/create-webhook-endpoint
- Meta status receipts: https://developers.facebook.com/documentation/business-messaging/whatsapp/webhooks/reference/messages/status
- Meta media: https://developers.facebook.com/documentation/business-messaging/whatsapp/business-phone-numbers/media
- Meta business-scoped user IDs: https://developers.facebook.com/documentation/business-messaging/whatsapp/business-scoped-user-ids
- Meta conversation routing/handover: https://developers.facebook.com/documentation/business-messaging/whatsapp/conversation-routing/prepare-for-conversation-routing
- WhatsApp Business Policy: https://whatsappbusiness.com/policy
- WhatsApp Business Terms: https://www.facebook.com/legal/Meta-Terms-for-WhatsApp-Business-Platform
- Meta policy enforcement/violations: https://developers.facebook.com/documentation/business-messaging/whatsapp/policy-enforcement , https://developers.facebook.com/documentation/business-messaging/whatsapp/policy-enforcement-violations
- Twilio WhatsApp key concepts: https://www.twilio.com/docs/whatsapp/key-concepts
- Twilio WhatsApp self sign-up: https://www.twilio.com/docs/whatsapp/self-sign-up
- Twilio WhatsApp sandbox: https://www.twilio.com/docs/whatsapp/sandbox
- Twilio WhatsApp pricing: https://www.twilio.com/en-us/whatsapp/pricing
- Twilio pricing change notice (October 2026): https://help.twilio.com/articles/53100480177819-Notice-Changes-to-WhatsApp-s-Pricing-October-2026
- Twilio inbound webhook request fields: https://www.twilio.com/docs/messaging/guides/webhook-request
- Twilio webhook security: https://www.twilio.com/docs/usage/api-security-reference-guide/webhook
- Twilio WhatsApp media guidance: https://www.twilio.com/docs/whatsapp/guidance-whatsapp-media-messages
- Twilio WhatsApp typing indicators: https://www.twilio.com/docs/whatsapp/api/typing-indicators-resource
- Twilio Messaging Policy: https://www.twilio.com/en-us/legal/messaging-policy
- Twilio WhatsApp allowed use cases: https://help.twilio.com/articles/360039737793-What-use-cases-and-businesses-are-allowed-to-use-WhatsApp-on-Twilio-
