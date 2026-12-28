# PackieAI RC4 — Photon Platform Integration Audit

Date: 2026-12-27

Scope: audit of the existing PackieAI Photon client and webhook integration against the official Photon Beta documentation. Documentation and compatibility audit only. No live Photon project, key, webhook destination, phone number or channel was inspected, created, changed or rotated. No live message was sent.

Official sources reviewed:

- https://photon.codes/docs/beta
- https://photon.codes/docs/beta/cli
- https://photon.codes/docs/beta/messaging/whatsapp-business
- https://photon.codes/docs/beta/message-delivery/event-types
- https://photon.codes/docs/beta/message-delivery/webhook
- https://photon.codes/docs/beta/api-reference/messages/send-a-message

Files inspected: `src/messaging/photon.py`, `src/api/messaging_routes.py`, `src/messaging/agent.py`, `src/config.py`, `.env.example`, `src/core/models.py`, `src/core/cf_access.py`, `src/tests/test_honeypot.py`, `src/tests/test_photon_memory.py`, `src/tests/test_rc3_1_conversation.py`.

## 1. Verification matrix

| Area | Requirement / official contract | Existing code before RC4 | RC4 result |
| --- | --- | --- | --- |
| API base and version | `https://api.photon.codes`, `/v1`, `Photon-Version: 2026-07-01` header | Matches. Default header value `2026-07-01` | **Compliant.** Kept. |
| Credentials | Project API key bearer, project ID in path, separate Standard Webhooks signing secret | Matches. Env only, no secrets in repo | **Compliant.** Kept. |
| Addressing | `spaceId` (Space/chat), `senderId` (Agent/connected sender `receivedBy.id`), optional `parentMessageId`; WhatsApp Business uses `space.id` + `receivedBy.id`; personal WhatsApp text omits `parentMessageId` | Agent stores `receivedBy.id` and sends `space_id`, `sender_id`; never sends `parentMessageId` | **Compliant.** No parent-message quoting added. |
| Send response | `202` means accepted by Photon, not delivered. Optional `Idempotency-Key` (1–255 printable chars, retained at least 24 hours) | `send_text` returns response JSON, uses `Idempotency-Key: reply-<inbound id>`; no delivery claim | **Hardened.** Outbox treats 202 as accepted/submitted, not delivered (Phase 2). |
| Inbound content types | `text`, `group` (text + attachment parts), `attachment`, `sticker`, `voice`, `app`, `location.request`, `poll`, `reaction` | `parse_inbound_content` handles all of these; unknown types become a generic label | **Compliant.** Tests added for group/voice/sticker/unknown. |
| Outbound content types | Text plain/markdown on all channels; typing only on documented channels; WhatsApp Business can receive media but send text only | Typing already channel-gated. Attachment flow did not check channel capability | **Fixed.** `channel_supports_attachments()` blocks outbound attachments on `whatsapp_business`; allowed on imessage/sms/telegram/whatsapp/email. |
| Message status events | `message.received`, `message.dispatched`, `message.accepted`, `message.delivered`, `message.failed`, `message.updated`, `message.deleted`, `message.notified`; events can arrive out of order; read current state when needed | Only `message.received` had business handling. Other `message.*` events were stored and marked processed with no effect | **Extended (Phase 2).** `message.accepted/delivered/failed` update the persistent outbox with monotonic state rules. Other types remain recorded-and-ignored. |
| Dispatched event | `message.dispatched` is accepted by subscriptions but not emitted in `2026-07-01`; read initial status from send response | Not handled | **Documented.** Outbox reads initial status from the send response. |
| Delivery semantics | `message.delivered` / `message.failed` confirm outcome; `message.accepted` can carry an acceptance reason; `failure` object on failed message | Not processed | **Implemented (Phase 2).** Mapped to outbox `delivered` / `accepted` / `failed` with error explanation. |
| Webhook authentication | Standard Webhooks: `webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64>`; HMAC-SHA256 over `id.timestamp.rawBody` with base64-decoded secret; 5-minute tolerance; multiple signatures during rotation; invalid signature returns 400 | Matches: raw body verification, 300 s tolerance, multiple `v1` signatures, base64 `whsec_` handling; production rejects unsigned if secret missing | **Compliant.** Kept and re-tested. |
| Event API version | Destination chooses API version; event includes `apiVersion`; receiver rules say skip unknown values rather than guess | No check | **Fixed.** Webhook stores and ignores events whose `apiVersion` differs from `PHOTON_API_VERSION` and returns 200 so retries stop. |
| Duplicate events | Deduplicate by `webhook-id`; save event durably before ACK; return 2xx for duplicates; retry on 404/408/429/5xx; 20 s timeout | Durable `WebhookEvent.event_id` unique row before ACK; duplicates return 200; unprocessed `message.*` redeliveries are queued again | **Compliant.** Also prevents duplicate outbound messages via outbox idempotency keys and existing response claim. |
| Webhook response codes | 400 bad signature; 2xx accepted including duplicates; 503 only when storage fails temporarily | Invalid signature 400; malformed 400; duplicate/replay 200; unsigned production 403 | **Compliant.** |
| CLI | CLI 3 (`@photon-ai/cli`) is for account/agent setup; not required for runtime | Existing raw HTTP client on Photon 2.0 contract | **No CLI install or sign-in performed**, per audit scope. |

## 2. Findings and actions

1. **No contract break found in the existing client.** Base URL, `Photon-Version`, bearer auth, send body, Standard Webhooks verification and durable event dedupe already match the official `2026-07-01` Beta docs.
2. **Attachment capability gap fixed.** Photon WhatsApp Business receives media but can send text replies only. The agent now checks `channel_supports_attachments()` before preparing any outbound photo/link. WhatsApp Business is blocked. This is in addition to the existing default-off `LIVE_OUTBOUND_ATTACHMENTS_ENABLED` switch and explicit-intent requirement.
3. **Error classification added.** `PhotonError` now parses problem JSON (`code`, `title`, `detail`, `requestId`) and exposes `outcome_unknown` and `safe_retryable`. Transport errors, `408`, `5xx`, `OPERATION_OUTCOME_UNKNOWN` and `IDEMPOTENCY_REQUEST_IN_PROGRESS` are treated as uncertain outcomes. Only `429` / `RATE_LIMITED` is safe to retry automatically, with the same `Idempotency-Key`. This feeds the Phase 2 outbox.
4. **Unsupported API version is ignored, not guessed.** Events with a different `apiVersion` are stored, marked processed and acknowledged with 200. No business logic runs on an unknown contract.
5. **Status events now drive delivery state.** `message.accepted`, `message.delivered` and `message.failed` update the persistent outbox. Events are matched by provider message ID and never downgrade a delivered message.
6. **Platform restrictions are preserved.** No WhatsApp templates, no proactive/business-initiated WhatsApp messages, no automation of personal WhatsApp accounts, no bypass of the 24-hour customer service window. Text replies stay inside the existing reply flow. Duplicate webhook retries remain harmless.

## 3. Limits and follow-up

- The live Photon project was not inspected. Destination subscriptions, signing secret presence, enabled events and channel configuration must be confirmed by the account owner.
- `message.updated` (edits/polls/votes), `message.deleted` (unsent/withdrawn), `message.notified`, `space.reads.updated`, `call.*` and `email.complaint.received` are stored and recorded as ignored. They are out of scope for RC4 messaging reliability.
- `message.failed` may arrive after a message was accepted; the outbox records it and explains the failure. Out-of-order receipts are handled by state rank.
- Routing to other providers (Meta Cloud API, Twilio WhatsApp) remains design-only from `docs/CHANNEL-ARCHITECTURE-WHATSAPP.md`; this audit covers the Photon adapter only.
- All verification used synthetic events, synthetic signatures and mocked HTTP responses. No live provider call was made.
