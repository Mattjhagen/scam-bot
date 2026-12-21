# Public conversation live feed

The public site `https://packieai.help/` has a **Live feed** section. It shows a small set of conversations that an administrator explicitly approves in the dashboard.

## Rules

- **No auto-publish.** A conversation appears only after an admin action (`POST /api/showcase`).
- **No phone numbers.** Every phone number is replaced with `[phone number hidden]` before saving and again before public output. Phone indicators show only `hidden`. Do not put a phone number on the static site or in `tel:` links.
- **Human approval.** The admin reviews the sanitized snapshot in the dashboard before it goes live.
- **Snapshot copy.** The public copy is stored at approval time. Later private edits to the conversation do not change or leak into the public feed until an admin refreshes it.
- **No private records.** The public payload contains only: public UID, title, summary, channel label, persona name, classification, category, sanitized message bubbles, sanitized indicators, published date. It never includes conversation/contact/case IDs, peer handles, IPs, tracked-link tokens or tracking hits.
- **Removal.** Unpublish (`PATCH status=removed`) or delete removes it from the public endpoint immediately.

## Admin API (`X-API-Key`)

| Method | Path | Use |
| --- | --- | --- |
| `GET` | `/api/showcase?conversation_id=123` | Find the feed entry for a conversation |
| `POST` | `/api/showcase` | Approve a conversation: `{conversation_id, title?, summary?, include_indicators?}` |
| `PATCH` | `/api/showcase/{id}` | Edit title/summary, hide/republish, or refresh snapshot |
| `POST` | `/api/showcase/{id}/refresh` | Rebuild the snapshot from the current conversation |
| `DELETE` | `/api/showcase/{id}` | Delete the feed entry |

## Public API (no key)

`GET /api/public/showcase?limit=12` returns only `published` entries. It is exempt from Cloudflare Access (`/api/public/` prefix), rate-limited in the public bucket, sends `X-Robots-Tag: noindex, nofollow` and `Cache-Control: no-store`, and allows CORS from `https://packieai.help` and `https://www.packieai.help`.

## Dashboard

- Open a conversation in **Inbox**, then use the **Public live feed** box to approve it with a title and optional summary.
- The **Live Feed** tab lists all entries, with refresh, remove, republish and delete actions, plus a link to the public site.
