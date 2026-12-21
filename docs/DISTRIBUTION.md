# Honeypot Distribution Center

The Honeypot Distribution Center is a dashboard module that helps an administrator find **legitimate** places to publish the dedicated PackieAI honeypot phone number, score those opportunities, generate safe publication copy, record manual placements, and attribute inbound contacts back to campaigns.

It is built into the existing PackieAI dashboard (tab **HONEYPOT DISTRIBUTION**) and uses the existing contacts, cases, classification, messages, contact memory, intel and evidence pipeline.

**PackieAI never publishes or submits the honeypot number anywhere automatically.** Every placement is manual and recorded by an administrator.

## 1. Research findings (checked 2026-12-21)

The verified catalog was researched on **2026-12-21**. Policies change: check the source link again before you publish, and record the date you checked.

### Key finding

**No external public forum, scam-report directory or community was verified as explicitly permitting a researcher to publish their own honeypot phone number in advance.** Most directories only accept reports about numbers that called the reporter, require scam evidence, or prohibit promotion/solicitation. The catalog therefore lists those platforms honestly as **Not recommended**, with their rules and source links, and only recommends owned properties or direct research outreach.

### Verified safe public placements (owned properties)

| Placement | URL | Why it is allowed | Score range |
| --- | --- | --- | --- |
| Own PackieAI research page (`/research` on your public site) | https://github.com/Mattjhagen/scam-bot | You control the page and can clearly label it as a controlled scam-research line | Excellent / Good |
| Own GitHub repository README / research section | https://github.com/Mattjhagen/scam-bot | GitHub Terms of Service do not prohibit a clearly labeled research contact; you control the repository | Good |

### Outreach only - do not publish a public number listing there

| Organization | Source | Why |
| --- | --- | --- |
| UCSD SMS Analytics | https://sms-analytics.sysnet.ucsd.edu/ | Research lab; contact them about a partnership, do not post a number as a listing |
| ScamArchive / Cybersecurity Reach | https://scamarchive.org/report , https://cybersecurityreach.org/contribute | Reporting/contribution channel; ask about collaboration first |

For these leads, the generator only allows `partnership_inquiry` and `collaboration_email`.

### Verified NOT allowed (rated Not recommended, score capped at 25)

| Platform | Rule / source | Reason |
| --- | --- | --- |
| ScamAdviser | https://www.scamadviser.com/terms , review guidelines | Reviews must be truthful genuine experiences; honeypot promotion is not a genuine victim review |
| Should I Answer | https://www.shouldianswer.com/faq | Honest reviews only; private numbers are removed |
| WhoCalledMe UK | https://whocalledme.org.uk/ | Submit only numbers that actually called you |
| 800notes | https://800notes.com/ | Terms prohibit false, misleading or spam content |
| CallerCenter | https://callercenter.com/ | Reactive reports only; no terms permitting research listings were found |
| 419eater forum | https://www.419eater.com/ | Numbers require scam evidence |
| ScamWarners | https://www.scamwarners.com/ | Scam evidence is required; the forum removes your own number |
| Reddit r/ScamNumbers | https://www.reddit.com/r/ScamNumbers/ | Only genuine scammers' numbers |
| Reddit r/scambait | https://www.reddit.com/r/scambait/ | No calls to action / scam reports; no permission found for number promotion |
| TechScammersUnited | https://techscammersunited.com/ | Only verified active scammer numbers |
| ghana-scam-numbers (GitHub) | https://github.com/ | Evidence-vetted scammer numbers only |

### Never recommended categories (not seeded as leads)

Dating profiles pretending to be vulnerable people, fake employment applications, fake financial hardship ads, emergency assistance communities, impersonation of real businesses or individuals, and platforms that prohibit automated solicitation or honeypot activity.

The scoring engine enforces a hard safety cap: if `phone_numbers_permitted` is not `true`, or the policy is not verified, the maximum score is **25** and the rating is **Not recommended**, even when potential contact volume is 10/10. High volume never overrides platform rules, consent or safety.

## 2. Configuration

Add to `.env`:

```env
# Dedicated, active honeypot research number in E.164 format. Never use a personal number.
# Put the real number only in your private .env file. Never publish it on a public site or in docs.
# Script generation is blocked while this is empty.
HONEYPOT_CONTACT_NUMBER=<your E.164 research number>

# Use the configured AI provider for lead suggestions and smarter script copy.
# When false (or when no AI provider is set), deterministic templates are used.
DISTRIBUTION_AI_ENABLED=true
```

The same AI providers configured in Settings are used. No new service is required.

## 3. Lead scoring

Scores run from 0 to 100 with nine weighted factors (each 0-10):

| Factor | Weight |
| --- | --- |
| Relevance to scam research | 20% |
| Likelihood of suspicious unsolicited contacts | 15% |
| Legitimacy of publication | 18% |
| Audience quality | 12% |
| Platform reputation | 10% |
| Privacy safety (higher = safer) | 9% |
| False-positive resistance (higher = safer) | 8% |
| Publication cost efficiency (higher = cheaper) | 5% |
| Ease of implementation | 3% |

Ratings: **Excellent** (80+), **Good** (65+), **Moderate** (50+), **Poor** (35+), **Not recommended** (<35 or safety cap).

Every lead shows: overall score, rating, why it was recommended, potential disadvantages, the factor breakdown, and a recommended action. Scores are an assessment, not legal advice.

## 4. Opportunity discovery and research automation

- `POST /api/distribution/discover` refreshes the verified catalog (upsert; admin statuses such as saved/rejected are preserved). With `use_ai: true` and a configured AI provider, it asks the AI for up to five candidates.
- AI candidates are saved only when they include a real `http(s)` URL and a source URL. The main URL is checked with the SSRF-safe inspector. They are stored as `source=ai_suggestion`, `verification_status=needs_review`, `phone_numbers_permitted=false`, so the safety cap marks them **Not recommended** until an administrator checks the site and its rules.
- Without an AI provider the endpoint reports that and adds nothing. It never invents a lead.
- Manual add requires a valid `http(s)` URL and at least one valid source URL. Marking a lead `verified` / `verified_policy` also requires a source note and terms considerations.
- Filters: category, geography, status, rating, minimum score, free-text search. Sorts: score, contact likelihood (safety still caps), name, updated. Admin actions: save, contacted, published, rejected, refresh URL check.
- Nothing is ever submitted to a website. There is no publish/submit endpoint.

## 5. Script generator

Seven formats: `short_listing`, `detailed_listing`, `community_post`, `partnership_inquiry`, `business_directory`, `contact_page`, `collaboration_email`.

Rules enforced for templates, AI output and manual edits:

- Must contain the dedicated `HONEYPOT_CONTACT_NUMBER` (checked by digits).
- Must clearly identify a controlled scam-research / fraud-reporting channel or honeypot (and name PackieAI or research).
- Rejects claims of being a victim/vulnerable person, requests for money/gift cards/crypto, mentions of bank accounts, SSN, card numbers, passwords, PIN/verification codes or credentials, identity-verification bait, and hype/pressure wording.
- AI output that fails validation silently falls back to the safe deterministic template.
- Platforms that do not permit public number listings (or whose policy is unverified) can only generate `partnership_inquiry` and `collaboration_email`.
- Each script can be copied, edited (re-validated), regenerated, or deleted. Regenerating keeps admin edits unless explicitly requested, and an admin edit is flagged `edited by admin`.

## 6. Distribution tracker and attribution

Administrators record placements manually: campaign ID (`DC-XXXXXX`, auto-generated), linked opportunity, platform, campaign name, publication URL, date published, contact number (defaults to `HONEYPOT_CONTACT_NUMBER`), status (`planned`, `active`, `paused`, `removed`), and notes.

Removal process: set a campaign to `removed` (the landing page returns 404 and attribution stops; existing attribution rows get a `[campaign removed]` note), remove the listing on the platform yourself, and update the opportunity status/notes. Delete removes the campaign record and its attribution links but never deletes contacts, cases or evidence.

Each campaign has a public instruction page at `GET /d/{campaign_uid}`. It shows the research number, the reference code and a clear controlled-research notice. It sets no cookies, has no pixel, no JavaScript and logs no IP address.

### Reliable attribution only

1. **Dedicated number** - the inbound message arrived on the campaign's contact number, or an inbound Twilio call was dialed to it (`method=dedicated_number`).
2. **Reference code** - the inbound message contains the campaign code (`DC-XXXXXX`, `method=reference_code`).
3. **Manual link** - an administrator links a contact, conversation or call (`method=manual`, `confidence=manual`).

IP addresses, user agents, landing-page visits and other weak signals are **never** used for attribution. One attribution per contact/conversation/call; duplicates return 409.

When attribution happens in the message pipeline, the existing flow already creates/retrieves the contact and individual investigation case, classifies the communication, stores messages, keeps contact-scoped memory, extracts indicators and stores evidence. The campaign link is stored in contact/conversation metadata, added once as an investigation case note, and shown in the case detail (`distribution_attributions`). Each contact keeps its own isolated `ContactMemory`.

## 7. Performance analytics

`GET /api/distribution/analytics` returns:

- total campaigns and active/planned/paused/removed placements
- incoming contacts, suspicious contacts, confirmed scam indicators, false positives
- incoming contacts by source (platform)
- scam category distribution (from current classifications)
- average time to first contact (hours, from campaign `published_at` to attribution creation)
- intelligence generated per campaign: intel entities + evidence items, with memory facts and breakdown
- false positives and confirmed indicators use the attribution `outcome` (`unclassified`, `suspicious`, `confirmed_scam`, `false_positive`) plus current classification labels (`probable_scam`, `strong_indicators_of_fraud` count as confirmed indicators).

## 8. API endpoints (all admin endpoints require `X-API-Key`)

- `GET /api/distribution/overview`
- `GET /api/distribution/opportunities` (filters: `category`, `geography`, `status`, `rating`, `q`, `min_score`, `sort`, `limit`, `offset`)
- `POST /api/distribution/opportunities` (manual add; source URL required)
- `GET|PATCH /api/distribution/opportunities/{id}`
- `POST /api/distribution/opportunities/{id}/refresh` (SSRF-safe URL reachability check)
- `POST /api/distribution/opportunities/{id}/scripts` (`formats`, `campaign_id`, `regenerate`)
- `GET /api/distribution/scripts`, `PATCH /api/distribution/scripts/{id}`, `POST /api/distribution/scripts/{id}/regenerate`, `DELETE /api/distribution/scripts/{id}`
- `POST /api/distribution/discover` (`query`, `category`, `geography`, `use_ai`, `refresh_catalog`)
- `GET|POST /api/distribution/campaigns`, `PATCH|DELETE /api/distribution/campaigns/{id}`
- `GET /api/distribution/attributions`, `POST /api/distribution/attributions` (manual link), `PATCH /api/distribution/attributions/{id}` (`outcome`, `notes`)
- `GET /api/distribution/analytics`
- `GET /d/{campaign_uid}` (public instruction page; no tracking)

## 9. Security and privacy

- All campaign, lead, script, attribution and analytics endpoints are behind the API key (and Cloudflare Access when enabled). `/d/` is public only to serve the instruction page.
- The honeypot number is a separate setting (`HONEYPOT_CONTACT_NUMBER`); never use a personal number.
- No private investigation records are exposed by the distribution endpoints; attributions expose only contact/case IDs and handles for administrators.
- Scripts never solicit credentials, money or sensitive data; no victim personal information is published.
- Respect website terms. If a platform's policy is unknown, treat it as not permitted.
- Every catalog entry lists its source URL, verification date/status and source note; published placements record URL and date.

## 10. Tests and limitations

`src/tests/test_distribution.py` covers auth, catalog honesty, safety-capped scoring, manual lead validation, mocked AI discovery/scripts (safe fallback), script validation and all seven formats, campaign tracking, landing page, dedicated-number and reference-code attribution through the real message webhook pipeline, manual attribution, call attribution, case linkage, analytics and the absence of any auto-publish endpoint.

Limitations:

- Research was done on 2026-12-21 and is not legal advice. Re-check platform terms before publishing.
- AI discovery and AI scripts were tested with mocked providers, not against a live model.
- The dashboard UI was validated for JavaScript syntax, not clicked through in a browser.
- No live honeypot number was published anywhere by this work.
