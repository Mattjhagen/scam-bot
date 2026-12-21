# PackieAI / ScamBot: free stack and path to revenue

Last reviewed: December 2026. Free-tier limits change often, so re-check before you depend on them.

## 1. What we sell

PackieAI answers likely scam calls and texts with funny AI personas. It wastes the
scammer's time, records the conversation, and collects evidence the user can send
to authorities. One sentence for customers:

> **"Scam the scammers. Protect your parents. Hear the scammers try to scam a fake grandma."**

Who pays:
- **Adult children of older parents** (the strongest buyer). They worry about
  gift-card and tech-support scams and want alerts plus something to listen to.
- **Small businesses** (real estate, law, clinics) that get fake-invoice and
  fake-vendor texts.
- **Senior living communities, credit unions, insurance agents, senior-care
  agencies** that want a protection perk for members (B2B2C).

## 2. Free stack (bootstrap mode, $0/month)

| Need | Free option | Limits / notes |
| --- | --- | --- |
| Server | **Oracle Cloud Always Free** (Ampere ARM 2 OCPU/12 GB, or AMD micro 1 GB) | Card check; idle VMs can be reclaimed. Home R510 is the local backup |
| HTTPS + domain | **Caddy** (auto TLS) or **Cloudflare Tunnel** | X.com free; Cloudflare DNS free |
| Database + cache | SQLite + Redis in Docker (in-memory limiter is fine without Redis) | Free |
| LLM (personas) | **Groq free plan** (`OPENAI_BASE_URL=https://api.groq.com/openai/v1`) | No card. ~10 req/min, 100 req/day, 200K tokens/day (Dec 2026). Models: `openai/gpt-oss-120b`, `openai/gpt-oss-20b`, `qwen/qwen3.8-27b` |
| LLM backups | Google Gemini API free tier, OpenRouter `:free` models, local Ollama on the R510 | Lower limits; switch by changing `OPENAI_BASE_URL` and `OPENAI_MODEL` |
| Speech-to-text | **Groq Whisper free** (`STT_PROVIDER=openai`, `OPENAI_TRANSCRIBE_MODEL=whisper-large-v3-turbo`) or local `faster-whisper` | Groq free: 100 requests/day, about 2 hours of audio/day |
| Text-to-speech | **edge-tts** (`TTS_PROVIDER=edge`, no key), **gTTS**, or **Piper** local on the R510 | edge-tts is unofficial and needs recent versions; keep Piper as fallback. Azure Speech F0 gives 500K neural chars/month free if you need an official SLA later |
| Text channels | **Photon free shared line** (iMessage/WhatsApp, up to 25 contacts you add), **Telegram bot** (free, public), email | Public phone numbers that anyone can text need Twilio (number ~$1.15/month) or a paid dedicated line |
| Payments | Stripe (pay per transaction only) | No monthly fee |
| Email (alerts, receipts) | Resend free tier or Brevo free tier | Use your own domain |
| Marketing site | Cloudflare Pages (free) for packieai.help | Static site + waitlist form |
| Analytics | Cloudflare Web Analytics (free) | Privacy-friendly |
| Uptime / errors | Uptime Kuma on the R510 or UptimeRobot free | Free |
| GeoIP for tracked links | ip-api.com (already used); MaxMind GeoLite2 free later | Free |

**Cost when the first dollar arrives:** Oracle $0, domain already owned, Groq $0,
edge-tts $0, Stripe % only. The first real cost is a public SMS number (Twilio,
about $1.15/month plus per-SMS fees, and a one-time 10DLC campaign registration
of about $20 in the US) or a paid dedicated iMessage line when volume needs it.

Set these in `.env` for free mode:
```ini
OPENAI_BASE_URL=https://api.groq.com/openai/v1
OPENAI_API_KEY=<groq key>
OPENAI_MODEL=openai/gpt-oss-120b
STT_PROVIDER=openai
OPENAI_TRANSCRIBE_MODEL=whisper-large-v3-turbo
TTS_PROVIDER=edge
EDGE_TTS_VOICE=en-US-GuyNeural
REQUIREMENTS=requirements-lite.txt
```

If Groq's daily limit (100 replies) is too small, split models: one model for
replies, another for summaries, or run a small local model on the R510 for
overflow. Paid Groq/OpenAI costs are small (cents per conversation) and fit a
paid user plan easily.

## 3. Product ladder

| Plan | Price | What they get | Why it works |
| --- | --- | --- | --- |
| **Free** | $0 | Invite to the chat demo (Telegram/WhatsApp/iMessage), 15 minutes of calls/month, weekly funny clip | Lets people try it and share clips |
| **Plus** | $6.99/mo or $59/yr | One protected phone number, call forwarding to PackieAI, scam alerts by SMS/email, recordings + transcripts, evidence export | Cheaper than one gift-card loss ($200-$2,000 typical) |
| **Family** | $14.99/mo or $129/yr | Up to 5 numbers (parents, grandparents), family dashboard, weekly recap email, priority personas | Adult children buy for parents |
| **Business** | $49-$199/mo | 3-10 numbers, CSV/ZIP evidence exports, scam number lookup API, custom persona prompts, monthly threat report | Fake vendor/invoice and refund scams hit small firms hard |
| **White-label / API** | $500+/mo | Embed the honeypot API and dashboards for credit unions, senior-care networks, telcos, insurers | B2B2C is where the biggest revenue sits |
| **Threat intel feed** | Custom | Anonymized pattern feed (scam numbers, scripts, payment rails) for carriers and fraud vendors | Do not sell victim data. Aggregate and label as suspected |

Add-ons to test later: extra protected numbers ($1.99/mo), a physical "PackieAI
for Mom" gift card kit (kit $39 + Family plan), and an evidence-review service
for fraud victims.

## 4. Why it can be profitable

- **Near-zero fixed cost.** The whole service runs on a free VM until users
  arrive. Gross margin is high because the heavy lifting is short LLM replies.
- **Recurring subscription.** Protection is a monthly habit, not a one-time buy.
  Churn drops when the weekly recap and funny clips keep the product visible.
- **Dual value.** Emotional: funny clips and peace of mind. Practical: recordings
  and evidence that help with bank disputes and police reports.
- **Viral marketing is built in.** Every caught scammer can become a 20-second
  clip. Customers share clips like they share Ring doorbell videos.
- **Data flywheel.** More users → more scam numbers/scripts → better screening
  → fewer false positives and a sellable intel feed.
- **Multiple buyers.** One engine sells to families (B2C), small firms (B2B),
  and senior-care networks (B2B2C).

Rough unit economics (paid model, after free tiers):
- Price: $6.99/month.
- Cost per active user: about $0.60-$1.20 (forwarded line share, SMS alerts,
  LLM/STT usage), plus a small fixed share of a dedicated iMessage line once
  you have 30+ users ($100/month, so about $3/user at 30 users and $0.33 at 300).
- Gross margin: about 65-80% at small scale, rising with volume.
- 100 paying users ≈ $700 MRR. 1,000 paying users ≈ $7,000 MRR.
- Break-even point is the first new dollar, because the base stack is free.

What to watch: LLM free limits (add paid credits at ~50 daily active users),
dedicated iMessage line cost (only add when users ask for iMessage), and
Twilio/SMS compliance fees.

## 5. Marketing plan ("funny calls" campaign)

Core idea: **show, don't tell.** People follow the scammer getting wasted by a
"confused grandma" or a "retired CIA agent" for 40 minutes.

Content engine:
- Publish 3 short clips per week on TikTok, Instagram Reels, YouTube Shorts.
  Each clip: scammer hook (0-3s), funny persona line (3-15s), result + number
  of minutes wasted + "link in bio".
- Post full-length "scam baits" on YouTube (8-15 min) once or twice a month.
- Rotate personas as characters (Grandma Ethel and her 47 cats, Agent Frank from
  the Cold War, Mr. Peterson the confused cardholder, Deepa the bureaucrat). Give
  each a name and voice so people follow the series.
- Weekly leaderboard post: "Scammers kept on the line this week: 41 hours".
- Reddit and Facebook groups for family caregivers, r/scams, r/eldercare, local
  senior groups. Share real (anonymized) evidence stories, not ads.
- Short blog or page on packieai.help for every common scam type ("gift card
  scam", "tech support scam", "IRS call") with a "give scammers a fake grandma"
  call to action and a free trial. Do not publish a phone number unless it is active.

Landing page (packieai.help):
- Headline: "Scam the scammers." Subhead: "PackieAI answers scam calls with a
  funny fake grandma, wastes their time, and records everything."
- Playable example clip, live stats (minutes wasted, scammers caught), pricing,
  and a "Start free" button.
- Free trial: Telegram bot and an invite-only iMessage/WhatsApp chat, so
  anyone can try without a paid number.

Referral loop:
- Every user gets a shareable clip of their own scammer (auto-made, faces/phone
  numbers blurred) with their referral link.
- Give 1 free month for each family that signs up.

Partnerships (free to start):
- Local senior centers, libraries, and churches: "scam awareness night" with
  live demo and free month codes.
- Credit unions and insurance agents: co-branded Family plan as a member perk
  (they pay, you keep the app).
- Adult children of scam victims: Facebook caregiver groups, fraud support
  forums.

Press and credibility:
- Pitch local TV/news: "Local teen/developer builds AI grandma that wastes
  scammers' time" with real recorded proof (get consent where needed).
- State attorney general and FTC "scam awareness" events; consumer protection
  reporters love this story.

## 6. Launch roadmap

### Phase 0: Prove the trap (weeks 1-4, $0)
- Run the app on the Oracle free VM, secrets set, dashboard live under HTTPS.
- Free channels: Telegram bot (public), Photon shared iMessage/WhatsApp for 10-20
  invited testers, plus a Twilio trial number for SMS demos.
- Goal: 50 real scam conversations, 20 good clips, 3 personas tuned.
- Build the packieai.help waitlist page on Cloudflare Pages.

### Phase 1: Private beta paid (months 2-3)
- Ship carrier call forwarding guide (works on iPhone and Android without an
  app): forward unknown/conditional calls to the PackieAI number. The mobile app
  comes later for Caller ID + recording playback.
- Stripe checkout: Plus $6.99/mo, Family $14.99/mo (beta price locked for life).
- Goal: 20 paying families (about $150-300 MRR). Add the first paid number
  (Twilio) and 10DLC registration.

### Phase 2: Growth (months 4-9)
- Post 3 clips/week and 1 YouTube video/month. Start a referral program.
- Add a "weekly recap" email/SMS with the scammer audio and evidence PDF.
- Launch Business plan ($49/mo) with CSV/ZIP exports and API key access.
- Apply for fraud-prevention grants and small-business/cyber accelerators.
- Goal: 200 paying users (about $1,500-2,000 MRR), first B2B customers, and
  enough MRR to pay for a dedicated iMessage line ($100/month Sendblue) and
  scored LLM usage.

### Phase 3: Scale (months 10-18)
- iOS and Android apps: Call Directory extension flags likely scammers, tap to
  listen to recordings, share clips, manage the protected number.
- White-label/API tier for credit unions, senior-care networks, and telcos.
- Threat intel feed from the growing pool of scam numbers, scripts, and payment
  rails (anonymized).
- Goal: 1,000+ paying users, several B2B contracts, and decide between
  bootstrapped growth, grants, or a seed round.

## 7. Grants and non-dilutive money

- FTC and DOJ/OJP consumer fraud prevention and elder justice programs (search
  Grants.gov for "elder fraud", "consumer protection", "financial exploitation").
- AARP and senior-safety foundations; state consumer protection offices.
- Small-business cyber accelerators and university fraud/cyber clinics.
- Local economic development grants and startup competitions (pitch the
  funny-clip demo; it stands out).

## 8. Metrics that matter

- **Activation:** % of signups who set up call forwarding and catch one scam.
- **Caught scammers per user per month** (the proof the product works).
- **Clips shared and views per post** (free acquisition).
- **Trial → paid conversion** and 30/90-day retention.
- **CAC:** should stay under $5 while content-led; avoid paid ads at first.
- **Evidence exports per month** (a strong signal of real value).
- **Scam pool growth:** new phone numbers, links, wallets per week.

## 9. Legal and compliance checklist (do before charging money)

- **Recording consent:** call recording laws vary by state and country (some need
  all-party consent). Get consent in the greeting, and only record calls the app
  user sends to the bot. Check your state law and the states of your users.
- **Privacy policy + terms:** explain that PackieAI records calls/messages,
  stores scammer evidence, and logs IP + coarse location when an evidence link
  is opened. Users must accept before using a protected number.
- **Tracking links:** keep them for evidence only, not advertising. Do not link
  them to ad tech.
- **"Suspected scammer" labeling:** a public scam number database must say
  "suspected" and offer an appeal/correction path to limit defamation risk.
- **Telecom rules:** SMS in the US needs 10DLC brand/campaign registration with
  Twilio; keep opt-outs and quiet hours for user alerts.
- **App Store rules:** call blocking/identification needs an allowed extension
  type; call recording must meet the store's policy and local law.
- **Data handling:** never collect real card numbers or passwords from users;
  store scammer evidence with access control (API key, HTTPS only).
- **Free-tier terms:** edge-tts calls an unofficial Microsoft endpoint; do not
  make it the only voice for a paid service. Switch to Piper/Azure/ElevenLabs
  when you start charging.

## 10. Next 30 days (checklist)

1. Deploy to Oracle Always Free with HTTPS and the free env settings above.
2. Add your cell to the Photon shared line; start a Telegram bot on the same agent.
3. Record 20 scam conversations and cut 10 short clips.
4. Put the waitlist page + example clip on packieai.help (Cloudflare Pages).
5. Talk to 10 people with older parents. Ask what they would pay for peace of
   mind and recordings.
6. Set up Stripe and a simple "Family beta" checkout at $14.99/month.
7. Open a Twilio number, register 10DLC, and start the first paid beta.
