"""Verified placement opportunities catalog for the Honeypot Distribution Center.

Every external entry below was checked on the web on 2026-12-21. Each entry stores
the source URL(s) used, whether publishing an external research phone number is
permitted, and the policy reason. No website or policy is invented.

Research result on 2026-12-21: no external public forum, scam directory or
community was verified as explicitly permitting a researcher to publish a
dedicated honeypot phone number in advance. Most scam directories require genuine
reports from calls actually received, and scambait communities require evidence
that a posted number belongs to a confirmed scammer. Therefore:
- Owned properties (own website, own GitHub repository) are the only verified
  public placements where the operator can publish the number now.
- Research labs / nonprofits are outreach-only (partnership inquiry, no verified
  public number listing).
- Scam directories and scambait communities are recorded as verified but
  NOT RECOMMENDED for publishing a honeypot number, with their rules cited.

Refresh re-checks URL reachability (SSRF-safe) and keeps the policy notes and
source references. It never auto-publishes and never invents permission.
"""

import logging
from typing import Optional

from sqlalchemy.orm import Session

from ..config import settings
from ..core.models import DistributionOpportunity
from . import scoring

logger = logging.getLogger("scambot.distribution.catalog")

VERIFIED_ON = "2026-12-21"

REPO_URL = "https://github.com/Mattjhagen/scam-bot"
GITHUB_TOS = "https://docs.github.com/en/site-policy/github-terms/github-terms-of-service"


def _own_site_url() -> str:
    host = (settings.PUBLIC_HOST or "").strip()
    if host:
        return f"https://{host}/research"
    return REPO_URL


def seed_opportunities() -> list[dict]:
    """Return the verified catalog. Derived from real pages checked on VERIFIED_ON."""
    own_url = _own_site_url()
    return [
        {
            "name": "Own PackieAI research page (operator website)",
            "url": own_url,
            "category": "Owned research page",
            "description": "A dedicated page on your own domain that explains the PackieAI honeypot, publishes the research phone number and states how calls/texts are handled. You control the content, placement and removal.",
            "geography": "Global (public web)",
            "audience_type": "Scammers who find the page plus researchers and journalists",
            "publication_requirements": "You own the page. Add the research contact number, what is collected, the research purpose and how to request removal.",
            "phone_numbers_permitted": True,
            "outreach_permitted": True,
            "submission_method": "Publish on your own website (CMS or static file). Nothing is submitted to a third party.",
            "registration_required": False,
            "audience_relevance": "Low direct scam traffic at first (needs SEO/sharing) but full control and no third-party rules.",
            "intelligence_value": "Medium: direct inbound contacts, full legal basis, easy removal.",
            "tos_considerations": "You own this property, so you decide the rules. | Keep the page clear that this is a controlled scam-research line, not a real vulnerable person. | Follow hosting provider rules and privacy law (do not claim to identify callers).",
            "privacy_considerations": "State clearly that calls/messages are recorded for fraud research. Do not publish personal data. Keep the honeypot number separate from personal numbers.",
            "source_urls": [REPO_URL, "https://github.com/Mattjhagen/scam-bot/blob/main/docs/SECURITY.md"],
            "source_note": "Operator-owned property. Repo is public. No third-party policy needed; this is the operator's own website.",
            "verification_status": "verified",
            "score_factors": {"relevance": 9, "volume_likelihood": 4, "legitimacy": 10, "audience_quality": 6, "reputation": 8, "privacy_safety": 10, "false_positive_resistance": 8, "cost_efficiency": 10, "ease": 9},
        },
        {
            "name": "GitHub repository research contact section",
            "url": REPO_URL,
            "category": "Public research repository",
            "description": "Add a 'Research contact / honeypot line' section to your own public GitHub README or docs. Researchers and journalists can find it, and it links to the research method and rules.",
            "geography": "Global (developer / security audience)",
            "audience_type": "Security researchers, journalists, fraud analysts; few scammers directly",
            "publication_requirements": "Access to your own repo. Add a short section with the number and research purpose.",
            "phone_numbers_permitted": True,
            "outreach_permitted": True,
            "submission_method": "Commit to your own repository README/docs. No third-party submission.",
            "registration_required": True,
            "audience_relevance": "High for research partnerships and credibility; low direct scam contact volume.",
            "intelligence_value": "Medium: partnerships and credibility, occasional direct contacts.",
            "tos_considerations": "Your own repository content is allowed under GitHub Terms of Service. | General GitHub rules against spam and deceptive content still apply: label the line as controlled research. | Source: https://docs.github.com/en/site-policy/github-terms/github-terms-of-service",
            "privacy_considerations": "Publish only the honeypot number, research purpose and data-handling note; no personal details in Git history.",
            "source_urls": [REPO_URL, GITHUB_TOS],
            "source_note": "Public repo verified. GitHub Terms of Service checked for general content rules; own README is operator-controlled.",
            "verification_status": "verified",
            "score_factors": {"relevance": 8, "volume_likelihood": 3, "legitimacy": 10, "audience_quality": 8, "reputation": 10, "privacy_safety": 10, "false_positive_resistance": 8, "cost_efficiency": 10, "ease": 9},
        },
        {
            "name": "UCSD SMS Analytics / Sysnet (research partnership inquiry)",
            "url": "https://sms-analytics.sysnet.ucsd.edu/",
            "category": "Research partnership inquiry",
            "description": "University fraud-research project on SMS/chat/voice scams and chatbots as honeypots. Their site lists team contacts. No public form to publish an outside researcher's honeypot number was found.",
            "geography": "United States / global academic",
            "audience_type": "Academic fraud researchers",
            "publication_requirements": "No verified public number listing. Contact the team by email to ask about collaboration first.",
            "phone_numbers_permitted": False,
            "outreach_permitted": True,
            "submission_method": "Email the project team listed on the site (partnership inquiry only).",
            "registration_required": False,
            "audience_relevance": "Low direct scam traffic; high partnership value.",
            "intelligence_value": "Low direct; high if a joint study or data-sharing partnership is agreed.",
            "tos_considerations": "No public submission or listing route verified. | Do not publish the honeypot number on their site or send unsolicited bulk email. | Source: https://sms-analytics.sysnet.ucsd.edu/",
            "privacy_considerations": "Do not send research data or caller information until a formal agreement exists.",
            "source_urls": ["https://sms-analytics.sysnet.ucsd.edu/"],
            "source_note": "Project page verified 2026-12-21; publishes team contacts only, no public honeypot-number intake.",
            "verification_status": "verified_policy",
            "score_factors": {"relevance": 9, "volume_likelihood": 0, "legitimacy": 9, "audience_quality": 9, "reputation": 10, "privacy_safety": 7, "false_positive_resistance": 7, "cost_efficiency": 9, "ease": 3},
        },
        {
            "name": "ScamArchive / Cybersecurity Reach Foundation (partnership inquiry)",
            "url": "https://scamarchive.org/report",
            "category": "Research partnership inquiry",
            "description": "Anti-fraud nonprofit and public-education project that collects real scam examples and publishes anonymized research. It accepts reports of scams actually experienced; it is not a directory for advertising a honeypot number.",
            "geography": "United States / global public",
            "audience_type": "Fraud researchers, consumers, journalists",
            "publication_requirements": "No verified path to publish an external honeypot contact number. Report intake requires real scam examples.",
            "phone_numbers_permitted": False,
            "outreach_permitted": True,
            "submission_method": "Partnership email or their report page for genuine reports only; ask before submitting research data.",
            "registration_required": False,
            "audience_relevance": "Low direct scam traffic; useful for research partnerships and public awareness.",
            "intelligence_value": "Low direct; medium via research collaboration.",
            "tos_considerations": "Intake is for real examples of scams, not a honeypot listing. | Do not post a research contact number as a scam report. | Sources: https://scamarchive.org/report ; https://cybersecurityreach.org/contribute",
            "privacy_considerations": "Submissions are reviewed and anonymized. Do not send caller personal data without an agreement.",
            "source_urls": ["https://scamarchive.org/report", "https://cybersecurityreach.org/contribute"],
            "source_note": "Verified 2026-12-21: report intake only; no public listing route for a researcher's own number.",
            "verification_status": "verified_policy",
            "score_factors": {"relevance": 8, "volume_likelihood": 0, "legitimacy": 9, "audience_quality": 8, "reputation": 9, "privacy_safety": 7, "false_positive_resistance": 7, "cost_efficiency": 9, "ease": 3},
        },
        {
            "name": "ScamAdviser",
            "url": "https://www.scamadviser.com/report-a-scam",
            "category": "Scam-report directory",
            "description": "Public scam-report and review directory for websites, phone numbers, crypto and more.",
            "geography": "Global",
            "audience_type": "Consumers checking numbers/websites before they call or pay",
            "publication_requirements": "Report form accepts reports; terms require truthful reports based on genuine experience.",
            "phone_numbers_permitted": False,
            "outreach_permitted": False,
            "submission_method": "Report form at /report-a-scam (account requirement not verified).",
            "registration_required": False,
            "audience_relevance": "High consumer traffic, but a pre-seeded research number is not a genuine scam report.",
            "intelligence_value": "None for honeypot placement; could be used later to report real scam numbers observed.",
            "tos_considerations": "Terms prohibit information that is not based on truth and experiences that are not genuine; review guidelines require a real experience with the reviewed site. | Do not list a honeypot number here. | Sources: https://www.scamadviser.com/terms-conditions ; https://www.scamadviser.com/review-guidelines",
            "privacy_considerations": "Public reports are visible to everyone; never include a real victim's data.",
            "source_urls": ["https://www.scamadviser.com/terms-conditions", "https://www.scamadviser.com/review-guidelines", "https://scamadviser.com/report-a-scam"],
            "source_note": "Verified 2026-12-21: report/submit only; terms conflict with a fake/research listing.",
            "verification_status": "verified_policy",
            "score_factors": {"relevance": 3, "volume_likelihood": 8, "legitimacy": 1, "audience_quality": 6, "reputation": 7, "privacy_safety": 4, "false_positive_resistance": 2, "cost_efficiency": 9, "ease": 5},
        },
        {
            "name": "Should I Answer",
            "url": "https://www.shouldianswer.com/",
            "category": "Scam-report directory",
            "description": "Community spam-call directory and app with phone number ratings and business owner profiles.",
            "geography": "Global / Europe",
            "audience_type": "Consumers checking unknown callers",
            "publication_requirements": "Community reports must describe the user's own honest experience; admins delete reviews for private numbers. Business owner information is separate.",
            "phone_numbers_permitted": False,
            "outreach_permitted": False,
            "submission_method": "Web report or Android app; company owner info via support email.",
            "registration_required": False,
            "audience_relevance": "High consumer traffic, but not a permitted honeypot listing.",
            "intelligence_value": "None for placement; can look up real caller numbers after inbound contacts.",
            "tos_considerations": "FAQ: reports must be honest, based on the user's experience; admins remove private numbers and ask users never to post reviews for private numbers. | The company-profile exception is for a real business number, not a research honeypot. | Sources: https://help.shouldianswer.net/help/faqen ; https://www.shouldianswer.com/solve-issues",
            "privacy_considerations": "Do not post personal or research numbers as fake community reviews.",
            "source_urls": ["https://help.shouldianswer.net/help/faqen", "https://www.shouldianswer.com/solve-issues", "https://www.shouldianswer.com/"],
            "source_note": "Verified 2026-12-21: FAQ and owner-info page checked; honeypot listing not allowed.",
            "verification_status": "verified_policy",
            "score_factors": {"relevance": 3, "volume_likelihood": 8, "legitimacy": 1, "audience_quality": 6, "reputation": 7, "privacy_safety": 4, "false_positive_resistance": 2, "cost_efficiency": 9, "ease": 5},
        },
        {
            "name": "WhoCalledMe UK",
            "url": "https://whocalledme.org.uk/",
            "category": "Scam-report directory",
            "description": "UK phone number lookup with community reports and separate business claims.",
            "geography": "United Kingdom",
            "audience_type": "UK consumers checking missed calls",
            "publication_requirements": "Guidelines: submit only what you experienced, including the number that appeared on your phone. Business claims need proof of line control and are labelled separately.",
            "phone_numbers_permitted": False,
            "outreach_permitted": False,
            "submission_method": "Web report form /reports/new/; free, no account.",
            "registration_required": False,
            "audience_relevance": "Good UK consumer audience, but pre-seeding research number is not allowed.",
            "intelligence_value": "None for placement; useful after real calls are received.",
            "tos_considerations": "Terms and guidelines require genuine experience ('Submit only what you experienced'; 'The number that appeared on your phone'). | A researcher could report calls genuinely received later, not advertise the number in advance. | Sources: https://whocalledme.org.uk/terms ; https://whocalledme.org.uk/community-guidelines ; https://whocalledme.org.uk/reports/new",
            "privacy_considerations": "Reports are public; do not include a victim's details.",
            "source_urls": ["https://whocalledme.org.uk/terms", "https://whocalledme.org.uk/community-guidelines", "https://whocalledme.org.uk/faq"],
            "source_note": "Verified 2026-12-21 (whocalledme.org.uk only; whocalledme.com not checked).",
            "verification_status": "verified_policy",
            "score_factors": {"relevance": 3, "volume_likelihood": 8, "legitimacy": 1, "audience_quality": 6, "reputation": 7, "privacy_safety": 4, "false_positive_resistance": 2, "cost_efficiency": 9, "ease": 5},
        },
        {
            "name": "800notes",
            "url": "https://800notes.com/",
            "category": "Scam-report directory",
            "description": "Reverse phone number comment directory where users discuss calls from particular numbers.",
            "geography": "United States / global",
            "audience_type": "Consumers looking up unknown callers",
            "publication_requirements": "Terms of service apply to comments; account requirement not verified.",
            "phone_numbers_permitted": False,
            "outreach_permitted": False,
            "submission_method": "Enter a number and post a comment on its thread.",
            "registration_required": False,
            "audience_relevance": "Moderate consumer audience; not for advertising a research line.",
            "intelligence_value": "None for placement.",
            "tos_considerations": "Terms prohibit content known to be false, inaccurate or misleading, and content for spamming. | A pre-seeded research number conflicts with those rules. | Source: https://800notes.com/nb/tos.aspx",
            "privacy_considerations": "Public comments; do not post personal data.",
            "source_urls": ["https://800notes.com/nb/tos.aspx", "https://800notes.com/"],
            "source_note": "Verified 2026-12-21: terms checked; no basis for a honeypot listing.",
            "verification_status": "verified_policy",
            "score_factors": {"relevance": 2, "volume_likelihood": 7, "legitimacy": 1, "audience_quality": 5, "reputation": 5, "privacy_safety": 4, "false_positive_resistance": 2, "cost_efficiency": 9, "ease": 5},
        },
        {
            "name": "CallerCenter",
            "url": "https://www.callercenter.com/about-us",
            "category": "Scam-report directory",
            "description": "Crowd-sourced phone-complaint directory for unsolicited calls.",
            "geography": "United States",
            "audience_type": "Consumers checking unfamiliar callers",
            "publication_requirements": "Consumers submit reports about calls they received. No public terms page addressing self-listings or honeypots was found.",
            "phone_numbers_permitted": False,
            "outreach_permitted": False,
            "submission_method": "Report or contact form on the site.",
            "registration_required": False,
            "audience_relevance": "Moderate consumer traffic; permission for research listing is unverified.",
            "intelligence_value": "None for placement.",
            "tos_considerations": "Site describes reactive consumer reports about calls received, not a research contact listing. | No public terms/guidelines page addressing self-listing was verified. | Sources: https://www.callercenter.com/about-us ; https://www.callercenter.com/contact-us",
            "privacy_considerations": "Public complaints; do not include a real victim's data.",
            "source_urls": ["https://www.callercenter.com/about-us", "https://www.callercenter.com/contact-us"],
            "source_note": "Verified 2026-12-21: no explicit permission for a honeypot listing; treat as not allowed.",
            "verification_status": "verified_policy",
            "score_factors": {"relevance": 2, "volume_likelihood": 6, "legitimacy": 2, "audience_quality": 5, "reputation": 4, "privacy_safety": 4, "false_positive_resistance": 2, "cost_efficiency": 9, "ease": 5},
        },
        {
            "name": "419eater forum",
            "url": "https://forum.419eater.com/viewtopic.php?t=176248",
            "category": "Scambait community",
            "description": "Long-running scambaiting discussion forum with bait write-ups and phone-bait audio.",
            "geography": "Global",
            "audience_type": "Scambaiters and scam researchers",
            "publication_requirements": "Phone numbers must be sourced to a scam mail, fake site or other verifiable evidence of scamming. Innocent third parties and hotline numbers are forbidden.",
            "phone_numbers_permitted": False,
            "outreach_permitted": False,
            "submission_method": "Forum post (registration required).",
            "registration_required": True,
            "audience_relevance": "High interest in scam baiting, but posting your own honeypot number violates the sourcing rule.",
            "intelligence_value": "None for placing own number; read-only learning resource.",
            "tos_considerations": "Rule: 'Do not post email addresses, profile links, or phone numbers without sourcing them to a scam mail, fake site, or other verifiable evidence of scamming.' | Do not post a research/honeypot number here. | Source: https://forum.419eater.com/viewtopic.php?t=176248",
            "privacy_considerations": "Forbids involving innocent third parties; public forum.",
            "source_urls": ["https://forum.419eater.com/viewtopic.php?t=176248"],
            "source_note": "Verified 2026-12-21: forum rules checked; own-number listing prohibited.",
            "verification_status": "verified_policy",
            "score_factors": {"relevance": 6, "volume_likelihood": 7, "legitimacy": 1, "audience_quality": 6, "reputation": 6, "privacy_safety": 3, "false_positive_resistance": 1, "cost_efficiency": 9, "ease": 4},
        },
        {
            "name": "ScamWarners forum",
            "url": "https://www.scamwarners.com/forum/",
            "category": "Scambait community",
            "description": "Victim-support and scam-database forum with rules for scam reports.",
            "geography": "Global",
            "audience_type": "Scam victims and anti-fraud volunteers",
            "publication_requirements": "Reports require evidence of scam activity and accurate information; posters are told to remove their own phone number and personal details.",
            "phone_numbers_permitted": False,
            "outreach_permitted": False,
            "submission_method": "Forum thread with evidence (account required).",
            "registration_required": True,
            "audience_relevance": "Victim-support audience; not a research-number listing platform.",
            "intelligence_value": "None for placement.",
            "tos_considerations": "Forum rules require evidence of scam activity and prohibit personal information about innocent parties; users are told to remove their own number. | Do not post a research/honeypot number here. | Sources: https://www.scamwarners.com/about ; https://www.scamwarners.com/forum/viewtopic.php?t=14881",
            "privacy_considerations": "Public forum focused on victim safety; never publish victim details.",
            "source_urls": ["https://www.scamwarners.com/about", "https://www.scamwarners.com/forum/viewtopic.php?t=14881", "https://www.scamwarners.com/forum/"],
            "source_note": "Verified 2026-12-21: rules checked; own-number listing not allowed.",
            "verification_status": "verified_policy",
            "score_factors": {"relevance": 5, "volume_likelihood": 5, "legitimacy": 1, "audience_quality": 5, "reputation": 7, "privacy_safety": 4, "false_positive_resistance": 2, "cost_efficiency": 9, "ease": 4},
        },
        {
            "name": "Reddit r/ScamNumbers",
            "url": "https://www.reddit.com/r/ScamNumbers/about",
            "category": "Scambait community",
            "description": "Subreddit for sharing scam phone numbers for baiting and prank calls.",
            "geography": "Global",
            "audience_type": "Scambaiters and curious callers",
            "publication_requirements": "Rules: all numbers must be of genuine scammers; personal numbers are prohibited; only company numbers are allowed.",
            "phone_numbers_permitted": False,
            "outreach_permitted": False,
            "submission_method": "Reddit post (account required).",
            "registration_required": True,
            "audience_relevance": "Very high traffic, but your honeypot is not a genuine scammer's number -> high removal/ban risk and wrong use.",
            "intelligence_value": "None for placement; do not encourage people to call your own research line as a 'scam number'.",
            "tos_considerations": "Explicit rules: 'All numbers must be of GENUINE scammers'; 'Do not post personal phone numbers'; only company numbers allowed. | A researcher's honeypot is not a genuine scammer's number. | Source: https://www.reddit.com/r/ScamNumbers/about",
            "privacy_considerations": "High risk of harassment and false reports if posted wrongly.",
            "source_urls": ["https://www.reddit.com/r/ScamNumbers/about"],
            "source_note": "Verified 2026-12-21: subreddit rules checked; own-number listing prohibited.",
            "verification_status": "verified_policy",
            "score_factors": {"relevance": 5, "volume_likelihood": 9, "legitimacy": 1, "audience_quality": 4, "reputation": 5, "privacy_safety": 2, "false_positive_resistance": 1, "cost_efficiency": 10, "ease": 6},
        },
        {
            "name": "Reddit r/scambait",
            "url": "https://www.reddit.com/r/scambait/",
            "category": "Scambait community",
            "description": "Scambaiting discussion community for stories and techniques.",
            "geography": "Global",
            "audience_type": "Scambaiters and curious readers",
            "publication_requirements": "Rules prohibit scam reports and calls to action against anyone; screenshots must remove identifying information. No permission found for publishing a member's own research number.",
            "phone_numbers_permitted": False,
            "outreach_permitted": False,
            "submission_method": "Reddit post (account required).",
            "registration_required": True,
            "audience_relevance": "Moderate; not a number-listing community and rules do not allow call-to-action posts.",
            "intelligence_value": "None for placement.",
            "tos_considerations": "No explicit permission for a research/honeypot number was found; current rules prohibit scam reports and calls to action. | Treat as not allowed unless a moderator confirms in writing. | Source: https://www.reddit.com/r/scambait/about/rules/",
            "privacy_considerations": "Public posts; remove identifying information.",
            "source_urls": ["https://www.reddit.com/r/scambait/about/rules/", "https://www.reddit.com/r/scambait/"],
            "source_note": "Verified 2026-12-21: rules checked; no permission for own-number listing.",
            "verification_status": "verified_policy",
            "score_factors": {"relevance": 4, "volume_likelihood": 5, "legitimacy": 1, "audience_quality": 4, "reputation": 5, "privacy_safety": 4, "false_positive_resistance": 2, "cost_efficiency": 10, "ease": 6},
        },
        {
            "name": "TechScammersUnited",
            "url": "https://techscammersunited.com/guidelines",
            "category": "Scambait community",
            "description": "Scambait and scam-warning forum that posts scammer numbers and information.",
            "geography": "Global",
            "audience_type": "Scambaiters and anti-fraud volunteers",
            "publication_requirements": "Posts are reviewed to verify the number is still active; posts not leading to a scammer are rejected and repeated bad posts may lead to suspension.",
            "phone_numbers_permitted": False,
            "outreach_permitted": False,
            "submission_method": "Forum post (registration required).",
            "registration_required": True,
            "audience_relevance": "High scambait traffic, but listing your own honeypot number will be rejected.",
            "intelligence_value": "None for placement.",
            "tos_considerations": "Guidelines: 'Numbers or posts not leading to a scammer will be rejected'; dead numbers rejected; repeated non-scammer info may cause suspension. | Source: https://techscammersunited.com/guidelines",
            "privacy_considerations": "Do not post innocent third-party numbers.",
            "source_urls": ["https://techscammersunited.com/guidelines"],
            "source_note": "Verified 2026-12-21: guidelines checked; own-number listing not allowed.",
            "verification_status": "verified_policy",
            "score_factors": {"relevance": 5, "volume_likelihood": 6, "legitimacy": 1, "audience_quality": 4, "reputation": 4, "privacy_safety": 3, "false_positive_resistance": 1, "cost_efficiency": 9, "ease": 4},
        },
        {
            "name": "ghana-scam-numbers (GitHub open dataset)",
            "url": "https://github.com/desmondknunoo/ghana-scam-numbers",
            "category": "Open-source scam directory",
            "description": "Open-source directory of Ghanaian scam phone numbers with a static web frontend.",
            "geography": "Ghana / global GitHub",
            "audience_type": "Developers and local consumers",
            "publication_requirements": "Additions are managed through pull requests and vetted based on evidence; purpose is numbers actively used by scammers.",
            "phone_numbers_permitted": False,
            "outreach_permitted": False,
            "submission_method": "Fork, edit data, open a pull request with evidence (GitHub account).",
            "registration_required": True,
            "audience_relevance": "Low for a research honeypot and outside its purpose.",
            "intelligence_value": "None for placement.",
            "tos_considerations": "Repo states submissions are vetted based on evidence and must be numbers actively used by scammers. | A research honeypot does not meet that purpose. | Source: https://github.com/desmondknunoo/ghana-scam-numbers",
            "privacy_considerations": "Public dataset; do not add non-scammer numbers.",
            "source_urls": ["https://github.com/desmondknunoo/ghana-scam-numbers"],
            "source_note": "Verified 2026-12-21: repo purpose/rules checked; own-number listing not allowed.",
            "verification_status": "verified_policy",
            "score_factors": {"relevance": 2, "volume_likelihood": 4, "legitimacy": 1, "audience_quality": 3, "reputation": 5, "privacy_safety": 4, "false_positive_resistance": 2, "cost_efficiency": 10, "ease": 5},
        },
    ]


def refresh_catalog(db: Session, keep_admin_status: bool = True) -> dict:
    """Upsert verified seed opportunities and recompute scores. Never changes admin status."""
    created = 0
    updated = 0
    rows = []
    for item in seed_opportunities():
        data = dict(item)
        data.setdefault("verified_at", VERIFIED_ON)
        row = db.query(DistributionOpportunity).filter_by(url=data["url"], name=data["name"]).first()
        if row is None:
            row = DistributionOpportunity(**{k: data[k] for k in (
                "name", "url", "category", "description", "geography", "audience_type", "publication_requirements",
                "phone_numbers_permitted", "outreach_permitted", "submission_method", "registration_required",
                "audience_relevance", "intelligence_value", "tos_considerations", "privacy_considerations",
                "source_urls", "source_note", "verification_status", "verified_at", "score_factors",
            ) if k in data})
            row.source = "catalog"
            db.add(row)
            created += 1
        else:
            for field in (
                "category", "description", "geography", "audience_type", "publication_requirements",
                "phone_numbers_permitted", "outreach_permitted", "submission_method", "registration_required",
                "audience_relevance", "intelligence_value", "tos_considerations", "privacy_considerations",
                "source_urls", "source_note", "verification_status", "score_factors",
            ):
                setattr(row, field, data.get(field))
            row.source = row.source or "catalog"
            updated += 1
        result = scoring.score_opportunity(row)
        row.score = result["score"]
        row.rating = result["rating"]
        row.why_recommended = result["why_recommended"]
        row.disadvantages = result["disadvantages"]
        row.recommended_action = result["recommended_action"]
        rows.append(row)
    db.commit()
    return {"created": created, "updated": updated, "total": len(rows)}
