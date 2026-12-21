"""Reporting destinations and evidence classification labels.

PackieAI never submits reports automatically. These are links and notes for
the user to review and submit themselves.
"""

CLASSIFICATION_LABELS = {
    "verified_observation": "VERIFIED OBSERVATION - preserved directly from original communications or provider records",
    "third_party_intel": "THIRD-PARTY INTELLIGENCE - obtained from external lookup providers",
    "ai_assessment": "AI-GENERATED ASSESSMENT - machine interpretation that needs human verification",
    "unconfirmed_lead": "UNCONFIRMED LEAD - possible link that is not independently established",
}

REPORTING_DESTINATIONS = [
    {"name": "FBI Internet Crime Complaint Center (IC3)", "url": "https://www.ic3.gov/", "use_for": "Cyber-enabled fraud, online scams, cryptocurrency fraud"},
    {"name": "Federal Trade Commission (FTC)", "url": "https://reportfraud.ftc.gov/", "use_for": "Consumer fraud, identity theft, business impersonation"},
    {"name": "Local law enforcement", "url": None, "use_for": "Threats, ongoing financial loss, urgent safety issues (call local emergency line if in danger)"},
    {"name": "Telecommunications carrier", "url": None, "use_for": "Report the abusive number to the carrier or use the FCC complaint form at https://consumercomplaints.fcc.gov/"},
    {"name": "Domain registrar", "url": None, "use_for": "Find the registrar in WHOIS/RDAP, then use its abuse report form"},
    {"name": "Hosting provider / abuse contact", "url": None, "use_for": "Send abuse reports to the hosting provider shown in lookup results"},
    {"name": "Cryptocurrency exchange", "url": None, "use_for": "If a wallet is linked to an exchange, contact the exchange compliance team"},
    {"name": "Canadian Anti-Fraud Centre", "url": "https://www.antifraudcentre-centreantifraude.ca/", "use_for": "Scams affecting Canadian residents"},
    {"name": "Action Fraud (UK)", "url": "https://www.actionfraud.police.uk/", "use_for": "Scams affecting UK residents"},
]
