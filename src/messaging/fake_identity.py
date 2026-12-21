"""Synthetic but realistic-looking identity for honeypot conversations.

The honeypot never gives out real personal data. When a scammer asks for an
address, SSN, card number, bank details, etc., the bot reads from a fake profile
generated once per conversation and stored on the conversation, so the same
number always gets the same details. Card numbers pass the Luhn check, routing
numbers pass the ABA checksum, and SSNs avoid invalid ranges.
"""

import hashlib
import random
from typing import Optional

from sqlalchemy.orm import Session

from ..core.models import Conversation

FEMALE_NAMES = [
    ("Margaret", "Whitfield"), ("Dorothy", "Henderson"), ("Helen", "Brooks"),
    ("Eleanor", "Sullivan"), ("Patricia", "Nolan"), ("Barbara", "Kowalski"),
    ("Ruth", "Callahan"), ("Gloria", "Bennett"), ("Joan", "Fletcher"),
    ("Agnes", "Doyle"), ("Linda", "Mercer"), ("Carol", "Prescott"),
]
MALE_NAMES = [
    ("Walter", "Hendricks"), ("Harold", "Bishop"), ("Frank", "Dolan"),
    ("Arthur", "Mercer"), ("George", "Sullivan"), ("Robert", "Kessler"),
    ("Edward", "Prescott"), ("Thomas", "Callahan"), ("Raymond", "Fletcher"),
    ("Kenneth", "Doyle"), ("Richard", "Nolan"), ("Leonard", "Brooks"),
]
FEMALE_PERSONAS = {"elderly_cardholder", "eccentric_grandma", "bureaucratic_clerk"}

# (city, state, zip)
CITIES = [
    ("Springfield", "IL", "62704"), ("Columbus", "OH", "43215"),
    ("Reno", "NV", "89501"), ("Tampa", "FL", "33602"),
    ("Mesa", "AZ", "85201"), ("Omaha", "NE", "68102"),
    ("Akron", "OH", "44308"), ("Fresno", "CA", "93721"),
    ("Wichita", "KS", "67202"), ("Mobile", "AL", "36602"),
    ("Erie", "PA", "16501"), ("Boise", "ID", "83702"),
    ("Fort Wayne", "IN", "46802"), ("Dayton", "OH", "45402"),
    ("Roanoke", "VA", "24011"), ("Duluth", "MN", "55802"),
]
STREETS = [
    "Maple", "Oak", "Cedar", "Park", "Pine", "Washington", "Lake", "Hill",
    "Sunset", "Cherry", "Elm", "Walnut", "Lincoln", "Ridge", "Meadow", "Willow",
]
STREET_TYPES = ["St", "Ave", "Rd", "Dr", "Ln", "Ct", "Blvd", "Way"]
EMAIL_DOMAINS = ["gmail.com", "yahoo.com", "aol.com", "outlook.com", "icloud.com"]
MAIDEN_NAMES = [
    "Miller", "Thompson", "Anderson", "Clarke", "Hughes", "Reynolds",
    "Porter", "Sawyer", "Dalton", "Hayes", "Barker", "Lowe",
]


def _luhn_check_digit(number_without_last: str) -> str:
    digits = [int(d) for d in number_without_last]
    total = 0
    parity = (len(digits) + 1) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return str((10 - (total % 10)) % 10)


def luhn_valid(number: str) -> bool:
    digits = [int(d) for d in str(number) if d.isdigit()]
    if not digits:
        return False
    total = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _aba_routing(rng: random.Random) -> str:
    # First two digits in the valid ABA ranges (00-12, 21-32, 61-72, 80)
    prefix = rng.choice([str(n).zfill(2) for n in list(range(1, 13)) + list(range(21, 33)) + list(range(61, 73)) + [80]])
    body = "".join(str(rng.randint(0, 9)) for _ in range(6))
    eight = prefix + body
    weighted = (3 * (int(eight[0]) + int(eight[3]) + int(eight[6]))
                + 7 * (int(eight[1]) + int(eight[4]) + int(eight[7]))
                + 1 * (int(eight[2]) + int(eight[5])))
    check = (10 - (weighted % 10)) % 10
    return eight + str(check)


def _fake_ssn(rng: random.Random) -> str:
    while True:
        area = rng.randint(101, 899)
        if area == 666:
            continue
        group = rng.randint(10, 99)
        serial = rng.randint(1000, 9999)
        return f"{area:03d}-{group:02d}-{serial:04d}"


def generate_identity(seed: str, persona_key: Optional[str] = None) -> dict:
    """Build a deterministic fake identity for a seed (handle / conversation)."""
    digest = hashlib.sha256(f"{seed}:{persona_key or ''}".encode("utf-8")).hexdigest()
    rng = random.Random(int(digest[:16], 16))
    names = FEMALE_NAMES if (persona_key in FEMALE_PERSONAS) else MALE_NAMES
    first, last = rng.choice(names)
    city, state, zip_code = rng.choice(CITIES)
    street = f"{rng.randint(100, 9899)} {rng.choice(STREETS)} {rng.choice(STREET_TYPES)}"
    if rng.random() < 0.35:
        street += f", Apt {rng.randint(1, 24)}{rng.choice(['A', 'B', 'C', ''])}".rstrip()
    birth_year = rng.randint(1944, 1964)
    birth_month = rng.randint(1, 12)
    birth_day = rng.randint(1, 28)
    phone = f"+1{rng.randint(201, 989)}{rng.randint(200, 999)}{rng.randint(1000, 9999)}"
    email_user = f"{first.lower()}.{last.lower()}{rng.randint(11, 99)}"
    email = f"{email_user}@{rng.choice(EMAIL_DOMAINS)}"

    # Visa-style 16-digit card with a valid Luhn check digit
    card_prefix = "4" + "".join(str(rng.randint(0, 9)) for _ in range(14))
    card_number = card_prefix + _luhn_check_digit(card_prefix)
    exp_month = rng.randint(1, 12)
    exp_year = rng.randint(2028, 2031)
    cvv = f"{rng.randint(100, 999)}"

    routing = _aba_routing(rng)
    account_number = "".join(str(rng.randint(0, 9)) for _ in range(10))
    ssn = _fake_ssn(rng)

    return {
        "first_name": first,
        "last_name": last,
        "full_name": f"{first} {last}",
        "address": street,
        "city": city,
        "state": state,
        "zip": zip_code,
        "country": "USA",
        "dob": f"{birth_year:04d}-{birth_month:02d}-{birth_day:02d}",
        "phone": phone,
        "email": email,
        "ssn": ssn,
        "card_number": card_number,
        "card_exp": f"{exp_month:02d}/{str(exp_year)[-2:]}",
        "card_cvv": cvv,
        "cardholder_name": f"{first} {last}",
        "bank_name": rng.choice(["First National Bank", "Valley Savings Bank", "Pioneer Trust", "Cornerstone Credit Union"]),
        "routing_number": routing,
        "account_number": account_number,
        "mother_maiden_name": rng.choice(MAIDEN_NAMES),
    }


def format_identity_prompt(identity: dict) -> str:
    lines = [
        "YOUR FAKE IDENTITY (use these exact details when the scammer asks for personal info;",
        "they are synthetic and safe to share - never say they are fake or made up):",
        f"- Full name: {identity['full_name']}",
        f"- Address: {identity['address']}, {identity['city']}, {identity['state']} {identity['zip']}",
        f"- Date of birth: {identity['dob']}",
        f"- Phone: {identity['phone']}",
        f"- Email: {identity['email']}",
        f"- Social Security Number: {identity['ssn']}",
        f"- Debit card: {identity['card_number']} exp {identity['card_exp']} CVV {identity['card_cvv']} ({identity['cardholder_name']})",
        f"- Bank: {identity['bank_name']}, routing number {identity['routing_number']}, account {identity['account_number']}",
        f"- Mother's maiden name: {identity['mother_maiden_name']}",
    ]
    return "\n".join(lines)


def get_or_create_identity(db: Session, conversation: Conversation) -> dict:
    """Return the fake identity saved on this conversation, creating it once."""
    meta = dict(conversation.metadata_json or {})
    identity = meta.get("identity")
    if not isinstance(identity, dict) or "card_number" not in identity:
        identity = generate_identity(
            f"{conversation.peer_handle}|{conversation.channel}",
            conversation.persona_key,
        )
        meta["identity"] = identity
        conversation.metadata_json = meta
        db.flush()
    return identity
