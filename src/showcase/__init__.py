"""Public live feed of administrator-approved honeypot conversations.

Nothing appears on the public site unless an administrator approves a conversation.
Every public field passes through a phone-number scrubber so no research or personal
phone number is ever published. Private identifiers, handles, IPs, tracked-link tokens,
tracking hits and raw contact records are never included in the public payload.
"""
