"""PII masking utilities to protect user privacy before storing analysis history."""

from __future__ import annotations

import re

# Ordered from longest / most specific patterns to shorter patterns
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b", re.IGNORECASE)
CARD_OR_BANK_RE = re.compile(r"\b(?:\d[\s-]?){13,19}\b")
AADHAAR_RE = re.compile(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b")
PHONE_RE = re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)")
OTP_CONTEXT_RE = re.compile(
    r"\b(otp|pin|passcode|verification\s+code|code)\b(\s*(?:is|:|=|-)?\s*)(\d{4,8})\b",
    re.IGNORECASE,
)
OTP_BEFORE_RE = re.compile(
    r"\b(\d{4,8})\b(\s+(?:is\s+your\s+|is\s+the\s+)?(?:otp|pin|passcode|verification\s+code))\b",
    re.IGNORECASE,
)


def mask_sensitive_data(text: str) -> str:
    """Mask emails, PANs, bank/card numbers, Aadhaar, phone numbers, and OTPs."""
    if not text:
        return ""

    masked = EMAIL_RE.sub("[EMAIL-MASKED]", text)
    masked = PAN_RE.sub("[PAN-MASKED]", masked)
    masked = CARD_OR_BANK_RE.sub("[CARD/ACCT-MASKED]", masked)
    masked = AADHAAR_RE.sub("[AADHAAR-MASKED]", masked)
    masked = PHONE_RE.sub("[PHONE-MASKED]", masked)
    masked = OTP_CONTEXT_RE.sub(r"\1\2[OTP-MASKED]", masked)
    masked = OTP_BEFORE_RE.sub(r"[OTP-MASKED]\2", masked)
    return masked
