"""Rule-based warning-sign detector for English and Hinglish scam patterns."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Pattern, Tuple

SEVERITY_WEIGHTS: Dict[str, float] = {
    "LOW": 0.12,
    "MEDIUM": 0.25,
    "HIGH": 0.42,
}

# Negation cues used to avoid false positives on genuine security warnings
# (e.g., "NEVER share this OTP with anyone")
SAFE_NEGATION_RE = re.compile(
    r"\b(never share|do not share|don't share|mat bataye|kisi ko na de|kisi se share na)\b",
    flags=re.IGNORECASE,
)


@dataclass
class WarningSign:
    """Structured explanation for a single detected scam indicator."""

    code: str
    label: str
    severity: str  # "LOW" | "MEDIUM" | "HIGH"
    matched_text: str
    explanation: str
    category_hint: str = ""

    @property
    def weight(self) -> float:
        return SEVERITY_WEIGHTS.get(self.severity, 0.15)


_RULE_SPECS: List[Tuple[str, str, str, Pattern[str], str, str]] = [
    (
        "ADVANCE_FEE",
        "Upfront Fee / Deposit Demand",
        "HIGH",
        re.compile(
            r"\b(?:registration\s+fee|processing\s+fee|security\s+deposit|training\s+fee|"
            r"refundable\s+(?:fee|deposit|bond)|portal\s+(?:fee|activation)|verification\s+(?:fee|charge|tax)|"
            r"prepaid\s+(?:recharge|task)|"
            r"(?:pay|paying|deposit|recharge|transfer|send)\s+(?:a\s+fee\s+of\s+)?(?:rs\.?|inr|₹)\s*\d[\d,]*|"
            r"complete\s+(?:your\s+)?registration\s+by\s+paying|"
            r"(?:rs\.?|inr|₹)\s*\d[\d,]*\s*(?:registration|processing|deposit|fee|jama\s+kare|bheje))\b",
            re.IGNORECASE,
        ),
        "Legitimate employers, internships, scholarships, and government schemes never ask you to pay a fee or deposit money to confirm selection.",
        "fake_job",
    ),
    (
        "TASK_SCAM_PATTERN",
        "Suspicious Online Task / Daily Earning Trap",
        "HIGH",
        re.compile(
            r"\b(?:lik(?:e|ing)\s+(?:youtube|instagram|videos?)|subscrib(?:e|ing)\s+channels?|"
            r"rate\s+5\s+stars?|vip\s+task|merchant\s+order\s+tasks?|withdraw\s+(?:your\s+)?(?:balance|commission)|"
            r"daily\s+(?:income|task|earning)|ghar\s+baithe.*kamao|roz\s+(?:rs\.?|₹)?\s*\d+.*kamao)\b",
            re.IGNORECASE,
        ),
        "Promises of easy money for liking videos or rating listings followed by 'VIP/prepaid' deposit unlocks are classic task-scam patterns.",
        "task_scam",
    ),
    (
        "UNREALISTIC_OFFER",
        "Unrealistic Salary / Instant No-Interview Offer",
        "MEDIUM",
        re.compile(
            r"\b(?:no\s+interview\s+(?:required)?|bina\s+interview|direct\s+joining|"
            r"guaranteed\s+(?:income|salary|rs\.?|₹)|"
            r"earn\s+(?:rs\.?|inr|₹)?\s*\d[\d,]*\s*(?:daily|per\s+day)|"
            r"free\s+laptop|cash\s+(?:reward|bonus|grant))\b",
            re.IGNORECASE,
        ),
        "Unusually high daily earnings or instant hiring without a real interview are common hooks used to lure victims.",
        "fake_job",
    ),
    (
        "URGENCY_PRESSURE",
        "Artificial Urgency / Pressure Tactics",
        "MEDIUM",
        re.compile(
            r"\b(?:act\s+now|claim\s+now|apply\s+within\s+\d+\s+hours?|within\s+\d+\s+hours?|"
            r"expires?\s+(?:today|tonight|midnight)|final\s+(?:notice|reminder)|last\s+chance|"
            r"last\s+date\s+(?:for\s+\w+\s+)?(?:is\s+)?today|deadline\s+(?:is\s+)?today|"
            r"immediately|right\s+now|turant|jaldi|aaj\s+raat|band\s+ho\s+jayega|atak\s+gayi)\b",
            re.IGNORECASE,
        ),
        "Scammers create panic or tight deadlines ('within 2 hours', 'today', 'turant') so you act before verifying.",
        "phishing_url",
    ),
    (
        "ACCOUNT_SUSPENSION_LURE",
        "Fake Account Suspension / KYC Threat",
        "HIGH",
        re.compile(
            r"\b(?:account\s+(?:has\s+been\s+)?(?:temporarily\s+)?suspended|"
            r"permanent\s+account\s+block|kyc\s+(?:pending|expired|incomplete|update)|"
            r"connection\s+will\s+be\s+disconnected|khata\s+.*band|suspicious\s+login\s+detected|"
            r"redelivery\s+fee|parcel\s+could\s+not\s+be\s+delivered)\b",
            re.IGNORECASE,
        ),
        "Threats of bank account blocking, KYC expiry, or power disconnection are used to trick users into clicking phishing links.",
        "phishing_url",
    ),
    (
        "GOVT_SCHOLARSHIP_LURE",
        "Unofficial Govt / Scholarship Claim Lure",
        "MEDIUM",
        re.compile(
            r"\b(?:sarkari\s+yojana|pm\s+.*yojana|direct\s+benefit\s+transfer\s+approved|"
            r"unclaimed\s+.*subsidy|scholarship\s+(?:disbursement|approved|bonus|list\s+me\s+aaya)|"
            r"yojana\s+update)\b",
            re.IGNORECASE,
        ),
        "Fraudsters impersonate government schemes and student scholarships; always verify schemes directly on official .gov.in portals.",
        "scholarship_govt",
    ),
    (
        "TELEGRAM_WHATSAPP_REDIRECT",
        "Off-Platform Telegram / Unverified Handle Redirect",
        "LOW",
        re.compile(
            r"(?:telegram\s+@[a-zA-Z0-9_]+|message\s+@[a-zA-Z0-9_]+|join\s+telegram|@[a-zA-Z0-9_]*task[a-zA-Z0-9_]*|@[a-zA-Z0-9_]*hr_[a-zA-Z0-9_]*)",
            re.IGNORECASE,
        ),
        "Moving recruitment or financial claims onto anonymous Telegram handles is a common red flag in task and job scams.",
        "task_scam",
    ),
]

# Credential harvesting pattern checked separately with negation guard
CREDENTIAL_REQUEST_RE = re.compile(
    r"\b(?:(?:send|share|enter|submit|verify|update|provide|bheje|dale)\s+(?:your\s+|apna\s+)?"
    r"(?:aadhaar|aadhar|pan|otp|cvv|atm\s+pin|upi\s+pin|debit\s+card|bank\s+(?:account|details|khata)|ifsc)|"
    r"(?:aadhaar|aadhar|pan|bank\s+account|debit\s+card)\s*(?:,|and|&|aur)\s*(?:otp|pin|pan|bank))\b",
    re.IGNORECASE,
)


def detect_warning_signs(text: str) -> List[WarningSign]:
    """Scan message text for rule-based fraud and scam warning signs."""
    if not text:
        return []

    signs: List[WarningSign] = []
    seen_codes = set()

    for code, label, severity, pattern, explanation, cat_hint in _RULE_SPECS:
        match = pattern.search(text)
        if match and code not in seen_codes:
            seen_codes.add(code)
            signs.append(
                WarningSign(
                    code=code,
                    label=label,
                    severity=severity,
                    matched_text=match.group(0),
                    explanation=explanation,
                    category_hint=cat_hint,
                )
            )

    # Check credential / OTP / Aadhaar harvesting ONLY if not a legitimate security warning
    if not SAFE_NEGATION_RE.search(text):
        cred_match = CREDENTIAL_REQUEST_RE.search(text)
        if cred_match:
            signs.append(
                WarningSign(
                    code="CREDENTIAL_HARVEST",
                    label="Sensitive Credential / KYC / OTP Request",
                    severity="HIGH",
                    matched_text=cred_match.group(0),
                    explanation=(
                        "Asking for Aadhaar, PAN, OTP, PIN, or bank details via SMS/WhatsApp/links "
                        "is a strong indicator of identity theft or financial fraud."
                    ),
                    category_hint="scholarship_govt",
                )
            )

    return signs


def compute_rule_risk_score(signs: List[WarningSign]) -> float:
    """Aggregate warning-sign weights into a bounded [0.0, 1.0] risk score."""
    if not signs:
        return 0.0
    total = sum(s.weight for s in signs)
    return min(1.0, round(total, 4))
