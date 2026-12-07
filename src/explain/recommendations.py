"""Category-specific safety recommendations and mandatory honesty disclaimer."""

from __future__ import annotations

from typing import Dict, List

from src.config import MANDATORY_DISCLAIMER

CATEGORY_ADVICE: Dict[str, List[str]] = {
    "fake_job": [
        "Never pay registration, training, ID-card, or refundable security fees for a job or internship.",
        "Verify the offer directly on the company's official careers portal (e.g., careers page or NCS.gov.in).",
        "Be wary of instant selection without a proper interview or recruiters operating only on WhatsApp/Telegram.",
        "If you already paid money or shared documents, report immediately on cybercrime.gov.in or call 1930.",
    ],
    "task_scam": [
        "Do NOT deposit or 'recharge' money to unlock VIP tasks or withdraw accumulated commission.",
        "Genuine companies do not pay high daily income for liking YouTube videos, rating maps, or Telegram clicks.",
        "Exit and block the WhatsApp/Telegram group and do not install unknown APK apps.",
        "If financial loss occurred, report immediately at cybercrime.gov.in or call the national helpline 1930.",
    ],
    "scholarship_govt": [
        "Verify all scholarships and welfare schemes exclusively on official .gov.in portals (e.g., scholarships.gov.in).",
        "Never enter Aadhaar, PAN, bank account details, or OTPs on third-party links or social media forms.",
        "Government grants and scholarships never require an upfront processing or verification fee.",
        "Report fake government/scholarship portals at cybercrime.gov.in or dial 1930.",
    ],
    "phishing_url": [
        "Do NOT click the link, log in, or enter OTP/PIN/card details on the target page.",
        "Open your bank, courier, or service app manually instead of using links inside SMS/WhatsApp/emails.",
        "Check the exact domain spelling carefully (official Indian government sites end in .gov.in or .nic.in).",
        "Report suspicious phishing links or unauthorized transactions at cybercrime.gov.in or call 1930.",
    ],
    "legitimate": [
        "Indicators suggest low risk, but always double-check the sender before acting on financial or personal requests.",
        "Never share OTPs, ATM/UPI PINs, or passwords with anyone—even if a message claims to be from support.",
        "When in doubt, navigate manually to the official website or call the verified customer care number.",
    ],
}


def get_recommendations(category: str, risk_level: str) -> Dict[str, object]:
    """Return tailored safety tips and mandatory disclaimer for a prediction."""
    tips = list(CATEGORY_ADVICE.get(category, CATEGORY_ADVICE["phishing_url"]))
    if risk_level in {"MEDIUM", "HIGH"} and category == "legitimate":
        tips = list(CATEGORY_ADVICE["phishing_url"])
    return {
        "tips": tips,
        "disclaimer": MANDATORY_DISCLAIMER,
    }
