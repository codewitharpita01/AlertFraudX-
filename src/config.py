"""Central configuration, constants, and paths for AlertFraudX."""

from pathlib import Path
from typing import Dict, List, Tuple

# Project root directory
BASE_DIR: Path = Path(__file__).resolve().parent.parent

# Data directories
DATA_DIR: Path = BASE_DIR / "data"
RAW_DATA_DIR: Path = DATA_DIR / "raw"
SYNTHETIC_DATA_DIR: Path = DATA_DIR / "synthetic"
PROCESSED_DATA_DIR: Path = DATA_DIR / "processed"

# Model & artifact directories
MODELS_DIR: Path = BASE_DIR / "models"
EVAL_PLOTS_DIR: Path = MODELS_DIR / "evaluation_plots"
TEXT_MODEL_PATH: Path = MODELS_DIR / "text_model.joblib"
URL_MODEL_PATH: Path = MODELS_DIR / "url_model.joblib"
MODEL_COMPARISON_PATH: Path = MODELS_DIR / "model_comparison.json"

# Database path (runtime SQLite store)
DB_PATH: Path = DATA_DIR / "alertfraudx_history.db"

# Target scam & legitimate class identifiers
CATEGORIES: List[str] = [
    "fake_job",
    "task_scam",
    "scholarship_govt",
    "phishing_url",
    "legitimate",
]

SCAM_CATEGORIES: List[str] = [c for c in CATEGORIES if c != "legitimate"]

CATEGORY_DISPLAY_NAMES: Dict[str, str] = {
    "fake_job": "Fake Job / Internship Offer",
    "task_scam": "Work-From-Home & Online Task Scam",
    "scholarship_govt": "Fake Scholarship / Govt Scheme Scam",
    "phishing_url": "Phishing Message / Suspicious URL",
    "legitimate": "Legitimate / Safe Message",
}

CATEGORY_DESCRIPTIONS: Dict[str, str] = {
    "fake_job": (
        "Fraudulent recruitment or internship messages promising unrealistic pay, "
        "instant hiring without interviews, or demanding registration/training/document fees."
    ),
    "task_scam": (
        "Part-time online task scams (YouTube likes, app reviews, Telegram tasks) "
        "promising daily income and asking victims to deposit money to unlock higher payouts."
    ),
    "scholarship_govt": (
        "Fake scholarship, subsidy, or government welfare schemes requesting Aadhaar, PAN, "
        "OTP, or bank details with urgent 'claim now' links."
    ),
    "phishing_url": (
        "Deceptive messages or lookalike links impersonating banks, delivery services, "
        "or portals to steal credentials, KYC data, or payments."
    ),
    "legitimate": (
        "Normal personal, transactional, academic, or official communications without "
        "fraudulent manipulation or suspicious credential/fee traps."
    ),
}

# Hybrid Risk Score thresholds (0 to 100 scale)
RISK_THRESHOLDS: Dict[str, Tuple[int, int]] = {
    "LOW": (0, 34),
    "MEDIUM": (35, 64),
    "HIGH": (65, 100),
}

# Input limits for validation & safety
MAX_MESSAGE_LENGTH: int = 5000
MAX_URL_LENGTH: int = 2048

# Mandatory honesty & safety disclaimer shown on all results and About page
MANDATORY_DISCLAIMER: str = (
    "This is an ML-based estimate, not a verified fact. "
    "Verify through official websites/helplines."
)

# Curated trusted reference domains for typosquatting / lookalike checks
TRUSTED_DOMAINS: List[str] = [
    "gov.in",
    "nic.in",
    "scholarships.gov.in",
    "uidai.gov.in",
    "incometax.gov.in",
    "cybercrime.gov.in",
    "pmkisan.gov.in",
    "ugc.gov.in",
    "aicte-india.org",
    "ncs.gov.in",
    "sbi.co.in",
    "onlinesbi.sbi",
    "rbi.org.in",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "paytm.com",
    "phonepe.com",
    "indiapost.gov.in",
    "naukri.com",
    "linkedin.com",
    "internshala.com",
    "google.com",
    "microsoft.com",
    "amazon.in",
    "flipkart.com",
]

# Known URL shortener hostnames
URL_SHORTENERS: set[str] = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
    "rebrand.ly",
    "short.io",
    "clk.sh",
    "bit.do",
}

# Commonly abused low-cost / suspicious TLDs in phishing & scam campaigns
SUSPICIOUS_TLDS: set[str] = {
    ".xyz",
    ".top",
    ".click",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".buzz",
    ".club",
    ".icu",
    ".loan",
    ".win",
    ".work",
    ".vip",
    ".info",
    ".online",
    ".site",
    ".live",
    ".link",
    ".cam",
    ".rest",
}

# Suspicious lexical keywords inside URLs
URL_SUSPICIOUS_KEYWORDS: List[str] = [
    "login",
    "signin",
    "verify",
    "verification",
    "claim",
    "free",
    "kyc",
    "update",
    "secure",
    "bonus",
    "reward",
    "scholarship",
    "yojana",
    "offer",
    "confirm",
    "wallet",
    "otp",
    "refund",
    "suspended",
    "urgent",
    "job",
    "apply-now",
    "task",
    "earn",
]
