"""Lexical URL validation, feature extraction, and typosquatting detection.

SECURITY GUARANTEE:
This module inspects URL strings purely lexically via urllib.parse and regex.
It NEVER resolves DNS, opens sockets, fetches HTTP headers, or visits URLs.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from src.config import (
    MAX_URL_LENGTH,
    SUSPICIOUS_TLDS,
    TRUSTED_DOMAINS,
    URL_SHORTENERS,
    URL_SUSPICIOUS_KEYWORDS,
)
from src.features.warning_rules import WarningSign

URL_FEATURE_NAMES: List[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "digit_ratio",
    "num_subdomains",
    "num_query_params",
    "has_at_symbol",
    "is_https",
    "has_ip_host",
    "has_punycode",
    "is_shortener",
    "suspicious_tld",
    "suspicious_keyword_count",
    "typosquat_similarity",
    "special_char_count",
]

DISALLOWED_SCHEMES = {"javascript", "data", "vbscript", "file", "about"}
HOST_FORMAT_RE = re.compile(r"^[a-zA-Z0-9.-]+$")


def validate_url_input(raw_url: str) -> Tuple[bool, str, str]:
    """Validate URL syntax lexically without performing any network call.

    Returns:
        (is_valid, normalized_url, error_message)
    """
    if raw_url is None or not isinstance(raw_url, str):
        return False, "", "Please enter a URL string to analyze."

    cleaned = raw_url.strip()
    if not cleaned:
        return False, "", "URL cannot be empty."

    if len(cleaned) > MAX_URL_LENGTH:
        return False, "", f"URL exceeds maximum length of {MAX_URL_LENGTH} characters."

    if any(ch.isspace() for ch in cleaned):
        return False, "", "Invalid URL: spaces or line breaks are not allowed in a single URL."

    lower = cleaned.lower()
    for scheme in DISALLOWED_SCHEMES:
        if lower.startswith(f"{scheme}:"):
            return False, "", f"Unsafe or unsupported URL scheme '{scheme}:' rejected."

    normalized = cleaned if "://" in cleaned else f"http://{cleaned}"
    try:
        parsed = urlparse(normalized)
    except Exception:
        return False, "", "Could not parse URL syntax."

    if parsed.scheme.lower() not in {"http", "https"}:
        return False, "", f"Only http/https URLs are supported (got '{parsed.scheme}')."

    host = (parsed.hostname or "").strip().lower()
    if not host or ("." not in host and not _is_ip_address(host)):
        return False, "", "Invalid URL: missing a valid domain name or IP host."

    if not _is_ip_address(host) and not HOST_FORMAT_RE.match(host):
        return False, "", "Invalid characters detected in hostname."

    return True, normalized, ""


def _is_ip_address(host: str) -> bool:
    """Return True if host is an IPv4 or IPv6 literal."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two short strings."""
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_homoglyphs(text: str) -> str:
    """Normalize common visual lookalike substitutions (0->o, 1->l, rn->m)."""
    return (
        text.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("5", "s")
        .replace("rn", "m")
    )


def detect_typosquatting(host: str) -> Optional[str]:
    """Check if hostname looks like an impersonation of a trusted reference domain."""
    if not host or _is_ip_address(host):
        return None

    clean_host = host.lower().lstrip("www.")
    # Exact match or genuine subdomain of a trusted domain is NOT typosquatting
    for td in TRUSTED_DOMAINS:
        if clean_host == td or clean_host.endswith(f".{td}"):
            return None

    norm_host = _normalize_homoglyphs(clean_host)
    # Strip TLD/hyphens to inspect brand tokens too (e.g. scholarships-gov-in.xyz)
    host_flat = re.sub(r"[^a-z0-9]", "", norm_host)

    for td in TRUSTED_DOMAINS:
        td_root = td.split(".")[0]
        td_flat = re.sub(r"[^a-z0-9]", "", td)

        # 1. Domain-level edit distance (1-2 chars away from trusted domain)
        if _levenshtein(norm_host, td) <= 2:
            return td

        # 2. Trusted domain glued inside a hyphenated fake host (e.g. gov-in-scholarship.buzz)
        if len(td_flat) >= 5 and td_flat in host_flat:
            return td

        # 3. Brand root token inside suspicious host (e.g. sbi-kyc-update.top)
        if len(td_root) >= 3 and td_root not in {"gov", "nic", "com", "org", "net"}:
            if re.search(rf"(?:^|[.-]){re.escape(td_root)}(?:[.-]|$)", norm_host):
                return td

    return None


def extract_url_lexical_features(url: str) -> Dict[str, float]:
    """Extract purely lexical features from a URL string (zero network calls)."""
    normalized = url.strip()
    if "://" not in normalized:
        normalized = f"http://{normalized}"
    parsed = urlparse(normalized)

    host = (parsed.hostname or "").lower()
    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}" if parsed.query else (parsed.path or "")
    full_lower = normalized.lower()

    is_ip = 1.0 if _is_ip_address(host) else 0.0
    num_dots = float(host.count("."))
    num_subdomains = float(max(0, host.count(".") - 1)) if not is_ip and host else 0.0
    num_digits = float(sum(ch.isdigit() for ch in normalized))
    url_len = float(len(normalized))

    # TLD check
    tld = ""
    if "." in host and not is_ip:
        tld = "." + host.rsplit(".", 1)[-1]
    suspicious_tld = 1.0 if tld in SUSPICIOUS_TLDS else 0.0

    # Shortener check (exact host or subdomain of shortener)
    clean_host = host.lstrip("www.")
    is_shortener = 1.0 if clean_host in URL_SHORTENERS else 0.0

    kw_count = float(sum(1 for kw in URL_SUSPICIOUS_KEYWORDS if kw in full_lower))
    typosquat_match = detect_typosquatting(host)

    features: Dict[str, float] = {
        "url_length": url_len,
        "hostname_length": float(len(host)),
        "path_length": float(len(path_and_query)),
        "num_dots": num_dots,
        "num_hyphens": float(normalized.count("-")),
        "num_digits": num_digits,
        "digit_ratio": round(num_digits / max(1.0, url_len), 4),
        "num_subdomains": num_subdomains,
        "num_query_params": float(len([p for p in parsed.query.split("&") if p])) if parsed.query else 0.0,
        "has_at_symbol": 1.0 if "@" in normalized else 0.0,
        "is_https": 1.0 if parsed.scheme.lower() == "https" else 0.0,
        "has_ip_host": is_ip,
        "has_punycode": 1.0 if "xn--" in host else 0.0,
        "is_shortener": is_shortener,
        "suspicious_tld": suspicious_tld,
        "suspicious_keyword_count": kw_count,
        "typosquat_similarity": 1.0 if typosquat_match is not None else 0.0,
        "special_char_count": float(sum(normalized.count(ch) for ch in ["?", "=", "&", "%", "_", "@", "!"])),
    }
    return features


def analyze_url_lexical_rules(url: str) -> Tuple[Dict[str, float], List[WarningSign], Optional[str]]:
    """Extract URL lexical features and produce plain-language warning signs."""
    features = extract_url_lexical_features(url)
    normalized = url.strip() if "://" in url else f"http://{url.strip()}"
    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    impersonated = detect_typosquatting(host)

    signs: List[WarningSign] = []

    if features["has_ip_host"] == 1.0:
        signs.append(
            WarningSign(
                code="URL_IP_HOST",
                label="Raw IP Address Used Instead of Domain",
                severity="HIGH",
                matched_text=host,
                explanation="Legitimate banks, universities, and government portals use official domain names rather than raw IP addresses.",
                category_hint="phishing_url",
            )
        )

    if features["has_at_symbol"] == 1.0:
        signs.append(
            WarningSign(
                code="URL_AT_SYMBOL",
                label="'@' Symbol Obfuscation in URL",
                severity="HIGH",
                matched_text="@",
                explanation="Browsers ignore text before '@' in a URL authority, allowing attackers to disguise the real destination host.",
                category_hint="phishing_url",
            )
        )

    if impersonated is not None:
        signs.append(
            WarningSign(
                code="URL_TYPOSQUAT",
                label=f"Possible Lookalike of Trusted Domain ({impersonated})",
                severity="HIGH",
                matched_text=host,
                explanation=f"The domain '{host}' resembles '{impersonated}' but is NOT an official subdomain of it.",
                category_hint="phishing_url",
            )
        )

    if features["is_shortener"] == 1.0:
        signs.append(
            WarningSign(
                code="URL_SHORTENER",
                label="Shortened URL Hides True Destination",
                severity="MEDIUM",
                matched_text=host,
                explanation="URL shorteners conceal the actual target website and are frequently used in SMS/WhatsApp phishing campaigns.",
                category_hint="phishing_url",
            )
        )

    if features["suspicious_tld"] == 1.0:
        tld = "." + host.rsplit(".", 1)[-1] if "." in host else ""
        signs.append(
            WarningSign(
                code="URL_SUSPICIOUS_TLD",
                label=f"High-Abuse Top-Level Domain ({tld})",
                severity="MEDIUM",
                matched_text=tld,
                explanation=f"The '{tld}' extension is frequently abused for disposable phishing and scam sites.",
                category_hint="phishing_url",
            )
        )

    if features["is_https"] == 0.0:
        signs.append(
            WarningSign(
                code="URL_NO_HTTPS",
                label="Unencrypted HTTP (No HTTPS)",
                severity="LOW",
                matched_text="http://",
                explanation="The URL uses unencrypted HTTP instead of HTTPS; avoid entering passwords, OTPs, or personal data.",
                category_hint="phishing_url",
            )
        )

    if features["suspicious_keyword_count"] >= 2:
        signs.append(
            WarningSign(
                code="URL_SUSPICIOUS_KEYWORDS",
                label="Multiple Action/Lure Keywords in URL",
                severity="MEDIUM",
                matched_text=f"{int(features['suspicious_keyword_count'])} keywords",
                explanation="Contains multiple phishing-related path/domain terms (e.g., login, verify, claim, kyc, bonus).",
                category_hint="phishing_url",
            )
        )

    if features["url_length"] > 85 or features["num_hyphens"] >= 3:
        signs.append(
            WarningSign(
                code="URL_OBFUSCATED_STRUCTURE",
                label="Unusually Long or Hyphen-Heavy URL",
                severity="LOW",
                matched_text=f"len={int(features['url_length'])}, hyphens={int(features['num_hyphens'])}",
                explanation="Excessive length or multiple hyphens are often used to mimic legitimate brand paths.",
                category_hint="phishing_url",
            )
        )

    return features, signs, impersonated
