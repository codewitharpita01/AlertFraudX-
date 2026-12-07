"""Text validation, normalization, and URL extraction for AlertFraudX."""

from __future__ import annotations

import re
import unicodedata
from typing import List, Tuple

from src.config import MAX_MESSAGE_LENGTH

# Matches http(s)://... URLs or bare domain links (never matching after '@' in emails)
URL_REGEX = re.compile(
    r"(?:https?://[^\s<>\"'\)\]]+|"
    r"(?<![@\w.-])\b(?:www\.)?[a-zA-Z0-9-]+\.(?:com|in|org|net|xyz|top|click|tk|ml|ga|cf|gq|icu|vip|club|online|site|live|ly|co|sbi|gov\.in|nic\.in)(?:/[^\s<>\"'\)\]]*)?)",
    flags=re.IGNORECASE,
)

# Control characters except common whitespace (\n, \r, \t)
CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Simple emoji / symbol pattern to separate emojis from adjacent words
EMOJI_BLOCK_RE = re.compile(r"([\U0001F300-\U0001FAFF\u2600-\u27BF]+)")


def validate_message_input(raw_text: str) -> Tuple[bool, str, str]:
    """Validate user-submitted message text safely.

    Returns:
        (is_valid, sanitized_text, error_message)
    """
    if raw_text is None or not isinstance(raw_text, str):
        return False, "", "Please enter a valid text message to analyze."

    cleaned = CONTROL_CHAR_RE.sub("", raw_text).strip()
    if not cleaned:
        return False, "", "Message cannot be empty. Paste an SMS, WhatsApp, or email message."

    if len(cleaned) < 5:
        return False, "", "Message is too short (minimum 5 characters) for reliable analysis."

    if len(cleaned) > MAX_MESSAGE_LENGTH:
        return (
            False,
            "",
            f"Message exceeds the maximum allowed length of {MAX_MESSAGE_LENGTH} characters.",
        )

    return True, cleaned, ""


def extract_urls(text: str) -> List[str]:
    """Extract candidate URLs from a message string without opening them."""
    if not text:
        return []
    matches = URL_REGEX.findall(text)
    seen = set()
    unique_urls: List[str] = []
    for m in matches:
        cleaned = m.rstrip(".,;:!?")
        if cleaned.lower() not in seen:
            seen.add(cleaned.lower())
            unique_urls.append(cleaned)
    return unique_urls


def clean_text_for_model(text: str) -> str:
    """Normalize text for TF-IDF (word + char n-grams) robustness.

    Handles mixed case, extra whitespace, Unicode compatibility forms,
    emojis, and URLs while preserving Hinglish and typo cues for char n-grams.
    """
    if not text:
        return ""

    # Unicode normalization (converts fancy bold/italic WhatsApp fonts to ASCII)
    norm = unicodedata.normalize("NFKC", text)
    norm = CONTROL_CHAR_RE.sub(" ", norm)

    # Pad emojis with spaces so adjacent words aren't fused
    norm = EMOJI_BLOCK_RE.sub(r" \1 ", norm)

    # Replace full URLs with a structural token + readable URL path words
    def _url_repl(match: re.Match) -> str:
        raw_u = match.group(0)
        tokens = re.sub(r"[^a-zA-Z0-9]+", " ", raw_u).strip()
        return f" __url__ {tokens} "

    norm = URL_REGEX.sub(_url_repl, norm)

    # Collapse excessive punctuation & whitespace
    norm = re.sub(r"[!?]{2,}", " ! ", norm)
    norm = re.sub(r"\s+", " ", norm).strip().lower()
    return norm
