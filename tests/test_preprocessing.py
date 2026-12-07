"""Unit tests for text validation, normalization, and URL extraction."""

import pytest

from src.config import MAX_MESSAGE_LENGTH
from src.preprocessing.text_cleaner import (
    clean_text_for_model,
    extract_urls,
    validate_message_input,
)


def test_validate_message_empty_and_short():
    ok, _, err = validate_message_input("   ")
    assert not ok
    assert "empty" in err.lower()

    ok2, _, err2 = validate_message_input("hi")
    assert not ok2
    assert "short" in err2.lower()


def test_validate_message_max_length():
    oversized = "a" * (MAX_MESSAGE_LENGTH + 1)
    ok, _, err = validate_message_input(oversized)
    assert not ok
    assert "maximum" in err.lower()


def test_validate_message_strips_control_chars():
    ok, cleaned, err = validate_message_input("Hello\x00\x07 valid message test")
    assert ok
    assert err == ""
    assert "\x00" not in cleaned


def test_clean_text_handles_hinglish_emojis_spaces_and_urls():
    raw = "🚨  Badhai ho!!   Claim   NOW at https://evil-site.xyz/login?id=12  "
    cleaned = clean_text_for_model(raw)
    assert "__url__" in cleaned
    assert "badhai ho" in cleaned
    assert "  " not in cleaned
    assert "evil site xyz login id 12" in cleaned


def test_extract_urls_deduplicates_and_strips_punctuation():
    msg = (
        "Visit https://scholarships.gov.in/, or try http://bit.ly/claim99! "
        "Repeat: https://scholarships.gov.in/. Contact hr@example.com for help."
    )
    urls = extract_urls(msg)
    assert urls == ["https://scholarships.gov.in/", "http://bit.ly/claim99"]
