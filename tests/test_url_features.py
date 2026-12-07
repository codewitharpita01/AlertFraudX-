"""Unit tests for lexical URL validation, feature extraction, and typosquatting."""

import socket

import pytest

from src.features.url_features import (
    URL_FEATURE_NAMES,
    analyze_url_lexical_rules,
    detect_typosquatting,
    extract_url_lexical_features,
    validate_url_input,
)


def test_validate_url_rejects_unsafe_and_malformed():
    for bad in ["", "   ", "javascript:alert(1)", "file:///etc/passwd", "not a url", "localhost"]:
        ok, _, _ = validate_url_input(bad)
        assert not ok, f"Expected invalid URL for {bad!r}"


def test_validate_url_normalizes_schemeless_url():
    ok, norm, err = validate_url_input("scholarships.gov.in/Students")
    assert ok
    assert err == ""
    assert norm == "http://scholarships.gov.in/Students"


def test_extract_lexical_features_flags_ip_at_and_shortener():
    ip_feats = extract_url_lexical_features("http://192.168.10.22/sbi/verify")
    assert ip_feats["has_ip_host"] == 1.0
    assert ip_feats["is_https"] == 0.0
    assert set(ip_feats.keys()) == set(URL_FEATURE_NAMES)

    at_feats = extract_url_lexical_features("http://sbi.co.in@evil-host.xyz/login")
    assert at_feats["has_at_symbol"] == 1.0
    assert at_feats["suspicious_tld"] == 1.0
    assert at_feats["suspicious_keyword_count"] >= 1.0

    short_feats = extract_url_lexical_features("https://bit.ly/free-bonus")
    assert short_feats["is_shortener"] == 1.0
    assert short_feats["is_https"] == 1.0


def test_typosquatting_detects_lookalikes_and_allows_official_domains():
    assert detect_typosquatting("scholarships.gov.in") is None
    assert detect_typosquatting("www.onlinesbi.sbi") is None
    assert detect_typosquatting("sch0larships-gov.in.verify.xyz") is not None
    assert detect_typosquatting("sbi-kyc-update.top") == "sbi.co.in"


def test_url_analysis_makes_zero_network_calls(monkeypatch):
    def _fail_network(*args, **kwargs):
        raise AssertionError("Network call attempted during lexical URL analysis!")

    monkeypatch.setattr(socket, "create_connection", _fail_network)
    monkeypatch.setattr(socket, "getaddrinfo", _fail_network)

    feats, signs, imp = analyze_url_lexical_rules("https://sch0larships-gov.in.verify.xyz/claim")
    assert imp is not None
    assert any(s.code == "URL_TYPOSQUAT" for s in signs)
    assert feats["suspicious_tld"] == 1.0
