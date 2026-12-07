"""Unified Hybrid FraudPredictor combining ML text, rule engine, and URL lexical analysis."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlparse

import joblib
import numpy as np

from src.config import (
    CATEGORY_DISPLAY_NAMES,
    MANDATORY_DISCLAIMER,
    RISK_THRESHOLDS,
    SCAM_CATEGORIES,
    TEXT_MODEL_PATH,
    TRUSTED_DOMAINS,
    URL_MODEL_PATH,
)
from src.explain.explainer import extract_top_contributing_terms, highlight_message_html
from src.explain.recommendations import get_recommendations
from src.features.url_features import (
    URL_FEATURE_NAMES,
    analyze_url_lexical_rules,
    validate_url_input,
)
from src.features.warning_rules import (
    SAFE_NEGATION_RE,
    WarningSign,
    compute_rule_risk_score,
    detect_warning_signs,
)
from src.preprocessing.text_cleaner import (
    clean_text_for_model,
    extract_urls,
    validate_message_input,
)


def score_to_risk_level(score: int) -> str:
    """Map integer risk score (0-100) to LOW / MEDIUM / HIGH."""
    for level, (low, high) in RISK_THRESHOLDS.items():
        if low <= score <= high:
            return level
    return "HIGH" if score > 64 else "LOW"


@dataclass
class URLAnalysisResult:
    """Structured result for lexical URL inspection."""

    input_type: str = "url"
    raw_input: str = ""
    normalized_url: str = ""
    risk_score: int = 0
    risk_level: str = "LOW"
    confidence: float = 0.0
    category: str = "legitimate"
    category_display: str = CATEGORY_DISPLAY_NAMES["legitimate"]
    ml_phishing_probability: float = 0.0
    lexical_features: Dict[str, float] = field(default_factory=dict)
    impersonated_domain: Optional[str] = None
    warning_signs: List[WarningSign] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    disclaimer: str = MANDATORY_DISCLAIMER
    summary_statement: str = ""


@dataclass
class MessageAnalysisResult:
    """Structured result for hybrid message + embedded URL analysis."""

    input_type: str = "message"
    raw_input: str = ""
    cleaned_text: str = ""
    risk_score: int = 0
    risk_level: str = "LOW"
    confidence: float = 0.0
    category: str = "legitimate"
    category_display: str = CATEGORY_DISPLAY_NAMES["legitimate"]
    class_probabilities: Dict[str, float] = field(default_factory=dict)
    top_contributing_terms: List[tuple[str, float]] = field(default_factory=list)
    highlighted_html: str = ""
    warning_signs: List[WarningSign] = field(default_factory=list)
    extracted_urls: List[URLAnalysisResult] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    disclaimer: str = MANDATORY_DISCLAIMER
    summary_statement: str = ""


class FraudPredictor:
    """Thread-safe lazy loader & inference engine for AlertFraudX."""

    def __init__(self) -> None:
        self._text_pipeline = None
        self._url_bundle = None

    def _load_models(self) -> None:
        if self._text_pipeline is None:
            if not TEXT_MODEL_PATH.exists():
                raise FileNotFoundError(
                    f"Trained text model not found at {TEXT_MODEL_PATH}. Run train_text_models.py first."
                )
            self._text_pipeline = joblib.load(TEXT_MODEL_PATH)

        if self._url_bundle is None:
            if not URL_MODEL_PATH.exists():
                raise FileNotFoundError(
                    f"Trained URL model not found at {URL_MODEL_PATH}. Run train_url_model.py first."
                )
            self._url_bundle = joblib.load(URL_MODEL_PATH)

    def analyze_url(self, raw_url: str) -> URLAnalysisResult:
        """Analyze a single URL strictly lexically (zero network requests)."""
        is_valid, norm_url, err = validate_url_input(raw_url)
        if not is_valid:
            raise ValueError(err)

        self._load_models()
        features, url_signs, impersonated = analyze_url_lexical_rules(norm_url)

        feat_vec = np.asarray(
            [[features[name] for name in URL_FEATURE_NAMES]],
            dtype=np.float32,
        )
        url_model = self._url_bundle["model"]
        p_phish_ml = float(url_model.predict_proba(feat_vec)[0, 1])
        rule_score = compute_rule_risk_score(url_signs)

        raw_risk = 0.60 * p_phish_ml + 0.40 * rule_score

        # Escalation guard for unambiguous structural red flags
        if (
            impersonated is not None
            or features["has_ip_host"] == 1.0
            or features["has_at_symbol"] == 1.0
        ):
            raw_risk = max(raw_risk, 0.72)

        # Trusted official domain guard (only when zero structural red flags & exact/subdomain match)
        host = (urlparse(norm_url).hostname or "").lower().lstrip("www.")
        is_exact_trusted = any(host == td or host.endswith(f".{td}") for td in TRUSTED_DOMAINS)
        if (
            is_exact_trusted
            and features["is_https"] == 1.0
            and features["has_at_symbol"] == 0.0
            and features["has_ip_host"] == 0.0
            and features["suspicious_tld"] == 0.0
        ):
            raw_risk = min(raw_risk, 0.20)

        risk_score = int(round(max(0.0, min(1.0, raw_risk)) * 100))
        risk_level = score_to_risk_level(risk_score)
        category = "phishing_url" if risk_level in {"MEDIUM", "HIGH"} else "legitimate"
        confidence = round(p_phish_ml if category == "phishing_url" else (1.0 - p_phish_ml), 4)
        advice = get_recommendations(category, risk_level)

        summary = (
            f"Our model estimates {risk_level.lower()} risk ({risk_score}/100) "
            f"based on lexical URL structure and {len(url_signs)} detected indicator(s)."
        )

        return URLAnalysisResult(
            raw_input=raw_url.strip(),
            normalized_url=norm_url,
            risk_score=risk_score,
            risk_level=risk_level,
            confidence=confidence,
            category=category,
            category_display=CATEGORY_DISPLAY_NAMES[category],
            ml_phishing_probability=round(p_phish_ml, 4),
            lexical_features=features,
            impersonated_domain=impersonated,
            warning_signs=url_signs,
            recommendations=advice["tips"],
            disclaimer=advice["disclaimer"],
            summary_statement=summary,
        )

    def analyze_message(self, raw_text: str) -> MessageAnalysisResult:
        """Analyze SMS/WhatsApp/Email message using ML + rules + embedded URLs."""
        is_valid, sanitized, err = validate_message_input(raw_text)
        if not is_valid:
            raise ValueError(err)

        self._load_models()
        cleaned = clean_text_for_model(sanitized)

        # 1. ML Text Classification probabilities
        classes = list(self._text_pipeline.classes_)
        probs_arr = self._text_pipeline.predict_proba([cleaned])[0]
        class_probs = {cls: round(float(p), 4) for cls, p in zip(classes, probs_arr)}

        p_legit = class_probs.get("legitimate", 0.0)
        p_scam_ml = max(0.0, min(1.0, 1.0 - p_legit))
        top_scam_cat = max(SCAM_CATEGORIES, key=lambda c: class_probs.get(c, 0.0))

        # 2. Rule-based Warning Signs
        msg_signs = detect_warning_signs(sanitized)
        rule_score = compute_rule_risk_score(msg_signs)

        # 3. Embedded URL lexical analysis
        raw_urls = extract_urls(sanitized)
        url_results: List[URLAnalysisResult] = []
        for u in raw_urls[:5]:  # bound per-message URL checks
            try:
                url_results.append(self.analyze_url(u))
            except ValueError:
                continue

        p_url_max = max((r.risk_score / 100.0 for r in url_results), default=0.0)
        has_risky_url = any(r.risk_level in {"MEDIUM", "HIGH"} for r in url_results)

        # 4. Hybrid Risk Formula
        if url_results:
            raw_risk = 0.60 * p_scam_ml + 0.25 * rule_score + 0.15 * p_url_max
        else:
            raw_risk = 0.70 * p_scam_ml + 0.30 * rule_score

        # Safety escalation when deterministic high/medium warning signs fire
        high_rule_count = sum(1 for s in msg_signs if s.severity == "HIGH")
        med_rule_count = sum(1 for s in msg_signs if s.severity == "MEDIUM")
        if high_rule_count >= 2 or (high_rule_count >= 1 and med_rule_count >= 1) or (high_rule_count >= 1 and p_url_max >= 0.65):
            raw_risk = max(raw_risk, 0.70)
        elif high_rule_count == 1:
            raw_risk = max(raw_risk, 0.52)
        elif med_rule_count >= 2:
            raw_risk = max(raw_risk, 0.42)

        # False-alarm guard:
        # 1) Zero warning rules + zero risky URLs + ML predicts legitimate >= 0.50
        # 2) Zero warning rules + message links ONLY to exact verified trusted HTTPS domains
        all_urls_trusted = bool(url_results) and all(
            r.risk_level == "LOW"
            and r.impersonated_domain is None
            and any(
                (urlparse(r.normalized_url).hostname or "").lower().lstrip("www.") == td
                or (urlparse(r.normalized_url).hostname or "").lower().lstrip("www.").endswith(f".{td}")
                for td in TRUSTED_DOMAINS
            )
            and r.lexical_features.get("is_https", 0.0) == 1.0
            for r in url_results
        )
        has_safe_otp_warning = bool(SAFE_NEGATION_RE.search(sanitized)) and not url_results
        if rule_score == 0.0 and not has_risky_url and (p_legit >= 0.50 or all_urls_trusted or has_safe_otp_warning):
            raw_risk = min(raw_risk, 0.28)

        risk_score = int(round(max(0.0, min(1.0, raw_risk)) * 100))
        risk_level = score_to_risk_level(risk_score)

        # Determine consistent final category label
        ml_argmax = max(class_probs, key=lambda k: class_probs[k])
        if risk_level == "LOW":
            category = "legitimate"
        else:
            if ml_argmax != "legitimate":
                category = ml_argmax
            else:
                # If rules/URLs drove the risk score up, pick strongest rule hint weighted by severity + ML prob
                hint_weights: Dict[str, float] = {}
                for s in msg_signs:
                    if s.category_hint:
                        hint_weights[s.category_hint] = hint_weights.get(s.category_hint, 0.0) + s.weight
                if hint_weights:
                    category = max(
                        hint_weights,
                        key=lambda cat: (hint_weights[cat], class_probs.get(cat, 0.0)),
                    )
                elif has_risky_url:
                    category = "phishing_url"
                else:
                    category = top_scam_cat

        confidence = round(class_probs.get(category, p_scam_ml), 4)

        # Combine message warning signs + embedded URL warning signs cleanly
        all_signs = list(msg_signs)
        seen_codes = {s.code for s in all_signs}
        for ur in url_results:
            for us in ur.warning_signs:
                if us.code not in seen_codes:
                    seen_codes.add(us.code)
                    all_signs.append(us)

        # Explainability: top contributing terms + safe highlighted HTML
        top_terms = extract_top_contributing_terms(
            self._text_pipeline, cleaned, target_class=category, top_k=8
        )
        highlighted_html = highlight_message_html(sanitized, all_signs, top_terms)
        advice = get_recommendations(category, risk_level)

        summary = (
            f"Our model estimates {risk_level.lower()} risk ({risk_score}/100) for "
            f"{CATEGORY_DISPLAY_NAMES[category]} based on text patterns and {len(all_signs)} warning indicator(s)."
        )

        return MessageAnalysisResult(
            raw_input=sanitized,
            cleaned_text=cleaned,
            risk_score=risk_score,
            risk_level=risk_level,
            confidence=confidence,
            category=category,
            category_display=CATEGORY_DISPLAY_NAMES[category],
            class_probabilities=class_probs,
            top_contributing_terms=top_terms,
            highlighted_html=highlighted_html,
            warning_signs=all_signs,
            extracted_urls=url_results,
            recommendations=advice["tips"],
            disclaimer=advice["disclaimer"],
            summary_statement=summary,
        )
