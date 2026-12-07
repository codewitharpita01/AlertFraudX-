"""Model explainability: top contributing terms and safe HTML message highlighting."""

from __future__ import annotations

import html
import re
from typing import Dict, List, Tuple

import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.pipeline import Pipeline

from src.features.warning_rules import WarningSign


def _get_class_differential_weights(
    clf: object,
    target_class: str,
    legit_class: str = "legitimate",
) -> np.ndarray:
    """Extract per-feature directional weights toward target_class vs legitimate."""
    classes: List[str] = list(getattr(clf, "classes_", []))
    if not classes or target_class not in classes:
        return np.array([])

    t_idx = classes.index(target_class)
    l_idx = classes.index(legit_class) if legit_class in classes else None

    # 1. Multinomial Naive Bayes: log P(f | target) - log P(f | legit)
    if hasattr(clf, "feature_log_prob_"):
        log_prob = clf.feature_log_prob_
        if target_class == legit_class:
            other_idx = [i for i in range(len(classes)) if i != t_idx]
            return log_prob[t_idx] - np.mean(log_prob[other_idx], axis=0)
        return log_prob[t_idx] - log_prob[l_idx]

    # 2. Logistic Regression / Linear models with coef_
    if hasattr(clf, "coef_"):
        coef = clf.coef_
        if target_class == legit_class or l_idx is None:
            return coef[t_idx]
        return coef[t_idx] - coef[l_idx]

    # 3. CalibratedClassifierCV wrapping LinearSVC
    if isinstance(clf, CalibratedClassifierCV) and getattr(clf, "calibrated_classifiers_", None):
        coefs = []
        for cal in clf.calibrated_classifiers_:
            est = getattr(cal, "estimator", None)
            if est is not None and hasattr(est, "coef_"):
                if target_class == legit_class or l_idx is None:
                    coefs.append(est.coef_[t_idx])
                else:
                    coefs.append(est.coef_[t_idx] - est.coef_[l_idx])
        if coefs:
            return np.mean(coefs, axis=0)

    # 4. Random Forest fallback
    if hasattr(clf, "feature_importances_"):
        return clf.feature_importances_

    return np.array([])


def extract_top_contributing_terms(
    pipeline: Pipeline,
    cleaned_text: str,
    target_class: str,
    top_k: int = 8,
) -> List[Tuple[str, float]]:
    """Return top word/bigram terms in `cleaned_text` pushing toward `target_class`."""
    if not cleaned_text or pipeline is None:
        return []

    vectorizer = pipeline.named_steps.get("vectorizer")
    clf = pipeline.named_steps.get("classifier")
    if vectorizer is None or clf is None:
        return []

    X = vectorizer.transform([cleaned_text])
    weights = _get_class_differential_weights(clf, target_class=target_class)
    if weights.size == 0:
        return []

    # Inspect only the word_tfidf block (first transformer in FeatureUnion) for readable tokens
    word_vec = vectorizer.transformer_list[0][1]
    word_names = word_vec.get_feature_names_out()
    n_word = len(word_names)

    x_row = X.toarray()[0][:n_word]
    w_row = weights[:n_word]

    nonzero_idx = np.where(x_row > 0)[0]
    scored: List[Tuple[str, float]] = []
    for idx in nonzero_idx:
        term = str(word_names[idx])
        if term == "__url__" or len(term) < 2:
            continue
        contrib = float(x_row[idx] * w_row[idx])
        if contrib > 0:
            scored.append((term, round(contrib, 4)))

    scored.sort(key=lambda item: item[1], reverse=True)
    return scored[:top_k]


def highlight_message_html(
    original_text: str,
    warning_signs: List[WarningSign],
    top_terms: List[Tuple[str, float]],
) -> str:
    """Safely HTML-escape text and highlight suspicious matched phrases and terms."""
    escaped = html.escape(original_text)

    # Build ordered list of (phrase, severity_css_class, tooltip)
    highlights: List[Tuple[str, str, str]] = []
    seen_lower = set()

    for sign in warning_signs:
        phrase = sign.matched_text.strip()
        if len(phrase) >= 3 and phrase.lower() not in seen_lower:
            seen_lower.add(phrase.lower())
            sev_cls = f"hl-{sign.severity.lower()}"
            highlights.append((phrase, sev_cls, sign.label))

    for term, _score in top_terms[:6]:
        if len(term) >= 3 and term.lower() not in seen_lower:
            seen_lower.add(term.lower())
            highlights.append((term, "hl-term", "Model high-weight indicator"))

    # Longer phrases first so shorter terms don't split longer rule matches
    highlights.sort(key=lambda item: len(item[0]), reverse=True)

    # Use placeholder tokens so subsequent regex passes never match inside inserted HTML tags
    placeholders: Dict[str, str] = {}
    working = escaped
    for idx, (phrase, css_cls, tip) in enumerate(highlights):
        esc_phrase = html.escape(phrase)
        pattern = re.compile(rf"(?<!\w)({re.escape(esc_phrase)})(?!\w)", re.IGNORECASE)

        def _repl(m: re.Match, _idx: int = idx, _cls: str = css_cls, _tip: str = tip) -> str:
            token = f"@@HL_{_idx}_{len(placeholders)}@@"
            placeholders[token] = (
                f'<mark class="{_cls}" title="{html.escape(_tip)}">{m.group(1)}</mark>'
            )
            return token

        working = pattern.sub(_repl, working)

    for token, markup in placeholders.items():
        working = working.replace(token, markup)

    working = working.replace("\n", "<br>")
    return f'<div class="af-highlight-box">{working}</div>'
