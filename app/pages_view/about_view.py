"""About / How It Works page (neat step-by-step architecture & benchmarks)."""

from __future__ import annotations

import html
import json

import pandas as pd
import streamlit as st

from app.components.ui_helpers import render_disclaimer, render_metric_strip, render_page_header
from src.config import (
    CATEGORIES,
    CATEGORY_DISPLAY_NAMES,
    EVAL_PLOTS_DIR,
    MODEL_COMPARISON_PATH,
    PROCESSED_DATA_DIR,
)

PIPELINE_STEPS = [
    (
        "Step 1",
        "Input Validation & Safe Link Extraction",
        "Validates text/URL length, removes unsafe control characters, blocks disallowed schemes (javascript:, file:, data:), and extracts embedded links as plain strings without ever opening or fetching them.",
    ),
    (
        "Step 2",
        "Text Normalization & Word + Char TF-IDF",
        "Applies Unicode normalization, preserves Hinglish and emoji context, and converts text into combined Word (1–2 n-grams) and Character (3–5 char_wb n-grams) vectors so spelling mistakes and obfuscated words are still caught.",
    ),
    (
        "Step 3",
        "Three-Layer Threat Analysis",
        "Runs three checks together: (1) Multinomial Naive Bayes predicts category probabilities, (2) English + Hinglish warning rules flag fees, urgency, task traps, and OTP/Aadhaar asks (ignoring safe bank warnings), and (3) a 18-feature Lexical URL Random Forest checks lookalike domains and suspicious TLDs.",
    ),
    (
        "Step 4",
        "Hybrid Risk Score & Verdict",
        "Combines ML probability, rule severity, and embedded URL risk into a 0–100 score mapped clearly to SAFE (0–34), SUSPICIOUS (35–64), and HIGH RISK (65–100).",
    ),
    (
        "Step 5",
        "Explainability, Advice & Privacy Masking",
        "Highlights suspicious words safely (HTML-escaped), displays top contributing model terms and India-specific safety actions (cybercrime.gov.in / 1930), and masks phones, emails, Aadhaar, PAN, and OTPs before saving to SQLite.",
    ),
]


def render_about_page() -> None:
    """Render neat step-by-step How It Works guide, categories, privacy, and benchmarks."""
    render_page_header("About & How It Works")

    render_metric_strip(
        [
            ("Layer 1: NLP Model", "Word + Char TF-IDF", "#2563EB"),
            ("Layer 2: Rule Engine", "EN + Hinglish Rules", "#06B6D4"),
            ("Layer 3: URL Scan", "18 Lexical Features", "#10B981"),
        ],
        cols_class="af-kpi-grid-3",
        compact_value=True,
    )

    with st.container(border=True):
        st.markdown('<div class="af-card-title">How AlertFraudX Works (Step by Step)</div>', unsafe_allow_html=True)
        step_cards = ['<div class="af-step-list">']
        for badge, title, desc in PIPELINE_STEPS:
            step_cards.append(
                f'<div class="af-step-item">'
                f'<div class="af-step-badge">{html.escape(badge)}</div>'
                f'<div>'
                f'<div class="af-step-title">{html.escape(title)}</div>'
                f'<div class="af-step-desc">{html.escape(desc)}</div>'
                f'</div>'
                f'</div>'
            )
        step_cards.append("</div>")
        st.markdown("".join(step_cards), unsafe_allow_html=True)

    c_cat, c_priv = st.columns(2)
    with c_cat:
        with st.container(border=True):
            st.markdown('<div class="af-card-title">Supported Detection Categories</div>', unsafe_allow_html=True)
            for idx, cat in enumerate(CATEGORIES, start=1):
                st.markdown(f"**{idx}. {CATEGORY_DISPLAY_NAMES[cat]}**")

    with c_priv:
        with st.container(border=True):
            st.markdown('<div class="af-card-title">Privacy & Safety Guarantees</div>', unsafe_allow_html=True)
            st.markdown("- **Zero URL Fetching:** Submitted links are never visited, resolved, or opened.")
            st.markdown("- **Automatic PII Masking:** Phones, emails, Aadhaar, PAN, and OTPs are masked before SQLite save.")
            st.markdown("- **Privacy Mode:** Users can disable history saving per scan.")
            st.markdown("- **Parameterized SQL:** All database queries use safe `?` placeholders.")
            st.markdown("- **Honest Estimates:** Outputs are probabilistic risk indicators, not verified facts.")

    with st.container(border=True):
        st.markdown('<div class="af-card-title">Model Evaluation Benchmarks (Held-Out Test Set)</div>', unsafe_allow_html=True)
        if MODEL_COMPARISON_PATH.exists():
            comp = json.loads(MODEL_COMPARISON_PATH.read_text(encoding="utf-8"))
            st.success(f"Selected Text Classifier: {comp.get('best_text_model', 'N/A')}")
            st.write(comp.get("why_suitable", ""))

            comp_df = pd.DataFrame(comp.get("comparison_table", []))
            if not comp_df.empty:
                clean_comp = comp_df[
                    ["model", "test_accuracy", "test_f1_macro", "test_scam_recall", "test_roc_auc", "test_pr_auc"]
                ].rename(
                    columns={
                        "model": "Model",
                        "test_accuracy": "Test Accuracy",
                        "test_f1_macro": "Test Macro-F1",
                        "test_scam_recall": "Scam Recall",
                        "test_roc_auc": "ROC-AUC",
                        "test_pr_auc": "PR-AUC",
                    }
                )
                st.dataframe(clean_comp, width="stretch", hide_index=True)

            url_info = comp.get("url_model", {})
            if url_info:
                st.info(f"Selected Lexical URL Classifier: {url_info.get('best_url_model', 'N/A')}")
                url_rows = [
                    {"Model": name, **vals}
                    for name, vals in url_info.get("candidates", {}).items()
                    if isinstance(vals, dict)
                ]
                if url_rows:
                    url_df = pd.DataFrame(url_rows)[
                        ["Model", "val_f1", "test_accuracy", "test_f1", "test_recall_phishing", "test_roc_auc"]
                    ].rename(
                        columns={
                            "val_f1": "Val F1",
                            "test_accuracy": "Test Accuracy",
                            "test_f1": "Test F1",
                            "test_recall_phishing": "Phishing Recall",
                            "test_roc_auc": "ROC-AUC",
                        }
                    )
                    st.dataframe(url_df, width="stretch", hide_index=True)

    with st.expander("Evaluation Plots (Confusion Matrices, ROC & PR Curves)", expanded=False):
        plot_files = [
            ("Text Model Comparison", EVAL_PLOTS_DIR / "model_comparison_bar.png"),
            ("Text Confusion Matrix", EVAL_PLOTS_DIR / "confusion_matrix_best.png"),
            ("One-vs-Rest ROC Curves", EVAL_PLOTS_DIR / "roc_curves_best.png"),
            ("Precision-Recall Curves", EVAL_PLOTS_DIR / "pr_curves_best.png"),
            ("URL Confusion Matrix", EVAL_PLOTS_DIR / "url_confusion_matrix.png"),
        ]
        cols = st.columns(2)
        shown = 0
        for title, p in plot_files:
            if p.exists():
                with cols[shown % 2]:
                    st.image(str(p), caption=title, width="stretch")
                shown += 1

    with st.expander("Dataset Breakdown & Transparency", expanded=False):
        stats_path = PROCESSED_DATA_DIR / "dataset_stats.json"
        if stats_path.exists():
            stats = json.loads(stats_path.read_text(encoding="utf-8"))
            msg_stats = stats.get("messages", {})
            url_stats = stats.get("urls", {})
            st.write(
                f"- **Message Corpus:** `{msg_stats.get('total', 0)}` deduplicated messages "
                f"(UCI SMS Spam Collection, EMSCAD Fake Job Postings, and clearly labeled `synthetic_augmented` templates; "
                f"cross-split overlap = `{msg_stats.get('cross_split_overlap', 0)}`)."
            )
            st.write(
                f"- **URL Corpus:** `{url_stats.get('total', 0)}` deduplicated URLs "
                f"(Public Malicious URLs, OpenPhish feed, curated `.gov.in`/official URLs, and lookalike phishing URLs)."
            )

    render_disclaimer()
