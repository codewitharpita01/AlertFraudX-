"""URL Analysis page (organized 2-step lexical workspace, 16px+ typography)."""

from __future__ import annotations

import streamlit as st

from app.components.ui_helpers import render_disclaimer, render_page_header
from src.config import MAX_URL_LENGTH
from src.database.history_db import save_analysis
from src.models.predictor import FraudPredictor

SAMPLE_URLS = {
    "Official .gov.in Portal": "https://scholarships.gov.in/",
    "Lookalike Govt Domain": "https://sch0larships-gov.in.verify.xyz/claim",
    "Raw IP Phishing URL": "http://192.168.45.12/sbi/verify-kyc",
    "Shortened Link": "https://bit.ly/3xClaimGovtScholarship",
}


def render_url_analysis_page(predictor: FraudPredictor) -> None:
    """Render organized lexical URL inspection workspace without network calls."""
    render_page_header(
        "URL Analysis",
        highlight_tag="Lexical Inspection Only • Zero Outbound Requests",
    )

    if "url_input" not in st.session_state:
        st.session_state["url_input"] = ""

    with st.container(border=True):
        st.markdown('<div class="af-card-title">1. Quick Sample URLs</div>', unsafe_allow_html=True)
        ucols = st.columns(2)
        for idx, (label, sample_u) in enumerate(SAMPLE_URLS.items()):
            if ucols[idx % 2].button(label, width="stretch", key=f"sample_url_{idx}"):
                st.session_state["url_input"] = sample_u
                st.rerun()

    with st.container(border=True):
        st.markdown('<div class="af-card-title">2. URL Input & Lexical Scan</div>', unsafe_allow_html=True)
        raw_url = st.text_input(
            "URL to Inspect",
            key="url_input",
            max_chars=MAX_URL_LENGTH,
            placeholder="https://example.com/login",
        )

        c_priv, c_btn = st.columns([1.8, 1.0], vertical_alignment="center")
        with c_priv:
            dont_save = st.checkbox("Privacy Mode (do not save to history)", value=False, key="url_dont_save")
        with c_btn:
            inspect_clicked = st.button("Analyze URL", type="primary", width="stretch")

        if inspect_clicked:
            try:
                with st.spinner("Extracting 18 lexical features and running domain similarity checks..."):
                    result = predictor.analyze_url(raw_url)
                st.session_state["last_result"] = result

                if not dont_save:
                    signs_payload = [
                        {"code": s.code, "label": s.label, "severity": s.severity}
                        for s in result.warning_signs
                    ]
                    save_analysis(
                        input_type="url",
                        raw_input=result.raw_input,
                        risk_score=result.risk_score,
                        risk_level=result.risk_level,
                        category=result.category,
                        category_display=result.category_display,
                        confidence=result.confidence,
                        warning_signs=signs_payload,
                    )

                st.session_state["current_page"] = "Result"
                st.rerun()
            except ValueError as ve:
                st.warning(str(ve))
            except Exception as exc:
                st.error(f"Unable to inspect URL: {exc}")

    render_disclaimer()
