"""Streamlit entry point for AlertFraudX (enterprise cybersecurity SaaS layout)."""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.components.ui_helpers import inject_custom_css
from app.pages_view.about_view import render_about_page
from app.pages_view.history_view import render_history_page
from app.pages_view.message_analysis import render_message_analysis_page
from app.pages_view.result_view import render_result_page
from app.pages_view.url_analysis import render_url_analysis_page
from src.database.history_db import init_db
from src.models.predictor import FraudPredictor

PAGES = [
    "Message Analysis",
    "URL Analysis",
    "Result",
    "History",
    "About / How It Works",
]

SIDEBAR_LABELS = {
    "Message Analysis": "Message Analysis",
    "URL Analysis": "URL Analysis",
    "Result": "Results",
    "History": "Scan History",
    "About / How It Works": "About / How It Works",
}


@st.cache_resource
def get_predictor() -> FraudPredictor:
    """Cache the trained FraudPredictor across Streamlit reruns."""
    return FraudPredictor()


def _sync_sidebar() -> None:
    choice = st.session_state.get("sidebar_nav_ctrl")
    if choice in PAGES:
        st.session_state["current_page"] = choice


def main() -> None:
    st.set_page_config(
        page_title="AlertFraudX — Threat & Scam Intelligence",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="auto",
    )
    inject_custom_css()
    init_db()

    if "current_page" not in st.session_state or st.session_state["current_page"] not in PAGES:
        st.session_state["current_page"] = "Message Analysis"

    st.session_state["sidebar_nav_ctrl"] = st.session_state["current_page"]

    with st.sidebar:
        st.markdown(
            """
            <div style="display:flex; align-items:center; gap:12px; padding: 0.35rem 0 1rem 0; border-bottom: 1px solid #1E293B; margin-bottom: 0.9rem;">
                <svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="#06B6D4" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                    <path d="M9 12l2 2 4-4" stroke="#3B82F6"/>
                </svg>
                <div>
                    <div style="font-size:22px; font-weight:700; color:#F8FAFC; letter-spacing:-0.02em; line-height:1.15;">
                        AlertFraudX
                    </div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.radio(
            "Navigation",
            PAGES,
            key="sidebar_nav_ctrl",
            format_func=lambda p: SIDEBAR_LABELS.get(p, p),
            label_visibility="collapsed",
            on_change=_sync_sidebar,
        )

        st.markdown(
            """
            <div style="margin-top:1.75rem; padding:0.95rem 1.05rem; border-radius:8px;
                        background:#0B1120; border:1px solid #1E293B; font-size:15px; color:#CBD5E1;">
                <div style="font-size:13px; font-weight:600; color:#94A3B8; margin-bottom:0.55rem; letter-spacing:0.04em;">RISK CLASSIFICATION</div>
                <div style="display:flex; justify-content:space-between; margin-bottom:5px;"><span><span style="color:#10B981;">●</span> SAFE</span><span class="af-tabular">0–34</span></div>
                <div style="display:flex; justify-content:space-between; margin-bottom:5px;"><span><span style="color:#F59E0B;">●</span> SUSPICIOUS</span><span class="af-tabular">35–64</span></div>
                <div style="display:flex; justify-content:space-between;"><span><span style="color:#EF4444;">●</span> HIGH RISK</span><span class="af-tabular">65–100</span></div>
            </div>
            <div style="margin-top:0.95rem; font-size:14px; color:#94A3B8; text-align:center;">
                India Cyber Helpline: <b class="af-tabular" style="color:#F8FAFC;">1930</b> &bull; cybercrime.gov.in
            </div>
            """,
            unsafe_allow_html=True,
        )

    predictor = get_predictor()
    page = st.session_state["current_page"]

    if page == "Message Analysis":
        render_message_analysis_page(predictor)
    elif page == "URL Analysis":
        render_url_analysis_page(predictor)
    elif page == "Result":
        render_result_page()
    elif page == "History":
        render_history_page()
    elif page == "About / How It Works":
        render_about_page()


if __name__ == "__main__":
    main()
