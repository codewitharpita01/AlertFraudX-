"""Results UI page organized into 3 clean sections with scaled typography."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from app.components.ui_helpers import (
    PLOTLY_CONFIG,
    STATUS_META,
    render_disclaimer,
    render_metric_strip,
    render_page_header,
    render_risk_score_bar,
    status_badge_html,
    style_saas_plotly,
)
from src.config import CATEGORY_DISPLAY_NAMES
from src.models.predictor import MessageAnalysisResult, URLAnalysisResult


def render_result_page() -> None:
    """Render structured threat assessment results with clear hierarchy."""
    render_page_header("Analysis Results")

    result = st.session_state.get("last_result")
    if result is None:
        with st.container(border=True):
            st.info("No analysis result available yet. Submit a message or URL to generate a threat report.")
            c1, c2 = st.columns(2)
            if c1.button("Analyze Message", width="stretch", type="primary"):
                st.session_state["current_page"] = "Message Analysis"
                st.rerun()
            if c2.button("Analyze URL", width="stretch"):
                st.session_state["current_page"] = "URL Analysis"
                st.rerun()
        render_disclaimer()
        return

    meta = STATUS_META.get(result.risk_level, STATUS_META["MEDIUM"])

    # Section 1: Verdict & Risk Score
    with st.container(border=True):
        st.markdown('<div class="af-card-title">1. Risk Verdict Summary</div>', unsafe_allow_html=True)
        s_left, s_right = st.columns([2.1, 1.0], vertical_alignment="center")
        with s_left:
            st.markdown(status_badge_html(result.risk_level), unsafe_allow_html=True)
            st.markdown(
                f'<div style="font-size:19px; font-weight:500; color:#F8FAFC; margin-top:0.7rem; line-height:1.55;">{result.summary_statement}</div>',
                unsafe_allow_html=True,
            )
        with s_right:
            b1, b2 = st.columns(2)
            if b1.button("New Message", width="stretch"):
                st.session_state["current_page"] = "Message Analysis"
                st.rerun()
            if b2.button("New URL", width="stretch"):
                st.session_state["current_page"] = "URL Analysis"
                st.rerun()

    col_score, col_cat = st.columns([1.15, 1.35])
    with col_score:
        render_risk_score_bar(result.risk_score, result.risk_level)

    with col_cat:
        render_metric_strip(
            [
                ("Detection Category", result.category_display, "#06B6D4"),
                ("Model Confidence", f"{result.confidence * 100:.1f}%", meta["color"]),
            ],
            cols_class="af-kpi-grid-2",
            compact_value=True,
        )
        if isinstance(result, URLAnalysisResult) and result.impersonated_domain:
            st.warning(f"Potential lookalike of trusted domain: `{result.impersonated_domain}`")

    # Section 2: Threat Explanation & Model Signals
    if isinstance(result, MessageAnalysisResult):
        with st.container(border=True):
            st.markdown('<div class="af-card-title">2. Explanation of Detected Threats</div>', unsafe_allow_html=True)
            st.markdown(result.highlighted_html, unsafe_allow_html=True)
            st.caption("Highlight key: Red = High-severity rule • Amber = Medium-severity rule • Blue = Top ML term")

        c_terms, c_probs = st.columns(2)
        with c_terms:
            with st.container(border=True):
                st.markdown('<div class="af-card-title">Important Token Indicators (ML Weights)</div>', unsafe_allow_html=True)
                if result.top_contributing_terms:
                    term_df = pd.DataFrame(result.top_contributing_terms, columns=["Term", "Weight"]).sort_values("Weight")
                    fig_t = px.bar(
                        term_df,
                        x="Weight",
                        y="Term",
                        orientation="h",
                        text="Weight",
                        color_discrete_sequence=[meta["color"]],
                    )
                    fig_t.update_traces(
                        texttemplate="%{x:.2f}",
                        textposition="outside",
                        textfont=dict(size=15, color="#F8FAFC"),
                        cliponaxis=False,
                    )
                    style_saas_plotly(fig_t, height=330)
                    max_w = max(0.1, float(term_df["Weight"].max()))
                    fig_t.update_layout(yaxis_title=None, xaxis=dict(range=[0, max_w * 1.25]))
                    st.plotly_chart(fig_t, width="stretch", config=PLOTLY_CONFIG)
                else:
                    st.caption("No strong scam-associated tokens extracted for this message.")

        with c_probs:
            with st.container(border=True):
                st.markdown('<div class="af-card-title">Category Probability Breakdown (%)</div>', unsafe_allow_html=True)
                prob_df = pd.DataFrame(
                    [
                        {
                            "Category": CATEGORY_DISPLAY_NAMES.get(k, k),
                            "Probability": round(v * 100, 1),
                        }
                        for k, v in result.class_probabilities.items()
                    ]
                ).sort_values("Probability", ascending=True)
                fig_p = px.bar(
                    prob_df,
                    x="Probability",
                    y="Category",
                    orientation="h",
                    text="Probability",
                    color_discrete_sequence=["#2563EB"],
                )
                fig_p.update_traces(
                    texttemplate="%{x:.1f}%",
                    textposition="outside",
                    textfont=dict(size=15, color="#F8FAFC"),
                    cliponaxis=False,
                )
                style_saas_plotly(fig_p, height=330)
                fig_p.update_layout(yaxis_title=None, xaxis=dict(range=[0, 118]))
                st.plotly_chart(fig_p, width="stretch", config=PLOTLY_CONFIG)

        if result.extracted_urls:
            with st.container(border=True):
                st.markdown('<div class="af-card-title">Embedded URL Indicators</div>', unsafe_allow_html=True)
                for ures in result.extracted_urls:
                    u_meta = STATUS_META.get(ures.risk_level, STATUS_META["MEDIUM"])
                    with st.expander(f"[{u_meta['label']} • {ures.risk_score}/100] {ures.normalized_url}"):
                        st.write(ures.summary_statement)
                        if ures.impersonated_domain:
                            st.warning(f"Impersonates trusted domain: `{ures.impersonated_domain}`")
                        st.json(ures.lexical_features)

    if isinstance(result, URLAnalysisResult):
        with st.container(border=True):
            st.markdown('<div class="af-card-title">2. Inspected URL & Lexical Features</div>', unsafe_allow_html=True)
            st.code(result.normalized_url, language="text")
            feat_items = [{"Feature": k, "Value": v} for k, v in result.lexical_features.items()]
            st.dataframe(pd.DataFrame(feat_items), width="stretch", hide_index=True)

    # Section 3: Important Indicators & Safety Actions
    c_warn, c_adv = st.columns(2)
    with c_warn:
        with st.container(border=True):
            st.markdown('<div class="af-card-title">3. Important Indicators</div>', unsafe_allow_html=True)
            if result.warning_signs:
                for sign in result.warning_signs:
                    with st.expander(f"[{sign.severity}] {sign.label} — `{sign.matched_text}`", expanded=True):
                        st.write(sign.explanation)
            else:
                st.success("No rule-based threat indicators were triggered.")

    with c_adv:
        with st.container(border=True):
            st.markdown('<div class="af-card-title">Recommended Safety Actions</div>', unsafe_allow_html=True)
            for tip in result.recommendations:
                st.markdown(f"- {tip}")

    render_disclaimer()
