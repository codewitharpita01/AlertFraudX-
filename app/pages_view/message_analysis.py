"""Message Analysis page (clean input workspace, 16px+ typography)."""

from __future__ import annotations

import streamlit as st

from app.components.ui_helpers import render_disclaimer, render_page_header
from src.config import MAX_MESSAGE_LENGTH
from src.database.history_db import save_analysis
from src.models.predictor import FraudPredictor


def render_message_analysis_page(predictor: FraudPredictor) -> None:
    """Render clean Message Analysis workspace."""
    render_page_header("Message Analysis")

    if "msg_input" not in st.session_state:
        st.session_state["msg_input"] = ""

    with st.container(border=True):
        st.markdown('<div class="af-card-title">Message Input & Scan Options</div>', unsafe_allow_html=True)
        msg_text = st.text_area(
            "Message Content",
            key="msg_input",
            height=190,
            max_chars=MAX_MESSAGE_LENGTH,
            placeholder="Paste the SMS, WhatsApp message, or email text you want to evaluate...",
        )
        st.caption(f"{len(msg_text)} / {MAX_MESSAGE_LENGTH}")

        c_chan, c_priv, c_btn = st.columns([1.0, 1.35, 1.05], vertical_alignment="bottom")
        with c_chan:
            channel_hint = st.selectbox("Source Channel", ["SMS", "WhatsApp", "Email", "Other"], index=0)
        with c_priv:
            dont_save = st.checkbox("Privacy Mode (do not save to history)", value=False)
        with c_btn:
            analyze_clicked = st.button("Analyze Message", type="primary", width="stretch")

        if analyze_clicked:
            try:
                with st.spinner("Evaluating text features, warning rules, and embedded URLs..."):
                    result = predictor.analyze_message(msg_text)
                st.session_state["last_result"] = result
                st.session_state["last_channel"] = channel_hint

                if not dont_save:
                    signs_payload = [
                        {"code": s.code, "label": s.label, "severity": s.severity}
                        for s in result.warning_signs
                    ]
                    save_analysis(
                        input_type="message",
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
                st.error(f"Unable to complete analysis: {exc}")

    render_disclaimer()
