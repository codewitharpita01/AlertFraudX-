"""Scan History page (organized filters & table with scaled typography)."""

from __future__ import annotations

import streamlit as st

from app.components.ui_helpers import STATUS_META, render_disclaimer, render_page_header
from src.config import CATEGORIES, CATEGORY_DISPLAY_NAMES
from src.database.history_db import clear_history, delete_record, fetch_history


def render_history_page() -> None:
    """Render filterable masked scan history and record management."""
    render_page_header("Scan History")

    with st.container(border=True):
        st.markdown('<div class="af-card-title">Filter Records</div>', unsafe_allow_html=True)
        f1, f2, f3, f4 = st.columns(4)
        risk_filter = f1.selectbox(
            "Risk Status",
            ["ALL", "HIGH", "MEDIUM", "LOW"],
            format_func=lambda r: "All Statuses" if r == "ALL" else STATUS_META[r]["label"],
        )
        cat_options = ["ALL"] + CATEGORIES
        cat_filter = f2.selectbox(
            "Category",
            cat_options,
            format_func=lambda c: "All Categories" if c == "ALL" else CATEGORY_DISPLAY_NAMES.get(c, c),
        )
        type_filter = f3.selectbox("Input Type", ["ALL", "message", "url"])
        date_filter = f4.text_input("From Date", placeholder="YYYY-MM-DD")

    df = fetch_history(
        risk_level=risk_filter,
        category=cat_filter,
        input_type=type_filter,
        date_from=date_filter.strip() or None,
    )

    if df.empty:
        with st.container(border=True):
            st.info("No scan records match the selected filters.")
    else:
        with st.container(border=True):
            st.markdown(f'<div class="af-card-title">Saved Scans ({len(df)})</div>', unsafe_allow_html=True)
            display_df = df.copy()
            display_df["status_label"] = display_df["risk_level"].map(
                lambda r: STATUS_META.get(r, {}).get("label", r)
            )
            display_df = display_df[
                ["id", "created_at", "input_type", "status_label", "risk_score", "category_display", "confidence", "masked_input"]
            ].rename(
                columns={
                    "id": "ID",
                    "created_at": "Timestamp",
                    "input_type": "Type",
                    "status_label": "Status",
                    "risk_score": "Score",
                    "category_display": "Category",
                    "confidence": "Confidence",
                    "masked_input": "Masked Input",
                }
            )
            st.dataframe(display_df, width="stretch", hide_index=True)

            d1, d2 = st.columns([2, 1], vertical_alignment="bottom")
            with d1:
                del_id = st.selectbox("Select Record ID to Delete", df["id"].tolist())
                if st.button("Delete Selected Record"):
                    if delete_record(int(del_id)):
                        st.success(f"Deleted record #{del_id}.")
                        st.rerun()
            with d2:
                confirm_clear = st.checkbox("Confirm clear all records")
                if st.button("Clear All History", disabled=not confirm_clear):
                    count = clear_history()
                    st.success(f"Cleared {count} record(s).")
                    st.rerun()

    render_disclaimer()
