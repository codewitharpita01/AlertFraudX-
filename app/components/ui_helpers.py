"""Enterprise SaaS UI components with unified Inter typography and scaled sizes."""

from __future__ import annotations

import html
from typing import List, Optional, Tuple

import streamlit as st

from src.config import MANDATORY_DISCLAIMER

PLOTLY_CONFIG = {"displayModeBar": False, "responsive": True}

STATUS_META = {
    "LOW": {
        "label": "SAFE",
        "sublabel": "Low Risk",
        "color": "#10B981",
        "bg": "rgba(16, 185, 129, 0.12)",
        "border": "rgba(16, 185, 129, 0.35)",
        "text": "#34D399",
    },
    "MEDIUM": {
        "label": "SUSPICIOUS",
        "sublabel": "Medium Risk",
        "color": "#F59E0B",
        "bg": "rgba(245, 158, 11, 0.12)",
        "border": "rgba(245, 158, 11, 0.35)",
        "text": "#FBBF24",
    },
    "HIGH": {
        "label": "HIGH RISK",
        "sublabel": "High Risk",
        "color": "#EF4444",
        "bg": "rgba(239, 68, 68, 0.12)",
        "border": "rgba(239, 68, 68, 0.38)",
        "text": "#F87171",
    },
}


def inject_custom_css() -> None:
    """Inject clean dark navy SaaS stylesheet with consistent, readable Inter typography."""
    st.markdown(
        '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap">',
        unsafe_allow_html=True,
    )
    st.markdown(
        """<style>
        :root {
            --af-bg: #0B1120;
            --af-sidebar: #0F172A;
            --af-surface: #111827;
            --af-surface-2: #0F172A;
            --af-border: #1E293B;
            --af-border-hover: #334155;
            --af-blue: #2563EB;
            --af-blue-soft: #3B82F6;
            --af-cyan: #06B6D4;
            --af-text: #F8FAFC;
            --af-text-body: #E2E8F0;
            --af-muted: #94A3B8;
            --af-font: 'Inter', 'Segoe UI', -apple-system, BlinkMacSystemFont, sans-serif;
        }

        html, body, [class*="css"], [data-testid="stApp"] {
            font-family: var(--af-font) !important;
            font-size: 17px;
            color: var(--af-text-body);
        }

        .af-tabular {
            font-family: var(--af-font) !important;
            font-variant-numeric: tabular-nums;
        }

        html, body, [data-testid="stApp"], [data-testid="stAppViewContainer"] {
            background-color: var(--af-bg);
            max-width: 100vw !important;
            overflow-x: hidden !important;
        }

        [data-testid="stHeader"] {
            background-color: rgba(11, 17, 32, 0.90);
            border-bottom: 1px solid var(--af-border);
        }

        .block-container,
        [data-testid="stAppViewBlockContainer"],
        [data-testid="stMainBlockContainer"] {
            padding: 3.9rem 2.25rem 2.5rem 2.25rem !important;
            max-width: 1400px !important;
            box-sizing: border-box !important;
        }

        [data-testid="stMain"],
        section.main {
            overflow-x: hidden !important;
        }

        [data-testid="stColumn"],
        [data-testid="stVerticalBlock"],
        [data-testid="stElementContainer"],
        [data-testid="stLayoutWrapper"],
        [data-testid="stVerticalBlockBorderWrapper"] {
            min-width: 0 !important;
            max-width: 100% !important;
            box-sizing: border-box !important;
        }

        [data-testid="stPlotlyChart"],
        [data-testid="stPlotlyChart"] > div,
        .js-plotly-plot,
        .plot-container {
            max-width: 100% !important;
            overflow: hidden !important;
        }

        [data-testid="stVerticalBlock"] {
            gap: 1.25rem;
        }

        /* Explicit typography overrides for Streamlit markdown & headings */
        [data-testid="stMarkdownContainer"] h1, h1 {
            font-family: var(--af-font) !important;
            font-size: 2.125rem !important;
            font-weight: 700 !important;
            color: var(--af-text) !important;
            letter-spacing: -0.025em !important;
            margin: 0 !important;
        }

        [data-testid="stMarkdownContainer"] h2, h2 {
            font-family: var(--af-font) !important;
            font-size: 1.65rem !important;
            font-weight: 700 !important;
            color: var(--af-text) !important;
            letter-spacing: -0.02em !important;
            margin: 0 0 0.25rem 0 !important;
        }

        [data-testid="stMarkdownContainer"] h3,
        [data-testid="stMarkdownContainer"] h4,
        h3, h4 {
            font-family: var(--af-font) !important;
            font-size: 1.25rem !important;
            font-weight: 600 !important;
            color: var(--af-text) !important;
            letter-spacing: -0.01em !important;
        }

        [data-testid="stMarkdownContainer"] p,
        [data-testid="stMarkdownContainer"] li,
        p, li {
            font-family: var(--af-font) !important;
            font-size: 17px !important;
            line-height: 1.65 !important;
            color: var(--af-text-body);
        }

        [data-testid="stCaptionContainer"] p,
        small, .stCaption {
            font-family: var(--af-font) !important;
            font-size: 14.5px !important;
            color: var(--af-muted) !important;
        }

        /* Sidebar scaled cleanly (17px navigation) */
        [data-testid="stSidebar"] {
            background-color: var(--af-sidebar);
            border-right: 1px solid var(--af-border);
            min-width: 275px;
        }

        [data-testid="stSidebar"] [data-testid="stRadio"] > div {
            gap: 0.4rem;
        }

        [data-testid="stSidebar"] div[role="radiogroup"] > label {
            padding: 0.7rem 0.9rem !important;
            border-radius: 8px !important;
            border: 1px solid transparent !important;
            border-left: 3px solid transparent !important;
            transition: background-color 0.15s ease, border-color 0.15s ease;
        }

        [data-testid="stSidebar"] div[role="radiogroup"] > label p {
            font-family: var(--af-font) !important;
            font-size: 17px !important;
            font-weight: 500 !important;
            color: var(--af-muted) !important;
            margin: 0 !important;
            line-height: 1.4 !important;
        }

        [data-testid="stSidebar"] div[role="radiogroup"] > label:hover {
            background-color: rgba(148, 163, 184, 0.08) !important;
        }

        [data-testid="stSidebar"] div[role="radiogroup"] > label:hover p {
            color: var(--af-text) !important;
        }

        [data-testid="stSidebar"] div[role="radiogroup"] > label:has(input:checked) {
            background-color: rgba(37, 99, 235, 0.14) !important;
            border-color: rgba(59, 130, 246, 0.25) !important;
            border-left: 3px solid var(--af-blue-soft) !important;
        }

        [data-testid="stSidebar"] div[role="radiogroup"] > label:has(input:checked) p {
            color: var(--af-text) !important;
            font-weight: 600 !important;
        }

        /* Solid enterprise card surfaces */
        [data-testid="stVerticalBlockBorderWrapper"] {
            background-color: var(--af-surface) !important;
            border: 1px solid var(--af-border) !important;
            border-radius: 10px !important;
            padding: 1.35rem 1.5rem !important;
            box-shadow: 0 1px 3px rgba(0, 0, 0, 0.35);
        }

        /* Buttons: override nested <p> and <span> inside Streamlit base buttons */
        .stButton > button,
        [data-testid^="stBaseButton"] {
            min-height: 48px !important;
            border-radius: 8px !important;
            padding: 0.6rem 1.15rem !important;
            border: 1px solid var(--af-border-hover) !important;
            background-color: #1E293B !important;
            color: var(--af-text) !important;
            transition: background-color 0.15s ease, border-color 0.15s ease !important;
            white-space: normal !important;
        }

        .stButton > button p,
        .stButton > button span,
        [data-testid^="stBaseButton"] p,
        [data-testid^="stBaseButton"] span {
            font-family: var(--af-font) !important;
            font-size: 16.5px !important;
            font-weight: 600 !important;
            color: var(--af-text) !important;
            margin: 0 !important;
            line-height: 1.3 !important;
        }

        .stButton > button:hover,
        [data-testid^="stBaseButton"]:hover {
            background-color: #273449 !important;
            border-color: #475569 !important;
        }

        .stButton > button[kind="primary"],
        [data-testid="stBaseButton-primary"] {
            background-color: var(--af-blue) !important;
            border: 1px solid #3B82F6 !important;
            color: #FFFFFF !important;
        }

        .stButton > button[kind="primary"]:hover,
        [data-testid="stBaseButton-primary"]:hover {
            background-color: #1D4ED8 !important;
            border-color: #60A5FA !important;
        }

        /* Page Header */
        .af-page-header {
            padding-bottom: 1rem;
            border-bottom: 1px solid var(--af-border);
            margin-bottom: 0.5rem;
        }

        .af-page-title {
            font-family: var(--af-font);
            font-size: 2.125rem;
            font-weight: 700;
            color: var(--af-text);
            letter-spacing: -0.025em;
            line-height: 1.2;
        }

        .af-page-subtitle {
            font-family: var(--af-font);
            font-size: 18px;
            color: #CBD5E1;
            margin-top: 0.4rem;
            line-height: 1.5;
        }

        .af-cyan-pill {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            font-family: var(--af-font);
            font-size: 13.5px;
            font-weight: 600;
            color: #22D3EE;
            background-color: rgba(6, 182, 212, 0.10);
            border: 1px solid rgba(6, 182, 212, 0.28);
            padding: 4px 12px;
            border-radius: 6px;
            margin-bottom: 0.55rem;
        }

        /* KPI Strip */
        .af-kpi-grid {
            display: grid;
            grid-template-columns: repeat(4, minmax(0, 1fr));
            gap: 1rem;
        }

        .af-kpi-grid-3 {
            display: grid;
            grid-template-columns: repeat(3, minmax(0, 1fr));
            gap: 1rem;
        }

        .af-kpi-grid-2 {
            display: grid;
            grid-template-columns: repeat(2, minmax(0, 1fr));
            gap: 1rem;
        }

        .af-metric-card {
            background-color: var(--af-surface);
            border: 1px solid var(--af-border);
            border-radius: 10px;
            padding: 1.2rem 1.35rem;
            box-shadow: 0 1px 2px rgba(0, 0, 0, 0.30);
            transition: border-color 0.15s ease;
        }

        .af-metric-card:hover {
            border-color: var(--af-border-hover);
        }

        .af-metric-label {
            display: flex;
            align-items: center;
            gap: 9px;
            font-family: var(--af-font);
            font-size: 15.5px;
            font-weight: 500;
            color: #CBD5E1;
            margin-bottom: 0.6rem;
        }

        .af-dot {
            width: 10px;
            height: 10px;
            border-radius: 50%;
            display: inline-block;
            flex-shrink: 0;
        }

        .af-metric-value {
            font-family: var(--af-font);
            font-variant-numeric: tabular-nums;
            font-size: 2.625rem;
            font-weight: 700;
            color: var(--af-text);
            line-height: 1.1;
            letter-spacing: -0.02em;
            word-break: break-word;
        }

        /* Section / Card Title with clean divider */
        .af-card-title {
            font-family: var(--af-font);
            font-size: 20px;
            font-weight: 600;
            color: var(--af-text);
            padding-bottom: 0.7rem;
            margin-bottom: 0.95rem;
            border-bottom: 1px solid var(--af-border);
        }

        /* Organized 2-line activity feed (unified Inter font) */
        .af-activity-row {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 16px;
            padding: 0.9rem 0;
            border-bottom: 1px solid var(--af-border);
        }

        .af-activity-row:last-child {
            border-bottom: none;
            padding-bottom: 0.15rem;
        }

        .af-activity-text {
            font-family: var(--af-font);
            font-size: 17px;
            font-weight: 500;
            color: #F8FAFC;
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
            max-width: 100%;
        }

        .af-activity-meta {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 9px;
            font-family: var(--af-font);
            font-size: 14px;
            color: var(--af-muted);
            margin-top: 6px;
        }

        .af-type-chip {
            font-family: var(--af-font);
            font-size: 12px;
            font-weight: 600;
            letter-spacing: 0.03em;
            color: #93C5FD;
            background-color: rgba(37, 99, 235, 0.14);
            border: 1px solid rgba(59, 130, 246, 0.28);
            padding: 2px 8px;
            border-radius: 5px;
        }

        .af-badge {
            display: inline-block;
            font-family: var(--af-font);
            font-variant-numeric: tabular-nums;
            font-size: 13.5px;
            font-weight: 600;
            letter-spacing: 0.02em;
            padding: 4px 11px;
            border-radius: 6px;
            border: 1px solid;
            white-space: nowrap;
        }

        /* Score bar on Results page */
        .af-score-track {
            width: 100%;
            height: 11px;
            background-color: #1E293B;
            border-radius: 999px;
            overflow: hidden;
            margin-top: 0.75rem;
        }

        .af-score-fill {
            height: 100%;
            border-radius: 999px;
        }

        /* Highlighted threat triggers */
        .af-highlight-box {
            padding: 1.15rem 1.25rem;
            border-radius: 8px;
            border: 1px solid var(--af-border);
            background-color: var(--af-surface-2);
            color: var(--af-text-body);
            line-height: 1.85;
            font-family: var(--af-font);
            font-size: 17px;
            overflow-wrap: anywhere;
            word-break: break-word;
        }

        mark.hl-high {
            background-color: rgba(239, 68, 68, 0.24);
            color: #FCA5A5;
            border-bottom: 2px solid #EF4444;
            padding: 2px 5px;
            border-radius: 4px;
            font-weight: 600;
        }

        mark.hl-medium {
            background-color: rgba(245, 158, 11, 0.22);
            color: #FCD34D;
            border-bottom: 2px solid #F59E0B;
            padding: 2px 5px;
            border-radius: 4px;
            font-weight: 600;
        }

        mark.hl-low {
            background-color: rgba(6, 182, 212, 0.18);
            color: #67E8F9;
            border-bottom: 2px solid #06B6D4;
            padding: 2px 5px;
            border-radius: 4px;
            font-weight: 600;
        }

        mark.hl-term {
            background-color: rgba(59, 130, 246, 0.22);
            color: #93C5FD;
            border-bottom: 2px solid #3B82F6;
            padding: 2px 5px;
            border-radius: 4px;
        }

        textarea, input[type="text"], select, [data-baseweb="select"] * {
            font-family: var(--af-font) !important;
            font-size: 17px !important;
        }

        textarea, input[type="text"] {
            background-color: var(--af-surface-2) !important;
            border: 1px solid #334155 !important;
            border-radius: 8px !important;
            color: var(--af-text) !important;
            padding: 0.75rem 0.9rem !important;
        }

        [data-testid="stWidgetLabel"] p {
            font-family: var(--af-font) !important;
            font-size: 16px !important;
            font-weight: 500 !important;
            color: var(--af-text) !important;
        }

        [data-testid="stCheckbox"] label p {
            font-family: var(--af-font) !important;
            font-size: 16px !important;
            color: var(--af-text-body) !important;
        }

        [data-testid="stExpander"] {
            background-color: var(--af-surface);
            border: 1px solid var(--af-border);
            border-radius: 8px;
        }

        [data-testid="stExpander"] summary p {
            font-family: var(--af-font) !important;
            font-size: 16.5px !important;
            font-weight: 500 !important;
        }

        .af-footer {
            margin-top: 2rem;
            padding-top: 0.95rem;
            border-top: 1px solid var(--af-border);
            font-family: var(--af-font);
            font-size: 14px;
            color: var(--af-muted);
            text-align: center;
        }

        /* Step-by-step cards on About / How It Works */
        .af-step-list {
            display: flex;
            flex-direction: column;
            gap: 0.85rem;
        }

        .af-step-item {
            display: flex;
            align-items: flex-start;
            gap: 1rem;
            padding: 1rem 1.15rem;
            background-color: var(--af-surface-2);
            border: 1px solid var(--af-border);
            border-radius: 8px;
        }

        .af-step-badge {
            flex-shrink: 0;
            font-family: var(--af-font);
            font-size: 14px;
            font-weight: 700;
            color: #60A5FA;
            background-color: rgba(37, 99, 235, 0.14);
            border: 1px solid rgba(59, 130, 246, 0.30);
            padding: 5px 12px;
            border-radius: 6px;
            white-space: nowrap;
        }

        .af-step-title {
            font-family: var(--af-font);
            font-size: 18px;
            font-weight: 600;
            color: var(--af-text);
            margin-bottom: 4px;
        }

        .af-step-desc {
            font-family: var(--af-font);
            font-size: 16px;
            color: var(--af-text-body);
            line-height: 1.55;
        }

        @media (max-width: 900px) {
            .af-kpi-grid {
                grid-template-columns: repeat(2, minmax(0, 1fr));
            }
            .af-kpi-grid-3 {
                grid-template-columns: repeat(2, minmax(0, 1fr));
            }
        }

        @media (max-width: 768px) {
            [data-testid="stHorizontalBlock"] {
                flex-direction: column !important;
                gap: 0.85rem !important;
            }
            [data-testid="stHorizontalBlock"] > [data-testid="stColumn"] {
                width: 100% !important;
                flex: 1 1 100% !important;
                min-width: 100% !important;
            }
        }

        @media (max-width: 640px) {
            .block-container,
            [data-testid="stAppViewBlockContainer"],
            [data-testid="stMainBlockContainer"] {
                padding: 3.75rem 0.75rem 1.75rem 0.75rem !important;
                width: 100% !important;
                max-width: 100vw !important;
            }
            .af-page-title {
                font-size: 1.6rem;
            }
            .af-page-subtitle {
                font-size: 16px;
            }
            .af-kpi-grid, .af-kpi-grid-2, .af-kpi-grid-3 {
                grid-template-columns: repeat(2, minmax(0, 1fr));
                gap: 0.65rem;
            }
            .af-kpi-grid-3 > :last-child {
                grid-column: span 2;
            }
            .af-metric-card {
                padding: 0.9rem 0.95rem;
            }
            .af-metric-label {
                font-size: 13.5px;
            }
            .af-metric-value {
                font-size: 1.85rem;
            }
            .af-activity-row {
                flex-direction: column;
                align-items: flex-start;
                gap: 8px;
            }
            .af-activity-text {
                white-space: normal;
                overflow-wrap: anywhere;
                word-break: break-word;
            }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_page_header(title: str, subtitle: str = "", highlight_tag: Optional[str] = None) -> None:
    """Render clean enterprise page header with optional tag and subtitle."""
    parts = ['<div class="af-page-header">']
    if highlight_tag:
        parts.append(f'<div class="af-cyan-pill">{html.escape(highlight_tag)}</div>')
    parts.append(f'<div class="af-page-title">{html.escape(title)}</div>')
    if subtitle:
        parts.append(f'<div class="af-page-subtitle">{html.escape(subtitle)}</div>')
    parts.append("</div>")
    st.markdown("".join(parts), unsafe_allow_html=True)


def render_metric_strip(
    cards: List[Tuple[str, str, str]],
    cols_class: str = "af-kpi-grid",
    compact_value: bool = False,
) -> None:
    """Render clean Stripe/Linear-style KPI strip: (label, value, dot_hex)."""
    val_style = ' style="font-size:1.5rem;"' if compact_value else ""
    items = []
    for label, value, dot_color in cards:
        items.append(
            f'<div class="af-metric-card">'
            f'<div class="af-metric-label"><span class="af-dot" style="background:{dot_color};"></span>{html.escape(label)}</div>'
            f'<div class="af-metric-value"{val_style}>{html.escape(value)}</div>'
            f"</div>"
        )
    st.markdown(f'<div class="{cols_class}">{"".join(items)}</div>', unsafe_allow_html=True)


def status_badge_html(risk_level: str, extra_text: str = "") -> str:
    """Return HTML pill for SAFE / SUSPICIOUS / HIGH RISK."""
    meta = STATUS_META.get(risk_level, STATUS_META["MEDIUM"])
    text = f"{meta['label']}{extra_text}"
    return (
        f'<span class="af-badge" style="color:{meta["text"]}; '
        f'background:{meta["bg"]}; border-color:{meta["border"]};">'
        f"{html.escape(text)}</span>"
    )


def render_risk_score_bar(risk_score: int, risk_level: str) -> None:
    """Render clean tabular Risk Score readout and progress track."""
    meta = STATUS_META.get(risk_level, STATUS_META["MEDIUM"])
    score = max(0, min(100, int(risk_score)))
    st.markdown(
        f"""
        <div class="af-metric-card">
            <div class="af-metric-label">
                <span class="af-dot" style="background:{meta['color']};"></span>
                Risk Score &nbsp;&bull;&nbsp; {meta['label']} ({meta['sublabel']})
            </div>
            <div style="display:flex; align-items:baseline; justify-content:space-between; flex-wrap:wrap; gap:8px;">
                <span class="af-metric-value" style="color:{meta['text']};">{score}<span style="font-size:1.2rem; color:#94A3B8; font-weight:500;"> / 100</span></span>
                <span style="font-size:14px; color:#94A3B8;">0–34 Safe &bull; 35–64 Suspicious &bull; 65+ High Risk</span>
            </div>
            <div class="af-score-track">
                <div class="af-score-fill" style="width:{score}%; background:{meta['color']};"></div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def style_saas_plotly(fig, height: int = 350):
    """Apply restrained dark slate styling with 15px readable Inter chart typography."""
    fig.update_layout(
        height=height,
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="Inter, Segoe UI, sans-serif", color="#E2E8F0", size=15),
        margin=dict(t=16, b=20, l=12, r=24),
    )
    fig.update_xaxes(
        gridcolor="#1E293B",
        zerolinecolor="#334155",
        tickfont=dict(size=15, color="#CBD5E1"),
        title_font=dict(size=15, color="#94A3B8"),
    )
    fig.update_yaxes(
        gridcolor="#1E293B",
        zerolinecolor="#334155",
        tickfont=dict(size=15, color="#F1F5F9"),
        title_font=dict(size=15, color="#94A3B8"),
    )
    return fig


def render_disclaimer() -> None:
    """Render understated 14px footer verification disclaimer."""
    st.markdown(
        f'<div class="af-footer">{html.escape(MANDATORY_DISCLAIMER)}</div>',
        unsafe_allow_html=True,
    )
