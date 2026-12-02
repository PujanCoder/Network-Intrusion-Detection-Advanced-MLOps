"""Shared UI pieces: theme, headers, metric cards, status pills, panels.

The palette is deliberately dark and low-saturation so chart colours (cyan for
benign, amber/red for attacks) carry the meaning. Any value interpolated into
HTML goes through ``html.escape`` — uploads and report fields are untrusted.
"""

from __future__ import annotations

import html
from typing import Iterable, Sequence

import streamlit as st

CYAN = "#22d3ee"
GREEN = "#34d399"
AMBER = "#fbbf24"
RED = "#f87171"
VIOLET = "#a78bfa"
SLATE = "#94a3b8"

BENIGN_COLOR = GREEN
ATTACK_COLOR = RED

_STATE_COLORS = {
    "ok": GREEN,
    "good": GREEN,
    "warn": AMBER,
    "attack": RED,
    "bad": RED,
    "info": CYAN,
    "muted": SLATE,
    "violet": VIOLET,
}

_CSS = f"""
<style>
html, body, [class*="css"] {{
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', 'Inter', Roboto, 'Helvetica Neue', Arial, sans-serif;
  font-feature-settings: 'cv02', 'cv03', 'cv04', 'cv11';
}}
.stApp {{ background: radial-gradient(1200px 700px at 15% -10%, #10243a 0%, #0a1120 45%, #070b14 100%); }}

.block-container {{ padding-top: 2.2rem; padding-bottom: 3rem; max-width: 1500px; }}

section[data-testid="stSidebar"] {{
  background: linear-gradient(180deg, #0b1220 0%, #0a0f1a 100%);
  border-right: 1px solid rgba(148, 163, 184, 0.12);
}}


h1, h2, h3, h4 {{ letter-spacing: -0.01em; color: #e8eefc; }}
h1 {{ font-size: 1.85rem !important; }}
h2 {{ font-size: 1.3rem !important; }}
h3 {{ font-size: 1.05rem !important; }}

p, li, span, label {{ color: #c7d2e4; }}
code, pre, .mono {{ font-family: ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, monospace !important; }}

/* metric cards */
div[data-testid="stMetric"] {{
  background: linear-gradient(160deg, rgba(34,211,238,0.07), rgba(15,23,42,0.55));
  border: 1px solid rgba(148, 163, 184, 0.14);
  border-radius: 14px;
  padding: 0.85rem 1rem;
}}
div[data-testid="stMetricLabel"] p {{
  font-size: 0.72rem !important;
  letter-spacing: 0.09em;
  text-transform: uppercase;
  color: {SLATE} !important;
}}
div[data-testid="stMetricValue"] {{ font-size: 1.55rem; font-weight: 650; color: #f1f5f9; }}
div[data-testid="stMetricDelta"] {{ font-size: 0.8rem; }}

/* panels */
div[data-testid="stVerticalBlockBorderWrapper"] {{
  background: rgba(11, 18, 32, 0.62);
  border: 1px solid rgba(148, 163, 184, 0.12) !important;
  border-radius: 16px;
}}

/* buttons */
.stButton > button, .stDownloadButton > button {{
  border-radius: 10px;
  border: 1px solid rgba(34, 211, 238, 0.35);
  background: rgba(34, 211, 238, 0.08);
  color: #d7f7fd;
  font-weight: 550;
}}
.stButton > button:hover, .stDownloadButton > button:hover {{
  border-color: {CYAN};
  background: rgba(34, 211, 238, 0.16);
  color: #ffffff;
}}

/* tables */
div[data-testid="stDataFrame"] {{ border-radius: 12px; overflow: hidden; }}

/* tabs */
button[data-baseweb="tab"] {{ font-weight: 550; letter-spacing: 0.01em; }}

/* custom bits */
.ndr-hero {{
  border: 1px solid rgba(148, 163, 184, 0.14);
  background: linear-gradient(120deg, rgba(34,211,238,0.10), rgba(167,139,250,0.08), rgba(11,18,32,0.2));
  border-radius: 18px;
  padding: 1.15rem 1.35rem;
  margin-bottom: 1.1rem;
}}
.ndr-hero .kicker {{ font-size: 0.7rem; letter-spacing: 0.22em; text-transform: uppercase; color: {CYAN}; }}
.ndr-hero h1 {{ margin: 0.25rem 0 0.35rem 0; font-size: 1.7rem !important; }}
.ndr-hero p {{ margin: 0; color: #a9b8cf; font-size: 0.93rem; max-width: 980px; }}

.ndr-section {{ display: flex; align-items: baseline; gap: 0.6rem; margin: 0.2rem 0 0.55rem 0; }}
.ndr-section .title {{ font-size: 1.02rem; font-weight: 620; color: #e8eefc; }}
.ndr-section .sub {{ font-size: 0.72rem; letter-spacing: 0.1em; text-transform: uppercase; color: {SLATE}; }}

.ndr-kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(165px, 1fr)); gap: 0.7rem; margin-bottom: 0.4rem; }}
.ndr-kpi {{
  background: linear-gradient(160deg, rgba(148,163,184,0.10), rgba(11,18,32,0.55));
  border: 1px solid rgba(148,163,184,0.14);
  border-left: 3px solid var(--accent, {CYAN});
  border-radius: 14px; padding: 0.75rem 0.9rem;
}}
.ndr-kpi .label {{ font-size: 0.68rem; letter-spacing: 0.1em; text-transform: uppercase; color: {SLATE}; }}
.ndr-kpi .value {{ font-size: 1.5rem; font-weight: 660; color: #f4f8ff; line-height: 1.25; }}
.ndr-kpi .hint {{ font-size: 0.74rem; color: #8598b3; }}

.ndr-pill {{
  display: inline-flex; align-items: center; gap: 0.4rem;
  border-radius: 999px; padding: 0.2rem 0.65rem;
  font-size: 0.74rem; font-weight: 600; letter-spacing: 0.03em;
  border: 1px solid var(--accent, {SLATE}); color: var(--accent, {SLATE});
  background: color-mix(in srgb, var(--accent, {SLATE}) 12%, transparent);
  margin: 0 0.35rem 0.35rem 0;
}}
.ndr-pill .dot {{ width: 7px; height: 7px; border-radius: 50%; background: var(--accent, {SLATE}); }}

.ndr-verdict {{
  border-radius: 16px; padding: 1rem 1.2rem; border: 1px solid var(--accent, {SLATE});
  background: color-mix(in srgb, var(--accent, {SLATE}) 10%, rgba(11,18,32,0.75));
}}
.ndr-verdict .head {{ font-size: 0.7rem; letter-spacing: 0.18em; text-transform: uppercase; color: {SLATE}; }}
.ndr-verdict .label {{ font-size: 1.9rem; font-weight: 700; color: var(--accent, {SLATE}); line-height: 1.1; }}
.ndr-verdict .meta {{ font-size: 0.85rem; color: #b6c4d8; }}

.ndr-foot {{ margin-top: 2rem; padding-top: 0.8rem; border-top: 1px solid rgba(148,163,184,0.12); color: #7385a1; font-size: 0.76rem; }}

.ndr-banner {{
  display: flex; gap: 0.7rem; align-items: flex-start;
  border-radius: 14px; padding: 0.8rem 1rem; margin: 0.2rem 0 0.9rem 0;
  border: 1px solid var(--accent, {AMBER});
  background: color-mix(in srgb, var(--accent, {AMBER}) 11%, rgba(11,18,32,0.78));
}}
.ndr-banner .title {{ font-weight: 700; color: var(--accent, {AMBER}); letter-spacing: 0.02em; }}
.ndr-banner .body {{ color: #c7d2e4; font-size: 0.86rem; }}
</style>
"""


def inject_theme() -> None:
    st.markdown(_CSS, unsafe_allow_html=True)


def esc(value: object) -> str:
    return html.escape(str(value))


def hero(title: str, subtitle: str, kicker: str = "Network Intrusion Detection · MLOps platform") -> None:
    st.markdown(
        f"""
        <div class="ndr-hero">
          <div class="kicker">{esc(kicker)}</div>
          <h1>{esc(title)}</h1>
          <p>{esc(subtitle)}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def section(title: str, subtitle: str = "") -> None:
    st.markdown(
        f'<div class="ndr-section"><span class="title">{esc(title)}</span>'
        f'<span class="sub">{esc(subtitle)}</span></div>',
        unsafe_allow_html=True,
    )


def pill(text: str, state: str = "info") -> str:
    colour = _STATE_COLORS.get(state, SLATE)
    return f'<span class="ndr-pill" style="--accent:{colour}"><span class="dot"></span>{esc(text)}</span>'


def pills(items: Sequence[tuple[str, str]]) -> None:
    st.markdown("".join(pill(text, state) for text, state in items), unsafe_allow_html=True)


def kpi_grid(items: Iterable[tuple[str, str, str, str]]) -> None:
    """``items`` = (label, value, hint, state)."""

    cards = []
    for label, value, hint, state in items:
        colour = _STATE_COLORS.get(state, CYAN)
        cards.append(
            f'<div class="ndr-kpi" style="--accent:{colour}">'
            f'<div class="label">{esc(label)}</div>'
            f'<div class="value">{esc(value)}</div>'
            f'<div class="hint">{esc(hint)}</div></div>'
        )
    st.markdown(f'<div class="ndr-kpi-grid">{"".join(cards)}</div>', unsafe_allow_html=True)


def banner(title: str, body: str, state: str = "warn") -> None:
    colour = _STATE_COLORS.get(state, AMBER)
    st.markdown(
        f'<div class="ndr-banner" style="--accent:{colour}">'
        f'<div><div class="title">{esc(title)}</div><div class="body">{esc(body)}</div></div>'
        f"</div>",
        unsafe_allow_html=True,
    )


def verdict(label: str, headline: str, meta: str, state: str = "info") -> None:
    colour = _STATE_COLORS.get(state, CYAN)
    st.markdown(
        f'<div class="ndr-verdict" style="--accent:{colour}">'
        f'<div class="head">{esc(label)}</div>'
        f'<div class="label">{esc(headline)}</div>'
        f'<div class="meta">{esc(meta)}</div></div>',
        unsafe_allow_html=True,
    )


def footer(lines: Sequence[str]) -> None:
    body = "<br>".join(esc(line) for line in lines)
    st.markdown(f'<div class="ndr-foot">{body}</div>', unsafe_allow_html=True)


def pct(value: float | None, digits: int = 2) -> str:
    if value is None:
        return "—"
    return f"{value * 100:.{digits}f}%"


def number(value: float | int | None) -> str:
    if value is None:
        return "—"
    return f"{value:,}" if isinstance(value, int) else f"{value:,.2f}"


_ESTIMATOR_NAMES = {
    "RandomForestClassifier": "Random Forest",
    "DecisionTreeClassifier": "Decision Tree",
    "LogisticRegression": "Logistic Regression",
}


def estimator_name(class_name: str | None) -> str:
    if not class_name:
        return "—"
    return _ESTIMATOR_NAMES.get(str(class_name), str(class_name))
