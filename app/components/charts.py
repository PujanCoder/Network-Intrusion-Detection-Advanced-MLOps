"""Chart helpers (Plotly) with one dark template for the whole console."""

from __future__ import annotations

import plotly.graph_objects as go
import streamlit as st

from app.components import ui

PLOT_LAYOUT = dict(
    template="plotly_dark",
    paper_bgcolor="rgba(0,0,0,0)",
    plot_bgcolor="rgba(11,18,32,0.35)",
    font=dict(family="-apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif", size=12, color="#c7d2e4"),
    margin=dict(l=10, r=10, t=40, b=10),
    legend=dict(orientation="h", yanchor="bottom", y=1.02, x=0),
    hoverlabel=dict(bgcolor="#0b1220", bordercolor="#22d3ee", font=dict(color="#e8eefc")),
)


def apply(fig: go.Figure, height: int = 320, title: str | None = None) -> go.Figure:
    fig.update_layout(**PLOT_LAYOUT, height=height)
    if title:
        fig.update_layout(title=dict(text=title, x=0, xanchor="left", font=dict(size=14)))
    fig.update_xaxes(gridcolor="rgba(148,163,184,0.10)", zeroline=False)
    fig.update_yaxes(gridcolor="rgba(148,163,184,0.10)", zeroline=False)
    return fig


def donut(labels: list[str], values: list[float], colours: list[str], *, title: str = "", height: int = 300) -> go.Figure:
    fig = go.Figure(
        go.Pie(
            labels=labels,
            values=values,
            hole=0.62,
            marker=dict(colors=colours, line=dict(color="#0a1120", width=2)),
            textinfo="percent",
            hovertemplate="%{label}: %{value:,} (%{percent})<extra></extra>",
        )
    )
    fig.update_layout(showlegend=True)
    return apply(fig, height=height, title=title)


def bar(labels: list[str], values: list[float], colour: str, *, title: str = "", height: int = 300, horizontal: bool = False) -> go.Figure:
    if horizontal:
        fig = go.Figure(go.Bar(x=values, y=labels, orientation="h", marker_color=colour))
    else:
        fig = go.Figure(go.Bar(x=labels, y=values, marker_color=colour))
    return apply(fig, height=height, title=title)


def grouped_bar(categories: list[str], series: dict[str, list[float]], colours: dict[str, str], *, title: str = "", height: int = 360) -> go.Figure:
    fig = go.Figure()
    for name, values in series.items():
        fig.add_bar(name=name, x=categories, y=values, marker_color=colours.get(name, ui.CYAN))
    fig.update_layout(barmode="group")
    return apply(fig, height=height, title=title)


def lines(
    x: list[object],
    series: dict[str, list[float | None]],
    colours: dict[str, str],
    *,
    title: str = "",
    height: int = 300,
    ylabel: str = "",
) -> go.Figure:
    fig = go.Figure()
    for name, values in series.items():
        fig.add_trace(
            go.Scatter(
                x=x,
                y=values,
                mode="lines",
                name=name,
                line=dict(color=colours.get(name, ui.CYAN), width=2),
                connectgaps=False,
            )
        )
    if ylabel:
        fig.update_yaxes(title_text=ylabel)
    return apply(fig, height=height, title=title)


def histogram(values: list[float], colour: str, *, title: str = "", height: int = 300, xlabel: str = "") -> go.Figure:
    fig = go.Figure(go.Histogram(x=values, marker_color=colour, nbinsx=30))
    if xlabel:
        fig.update_xaxes(title_text=xlabel)
    return apply(fig, height=height, title=title)


def heatmap(matrix: list[list[int]], x: list[str], y: list[str], *, title: str = "", height: int = 340) -> go.Figure:
    fig = go.Figure(
        go.Heatmap(
            z=matrix,
            x=x,
            y=y,
            colorscale=[[0, "#0b1220"], [0.5, "#1e6f8f"], [1, ui.CYAN]],
            text=[[f"{value:,}" for value in row] for row in matrix],
            texttemplate="%{text}",
            hovertemplate="actual %{y} · predicted %{x}: %{z:,}<extra></extra>",
            showscale=False,
        )
    )
    fig.update_yaxes(autorange="reversed")
    return apply(fig, height=height, title=title)


def render(fig: go.Figure, caption: str | None = None) -> None:
    st.plotly_chart(fig, width="stretch", config={"displayModeBar": False, "responsive": True})
    if caption:
        st.caption(caption)
