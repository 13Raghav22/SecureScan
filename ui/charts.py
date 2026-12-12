"""Plotly charts styled for the dark theme."""
from __future__ import annotations

import plotly.graph_objects as go


def count_chart(counts: dict[str, int], colors: list[str]) -> go.Figure:
    """Bar chart with labelled counts (readable without relying on colour)."""
    labels, values = list(counts), list(counts.values())
    figure = go.Figure(go.Bar(x=labels, y=values, text=values,
                              textposition="outside", marker_color=colors))
    figure.update_layout(
        height=330, margin=dict(l=10, r=10, t=20, b=10),
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color="#E6EDF3"),
        yaxis=dict(title="Findings", gridcolor="#222B36", rangemode="tozero",
                   range=[0, max(values + [1]) * 1.25]))
    return figure
