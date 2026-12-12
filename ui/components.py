"""Reusable HTML components. All dynamic text is escaped."""
from __future__ import annotations

from html import escape

import streamlit as st


def hero_html(kicker: str, title: str, subtitle: str) -> str:
    """Page header markup."""
    return (f'<div class="ss-hero"><div class="ss-kicker"><span class="ss-dot"></span>'
            f'{escape(kicker)}</div><h1>{escape(title)}</h1>'
            f'<p>{escape(subtitle)}</p></div>')


def cards_html(cards: list[tuple[str, object, str]]) -> str:
    """Markup for stat cards given as (label, value, colour). Empty colour = accent."""
    parts = []
    for label, value, color in cards:
        style = f' style="--card:{escape(color)}"' if color else ""
        parts.append(f'<div class="ss-card"{style}><small>{escape(label)}</small>'
                     f'<strong>{escape(str(value))}</strong></div>')
    return f'<div class="ss-grid">{"".join(parts)}</div>'


def badges_html(badges: list[tuple[str, str]]) -> str:
    """Markup for coloured labels given as (text, colour)."""
    return "".join(f'<span class="ss-badge" style="--badge:{escape(color)}">'
                   f'{escape(text)}</span>' for text, color in badges)


def render(html: str) -> None:
    """Display markup created by this module."""
    st.markdown(html, unsafe_allow_html=True)


def hero(kicker: str, title: str, subtitle: str) -> None:
    """Display a page header."""
    render(hero_html(kicker, title, subtitle))


def escape_markdown(text: str) -> str:
    """Show text literally in Streamlit labels and messages.

    Scan data comes from the target, so it must not become links or images.
    """
    return "".join(f"\\{c}" if c in "\\`*_{}[]()<>#+-.!|~$:" else c for c in text)
