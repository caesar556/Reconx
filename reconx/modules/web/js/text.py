"""Small text helpers shared by JavaScript extractors."""

from __future__ import annotations


def snippet(text: str, start: int, end: int, radius: int = 80) -> str:
    """Return a whitespace-collapsed context window around a match."""
    left = max(0, start - radius)
    right = min(len(text), end + radius)
    return " ".join(text[left:right].split())[:240]
