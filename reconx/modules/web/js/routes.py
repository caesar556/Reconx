"""Frontend/application route extraction from JavaScript patterns."""

from __future__ import annotations

import re
from typing import Any, Optional

from reconx.modules.web.js.text import snippet
from reconx.modules.web.urls import (
    classify_path_tags,
    is_static_asset,
    path_pattern,
)

_ROUTE_PATTERNS = (
    (re.compile(
        r"""\bpath\s*:\s*(["'`])([^"'`\n]{1,512})\1"""
    ), "high"),
    (re.compile(
        r"""\brouter\s*\.\s*push\s*\(\s*(["'`])([^"'`\n]{1,512})\1"""
    ), "high"),
    (re.compile(
        r"""\bnavigate\s*\(\s*(["'`])([^"'`\n]{1,512})\1"""
    ), "high"),
    (re.compile(
        r"""\bredirect\s*\(\s*(["'`])([^"'`\n]{1,512})\1"""
    ), "medium"),
    (re.compile(
        r"""<Route[^>]{0,300}\bpath\s*=\s*["']([^"']{1,512})["']"""
    ), "high"),
    (re.compile(
        r"""\bto\s*:\s*(["'`])(/[^"'`\n]{1,512})\1"""
    ), "medium"),
)


def extract_routes(
    text: str,
    source_file: Optional[str] = None,
    source_url: Optional[str] = None,
) -> list[dict[str, Any]]:
    """Extract frontend/application routes from framework patterns."""
    if not text:
        return []
    store: dict[str, dict[str, Any]] = {}
    for pattern, confidence in _ROUTE_PATTERNS:
        for match in pattern.finditer(text):
            groups = match.groups()
            value = groups[-1] if groups else ""
            value = (value or "").strip()
            if not value or len(value) > 512:
                continue
            if any(char in value for char in (" ", "\t", "\n", "<", ">")):
                continue
            lowered = value.lower()
            if lowered.startswith(("http://", "https://", "mailto:",
                                   "tel:", "javascript:", "data:")):
                continue
            if not value.startswith("/"):
                if not re.match(r"^[A-Za-z0-9_\-\[\]:.]+$", value):
                    continue
                value = "/" + value
            if value in ("/", "/*", "/#"):
                continue
            if is_static_asset(value):
                continue
            tags = classify_path_tags(value)
            occurrence = {
                "source_file": source_file,
                "source_url": source_url,
                "discovery_method": "js_static",
                "confidence": confidence,
                "context": snippet(text, match.start(), match.end()),
            }
            existing = store.get(value)
            if existing is None:
                store[value] = {
                    "value": value,
                    "path": value,
                    "pattern": path_pattern(value),
                    "tags": tags,
                    "route_kind": "api" if "api" in tags else "frontend",
                    "auth_related": bool(
                        {"auth", "registration", "password_reset"} & set(tags)
                    ),
                    "admin_related": "admin" in tags,
                    "confidence": confidence,
                    "occurrences": [occurrence],
                    "source_file": source_file,
                    "source_url": source_url,
                }
            else:
                existing["occurrences"].append(occurrence)
                existing["tags"] = sorted(set(existing["tags"]) | set(tags))
    routes = list(store.values())
    for route in routes:
        route["route_kind"] = "api" if "api" in route["tags"] else "frontend"
        route["auth_related"] = bool(
            {"auth", "registration", "password_reset"} & set(route["tags"])
        )
        route["admin_related"] = "admin" in route["tags"]
    routes.sort(key=lambda item: (
        not item["auth_related"], item["path"]
    ))
    return routes
